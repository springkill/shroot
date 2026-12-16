#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_watch.h"
#include "inode_view.h"
#include "inode_overlay.h"
#include "storage_database.h"
#include "inode_schema.h"
#include "inode_publication.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "host_open.h"
#include <linux/fs.h>
#include <dirent.h>
#include <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>

int mdi_sql_error(int rc) {
    return md_database_result(rc);
}
int mdi_sql(struct md_inode_store *s, const char *text) {
    mdi_cache_invalidate(s);
    struct md_cost *cost = s->statistics ? &s->statistics->transaction : NULL;
    int64_t begin = md_cost_begin(cost);
    int result = md_database_error(s->db, sqlite3_exec(s->db, text, NULL, NULL, NULL));
    md_cost_end(cost, begin); return result;
}
int mdi_sql_failure(int rc) {
    int error = mdi_sql_error(rc);
    return error ? error : -EIO;
}
int mdi_prepare(struct md_inode_store *s, const char *text, sqlite3_stmt **out) {
    struct md_cost *cost = s->statistics ? &s->statistics->prepare : NULL;
    int64_t begin = md_cost_begin(cost);
    int result = md_database_error(s->db, sqlite3_prepare_v2(s->db, text, -1, out, NULL));
    md_cost_end(cost, begin); return result;
}
int mdi_step(struct md_inode_store *s, sqlite3_stmt *q) {
    struct md_cost *cost = s->statistics ? &s->statistics->step : NULL;
    uint64_t before=cost ? cost->nanoseconds : 0;
    int64_t begin = md_cost_begin(cost);
    int result = md_database_step(q);
    md_cost_end(cost, begin);
    if (s->statistics) {
        struct md_cost *kind=q==s->queries[MDI_DATA_VERSION] ? &s->statistics->version
            : q==s->queries[MDI_FD] ? &s->statistics->descriptor
            : q==s->queries[MDI_DIRECTORY_NAME] || q==s->queries[MDI_FILE_PATH] ? &s->statistics->path : NULL;
        if (kind) { ++kind->calls; kind->nanoseconds+=cost->nanoseconds-before; }
    }
    return result;
}
void md_inode_measure(struct md_inode_store *s, struct md_inode_statistics *statistics) {
    s->statistics = statistics;
}
int mdi_name_valid(const char *name) {
    if (!name) return -EFAULT;
    size_t n = strnlen(name, NAME_MAX+1);
    if (!n) return -ENOENT;
    if (n > NAME_MAX) return -ENAMETOOLONG;
    if (!strcmp(name, ".") || !strcmp(name, "..") || strchr(name, '/')) return -EINVAL;
    return 0;
}
int mdi_bind_name(sqlite3_stmt *q, int slot, const char *name) {
    return mdi_sql_error(sqlite3_bind_blob(q, slot, name, (int)strlen(name), SQLITE_TRANSIENT));
}
int mdi_bind_id(sqlite3_stmt *q, int slot, const char *id) {
    return mdi_sql_error(sqlite3_bind_text(q, slot, id, -1, SQLITE_TRANSIENT));
}
int mdi_births(struct md_inode_store *s) {
    if (s->births>=0) return s->births;
    if (mkdirat(s->objects,MDI_BIRTHS,0700) && errno!=EEXIST) return -errno;
    int fd=openat(s->objects,MDI_BIRTHS,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -errno;
    return s->births=fd;
}
static int acquire_lock(struct md_inode_store *s) {
    if (s->locked) return -EDEADLK;
    if (flock(s->objects, LOCK_EX | LOCK_NB)) {
        if (errno != EWOULDBLOCK) return -errno;
#ifdef MD_INODE_TESTING
        if (s->observe) s->observe(MD_STORE_CONTENDED, s->context);
#endif
        /* EVENT_WAIT: another store operation releases its kernel lock (also on
         * owner death). Signal interruption fails before BEGIN, never replays IO.
         * Client RPC deadlines remain cancellation bounds on observation only. */
        if (flock(s->objects, LOCK_EX)) return -errno;
    }
    s->locked = 1;
    return 0;
}
static int store_lock(struct md_inode_store *s) {
    struct md_cost *cost = s->statistics ? &s->statistics->lock : NULL;
    int64_t begin = md_cost_begin(cost);
    int result = acquire_lock(s);
    md_cost_end(cost, begin); return result;
}
static int store_unlock(struct md_inode_store *s, int result) {
    if (s->locked) {
        if (flock(s->objects, LOCK_UN)) return result ? result : -errno;
        s->locked = 0;
    }
    return result;
}
static int transaction(struct md_inode_store *s, enum mdi_query slot) {
    struct md_cost *cost = s->statistics ? &s->statistics->transaction : NULL;
    int64_t begin = md_cost_begin(cost);
    struct md_cost *commit = s->statistics && slot == MDI_COMMIT ? &s->statistics->commit : NULL;
    int64_t commit_begin = md_cost_begin(commit);
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, slot, &q);
    if (!r) { int rc = mdi_step(s, q); r = rc == SQLITE_DONE ? 0 : mdi_sql_failure(rc); }
    r = mdi_query_release(q, r);
    md_cost_end(commit, commit_begin);
    md_cost_end(cost, begin);
    return r;
}
int mdi_watch_active(struct md_inode_store *s) {
    if (!flock(s->watch_presence,LOCK_EX|LOCK_NB))
        return flock(s->watch_presence,LOCK_UN) ? -errno : 0;
    return errno==EWOULDBLOCK ? 1 : -errno;
}
static int watch_writes(struct md_inode_store *s) {
    int active=mdi_watch_active(s);
    if (active<0) return active;
    s->recording=active; return 0;
}
static int admit_write(struct md_inode_store *s,int backing_only) {
    if (mdi_readonly(s)) return -EROFS;
    if (s->write_transaction) return 0;
    if (!s->locked || s->read_depth!=1) return -EDEADLK;
    int r=watch_writes(s);
    /* Registration takes this same gate. An unwatched backing update
     * needs no catalogue transaction or directory cache invalidation. */
    if (!r && backing_only && !s->recording) return 0;
    mdi_directory_checks_reset(s);
    if (!r && sqlite3_get_autocommit(s->db)) r=transaction(s,MDI_BEGIN_WRITE);
    if (!r) {
        s->write_transaction=1; s->read_depth=0;
        if (s->statistics) ++s->statistics->write_admissions;
    }
    return r;
}
int mdi_write(struct md_inode_store *s) { return admit_write(s,0); }
int mdi_backing_write(struct md_inode_store *s) { return admit_write(s,1); }
static void begin_read(struct md_inode_store *s) {
    s->recording=0; s->event_sequence=0; s->read_depth=1;
    s->operation_changes=sqlite3_total_changes64(s->db);
}
static int begin(struct md_inode_store *s,int write,int runtime) {
    if (write && !runtime && (s->readonly || s->mount_readonly)) return -EROFS;
    if (s->read_depth) {
        if (write) return -EDEADLK;
        ++s->read_depth; return 0;
    }
    if (s->write_transaction) return -EDEADLK;
    /* Unique across connections, so no other store's node can match. */
    static _Atomic uint64_t operations;
    s->operation_serial=atomic_fetch_add_explicit(&operations,1,memory_order_relaxed)+1;
    /* A retained gate already validated this catalogue. Start a fresh operation
     * without repeating admission; promotion still owns its transaction. */
    int retained=mdi_window_retained(s);
    if (retained && !write && s->cache_checked==1
            && s->super_checked && s->super_version==s->locked_version
            && !mdi_publication_pending(s)) {
        begin_read(s); return 0;
    }
    int r = retained ? 0 : store_lock(s);
    if (r) return r;
    if (!retained || write) mdi_directory_checks_reset(s);
    if (mdi_publication_pending(s)) {
        r=mdi_publication_recover(s);
        if (r) return retained ? r : store_unlock(s,r);
    }
    s->recording = 0;
    s->event_sequence=0;
    s->write_transaction=!!write;
    if (!retained) s->cache_checked=0;
    if (write) r=watch_writes(s);
    /* The store lock serializes all catalogue owners. Read-only scopes need
     * no SQLite transaction; promotion admits one before the first write. */
    if (!r && write) r=transaction(s,MDI_BEGIN_WRITE);
    if (!r && write && s->statistics) ++s->statistics->write_admissions;
    if (!r) {
        if (!retained) {
            sqlite3_stmt *query=NULL;
            r=mdi_query_acquire(s,MDI_DATA_VERSION,&query);
            if (!r) {
                int rc=mdi_step(s,query);
                if (rc!=SQLITE_ROW) r=mdi_sql_failure(rc);
            }
            if (!r) s->locked_version=sqlite3_column_int64(query,0);
            r=mdi_query_release(query,r);
        }
        /* The gate, not an individual read call, validates cached catalogue
         * rows. Writes and rollback still invalidate through the row hooks. */
        if (!r && (write || s->cache_checked!=1)) mdi_cache_snapshot(s,s->locked_version);
        if (!r) r=mdi_super_refresh(s,s->locked_version);
        if (!r && write && !runtime && s->super_readonly) r=-EROFS;
        if (r) { if (!sqlite3_get_autocommit(s->db)) transaction(s,MDI_ROLLBACK); }
        else {
            if (!write) begin_read(s);
            else s->operation_changes=sqlite3_total_changes64(s->db);
        }
    }
    if (r) {
        s->read_depth=s->write_transaction=s->cache_checked=0;
        return retained ? r : store_unlock(s,r);
    }
    return 0;
}
int mdi_begin(struct md_inode_store *s,int write) { return begin(s,write,0); }
int mdi_runtime_begin(struct md_inode_store *s) { return begin(s,1,1); }
int md_inode_read_scope_begin(void *store) { return mdi_begin(store,0); }
int md_inode_read_scope_end(void *store) { return mdi_finish(store,0); }
int md_inode_operation_window_begin(void *store) {
    struct md_inode_store *s=store;
    if (s->locked || s->operation_window) return -EDEADLK;
    int r=mdi_begin(s,0);
    if (!r) { s->read_depth=0; s->operation_window=1; md_inode_store_retain(s); }
    return r;
}
int md_inode_operation_window_end(void *store) {
    struct md_inode_store *s=store;
    if (!s->operation_window || (!s->locked && !s->operation_window_paused)) return -EINVAL;
    if (s->read_depth || s->write_transaction || !sqlite3_get_autocommit(s->db)) return -EBUSY;
    s->operation_window=s->operation_window_paused=0; s->cache_checked=0;
    int r=store_unlock(s,0);
    md_inode_store_close(s);
    return r;
}
int md_inode_operation_window_pause(struct md_inode_store *s) {
    if (!mdi_window_retained(s)) return 0;
    if (s->read_depth || s->write_transaction || !sqlite3_get_autocommit(s->db)) return -EBUSY;
    /* The executor retains the lifetime until its normal window end. Foreign
     * providers use ordinary scopes; no store gate crosses their acquisition. */
    int r=store_unlock(s,0);
    if (!r) { s->operation_window_paused=1; s->cache_checked=0; }
    return r;
}
static int finish(struct md_inode_store *s, int result, int *committed) {
    if (s->read_depth) {
        if (--s->read_depth) return result;
        if (mdi_window_retained(s) && !s->event_sequence && !s->sync_requested
                && sqlite3_get_autocommit(s->db)) {
            if (!result && committed) *committed=1;
            return result;
        }
    }
    if (!mdi_window_retained(s)) s->cache_checked=0;
    if (!result && s->write_transaction && s->overlay) result=mdi_overlay_flush(s);
    if (!result && !sqlite3_get_autocommit(s->db)) result = transaction(s, MDI_COMMIT);
    if (!result && committed) *committed=1;
    if (result) { if (!sqlite3_get_autocommit(s->db)) transaction(s, MDI_ROLLBACK); }
    else result=mdi_events_committed(s);
    if (!result && s->sync_requested) result=mdi_checkpoint(s);
    s->sync_requested=0;
    s->write_transaction=0;
    return mdi_window_retained(s) ? result : store_unlock(s, result);
}
int mdi_finish(struct md_inode_store *s,int result) { return finish(s,result,NULL); }
#ifndef MD_INODE_TESTING
enum { MD_OBJECT_SYNCED, MD_NAMESPACE_STAGED, MD_NAMESPACE_COMMITTED };
#endif
static int checkpoint(struct md_inode_store *s, int point) {
#ifdef MD_INODE_TESTING
    if (s->observe) {
        /* Spill uncommitted pages before the deterministic kill point. */
        if (point == MD_NAMESPACE_STAGED) {
            int r = mdi_sql_error(sqlite3_db_cacheflush(s->db));
            if (r) return r;
        }
        s->observe(point, s->context);
    }
#else
    (void)s; (void)point;
#endif
    return 0;
}
int mdi_commit_owned(struct md_inode_store *s,int r,int *committed) {
    if (committed) *committed=0;
    if (!r) r = checkpoint(s, MD_NAMESPACE_STAGED);
    r = finish(s, r, committed);
    if (!r) r = checkpoint(s, MD_NAMESPACE_COMMITTED);
    return r;
}
int mdi_commit(struct md_inode_store *s,int r) { return mdi_commit_owned(s,r,NULL); }
static int read_id(sqlite3_stmt *q, int column, char out[33]) {
    const char *value = (const char *)sqlite3_column_text(q, column);
    if (!value || sqlite3_column_bytes(q, column) != 32
            || strspn(value, "0123456789abcdef") != 32) return -EIO;
    memcpy(out, value, 33);
    return 0;
}
static int read_node(struct md_inode_store *s, sqlite3_stmt *q, struct mdi_node *node) {
    int rc = mdi_step(s, q);
    if (rc != SQLITE_ROW) return rc == SQLITE_DONE ? -ENOENT : mdi_sql_failure(rc);
    struct mdi_node value = {0};
    int r = read_id(q, 0, value.id);
    value.kind = (mode_t)sqlite3_column_int(q, 1);
    value.device = (dev_t)sqlite3_column_int64(q, 2);
    value.inode = (ino_t)sqlite3_column_int64(q, 3);
    if (!r && value.kind == S_IFDIR) r = read_id(q, 4, value.parent);
    if (!r) r = read_id(q, 7, value.backing);
    if (!r) r = read_id(q,16,value.scope);
    value.shared = sqlite3_column_int(q, 8);
    value.logical_inode = (ino_t)sqlite3_column_int64(q, 9);
    value.logical_device = (dev_t)sqlite3_column_int64(q, 11);
    value.source = sqlite3_column_int(q, 10);
    value.mode = sqlite3_column_int(q, 12);
    value.uid = (uint32_t)sqlite3_column_int64(q, 13);
    value.gid = (uint32_t)sqlite3_column_int64(q, 14);
    value.acl_mask = (unsigned)sqlite3_column_int(q, 15);
    value.rdev = (dev_t)sqlite3_column_int64(q, 17);
    value.root_leaves = sqlite3_column_int(q, 18);
    if (value.source < 0 || value.source >= MDI_SOURCES) r = -EIO;
    if (!r && value.kind != S_IFDIR && value.kind != S_IFREG && value.kind != S_IFLNK
            && value.kind != S_IFSOCK && value.kind != S_IFIFO
            && value.kind != S_IFCHR && value.kind != S_IFBLK) r = -EIO;
    sqlite3_int64 names = sqlite3_column_int64(q, 5), children = sqlite3_column_int64(q, 6);
    if (names < 0 || children < 0 || children > INT64_MAX - 2) r = -EIO;
    value.attached = names != 0 || (value.kind==S_IFDIR && !strcmp(value.id,value.parent));
    value.links = value.kind == S_IFDIR ? (value.attached ? (nlink_t)children + 2 : 0) : (nlink_t)names;
    if (!r) *node = value;
    return r;
}
int mdi_query_acquire(struct md_inode_store *s, enum mdi_query slot, sqlite3_stmt **out) {
    /* Namespace and virtual ownership share one transaction snapshot. Sizes
     * and data timestamps remain properties of the native open description. */
#define NODE_COLUMNS "o.object,o.kind,o.device,o.inode,o.parent,o.name_count,o.directory_count,o.backing,o.shared,o.logical_inode,o.source,o.logical_device,o.mode,o.uid,o.gid,o.acl_mask,o.scope,o.rdev,o.root_leaves"
    static const char *const sql[MDI_QUERY_COUNT] = {
        [MDI_NODE] = "SELECT " NODE_COLUMNS " FROM objects o WHERE o.object=?1",
        [MDI_FD] = "SELECT " NODE_COLUMNS " FROM objects o JOIN backings b ON b.object=o.object "
            "WHERE b.device=?1 AND b.inode=?2 AND b.scope=?3",
        [MDI_LOOKUP] = "SELECT " NODE_COLUMNS " FROM objects o "
            "JOIN names n ON n.object=o.object WHERE n.parent=?1 AND n.name=?2",
        /* A directory has one incoming name. A parent-index range is also a
         * SEARCH to SQLite, but scans every sibling on large directory trees. */
        [MDI_DIRECTORY_NAME] = "SELECT name FROM names INDEXED BY names_object WHERE parent=?1 AND object=?2",
        [MDI_READDIR] = ("SELECT n.cookie,n.name,o.logical_inode,o.kind FROM names n JOIN objects o ON o.object=n.object "
            "WHERE n.parent=?1 AND n.cookie>?2 ORDER BY n.cookie"),
        [MDI_BEGIN_WRITE] = "BEGIN IMMEDIATE",
        [MDI_COMMIT] = "COMMIT", [MDI_ROLLBACK] = "ROLLBACK",
        [MDI_EVENT] = "INSERT INTO events(parent,object,name,mask,cookie) VALUES(?1,?2,?3,?4,?5)",
        [MDI_EVENT_TRIM] = "DELETE FROM events WHERE sequence<=?1-65536",
        [MDI_EVENT_END] = "SELECT coalesce(max(sequence),0) FROM events",
        [MDI_EVENT_SCAN] = "SELECT sequence,parent,object,name,mask,cookie FROM events WHERE sequence>?1 ORDER BY sequence",
        [MDI_EVENT_BIRTH] = "SELECT sequence FROM events WHERE object=?1 AND sequence>?2 AND (mask&256)!=0 ORDER BY sequence LIMIT 1",
        [MDI_EVENT_NAMES] = "SELECT n.parent,n.name FROM names n JOIN backings b ON b.object=n.object WHERE b.backing=?1 AND b.source=?2 AND b.scope=?3",
        [MDI_BACKING_OBJECT] = "SELECT b.object,o.kind FROM backings b JOIN objects o ON o.object=b.object "
            "WHERE b.backing=?1 AND b.source=?2 AND b.scope=?3",
        [MDI_FILE_PATH] = "SELECT parent,name,ambiguous FROM file_paths WHERE object=?1",
        [MDI_DENTRY_CAPTURE] = "SELECT d.id FROM names n JOIN dentry_paths d ON d.cookie=n.cookie "
            "WHERE n.parent=?1 AND n.name=?2 AND n.object=?3",
        [MDI_DENTRY_PATH] = "SELECT parent,name,cookie IS NULL FROM dentry_paths WHERE id=?1 AND object=?2",
        [MDI_DENTRY_BIRTH] = "SELECT parent,name,cookie IS NULL FROM dentry_paths WHERE object=?2 ORDER BY id LIMIT 1",
        [MDI_DENTRY_MOVE] = "UPDATE OR REPLACE dentry_paths SET parent=?1,name=?2,"
            "cookie=(SELECT cookie FROM names WHERE parent=?1 AND name=?2) WHERE id=?3",
        [MDI_ACL] = "SELECT value FROM inode_acls WHERE object=?1 AND type=?2",
        [MDI_CAP_READ] = "SELECT value FROM file_capabilities WHERE object=?1",
        [MDI_CAP_SET] = "INSERT OR REPLACE INTO file_capabilities VALUES(?1,?2)",
        [MDI_CAP_CLEAR] = "DELETE FROM file_capabilities WHERE object=?1",
        [MDI_OVERLAY_LINK] = "SELECT upper,lower FROM overlay_links WHERE object=?1",
        [MDI_OVERLAY_NATIVE_NAME] = "SELECT 1 FROM overlay_links l JOIN objects u ON u.object=l.upper "
            "WHERE l.object=?1 AND u.backing=?2 AND u.source=0 "
            "AND NOT EXISTS(SELECT 1 FROM overlay_lower_names WHERE parent=?1 AND name=?3) "
            "AND NOT EXISTS(SELECT 1 FROM names WHERE parent=u.object AND name=?3)",
        [MDI_DATA_VERSION] = "PRAGMA main.data_version",
        [MDI_SUPER_READONLY] = "SELECT coalesce((SELECT value FROM properties WHERE key='runtime_readonly/'||?1),0)",
        [MDI_OVERLAY_READONLY] = "SELECT coalesce(max(value),0) FROM properties WHERE key IN "
            "('runtime_readonly/'||?1,(SELECT 'runtime_readonly/'||o.scope FROM inode_views v "
            "JOIN objects o ON o.object=v.upper WHERE v.scope=?1))",
        [MDI_ADD_NAME] = "INSERT INTO names(parent,name,object) VALUES(?1,?2,?3)",
        [MDI_DELETE_NAME] = "DELETE FROM names WHERE parent=?1 AND name=?2",
        [MDI_REPARENT] = "UPDATE objects SET parent=?1 WHERE object=?2",
        [MDI_EMPTY] = "SELECT NOT EXISTS(SELECT 1 FROM names WHERE parent=?1)",
        [MDI_CREATE_OBJECT] = "INSERT INTO objects(object,kind,device,inode,parent,backing,logical_inode,logical_device,mode,uid,gid,scope) "
            "VALUES(?1,?2,?3,?4,?5,?1,?4,?3,?6,?7,?8,?9)",
        [MDI_PUBLICATION_ADD] = "INSERT INTO native_publication VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8)",
        [MDI_PUBLICATION_CLEAR] = "DELETE FROM native_publication WHERE slot=1",
        [MDI_PUBLICATION_PARENTS] = "SELECT object,scope FROM objects WHERE backing=?1 AND source=0 "
            "AND kind=16384 AND object!=?2",
        [MDI_PUBLICATION_ALIAS] = "INSERT INTO objects(object,kind,device,inode,backing,logical_inode,logical_device,mode,uid,gid,scope) "
            "SELECT ?1,kind,device,inode,backing,logical_inode,logical_device,mode,uid,gid,?2 FROM objects WHERE object=?3",
        [MDI_PUBLICATION_LINKS] = "INSERT INTO overlay_links(object,upper,lower) "
            "SELECT v.object,u.object,0 FROM overlay_links l "
            "JOIN names v ON v.parent=l.object JOIN names u ON u.parent=l.upper AND u.name=v.name "
            "JOIN objects o ON o.object=v.object WHERE o.backing=?1 AND v.name=?2 "
            "ON CONFLICT(object) DO UPDATE SET upper=excluded.upper",
        [MDI_METADATA] = "UPDATE objects SET uid=?1,gid=?2,mode=?3 WHERE object=?4 "
            "AND (uid!=?1 OR gid!=?2 OR mode!=?3)",
        [MDI_RESERVE_FIRST] = "SELECT backing FROM allocation_reserve WHERE kind=?1 ORDER BY backing LIMIT 1",
        [MDI_RESERVE_ADD] = "INSERT INTO allocation_reserve(backing,kind) VALUES(?1,?2)",
        [MDI_RESERVE_TAKE] = "DELETE FROM allocation_reserve WHERE backing=?1",
        [MDI_LINK_TARGET] = "SELECT target FROM symlink_targets WHERE object=?1",
        [MDI_LINK_TARGET_ADD] = "INSERT INTO symlink_targets(object,target) VALUES(?1,?2)"
    };
#undef NODE_COLUMNS
    int result = 0;
    if (!s->queries[slot]) result = mdi_prepare(s, sql[slot], &s->queries[slot]);
    else if (s->statistics) s->statistics->query_reuses++;
    if (!result && (slot==MDI_FD || slot==MDI_EVENT_NAMES || slot==MDI_BACKING_OBJECT))
        result=mdi_sql_error(sqlite3_bind_text(s->queries[slot],3,s->lifetime->scope,32,SQLITE_STATIC));
    if (!result) *out = s->queries[slot];
    return result;
}
int mdi_query_release(sqlite3_stmt *q, int result) {
    if (!q) return result;
    /* Statement reuse never retains bindings or a read snapshot. */
    int reset = mdi_sql_error(sqlite3_reset(q));
    int clear = mdi_sql_error(sqlite3_clear_bindings(q));
    return result ? result : reset ? reset : clear;
}
int mdi_node(struct md_inode_store *s, const char *id, struct mdi_node *node) {
    /* Callers may select node->parent into that same node. Keep the lookup
     * key independent of the output overwritten by read_node/cache delivery. */
    char selected[33];
    int cacheable=strnlen(id,sizeof(selected))<sizeof(selected);
    if (cacheable) strcpy(selected,id);
    const struct mdi_cache_key key={.query=MDI_NODE,.id=selected};
    int cached;
    if (cacheable && mdi_cache_get(s,&key,node,&cached)) return cached;
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_NODE, &q);
    if (!r) r = mdi_bind_id(q, 1, id);
    if (!r) r = read_node(s, q, node);
    r=mdi_query_release(q,r);
    if (cacheable) mdi_cache_put(s,&key,node,r);
    return r;
}
static int descriptor_node(struct md_inode_store *s, const struct stat *st,
        struct mdi_node *node) {
    if (S_ISFIFO(st->st_mode)) return mdi_fifo_descriptor(s, st, node);
    const struct mdi_cache_key key={.query=MDI_FD,.device=st->st_dev,.inode=st->st_ino};
    int cached;
    if (mdi_cache_get(s,&key,node,&cached)) return cached==-ENOENT ? -EXDEV : cached;
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_FD, &q);
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 1, (sqlite3_int64)st->st_dev));
    if (!r) r = mdi_sql_error(sqlite3_bind_int64(q, 2, (sqlite3_int64)st->st_ino));
    if (!r) r = read_node(s, q, node);
    r=mdi_query_release(q,r); mdi_cache_put(s,&key,node,r);
    return r==-ENOENT ? -EXDEV : r;
}
int mdi_directory_pin(const struct md_inode_store *s,const struct mdi_node *node) {
    const struct mdi_directory_pins *pins=s->directory_pins;
    if (!pins || node->kind!=S_IFDIR || node->source || !node->attached) return -1;
    for (unsigned i=0;i<pins->count;++i)
        if (pins->entries[i].device==node->device && pins->entries[i].inode==node->inode)
            return pins->entries[i].fd;
    return -1;
}
/* Consume the in-gate identity check once, before any effect. The store
 * still resolves promotion, current membership and permissions normally. */
static int observed_fd(struct md_inode_store *s,int fd,struct stat *st) {
    const struct mdi_fd_observation *first=s->fd_observation;
    s->fd_observation=NULL;
    if (!first || fd!=first->fd || !mdi_window_retained(s)) return 0;
    *st=first->physical;
    return 1;
}
static int resolve_fd(struct md_inode_store *s,int fd,struct mdi_node *node,int walk) {
    const struct mdi_directory_pins *pins=s->directory_pins;
    if (pins) for (unsigned i=0;i<pins->count;++i) if (pins->entries[i].fd==fd) {
        struct stat identity={.st_dev=pins->entries[i].device,
            .st_ino=pins->entries[i].inode,.st_mode=S_IFDIR};
        int r=descriptor_node(s,&identity,node);
        if (r!=-EXDEV) {
            if (s->statistics) ++s->statistics->directory_pin_hits;
            return r ? r : node->kind==S_IFDIR ? 0 : -EIO;
        }
        if (walk && s->identity && mdi_window_retained(s) && s->native_search_epoch)
            return mdi_leaf_start(s,fd,&identity,node);
        break;
    }
    struct stat st;
    if (observed_fd(s,fd,&st)) {
        if (s->statistics) ++s->statistics->metadata_checks;
    } else if (fstat(fd,&st)) return -errno;
    int r=descriptor_node(s,&st,node);
    return r==-EXDEV ? mdi_leaf_descriptor(s,fd,&st,node) : r;
}
int mdi_fd(struct md_inode_store *s,int fd,struct mdi_node *node) {
    return resolve_fd(s,fd,node,0);
}
int mdi_walk_start(struct md_inode_store *s,int fd,struct mdi_node *node) {
    return resolve_fd(s,fd,node,1);
}
static int catalogue_empty(struct md_inode_store *s,const char *parent) {
    const struct mdi_cache_key key={.query=MDI_EMPTY,.id=parent};
    int cached;
    if (mdi_cache_get(s,&key,NULL,&cached)) return cached==-ENOENT;
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_EMPTY,&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) {
        int rc=mdi_step(s,q);
        r=rc==SQLITE_ROW ? sqlite3_column_int(q,0) : mdi_sql_failure(rc);
    }
    r=mdi_query_release(q,r);
    if (r>=0) mdi_cache_put(s,&key,NULL,r ? -ENOENT : 0);
    return r;
}
int mdi_catalogue_lookup(struct md_inode_store *s, const char *parent, const char *name, struct mdi_node *node) {
    char selected[33];
    int cacheable=strnlen(parent,sizeof(selected))<sizeof(selected);
    if (cacheable) strcpy(selected,parent);
    const struct mdi_cache_key key={.query=MDI_LOOKUP,.id=selected,.name=name};
    int cached;
    if (cacheable && mdi_cache_get(s,&key,node,&cached)) return cached;
    const struct mdi_cache_key empty_key={.query=MDI_EMPTY,.id=selected};
    int use_empty=cacheable && s->native_files;
    int known_empty=use_empty && mdi_cache_get(s,&empty_key,NULL,&cached);
    if (known_empty && cached==-ENOENT) return -ENOENT;
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_LOOKUP, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_name(q, 2, name);
    if (!r) r = read_node(s, q, node);
    r=mdi_query_release(q,r);
    if (use_empty) {
        if (!r) mdi_cache_put(s,&empty_key,NULL,0);
        else if (r==-ENOENT && !known_empty) {
            int empty=catalogue_empty(s,parent);
            if (empty<0) r=empty;
        }
    }
    if (cacheable) mdi_cache_put(s,&key,node,r);
    return r;
}
int mdi_lookup(struct md_inode_store *s,const struct mdi_node *parent,const char *name,struct mdi_node *node,struct stat *attributes,struct mdi_path_pin *pin) {
    /* Catalogue publication promotes the entire parent chain first. A native
     * directory selected by this walk can only have physical children. */
    int r=parent->native ? -ENOENT : mdi_catalogue_lookup(s,parent->id,name,node);
    if (r==-ENOENT) return mdi_leaf_lookup(s,parent,name,node,attributes,pin);
    return !r && attributes ? mdi_stat(s,node,attributes) : r;
}
int mdi_add_name(struct md_inode_store *s, const char *parent, const char *name, const char *object) {
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_ADD_NAME, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_name(q, 2, name);
    if (!r) r = mdi_bind_id(q, 3, object);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    return mdi_query_release(q,r);
}
int mdi_delete_name(struct md_inode_store *s, const char *parent, const char *name) {
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_DELETE_NAME, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_name(q, 2, name);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    if (!r && !sqlite3_changes(s->db)) r = -ENOENT;
    return mdi_query_release(q,r);
}
int mdi_reparent(struct md_inode_store *s, const struct mdi_node *node, const char *parent) {
    if (node->kind != S_IFDIR) return 0;
    sqlite3_stmt *q = NULL;
    int r = mdi_query_acquire(s, MDI_REPARENT, &q);
    if (!r) r = mdi_bind_id(q, 1, parent);
    if (!r) r = mdi_bind_id(q, 2, node->id);
    if (!r) r = mdi_sql_error(mdi_step(s, q));
    return mdi_query_release(q,r);
}
static int not_empty(const char *name,void *context) { (void)name; (void)context; return 1; }
int mdi_empty(struct md_inode_store *s, const struct mdi_node *node) {
    int r=catalogue_empty(s,node->id);
    if (r==1) { int native=mdi_leaf_list(s,node,not_empty,NULL); r=native<0 ? native : !native; }
    return r;
}
/* Regular backings also carry special files and symlink carriers. */
static mode_t backing_kind(const struct mdi_node *node) {
    return node->kind == S_IFSOCK || node->kind == S_IFIFO || node->kind == S_IFCHR
        || node->kind == S_IFBLK || mdi_link_carrier(node) ? S_IFREG : node->kind;
}
static int backing_identity(const struct mdi_node *node, struct stat *st) {
    if (st->st_dev != node->device || st->st_ino != node->inode || (st->st_mode & S_IFMT) != backing_kind(node)) return -EIO;
    mdi_stat_project_type(node,st);
    return 0;
}
int mdi_backing_fstat(const struct mdi_node *node,int fd,struct stat *st) {
    return fstat(fd,st) ? -errno : backing_identity(node,st);
}
int mdi_backing_stat(struct md_inode_store *s, const struct mdi_node *node, struct stat *st) {
    if (node->descriptor) return mdi_backing_fstat(node,node->descriptor-1,st);
    int directory = mdi_backing_directory(s, node);
    return directory < 0 ? directory : fstatat(directory, node->backing, st, AT_SYMLINK_NOFOLLOW) ? -errno : backing_identity(node, st);
}
int mdi_fd_membership(struct md_inode_store *s, int fd, struct mdi_node *node, int *attached) {
    struct stat st;
    /* A local getdents already checked this distinct OFD against its origin
     * under this gate. Still resolve its live membership and attachment. */
    if (observed_fd(s,fd,&st)) {
        if (s->statistics) ++s->statistics->stream_checks;
    } else if (fstat(fd, &st)) return -errno;
    if (s->statistics) s->statistics->membership_queries++;
    int r = descriptor_node(s, &st, node);
    if (r==-EXDEV) r=mdi_leaf_descriptor(s,fd,&st,node);
    if (!r && (st.st_mode & S_IFMT) != backing_kind(node)
            && ((st.st_mode & S_IFMT) != node->kind || node->kind == S_IFSOCK || mdi_link_carrier(node))) r = -EIO;
    if (!r) *attached = node->attached;
    return r;
}
int mdi_fstat_origin(struct md_inode_store *s, int fd, struct mdi_node *node, struct stat *st, int native_leaf) {
    if (fstat(fd, st)) return -errno;
    if (s->statistics) s->statistics->link_count_queries++;
    int r = descriptor_node(s, st, node);
    /* The pipe is the data endpoint. Named FIFO metadata, including times,
     * belongs to its backing inode just as it does for path-based stat. */
    if (!r && S_ISFIFO(st->st_mode) && node->kind==S_IFIFO) return mdi_stat(s,node,st);
    if (r==-EXDEV && native_leaf && S_ISREG(st->st_mode) && st->st_nlink<=1 && mdi_native_recorded(st)) {
        /* The retained pin proves membership, not metadata. A catalogue entry
         * above takes precedence after hardlink/OCI/COW promotion. A record
         * is self-contained; a selector-less owner is inherited from the
         * current parent, which only the descriptor path below identifies. */
        unsigned acl=0;
        r=mdi_native_project(fd,st,&acl,NULL);
        if (!r) *node=(struct mdi_node){.native=1,.descriptor=fd+1,.kind=S_IFREG,
            .device=st->st_dev,.inode=st->st_ino,.logical_device=st->st_dev,.logical_inode=st->st_ino,
            .links=st->st_nlink,.attached=!!st->st_nlink,.mode=st->st_mode&07777,.uid=st->st_uid,.gid=st->st_gid,
            .acl_mask=acl};
    }
    if (r==-EXDEV) r=mdi_leaf_descriptor(s,fd,st,node);
    if (!r && (st->st_mode & S_IFMT) != backing_kind(node)
            && ((st->st_mode & S_IFMT) != node->kind || node->kind == S_IFSOCK || mdi_link_carrier(node))) r = -EIO;
    if (!r) mdi_stat_project(node,st);
    return r;
}
int mdi_fstat(struct md_inode_store *s, int fd, struct mdi_node *node, struct stat *st) {
    return mdi_fstat_origin(s,fd,node,st,0);
}
void mdi_stat_project_type(const struct mdi_node *node,struct stat *st) {
    st->st_mode = (st->st_mode & ~S_IFMT) | node->kind;
    if (node->kind == S_IFIFO || node->kind == S_IFCHR || node->kind == S_IFBLK)
        st->st_size = st->st_blocks = 0;
    st->st_rdev = node->rdev;
    if (node->kind == S_IFLNK) { st->st_rdev = 0; if (node->rdev) { st->st_size = (off_t)node->rdev; st->st_blocks = 0; } }
}
void mdi_stat_project(const struct mdi_node *node,struct stat *st) {
    /* A catalogue directory's backing contains only native entries, so its
     * physical subdirectories are native child directories. A backing
     * filesystem without directory link counts (btrfs reports 1) adds none. */
    /* A retained search directory may have acquired new subdirectories.
     * Its host link count is already authoritative for the whole native tree. */
    nlink_t links=node->native && node->kind==S_IFDIR ? st->st_nlink : node->links;
    if (node->kind==S_IFDIR && !node->native && links && !node->shared && S_ISDIR(st->st_mode) && st->st_nlink>2)
        links+=st->st_nlink-2;
    mdi_stat_project_type(node,st);
    if (node->mode >= 0) { st->st_mode = node->kind | node->mode; st->st_uid = node->uid; st->st_gid = node->gid; }
    st->st_nlink = links; st->st_ino = node->logical_inode; st->st_dev = node->logical_device;
}
int mdi_stat(struct md_inode_store *s, const struct mdi_node *node, struct stat *st) {
    int r = mdi_backing_stat(s, node, st);
    if (!r) mdi_stat_project(node,st);
    return r;
}
int mdi_access(struct md_inode_store *s, const struct mdi_node *node, int mode) {
    if (node->kind != S_IFDIR) return -ENOTDIR;
    return mdi_permission(s, node, mode, 0);
}
int mdi_parent_writable(struct md_inode_store *s, const struct mdi_node *node) {
    int r = mdi_access(s, node, W_OK | X_OK);
    struct stat st;
    /* Guest DAC already obtained the validated permission projection. The
     * host faccessat2 path alone still needs a backing identity check. */
    if (!r && !s->identity) r = mdi_permission_stat(s, node, &st);
    if (!r && !node->attached) r = -ENOENT;
    return r;
}
int mdi_register_object(struct md_inode_store *s,const char *scope,const char *id,mode_t kind,int mode,
        uint32_t uid,uint32_t gid,const struct stat *st,const char *parent,struct mdi_node *node) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_CREATE_OBJECT,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,(int)kind));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,3,(sqlite3_int64)st->st_dev));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,4,(sqlite3_int64)st->st_ino));
    if (!r) r=kind==S_IFDIR && parent ? mdi_bind_id(q,5,parent) : mdi_sql_error(sqlite3_bind_null(q,5));
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,6,mode));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,7,uid));
    if (!r) r=mdi_sql_error(sqlite3_bind_int64(q,8,gid));
    if (!r) r=mdi_bind_id(q,9,scope);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    r=mdi_query_release(q,r);
    return r ? r : mdi_node(s,id,node);
}
static int make_unopened(struct md_inode_store *s,const char *id,mode_t mode) {
    char stage[33];
    int r=s->recording ? mdi_random_id(stage) : 0;
    if (r) return r;
    if (!s->recording) memcpy(stage,id,33);
    int data=openat(s->objects,stage,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,mode);
    if (data<0) return -errno;
    r=mdi_sync(s,data);
    if (close(data) && !r) r=-errno;
    /* Preparation has no catalogue identity. Publish only its final name,
     * under the existing watch gate, without synthesizing a guest data open. */
    if (!r && s->recording) r=mdi_watch_marker(s,"publication-v1.begin");
    if (!r && s->recording) {
        r=(int)md_host_rename(s->objects,stage,s->objects,id,RENAME_NOREPLACE);
        int end=mdi_watch_marker(s,"publication-v1.end");
        if (!r) r=end;
    }
    return r;
}
static int make_object(struct md_inode_store *s, char id[33], mode_t kind, mode_t mode, int flags,
        const char *target, const char *parent, struct mdi_node *node, int *result_fd) {
    int unused, *fd=result_fd ? result_fd : &unused;
    if (!result_fd && flags!=O_PATH) return -EINVAL;
    uint32_t uid = s->identity ? s->identity->uid.fs : (uint32_t)geteuid();
    uint32_t gid = s->identity ? s->identity->gid.fs : (uint32_t)getegid();
    struct mdi_node p={0};
    unsigned requested=mode;
    if (s->identity && parent && strcmp(parent, id)) {
        struct stat st;
        int r = mdi_node(s, parent, &p);
        if (!r) r = mdi_stat(s, &p, &st);
        if (r) return r;
        if (st.st_mode & S_ISGID) { gid = st.st_gid; if (kind == S_IFDIR) mode |= S_ISGID; }
        if (kind != S_IFDIR && (mode & S_ISGID) && !md_identity_file_capable(s->identity,st.st_uid,st.st_gid,CAP_FSETID)
                && !md_identity_in_group(s->identity, gid)) mode &= ~S_ISGID;
    }
    if (kind!=S_IFLNK && !(p.acl_mask&MD_ACL_DEFAULT)) mode&=~s->creation_mask;
    mode_t native = s->identity ? (kind == S_IFDIR ? 0700 : 0600 | ((mode & 0111) ? 0100 : 0)) : mode;
    *fd = -1;
    if (kind == S_IFIFO || kind == S_IFCHR || kind == S_IFBLK) native = 0600;
    /* Directory observers can resolve queued native preparation events after
     * commit. Keep their single-open publication path; reserve IO is private
     * only while the store's existing watch-presence gate excludes observers. */
    int reserved=kind==S_IFREG && !(flags&O_PATH) && s->identity && !s->lifetime->temporary && !s->recording;
    /* Directory claims only reset attributes; native directory attribute
     * events are never published, so watchers do not exclude this inventory. */
    if (kind==S_IFDIR && s->identity && !s->lifetime->temporary) reserved=1;
    /* A symlink carrier's claim only sets its birth time; the watch owner
     * drops that ATTRIB until the catalogued birth is published. */
    if (kind==S_IFLNK && s->identity && !s->lifetime->temporary) reserved=1;
    /* Scope roots keep their preselected identity. */
    if (*id) reserved=0;
    if (!reserved && !*id) { int r=mdi_random_id(id); if (r) return r; }
    if (reserved && kind==S_IFDIR) {
        int r=mdi_reserve_directory(s,id);
        if (r) return r;
    } else if (reserved && kind==S_IFLNK) {
        int r=mdi_reserve_symlink(s,id);
        if (r) return r;
    } else if (reserved) {
        *fd=mdi_reserve_file(s,id,flags,native);
        if (*fd<0) return *fd;
    } else if (kind == S_IFREG || kind == S_IFSOCK || kind == S_IFIFO || kind == S_IFCHR || kind == S_IFBLK) {
        if (flags&O_PATH) {
            int r=make_unopened(s,id,native);
            if (r) return r;
            if (result_fd) {
                *fd=openat(s->objects,id,O_PATH|O_CLOEXEC|O_NOFOLLOW);
                if (*fd<0) return -errno;
            }
        } else {
            *fd=openat(s->objects,id,O_CREAT|O_EXCL|flags|O_CLOEXEC|O_NOFOLLOW,native);
            if (*fd<0) return -errno;
        }
    } else if (kind == S_IFDIR) {
        if (mkdirat(s->objects, id, native)) return -errno;
    } else if (symlinkat(target, s->objects, id)) return -errno;
    struct stat st;
    int r = fstatat(s->objects, id, &st, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
    if (!r && *fd >= 0 && !(flags&O_PATH)) r = mdi_sync(s,*fd);
    if (!r && !reserved) r = mdi_sync(s,s->objects);
    if (!r) r = checkpoint(s, MD_OBJECT_SYNCED);
    if (!r) r=mdi_register_object(s,s->lifetime->scope,id,kind,s->identity || kind==S_IFIFO || kind==S_IFCHR
        || kind==S_IFBLK ? (int)(mode&07777) : -1,uid,gid,&st,parent,node);
    if (!r && reserved && kind==S_IFLNK) {
        sqlite3_stmt *q=NULL;
        r=mdi_query_acquire(s,MDI_LINK_TARGET_ADD,&q);
        if (!r) r=mdi_bind_id(q,1,id);
        if (!r) r=mdi_sql_error(sqlite3_bind_blob(q,2,target,(int)strlen(target),SQLITE_STATIC));
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        r=mdi_query_release(q,r);
        if (!r) r=mdi_node(s,id,node);
    }
    if (!r && (p.acl_mask&MD_ACL_DEFAULT) && kind!=S_IFLNK) {
        r=mdi_acl_inherit(s,&p,node,(mode&07000)|(requested&0777));
        if (!r) r=mdi_node(s,id,node);
    }
    return r;
}
int mdi_random_id(char id[33]) {
    unsigned char random[16];
    long n = syscall(SYS_getrandom, random, sizeof(random), 0);
    if (n != sizeof(random)) return n < 0 ? -errno : -EIO;
    for (size_t i = 0; i < sizeof(random); ++i) {
        id[2*i] = "0123456789abcdef"[random[i] >> 4];
        id[2*i+1] = "0123456789abcdef"[random[i] & 15];
    }
    id[32] = 0;
    if (!strcmp(id, MDI_ROOT)) return -EEXIST;
    return 0;
}
int mdi_allocate(struct md_inode_store *s, mode_t kind, mode_t mode, int flags, const char *target,
        const char *parent, struct mdi_node *node, int *fd) {
    char id[33]={0};
    return make_object(s, id, kind, mode, flags, target, parent, node, fd);
}
int mdi_allocate_root(struct md_inode_store *s, struct mdi_node *node) {
    int fd;
    char id[33]; memcpy(id,s->lifetime->scope,sizeof(id));
    return make_object(s,id,S_IFDIR,0700,0,NULL,s->lifetime->scope,node,&fd);
}
static int store_open(const char *directory, int create, int exclusive, int prepare,
        struct md_inode_lifetime *retained, struct md_inode_store **out) {
    if (!out) return -EFAULT;
    *out = NULL;
    if (!retained && (!directory || directory[0] != '/')) return -EINVAL;
    if (create && !retained && mkdir(directory, 0700)) return -errno;
    int root = retained ? fcntl(retained->root,F_DUPFD_CLOEXEC,3)
        : open(directory, O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (root < 0) return -errno;
    /* Maintenance must fail before waiting for a live owner's operation gate. */
    if (exclusive && !retained && flock(root,LOCK_EX|LOCK_NB)) {
        int error=errno==EWOULDBLOCK ? -EBUSY : -errno;
        close(root); return error;
    }
    struct stat named, opened;
    if (fstat(root, &opened)) {
        close(root); return -ESTALE;
    }
    int r = create && mkdirat(root, "objects", 0700) ? -errno : 0;
    struct md_inode_store *s = calloc(1, sizeof(*s));
    if (!s) { close(root); return -ENOMEM; }
    s->refs=1;
    s->lifetime = retained ? md_inode_lifetime_retain(retained) : mdi_lifetime_new(root, &opened);
    if (!s->lifetime) { close(root); free(s); return -ENOMEM; }
    if (retained) { close(root); root=retained->root; }
    s->objects = s->births = s->watch_presence = -1;
    if (!r && (s->objects = openat(root, "objects", O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)) < 0) r = -errno;
    if (!r) r = store_lock(s);
    /* Serialize first-owner admission under the existing store gate. Other
     * openers wait here instead of mistaking cold admission for maintenance.
     * The root lease keeps runtime policy alive across peers and exec. */
    int first=0;
    if (!r && !retained) {
        first=exclusive || !flock(root,LOCK_EX|LOCK_NB);
        if (!first && flock(root,LOCK_SH|LOCK_NB))
            r=errno==EWOULDBLOCK ? -EBUSY : -errno;
        if (!r && (lstat(directory,&named) || !opened.st_nlink
                || named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino)) r=-ESTALE;
    }
    if (!r) r = md_database_open(root,"namespace.db",create,&s->db);
    if (!r) r = mdi_sql_error(sqlite3_extended_result_codes(s->db, 1));
    if (!r) r = mdi_sql(s, "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF");
    if (!r && !create) r=mdi_schema_admit(s,prepare && !retained,exclusive || first,&mdi_schema_current);
    if (!r) r=mdi_schema_configure(s,create);
    if (!r && create) {
        r = mdi_schema_begin_create(s);
        struct mdi_node node; int fd;
        char id[33]=MDI_ROOT;
        if (!r) r = make_object(s, id, S_IFDIR, 0700, 0, NULL, MDI_ROOT, &node, &fd);
        if (!r) r = mdi_sql(s,"INSERT INTO inode_views(scope,kind) VALUES('" MDI_ROOT "',0)");
        if (!r) r = mdi_sql(s, "COMMIT");
        if (r) mdi_sql(s, "ROLLBACK");
        if (!r) r=mdi_checkpoint(s);
    }
    sqlite3_stmt *q = NULL;
    if (!r && (create || (prepare && !retained))) r=mdi_schema_indexes(s);
    if (!r) r=mdi_publication_open(s,create || prepare || retained);
    if (!r) r = mdi_prepare(s, "SELECT value FROM properties WHERE key='sealed'", &q);
    if (!r) {
        int rc = mdi_step(s, q);
        if (rc != SQLITE_ROW) r = mdi_sql_failure(rc);
        else s->readonly = sqlite3_column_int(q, 0) != 0;
    }
    sqlite3_finalize(q);
    if (!r && first) r=mdi_sql(s,"DELETE FROM properties WHERE key GLOB 'runtime_readonly/*'");
    if (!r && (s->watch_presence = openat(root, "watch.lock",
            O_RDWR | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT | O_EXCL : 0), 0600)) < 0) r = -errno;
    if (!r && create) r = mdi_sync(s,root);
    if (!r) r = mdi_sources_open(s);
    if (!r) r = md_inode_view_validate(s);
    if (!r) r = mdi_overlay_writer_open(s);
    if (!r && (prepare || retained)) mdi_leaf_admit(s);
    if (!r && first && !exclusive && flock(root,LOCK_SH|LOCK_NB)) r=-errno;
    r = store_unlock(s, r);
    if (!r && exclusive) r=mdi_views_maintain(s);
    if (r) md_inode_store_close(s); else *out = s;
    return r;
}
int md_inode_store_open(const char *directory, int create, struct md_inode_store **out) {
    return store_open(directory, create, 0, 1, NULL, out);
}
int md_inode_store_open_inspect(const char *directory, struct md_inode_store **out) {
    return store_open(directory, 0, 0, 0, NULL, out);
}
int md_inode_store_open_exclusive(const char *directory, struct md_inode_store **out) {
    return store_open(directory, 0, 1, 1, NULL, out);
}
int md_inode_store_reconnect(struct md_inode_lifetime *owner, struct md_inode_store **out) {
    if (!owner) return -EINVAL;
    return store_open(NULL,0,0,0,owner,out);
}
int md_inode_store_initialize(struct md_inode_lifetime *owner, struct md_inode_store **out) {
    if (!owner) return -EINVAL;
    return store_open(NULL,1,0,1,owner,out);
}
struct md_inode_store *md_inode_store_retain(struct md_inode_store *s) {
    if (s) ++s->refs;
    return s;
}
void md_inode_store_close(struct md_inode_store *s) {
    if (!s || --s->refs) return;
    mdi_overlay_writer_close(s);
    md_inode_watch_close(s);
    mdi_fifo_close(s);
    mdi_publication_close(s);
    mdi_reserve_birth_close(s);
    for (unsigned i = 0; i < MDI_QUERY_COUNT; i++) sqlite3_finalize(s->queries[i]);
    if (s->db) {
        /* The last WAL connection checkpoints and removes its sidecars. Keep
         * that lifecycle inside the same gate as admission and transactions. */
        int r;
        do { r=store_lock(s); } while (r==-EINTR);
        sqlite3_close(s->db);
        store_unlock(s,0);
    }
    if (s->objects >= 0) close(s->objects);
    if (s->births >= 0) close(s->births);
    if (s->watch_presence >= 0) close(s->watch_presence);
    md_inode_lifetime_release(s->lifetime);
    mdi_path_cache_destroy(s);
    free(s->read_cache); free(s->objects_path); free(s->native_cache); free(s);
}
#ifdef MD_INODE_TESTING
void md_inode_observe(struct md_inode_store *s, void (*observer)(enum md_inode_checkpoint, void *), void *context) {
    s->observe = observer; s->context = context;
}
int md_inode_audit(struct md_inode_store *s, struct md_inode_audit *audit) {
    memset(audit, 0, sizeof(*audit));
    int r = mdi_begin(s, 0);
    if (r) return r;
    sqlite3_stmt *q = NULL;
    r = mdi_prepare(s, "PRAGMA integrity_check", &q);
    if (!r && (mdi_step(s, q) != SQLITE_ROW || strcmp((const char *)sqlite3_column_text(q, 0), "ok"))) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "PRAGMA foreign_key_check", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT 1 FROM objects o WHERE "
        "name_count!=(SELECT count(*) FROM names WHERE object=o.object) OR "
        "acl_mask!=(SELECT coalesce(sum(type),0) FROM inode_acls WHERE object=o.object) OR "
        "directory_count!=(SELECT count(*) FROM names n JOIN objects c ON c.object=n.object "
            "WHERE n.parent=o.object AND c.kind=16384) LIMIT 1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT 1 FROM objects o LEFT JOIN file_paths p ON p.object=o.object "
        "WHERE o.kind!=16384 AND o.name_count>0 AND (p.object IS NULL OR "
        "(p.ambiguous=0 AND (o.name_count!=1 OR NOT EXISTS(SELECT 1 FROM names n "
        "WHERE n.parent=p.parent AND n.name=p.name AND n.object=o.object)))) LIMIT 1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT object,kind,device,inode,parent,name_count,directory_count,backing,shared,logical_inode,source,logical_device,mode,uid,gid,acl_mask,scope,rdev,root_leaves FROM objects", &q);
    while (!r) {
        struct mdi_node node;
        r = read_node(s, q, &node);
        if (r == -ENOENT) { r = 0; break; }
        struct stat st;
        if (!r) r = mdi_stat(s, &node, &st);
        if (!r && node.kind == S_IFDIR && st.st_nlink) {
            int rooted = mdi_ancestor(s, node.scope, node.id);
            if (rooted != 1) r = rooted < 0 ? rooted : -EIO;
        }
        if (!r) { ++audit->objects; audit->detached += !st.st_nlink; }
    }
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT n.parent,n.name,n.object,o.parent,o.kind "
        "FROM names n JOIN objects o ON n.object=o.object", &q);
    while (!r) {
        int rc = mdi_step(s, q);
        if (rc != SQLITE_ROW) { r = mdi_sql_error(rc); break; }
        char parent[33], object[33];
        r = read_id(q, 0, parent);
        if (!r) r = read_id(q, 2, object);
        int size = sqlite3_column_bytes(q, 1);
        if (size < 1 || size > NAME_MAX) r = -EIO;
        if (!r) {
            char name[NAME_MAX+1]; memcpy(name, sqlite3_column_blob(q, 1), (size_t)size); name[size] = 0;
            if (memchr(name, 0, (size_t)size) || mdi_name_valid(name)) r = -EIO;
        }
        struct mdi_node node;
        if (!r) r = mdi_node(s, parent, &node);
        if (!r && node.kind != S_IFDIR) r = -EIO;
        if (!r && sqlite3_column_int(q, 4) == S_IFDIR) {
            char owner[33]; r = read_id(q, 3, owner);
            if (!r && (strcmp(owner, parent) || !strcmp(object, MDI_ROOT))) r = -EIO;
        }
        if (!r) ++audit->names;
    }
    sqlite3_finalize(q); q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT n.object FROM names n JOIN objects o ON n.object=o.object "
        "WHERE o.kind=16384 GROUP BY n.object HAVING count(*)>1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q);
    /* Every carrier, and only a carrier, has a target of its recorded length. */
    q = NULL;
    if (!r) r = mdi_prepare(s, "SELECT 1 FROM objects o LEFT JOIN symlink_targets t ON t.object=o.object "
        "WHERE ((o.kind=40960 AND o.rdev!=0)!=(t.object IS NOT NULL)) "
        "OR (t.object IS NOT NULL AND length(t.target)!=o.rdev) LIMIT 1", &q);
    if (!r && mdi_step(s, q) != SQLITE_DONE) r = -EIO;
    sqlite3_finalize(q);
    int fd = r ? -1 : openat(s->objects, ".", O_DIRECTORY | O_CLOEXEC);
    DIR *dir = fd < 0 ? NULL : fdopendir(fd);
    if (!dir && !r) { r = -errno; if (fd >= 0) close(fd); }
    while (!r) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { if (errno) r = -errno; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (!strcmp(entry->d_name, MDI_BIRTHS)) {
            /* The staging directory itself is infrastructure; its entries
             * are unpublished births. */
            int births = openat(fd, MDI_BIRTHS, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            DIR *staged = births < 0 ? NULL : fdopendir(births);
            if (!staged) { r = -errno; if (births >= 0) close(births); break; }
            for (struct dirent *e; (errno = 0, e = readdir(staged));)
                if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) ++audit->untracked;
            if (errno) r = -errno;
            closedir(staged);
            continue;
        }
        sqlite3_stmt *backing = NULL;
        r = mdi_prepare(s,"SELECT object FROM backings WHERE backing=?1 AND source=?2 "
            "UNION ALL SELECT backing FROM allocation_reserve WHERE backing=?1 LIMIT 1",&backing);
        if (!r) r = mdi_bind_id(backing, 1, entry->d_name);
        if (!r) r = mdi_sql_error(sqlite3_bind_int(backing, 2, 0));
        if (!r) {
            int rc = mdi_step(s, backing);
            if (rc == SQLITE_DONE) ++audit->untracked;
            else if (rc != SQLITE_ROW) r = mdi_sql_failure(rc);
        }
        sqlite3_finalize(backing);
    }
    if (dir) closedir(dir);
    return mdi_finish(s, r);
}
#endif
