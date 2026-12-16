#define _GNU_SOURCE
#include "inode_internal.h"
#include "directory_record.h"
#include "private_tree.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

static void fresh_add(struct md_inode_store *s,const char id[33]) {
    if (s->reserve_fresh_count<MDI_RESERVE_FRESH) memcpy(s->reserve_fresh[s->reserve_fresh_count++],id,33);
}
/* Inventory created by this connection cannot carry a lost claim's contents. */
static int fresh_take(struct md_inode_store *s,const char id[33]) {
    for (unsigned i=0;i<s->reserve_fresh_count;++i) if (!memcmp(s->reserve_fresh[i],id,33)) {
        memcpy(s->reserve_fresh[i],s->reserve_fresh[--s->reserve_fresh_count],33);
        return 1;
    }
    return 0;
}
/* Object and backing indexes use the full random name. Group a connection's
 * refills on nearby index pages, keeping 112 fresh random bits per body.
 * The prefix conveys no ownership. Other connections may claim inventory,
 * and exclusive creation still detects a collision before publication. */
static int reserve_id(struct md_inode_store *s,char id[33]) {
    int r=mdi_random_id(id);
    if (r) return r;
    if (!s->reserve_prefix[0]) memcpy(s->reserve_prefix,id,sizeof(s->reserve_prefix));
    else memcpy(id,s->reserve_prefix,sizeof(s->reserve_prefix));
    return !strcmp(id,MDI_ROOT) || !strcmp(id,MDI_BIRTHS) ? -EEXIST : 0;
}
static int provision(struct md_inode_store *s,mode_t kind,char ids[][33],unsigned target,unsigned *ready) {
    int r=0;
    unsigned count=0;
    for (;count<target && !r;++count) {
        r=reserve_id(s,ids[count]);
        int fd=-1;
        if (!r && kind==S_IFDIR) {
            if (mkdirat(s->objects,ids[count],0700)) r=-errno;
        } else if (!r) {
            fd=openat(s->objects,ids[count],O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
            if (fd<0) r=-errno;
        }
        if (r && count && (r==-ENOSPC || r==-EDQUOT)) { r=0; break; }
        /* A carrier's data is never read: its target is catalogued. */
        if (!r && fd>=0 && kind==S_IFREG) r=mdi_sync(s,fd);
        if (fd>=0 && close(fd) && !r) r=-errno;
    }
    /* Persist every dentry before any inventory row can reach the WAL, even
     * through cache spill or an unrelated checkpoint. This one barrier covers
     * the empty directories as well, as for batched overlay construction.
     * Failed refills orphan only unpublished backings; exclusive maintenance
     * can collect them. */
    if (!r) r=mdi_sync(s,s->objects);
    if (!r) *ready=count;
    return r;
}
static int refill(struct md_inode_store *s,mode_t kind) {
    unsigned limit=kind==S_IFREG ? MDI_RESERVE_BATCH : MDI_DIRECTORY_RESERVE_BATCH;
    unsigned *batch=kind==S_IFDIR ? &s->directory_reserve_batch
        : kind==S_IFLNK ? &s->symlink_reserve_batch : &s->reserve_batch;
    char ids[MDI_DIRECTORY_RESERVE_BATCH][33];
    unsigned count=0;
    int r=provision(s,kind,ids,*batch ? *batch : MDI_RESERVE_INITIAL,&count);
    for (unsigned i=0;i<count && !r;++i) {
        sqlite3_stmt *q=NULL;
        r=mdi_query_acquire(s,MDI_RESERVE_ADD,&q);
        if (!r) r=mdi_bind_id(q,1,ids[i]);
        if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,(int)kind));
        if (!r) r=mdi_sql_error(mdi_step(s,q));
        r=mdi_query_release(q,r);
        if (!r && kind!=S_IFLNK) fresh_add(s,ids[i]);
    }
    /* Repeated depletion justifies more speculative work. A new connection
     * still consumes any durable inventory left by an earlier writer first. */
    if (!r) *batch=count>=limit/2 ? limit : count*2;
    return r;
}
/* A catalogue birth can outlive the preparing operation. These blanks are
 * one-shot, local to the connection and absent from allocation_reserve.
 * A crash leaves only untracked bodies for exclusive collection. */
struct mdi_birth_reserve {
    char ids[MDI_RESERVE_BATCH][33];
    unsigned count,next;
};
int mdi_reserve_birth(struct md_inode_store *s,char id[33]) {
    if (!s->locked || s->directory_sync_batch) return -EDEADLK;
    if (!s->birth_reserve) s->birth_reserve=calloc(1,sizeof(*s->birth_reserve));
    struct mdi_birth_reserve *p=s->birth_reserve;
    if (!p) return -ENOMEM;
    if (!p->count) {
        int r=provision(s,S_IFREG,p->ids,p->next ? p->next : 1,&p->count);
        if (r) return r;
        p->next=p->count>=MDI_RESERVE_BATCH/2 ? MDI_RESERVE_BATCH : p->count*2;
    }
    const char *name=p->ids[p->count-1];
    if (utimensat(s->objects,name,NULL,AT_SYMLINK_NOFOLLOW)) return -errno;
    int pin=openat(s->objects,name,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin<0) return -errno;
    memcpy(id,name,33);
    --p->count;
    return pin;
}
void mdi_reserve_birth_close(struct md_inode_store *s) {
    struct mdi_birth_reserve *p=s->birth_reserve;
    if (!p) return;
    while (p->count) unlinkat(s->objects,p->ids[--p->count],0);
    free(p);
    s->birth_reserve=NULL;
}
static int first(struct md_inode_store *s,mode_t kind,char id[33]) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_RESERVE_FIRST,&q);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,1,(int)kind));
    if (!r) {
        int rc=mdi_step(s,q);
        if (rc==SQLITE_DONE) r=-ENOENT;
        else if (rc!=SQLITE_ROW) r=mdi_sql_failure(rc);
        else {
            const char *text=(const char *)sqlite3_column_text(q,0);
            if (!text || sqlite3_column_bytes(q,0)!=32 || strspn(text,"0123456789abcdef")!=32) r=-EIO;
            else memcpy(id,text,33);
        }
    }
    return mdi_query_release(q,r);
}
static int claim(struct md_inode_store *s,mode_t kind,char id[33]) {
    int r=first(s,kind,id);
    if (r==-ENOENT) { r=refill(s,kind); if (!r) r=first(s,kind,id); }
    return r;
}
static int take(struct md_inode_store *s,const char id[33]) {
    sqlite3_stmt *q=NULL;
    int r=mdi_query_acquire(s,MDI_RESERVE_TAKE,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    return mdi_query_release(q,r);
}
static int clear_attributes(int fd) {
    char names[65536];
    ssize_t size=flistxattr(fd,names,sizeof(names));
    if (size<0) return errno==ENOTSUP ? 0 : -errno;
    for (ssize_t i=0;i<size;) {
        size_t n=strnlen(names+i,(size_t)(size-i));
        if (!n || n==(size_t)(size-i)) return -EIO;
        /* The host owns its SELinux label, not a previous logical guest file. */
        if (strcmp(names+i,"security.selinux") && fremovexattr(fd,names+i)) return -errno;
        i+=(ssize_t)n+1;
    }
    return 0;
}
int mdi_reserve_file(struct md_inode_store *s,char id[33],int flags,mode_t mode) {
    int r=claim(s,S_IFREG,id);
    /* A lost, unsynced claim may reappear after power failure. Reset contents,
     * attributes and times before handing it out again. Committed claims and
     * retained/unlinked backings are absent from this inventory. */
    if (!r) fresh_take(s,id);
    if (!r && fchmodat(s->objects,id,0600,0)) r=-errno;
    int reset=r ? -1 : openat(s->objects,id,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    if (!r && reset<0) r=-errno;
    struct stat st;
    if (!r && fstat(reset,&st)) r=-errno;
    if (!r && (!S_ISREG(st.st_mode) || st.st_nlink!=1)) r=-EIO;
    if (!r && ftruncate(reset,0)) r=-errno;
    if (!r) r=clear_attributes(reset);
    if (!r && futimens(reset,NULL)) r=-errno;
    int fd=r ? -1 : openat(s->objects,id,(flags&~(O_CREAT|O_EXCL|O_TRUNC))|O_CLOEXEC|O_NOFOLLOW);
    if (!r && fd<0) r=-errno;
    if (!r && fchmod(reset,mode)) r=-errno;
    if (reset>=0) close(reset);
    if (!r) r=take(s,id);
    if (r && fd>=0) close(fd);
    return r ? r : fd;
}
/* A lost claim may have received native entries before power failure; they
 * were never published, so the directory is emptied rather than handed out. */
static int empty_directory(int fd) {
    char buffer[4096];
    for (;;) {
        ssize_t n;
        do { n=syscall(SYS_getdents64,fd,buffer,sizeof(buffer)); } while (n<0 && errno==EINTR);
        if (n<0) return -errno;
        if (!n) return 0;
        for (size_t at=0;at<(size_t)n;) {
            struct md_directory_entry entry;
            if (!md_directory_record_read(buffer+at,(size_t)n-at,&entry)) return -EIO;
            const char *name=buffer+at+offsetof(struct md_directory_entry,name);
            at+=entry.size;
            if (!strcmp(name,".") || !strcmp(name,"..")) continue;
            int r=entry.type==DT_DIR ? md_private_tree_discard(fd,name)
                : unlinkat(fd,name,0) ? -errno : 0;
            if (r==-EISDIR) r=md_private_tree_discard(fd,name);
            if (r) return r;
        }
    }
}
int mdi_reserve_directory(struct md_inode_store *s,char id[33]) {
    int r=claim(s,S_IFDIR,id);
    int pristine=!r && fresh_take(s,id);
    if (!r && !pristine) {
        int fd=openat(s->objects,id,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        struct stat st;
        if (fd<0) r=-errno;
        else if (fstat(fd,&st)) r=-errno;
        else if (!S_ISDIR(st.st_mode)) r=-EIO;
        if (!r && (st.st_mode&07777)!=0700 && fchmod(fd,0700)) r=-errno;
        if (!r) r=empty_directory(fd);
        if (!r) r=clear_attributes(fd);
        if (fd>=0) close(fd);
    }
    /* Birth time is the claim, not the refill. Directory attribute events are
     * not published from native backings, so this adds no guest notification. */
    if (!r && utimensat(s->objects,id,NULL,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r) r=take(s,id);
    return r;
}
int mdi_reserve_symlink(struct md_inode_store *s,char id[33]) {
    int r=claim(s,S_IFLNK,id);
    /* Contents and physical attributes of a carrier are never interpreted, so
     * a lost claim only needs its identity checked. Birth time is the claim. */
    struct stat st;
    if (!r && fstatat(s->objects,id,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r && (!S_ISREG(st.st_mode) || st.st_nlink!=1)) r=-EIO;
    if (!r && utimensat(s->objects,id,NULL,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r) r=take(s,id);
    return r;
}
