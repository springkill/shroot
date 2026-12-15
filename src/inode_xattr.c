#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_xattr.h"
#include "inode_native.h"
#include "inode_leaf.h"
#include "fs_operation.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/xattr.h>
#include <unistd.h>

static const struct { const char *logical,*physical; } controls[]={
    {"user.overlay.whiteout","user.shroot.overlay.1"},
    {"user.overlay.opaque","user.shroot.overlay.2"},
    {"trusted.overlay.whiteout","user.shroot.overlay.3"},
    {"trusted.overlay.opaque","user.shroot.overlay.4"}
};
enum { CONTROL_COUNT=sizeof(controls)/sizeof(*controls) };
int mdi_overlay_attribute(const char *name) {
    for (unsigned i=0;i<CONTROL_COUNT;++i)
        if (!strcmp(name,controls[i].logical)) return (int)i+1;
    return 0;
}
int mdi_overlay_private_attribute(const char *name) {
    return !strncmp(name,"user.overlay.",13) || !strncmp(name,"trusted.overlay.",16);
}
int mdi_xattr_virtual(const char *name) {
    return mdi_overlay_attribute(name) || !strncmp(name,"trusted.",8)
        || mdi_native_private_attribute(name);
}
static int detached_key(struct md_inode_store *s,const struct mdi_node *node,char key[33],int create) {
    if (!node->native || node->attached || !node->descriptor) return -ENODATA;
    char path[NAME_MAX+96];
    int error=mdi_backing_path(s,node,path,sizeof(path));
    if (error) return error;
    const char *attribute="user.shroot.detached-xattrs";
    ssize_t size=getxattr(path,attribute,key,32);
    if (size<0 && errno==ENODATA && create) {
        error=mdi_random_id(key);
        if (error) return error;
        if (!setxattr(path,attribute,key,32,XATTR_CREATE)) return 0;
        if (errno!=EEXIST) return -errno;
        size=getxattr(path,attribute,key,32);
    }
    if (size<0) return -errno;
    key[32]=0;
    return size==32 && strspn(key,"0123456789abcdef")==32 ? 0 : -EIO;
}
static ssize_t virtual_get(struct md_inode_store *s,const struct mdi_node *node,const char *attribute,void *out,size_t capacity) {
    char identity[33];
    int key=mdi_overlay_attribute(attribute);
    if (node->native && key) {
        const char *name=controls[key-1].physical;
        char path[NAME_MAX+96];
        int r=mdi_backing_path(s,node,path,sizeof(path));
        if (r) return r;
        ssize_t n=node->descriptor ? getxattr(path,name,out,capacity) : lgetxattr(path,name,out,capacity);
        return n<0 ? -errno : n;
    }
    int r=node->native ? detached_key(s,node,identity,0) : 0;
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_prepare(s,node->native
        ? "SELECT value FROM detached_xattrs WHERE identity=?1 AND name=?2"
        : "SELECT value FROM inode_xattrs WHERE object=?1 AND name=?2",&q);
    if (!r) r=mdi_bind_id(q,1,node->native ? identity : node->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_text(q,2,attribute,-1,SQLITE_STATIC));
    ssize_t size=0;
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) r=-ENOENT;
        else if (next!=SQLITE_ROW) r=mdi_sql_failure(next);
        else if (sqlite3_column_type(q,0)==SQLITE_NULL) r=-ENODATA;
        else {
            size=sqlite3_column_bytes(q,0);
            if (capacity && capacity<(size_t)size) r=-ERANGE;
            else if (capacity && size) memcpy(out,sqlite3_column_blob(q,0),(size_t)size);
        }
    }
    sqlite3_finalize(q); return r ? r : size;
}
int mdi_xattr_virtual_set(struct md_inode_store *s,const struct mdi_node *node,
        const char *name,const void *value,size_t size) {
    int key=mdi_overlay_attribute(name);
    if (!mdi_xattr_virtual(name) || strlen(name)>255 || size>MD_FS_VALUE_MAX || (!value && size)) return -EINVAL;
    if (node->native && key) {
        const char *attribute=controls[key-1].physical;
        char path[NAME_MAX+96];
        int r=mdi_backing_path(s,node,path,sizeof(path));
        if (r) return r;
        r=node->descriptor ? (value ? setxattr(path,attribute,value,size,0) : removexattr(path,attribute))
            : (value ? lsetxattr(path,attribute,value,size,0) : lremovexattr(path,attribute));
        return r ? -errno : 0;
    }
    char identity[33];
    int r=node->native ? detached_key(s,node,identity,1) : 0;
    sqlite3_stmt *q=NULL;
    if (!r) r=mdi_prepare(s,node->native
        ? "INSERT INTO detached_xattrs(identity,name,value) VALUES(?1,?2,?3) "
            "ON CONFLICT(identity,name) DO UPDATE SET value=excluded.value"
        : "INSERT INTO inode_xattrs(object,name,value) VALUES(?1,?2,?3) "
            "ON CONFLICT(object,name) DO UPDATE SET value=excluded.value",&q);
    if (!r) r=mdi_bind_id(q,1,node->native ? identity : node->id);
    if (!r) r=mdi_sql_error(sqlite3_bind_text(q,2,name,-1,SQLITE_STATIC));
    if (!r && value) r=mdi_sql_error(sqlite3_bind_blob(q,3,value,(int)size,SQLITE_STATIC));
    if (!r) r=mdi_sql_error(mdi_step(s,q));
    sqlite3_finalize(q); return r;
}
int mdi_xattr_host_private(const char *name) {
    return !strcmp(name,"security.selinux") || mdi_native_private_attribute(name);
}
static ssize_t host_names(int fd,const char *path,int follow,char *names,size_t capacity) {
    if (fd>=0) {
        ssize_t n=flistxattr(fd,names,capacity);
        /* O_PATH pins need the proc link. Preserve host policy failures. */
        if (n>=0 || errno!=EBADF) return n;
    }
    return follow ? listxattr(path,names,capacity) : llistxattr(path,names,capacity);
}
/* Guest lists translate only the control names returned by this kernel list.
 * Never use a missing name as proof for GET, copy, promotion or backup. */
static ssize_t native_names(int fd,const char *path,int follow,char **out,char *local,size_t capacity,unsigned *listed) {
    *out=NULL;
    char *names=local;
    ssize_t size=host_names(fd,path,follow,names,capacity);
    if (size<0 && capacity && errno==ERANGE) {
        capacity=0;
        size=host_names(fd,path,follow,NULL,0);
    }
    if (size<0) return -errno;
    if (size>MD_FS_VALUE_MAX) return -E2BIG;
    if (!size) return 0;
    if ((size_t)size>capacity) {
        names=malloc((size_t)size);
        if (!names) return -ENOMEM;
        size=host_names(fd,path,follow,names,(size_t)size);
    }
    int error=size<0 ? -errno : 0;
    size_t length=0;
    for (size_t at=0;!error && at<(size_t)size;) {
        size_t n=strnlen(names+at,(size_t)size-at);
        if (n==(size_t)size-at) { error=-EIO; break; }
        if (!mdi_xattr_host_private(names+at)) {
            memmove(names+length,names+at,n+1); length+=n+1;
        } else if (listed) {
            for (unsigned i=0;i<CONTROL_COUNT;++i)
                if (!strcmp(names+at,controls[i].physical)) *listed|=1U<<i;
        }
        at+=n+1;
    }
    if (error) { if (names!=local) free(names); return error; }
    *out=names; return (ssize_t)length;
}
ssize_t mdi_xattr_native_names(const char *path,int follow,char **out) {
    return native_names(-1,path,follow,out,NULL,0,NULL);
}
ssize_t mdi_xattr_get(struct md_inode_store *s,const struct mdi_node *node,
        const char *name,void *out,size_t capacity) {
    /* Physical labels/markers never become guest values. A same-named guest
     * attribute has independent catalogue custody, including across nesting. */
    if (mdi_xattr_virtual(name)) {
        ssize_t r=virtual_get(s,node,name,out,capacity);
        if (r!=-ENOENT) return r;
        if (!mdi_overlay_attribute(name)) return -ENODATA;
    }
    if (mdi_xattr_host_private(name)) return -ENODATA;
    char target[NAME_MAX+96]; int r=mdi_backing_path(s,node,target,sizeof(target));
    if (r) return r;
    ssize_t size=node->descriptor ? getxattr(target,name,out,capacity) : lgetxattr(target,name,out,capacity);
    return size<0 ? -errno : size;
}
int mdi_xattr_virtual_copy(struct md_inode_store *target,const struct mdi_node *to,
        struct md_inode_store *source,const struct mdi_node *from) {
    if (from->native) {
        for (unsigned i=0;i<CONTROL_COUNT;++i) {
            const char *name=controls[i].logical;
            ssize_t n=virtual_get(source,from,name,NULL,0);
            if (n==-ENODATA) continue;
            if (n<0) return (int)n;
            void *value=malloc(n ? (size_t)n : 1);
            if (!value) return -ENOMEM;
            ssize_t got=virtual_get(source,from,name,value,n ? (size_t)n : 1);
            int r=got!=n ? (got<0 ? (int)got : -ESTALE)
                : mdi_xattr_virtual_set(target,to,name,value,(size_t)n);
            free(value); if (r) return r;
        }
        return 0;
    }
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(target,"DELETE FROM inode_xattrs WHERE object=?1",&q);
    if (!r) r=mdi_bind_id(q,1,to->id);
    if (!r) r=mdi_sql_error(mdi_step(target,q));
    sqlite3_finalize(q); q=NULL;
    if (!r) r=mdi_prepare(source,"SELECT name,value FROM inode_xattrs WHERE object=?1",&q);
    if (!r) r=mdi_bind_id(q,1,from->id);
    while (!r) {
        int next=mdi_step(source,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        const char *name=(const char *)sqlite3_column_text(q,0);
        int size=sqlite3_column_bytes(q,1);
        if (!name || !mdi_xattr_virtual(name)) { r=-EIO; break; }
        const void *value=sqlite3_column_type(q,1)==SQLITE_NULL ? NULL : size ? sqlite3_column_blob(q,1) : "";
        r=mdi_xattr_virtual_set(target,to,name,value,(size_t)size);
    }
    sqlite3_finalize(q); return r;
}
static int visible(struct md_inode_store *s,const char *name,int internal) {
    if (!strcmp(name,"security.selinux") || !strcmp(name,MD_FILE_CAPABILITY_NAME) || !strcmp(name,MD_ACL_ACCESS_NAME)
            || !strcmp(name,MD_ACL_DEFAULT_NAME)) return 0;
    if (internal) return 1;
    if (s->lifetime->filesystem_kind==MD_FILESYSTEM_OVERLAY && mdi_overlay_private_attribute(name)) return 0;
    return strncmp(name,"trusted.",8) || !s->identity || md_identity_capable_in(s->identity,NULL,CAP_SYS_ADMIN);
}
static int append(void *out,size_t capacity,size_t *length,const char *name) {
    size_t n=strlen(name)+1;
    if (*length>MD_FS_VALUE_MAX-n) return -E2BIG;
    if (out) {
        if (*length>capacity || n>capacity-*length) return -ERANGE;
        memcpy((char *)out+*length,name,n);
    }
    *length+=n; return 0;
}
ssize_t mdi_xattr_names(struct md_inode_store *s,const struct mdi_node *node,
        void *out,size_t capacity,int internal) {
    sqlite3_stmt *q=NULL;
    char identity[33];
    int detached=node->native ? detached_key(s,node,identity,0) : -ENODATA;
    int r=detached && detached!=-ENODATA ? detached : 0;
    if (!r && (!node->native || !detached)) r=mdi_prepare(s,node->native
        ? "SELECT name,value IS NOT NULL FROM detached_xattrs WHERE identity=?1"
        : "SELECT name,value IS NOT NULL FROM inode_xattrs WHERE object=?1",&q);
    if (!r && q) r=mdi_bind_id(q,1,node->native ? identity : node->id);
    unsigned replaced=0,present=0;
    size_t length=0;
    while (!r && q) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        const char *name=(const char *)sqlite3_column_text(q,0);
        if (!name || !mdi_xattr_virtual(name)) { r=-EIO; break; }
        int key=mdi_overlay_attribute(name);
        if (key) replaced|=1U<<(key-1);
        if (sqlite3_column_int(q,1) && visible(s,name,internal)) r=append(out,capacity,&length,name);
    }
    sqlite3_finalize(q);
    if (!r && node->native && internal) for (unsigned i=0;i<CONTROL_COUNT;++i) {
        ssize_t n=virtual_get(s,node,controls[i].logical,NULL,0);
        if (n>=0) present|=1U<<i;
        else if (n!=-ENODATA) { r=(int)n; break; }
    }
    char target[NAME_MAX+96]; if (!r) r=mdi_backing_path(s,node,target,sizeof(target));
    char local[256],*names=NULL;
    ssize_t bytes=r ? 0 : native_names(node->descriptor-1,target,!!node->descriptor,&names,local,sizeof(local),
        node->native && !internal ? &present : NULL);
    if (bytes<0) r=(int)bytes;
    replaced|=present;
    for (size_t at=0;!r && at<(size_t)bytes;) {
        const char *name=names+at; size_t n=strnlen(name,(size_t)bytes-at);
        if (n==(size_t)bytes-at) { r=-EIO; break; }
        at+=n+1;
        int key=mdi_overlay_attribute(name);
        if ((!key || !(replaced&(1U<<(key-1)))) && strncmp(name,"trusted.",8)
                && visible(s,name,internal)) r=append(out,capacity,&length,name);
    }
    if (names!=local) free(names);
    for (unsigned i=0;!r && i<CONTROL_COUNT;++i)
        if ((present&(1U<<i)) && visible(s,controls[i].logical,internal))
            r=append(out,capacity,&length,controls[i].logical);
    return r ? r : (ssize_t)length;
}
void md_inode_xattr_origin(struct md_inode_store *s,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output,int native_leaf) {
    int set=q->mode==MD_FS_XATTR_SET,remove=q->mode==MD_FS_XATTR_REMOVE;
    int write=set || remove,list=q->mode==MD_FS_XATTR_LIST;
    const char *name=q->path[1] ? q->path[1] : "";
    int path=q->operation==MD_FS_XATTR && q->path[0] && *q->path[0];
    if (path && (write || !s->native_files || !s->identity || s->overlay || s->landlock
            || !mdi_window_retained(s))) { out->error=-EXDEV; return; }
    int r=mdi_begin(s,write);
    if (r) { out->error=r; return; }
    struct mdi_node node;
    if (path) {
        /* The walk validates each ancestor and mount, then observes the
         * physical leaf under this gate. Its resolved name is stable until
         * the read finishes. Keep encoded and special entries on the pinned
         * path, including their ACL and capability decoding. */
        struct mdi_location loc;
        r=mdi_walk(s,q->directory[0],q->path[0],
            q->flags&AT_SYMLINK_NOFOLLOW ? MDI_NOFOLLOW : MDI_FOLLOW,0,&loc);
        if (!r && (loc.special || !loc.node.attached || !mdi_observed_plain(s,&loc.node))) r=-EXDEV;
        if (!r) {
            node=loc.node;
            if (s->statistics) ++s->statistics->native_xattr_reads;
            /* A selector-less leaf cannot carry guest security records.
             * Never expose matching host names as their values. */
            if (!list && (!strcmp(name,MD_ACL_ACCESS_NAME) || !strcmp(name,MD_ACL_DEFAULT_NAME)
                    || !strcmp(name,MD_FILE_CAPABILITY_NAME))) r=-ENODATA;
        }
    } else if (!write && s->identity && !s->overlay && native_leaf) {
        struct stat st;
        /* Membership belongs to the retained pin; metadata and promotion are
         * still read in this operation. Mutations need their dentry identity. */
        r=mdi_fstat_origin(s,q->directory[0],&node,&st,1);
    } else r=mdi_fd(s,q->directory[0],&node);
    if (!r && !list && s->lifetime->filesystem_kind==MD_FILESYSTEM_OVERLAY && mdi_overlay_private_attribute(name))
        r=write ? -EPERM : -ENODATA;
    if (!r) r=mdi_xattr_permission(s,&node,name,list ? F_OK : write ? W_OK : R_OK);
    if (!r && !list && !strcmp(name,"security.selinux")) r=set ? -EOPNOTSUPP : -ENODATA;
    if (!r && !write && q->capacity && (!output || !output->data || output->capacity<q->capacity)) r=-ERANGE;
    void *data=q->capacity && output ? output->data : NULL;
    ssize_t result=0;
    if (!r && list) {
        char security[128]; int count=mdi_attributes(s,&node,security,sizeof(security));
        if (count<0) r=count;
        else if (q->capacity && q->capacity<(unsigned)count) r=-ERANGE;
        else {
            result=mdi_xattr_names(s,&node,data,q->capacity ? q->capacity-(unsigned)count : 0,0);
            if (result<0) r=(int)result;
            else if (result>MD_FS_VALUE_MAX-count) r=-E2BIG;
            else {
                if (data) memcpy((char *)data+result,security,(size_t)count);
                result+=count;
            }
        }
    } else if (!r && !write) {
        result=mdi_xattr_get(s,&node,name,data,q->capacity);
        if (result<0) r=(int)result;
    } else if (!r) {
        if (q->flags&~(XATTR_CREATE|XATTR_REPLACE)) r=-EINVAL;
        int control=mdi_xattr_virtual(name);
        if (!r && control) {
            ssize_t size=mdi_xattr_get(s,&node,name,NULL,0);
            if (size<0 && size!=-ENODATA) r=(int)size;
            else if (size>=0 && set && (q->flags&XATTR_CREATE)) r=-EEXIST;
            else if (size==-ENODATA && (remove || (q->flags&XATTR_REPLACE))) r=-ENODATA;
            if (!r && !mdi_overlay_attribute(name) && (!node.native || node.attached)) r=mdi_leaf_promote(s,&node);
            if (!r) r=mdi_xattr_virtual_set(s,&node,name,remove ? NULL : q->value_size ? q->value : "",q->value_size);
        } else if (!r) {
            r=mdi_copy_up(s,&node);
            char target[NAME_MAX+96]; if (!r) r=mdi_backing_path(s,&node,target,sizeof(target));
            if (!r && (node.descriptor ? (set ? setxattr(target,name,q->value,q->value_size,q->flags)
                    : removexattr(target,name)) : (set ? lsetxattr(target,name,q->value,q->value_size,q->flags)
                    : lremovexattr(target,name)))) r=-errno;
        }
        if (!r) r=mdi_event(s,NULL,&node,NULL,IN_ATTRIB,NULL);
    }
    r=mdi_commit(s,r);
    out->error=r;
    if (!r && !write) { out->position=result; out->size=q->capacity ? (size_t)result : 0; }
    else out->size=out->position=0;
}
void md_inode_xattr(struct md_inode_store *s,const struct md_fs_request *q,
        struct md_fs_result *out,const struct md_fs_output *output) {
    md_inode_xattr_origin(s,q,out,output,0);
}
