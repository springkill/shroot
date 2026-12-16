#define _GNU_SOURCE
#include "linux_abi.h"
#include "inode_native.h"
#include "posix_acl.h"
#include "file_capability.h"
#include <endian.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

enum { METADATA_MAGIC=0x32464c53, METADATA_MODE=01700, ZERO_MODE=01600 };
static int zero_mode(mode_t physical) {
    return S_ISREG(physical) && (physical&07777)==ZERO_MODE;
}
int mdi_native_recorded(const struct stat *st) {
    return (st->st_mode&07777)==METADATA_MODE || (!st->st_nlink && zero_mode(st->st_mode));
}
static mode_t inherited_mode(mode_t physical) {
    return zero_mode(physical) ? 0 : physical&07777;
}
struct metadata { uint32_t magic,uid,gid,mode,acl,cap; unsigned char data[]; };
_Static_assert(sizeof(struct metadata)==24,"native leaf metadata layout");
int mdi_native_private_attribute(const char *name) { return !strncmp(name,"user.shroot.",12); }
int mdi_native_plain(mode_t kind,mode_t mode) {
    if (mode&~0777) return 0;
    if (kind==S_IFDIR) return (mode&0700)==0700;
    if (kind==S_IFLNK) return 1;
    return kind==S_IFREG && (mode&0600)==0600;
}
static uint32_t inherited_uid(const struct mdi_native_owner *owner) { return owner ? owner->uid : 0; }
static uint32_t inherited_gid(const struct mdi_native_owner *owner) { return owner ? owner->gid : 0; }
int mdi_native_selectorless(const struct mdi_native_owner *owner,mode_t kind,uint32_t uid,uint32_t gid,mode_t mode) {
    return uid==inherited_uid(owner) && gid==inherited_gid(owner) && mdi_native_plain(kind,mode);
}
int mdi_native_eligible(uint32_t uid,uint32_t gid,mode_t mode) {
    return mdi_native_selectorless(NULL,S_IFREG,uid,gid,mode);
}
static int valid_name(const char *name) {
    return name && *name && strcmp(name,".") && strcmp(name,"..") && !strchr(name,'/');
}
static int native_path(char path[NAME_MAX+34],const char *parent,const char *name) {
    if (!valid_name(name)) return -EINVAL;
    /* A parent is a catalogue backing, optionally followed by native directories. */
    if (parent && (strnlen(parent,NAME_MAX+34)<32 || strspn(parent,"0123456789abcdef")<32
            || (parent[32] && parent[32]!='/'))) return -EINVAL;
    int n=parent ? snprintf(path,NAME_MAX+34,"%s/%s",parent,name)
        : snprintf(path,NAME_MAX+34,"%s",name);
    return n<0 || n>=NAME_MAX+34 ? -ENAMETOOLONG : 0;
}
int mdi_native_mknod_in(int directory,const char *parent,const char *name,
        const struct mdi_native_owner *owner,uint32_t uid,uint32_t gid,mode_t mode) {
    if (!mdi_native_selectorless(owner,S_IFREG,uid,gid,mode)) return -EOPNOTSUPP;
    char path[NAME_MAX+34];
    int r=native_path(path,parent,name);
    if (r) return r;
    name=path;
    if (mknodat(directory,name,S_IFREG|mode,0)) {
        int error=errno;
        return error==EPERM || error==EACCES || error==ENOSYS || error==EOPNOTSUPP
            ? -EOPNOTSUPP : -error;
    }
    return 0;
}
int mdi_native_pin_create(int directory,const char *name,const struct mdi_native_owner *owner,
        uint32_t uid,uint32_t gid,mode_t mode) {
    int r=mdi_native_mknod_in(directory,NULL,name,owner,uid,gid,mode);
    if (r) return r;
    int pin=openat(directory,name,O_PATH|O_CLOEXEC|O_NOFOLLOW);
    if (pin>=0) return pin;
    int error=errno;
    if (unlinkat(directory,name,0)) return -errno;
    return -error;
}
static int create_in(int directory,const char *parent,const char *name,int flags,mode_t mode) {
    if (flags&~(MD_O_ACCMODE|O_CLOEXEC|O_NONBLOCK|O_APPEND|O_SYNC|O_DSYNC|O_DIRECT|O_NOATIME|MD_O_LARGEFILE)
            || (flags&MD_O_ACCMODE)==MD_O_ACCMODE) return -EINVAL;
    char path[NAME_MAX+34];
    int r=native_path(path,parent,name);
    if (r) return r;
    name=path;
    int fd=openat(directory,name,flags|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,mode);
    return fd<0 ? -errno : fd;
}
int mdi_native_create_in(int directory,const char *parent,const char *name,int flags,
        const struct mdi_native_owner *owner,uint32_t uid,uint32_t gid,mode_t mode) {
    if (!mdi_native_selectorless(owner,S_IFREG,uid,gid,mode)) return -EOPNOTSUPP;
    return create_in(directory,parent,name,flags,mode);
}
int mdi_native_create(int directory,const char *name,int flags,uint32_t uid,uint32_t gid,mode_t mode) {
    return mdi_native_create_in(directory,NULL,name,flags,NULL,uid,gid,mode);
}
int mdi_native_mkdir_in(int directory,const char *parent,const char *name,
        const struct mdi_native_owner *owner,uint32_t uid,uint32_t gid,mode_t mode) {
    if (!mdi_native_selectorless(owner,S_IFDIR,uid,gid,mode)) return -EOPNOTSUPP;
    char path[NAME_MAX+34];
    int r=native_path(path,parent,name);
    return r ? r : mkdirat(directory,path,mode) ? -errno : 0;
}
int mdi_native_symlink_in(int directory,const char *parent,const char *name,const char *target) {
    char path[NAME_MAX+34];
    int r=native_path(path,parent,name);
    return r ? r : symlinkat(target,directory,path) ? -errno : 0;
}
static void descriptor_path(int fd,char out[64]) { snprintf(out,64,"/proc/self/fd/%d",fd); }
static int change_mode(int fd,mode_t mode) {
    if (!fchmod(fd,mode)) return 0;
    if (errno!=EBADF) return -errno;
    char path[64]; descriptor_path(fd,path);
    return chmod(path,mode) ? -errno : 0;
}
static ssize_t get(int fd,const char *name,void *record,size_t size) {
    ssize_t n=name ? lgetxattr(name,MDI_NATIVE_METADATA,record,size)
        : fgetxattr(fd,MDI_NATIVE_METADATA,record,size);
    if (!name && n<0 && errno==EBADF) {
        char path[64]; descriptor_path(fd,path); n=getxattr(path,MDI_NATIVE_METADATA,record,size);
    }
    return n<0 ? -errno : n;
}
static size_t bytes(const struct metadata *record) {
    return sizeof(*record)+(size_t)le32toh(record->acl)+le32toh(record->cap);
}
static int set(int fd,const struct metadata *record) {
    int r=fsetxattr(fd,MDI_NATIVE_METADATA,record,bytes(record),0);
    if (r && errno==EBADF) {
        char path[64]; descriptor_path(fd,path); r=setxattr(path,MDI_NATIVE_METADATA,record,bytes(record),0);
    }
    return r ? -errno : 0;
}
static int sync_metadata(int fd) {
    if (!fsync(fd)) return 0;
    if (errno!=EBADF) return -errno;
    char path[64]; descriptor_path(fd,path);
    int copy=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (copy<0) return -errno;
    int r=fsync(copy) ? -errno : 0;
    close(copy); return r;
}
int mdi_native_prepare_zero(int directory,const char *stage,int flags,const struct mdi_native_owner *owner) {
    /* While named, the selector and parent alone define the complete state.
     * Prepare the snapshot for open-unlinked descriptors before publication
     * so removing a name needs no visible attribute change. */
    if (!owner || owner->uid==UINT32_MAX || owner->gid==UINT32_MAX) return -EINVAL;
    int fd=create_in(directory,NULL,stage,flags,ZERO_MODE);
    if (fd<0) return fd;
    struct stat st;
    int r=fstat(fd,&st) ? -errno : zero_mode(st.st_mode) ? 0 : -EOPNOTSUPP;
    struct metadata record={.magic=htole32(METADATA_MAGIC),.uid=htole32(owner->uid),.gid=htole32(owner->gid)};
    if (!r) r=set(fd,&record);
    if (!r) return fd;
    close(fd);
    return unlinkat(directory,stage,0) ? -errno : r;
}
int mdi_native_prepare(int objects,const char *name,int flags,uint32_t uid,uint32_t gid,mode_t mode,bool persistent) {
    if (uid==UINT32_MAX || gid==UINT32_MAX || (mode&~07777)) return -EINVAL;
    int fd=mdi_native_create(objects,name,flags,0,0,0600);
    if (fd<0) return fd;
    struct metadata record={.magic=htole32(METADATA_MAGIC),.uid=htole32(uid),.gid=htole32(gid),.mode=htole32(mode)};
    int r=change_mode(fd,METADATA_MODE);
    if (!r) r=set(fd,&record);
    /* A crash before publication leaves only an untracked staging backing.
     * After publication, both selector and complete metadata are durable. */
    if (!r && persistent) r=sync_metadata(fd);
    if (r) { close(fd); unlinkat(objects,name,0); }
    return r ? r : fd;
}
int mdi_native_prepare_directory(int objects,const char *name,uint32_t uid,uint32_t gid,mode_t mode,bool persistent) {
    if (uid==UINT32_MAX || gid==UINT32_MAX || (mode&~07777) || !valid_name(name)) return -EINVAL;
    if (mkdirat(objects,name,0700)) return -errno;
    int fd=openat(objects,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    int r=fd<0 ? -errno : 0;
    struct metadata record={.magic=htole32(METADATA_MAGIC),.uid=htole32(uid),.gid=htole32(gid),.mode=htole32(mode)};
    if (!r) r=change_mode(fd,METADATA_MODE);
    if (!r) r=set(fd,&record);
    /* As for regular staging, publication by rename follows a durable selector
     * and record. On some filesystems a directory sync is a full checkpoint. */
    if (!r && persistent) r=sync_metadata(fd);
    if (fd>=0) close(fd);
    if (r) unlinkat(objects,name,AT_REMOVEDIR);
    return r;
}
static int valid_physical(const struct stat *st) {
    if (S_ISLNK(st->st_mode)) return st->st_nlink>1 ? -EINVAL : 0;
    if (!S_ISDIR(st->st_mode) && (!S_ISREG(st->st_mode) || st->st_nlink>1)) return -EINVAL;
    mode_t mode=st->st_mode&07777;
    return mode==METADATA_MODE || zero_mode(st->st_mode) || mdi_native_plain(st->st_mode&S_IFMT,mode) ? 0 : -EIO;
}
static int physical(int fd,struct stat *st) {
    return fstat(fd,st) ? -errno : valid_physical(st);
}
struct metadata_buffer {
    struct metadata *record;
    _Alignas(struct metadata) unsigned char local[256];
};
static void release(struct metadata_buffer *buffer) {
    if ((void *)buffer->record!=buffer->local) free(buffer->record);
}
static int load(int fd,const char *name,const struct stat *st,struct metadata_buffer *buffer,
        const struct mdi_native_owner *owner) {
    buffer->record=(void *)buffer->local;
    struct metadata *p=buffer->record;
    if (!mdi_native_recorded(st) || S_ISLNK(st->st_mode)) {
        *p=(struct metadata){.magic=htole32(METADATA_MAGIC),.uid=htole32(inherited_uid(owner)),
            .gid=htole32(inherited_gid(owner)),.mode=htole32(inherited_mode(st->st_mode))};
        return 0;
    }
    /* The complete xattr is one atomic observation. Common ownership/mode and
     * small ACL records need neither a size query nor a heap allocation. */
    ssize_t size=get(fd,name,p,sizeof(buffer->local));
    if (size==-ERANGE) {
        size=get(fd,name,NULL,0);
        if (size>0 && size<=65536) {
            p=malloc((size_t)size);
            if (!p) return -ENOMEM;
            buffer->record=p;
            size=get(fd,name,p,(size_t)size);
        }
    }
    int r=0;
    if (size<(ssize_t)sizeof(*p) || size>65536)
        r=size<0 && size!=-ENODATA ? (int)size : -EIO;
    if (!r) {
        uint32_t acl=le32toh(p->acl),cap=le32toh(p->cap);
        if (le32toh(p->magic)!=METADATA_MAGIC || le32toh(p->uid)==UINT32_MAX
                || le32toh(p->gid)==UINT32_MAX || (le32toh(p->mode)&~07777)
                || bytes(p)!=(size_t)size || acl>MD_ACL_MAX || cap>MD_FILE_CAPABILITY_MAX) r=-EIO;
        if (!r && acl && !md_acl_valid(p->data,acl)) r=-EIO;
        if (!r && cap && !md_file_capability_valid(p->data+acl,cap)) r=-EIO;
    }
    if (r) release(buffer);
    return r;
}
static int publish(int fd,const struct stat *st,const struct metadata *old,const struct metadata *next,bool persistent,
        const struct mdi_native_owner *owner) {
    mode_t mode=le32toh(next->mode);
    if (!next->acl && !next->cap
            && mdi_native_selectorless(owner,st->st_mode&S_IFMT,le32toh(next->uid),le32toh(next->gid),mode))
        return change_mode(fd,mode);
    /* A symlink has no inode metadata record or mode; its owner is inherited. */
    if (S_ISLNK(st->st_mode)) return -EOPNOTSUPP;
    int r=0;
    if (!mdi_native_recorded(st)) {
        /* Persist the old complete state before its selector can reach disk.
         * The final xattr replacement atomically publishes mode, ACL and caps. */
        r=set(fd,old);
        if (!r && persistent) r=sync_metadata(fd);
        if (!r) r=change_mode(fd,METADATA_MODE);
    }
    return r ? r : set(fd,next);
}
static int project(int fd,const char *name,struct stat *st,unsigned *acl,const struct mdi_native_owner *owner) {
    if (acl) *acl=0;
    int r=valid_physical(st);
    if (r) return r;
    if (!mdi_native_recorded(st) || S_ISLNK(st->st_mode)) {
        if (zero_mode(st->st_mode)) st->st_mode=S_IFREG;
        st->st_uid=inherited_uid(owner); st->st_gid=inherited_gid(owner); return 0;
    }
    struct metadata_buffer buffer;
    r=load(fd,name,st,&buffer,owner);
    if (!r) {
        const struct metadata *p=buffer.record;
        st->st_uid=le32toh(p->uid); st->st_gid=le32toh(p->gid);
        st->st_mode=(st->st_mode&S_IFMT)|le32toh(p->mode);
        if (acl && p->acl) *acl=MD_ACL_ACCESS;
        release(&buffer);
    }
    return r;
}
int mdi_native_project(int fd,struct stat *st,unsigned *acl,const struct mdi_native_owner *owner) {
    return project(fd,NULL,st,acl,owner);
}
int mdi_native_project_named(int objects,const char *backing,struct stat *st,unsigned *acl,
        const struct mdi_native_owner *owner) {
    /* The namespace gate stabilizes this private backing name. Do not open
     * it for a metadata query: Linux 5.15 can notify even an O_PATH open. */
    char path[NAME_MAX+96];
    int n=snprintf(path,sizeof(path),"/proc/self/fd/%d/%s",objects,backing);
    if (n<0 || (size_t)n>=sizeof(path)) return -ENAMETOOLONG;
    struct stat logical=*st,check;
    int r=project(-1,path,&logical,acl,owner);
    if (r) return r;
    if (fstatat(objects,backing,&check,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (check.st_dev!=st->st_dev || check.st_ino!=st->st_ino
            || check.st_mode!=st->st_mode || check.st_nlink!=st->st_nlink) return -ESTALE;
    *st=logical;
    return 0;
}
int mdi_native_stat(int fd,struct stat *st,const struct mdi_native_owner *owner) {
    return fstat(fd,st) ? -errno : mdi_native_project(fd,st,NULL,owner);
}
static int metadata(int fd,uint32_t uid,uint32_t gid,mode_t mode,int clear_capability,bool persistent,
        const struct mdi_native_owner *owner) {
    if (uid==UINT32_MAX || gid==UINT32_MAX || (mode&~07777)) return -EINVAL;
    struct stat st;
    int r=physical(fd,&st);
    if (r) return r;
    if (S_ISLNK(st.st_mode)) {
        if (uid!=inherited_uid(owner) || gid!=inherited_gid(owner)) return -EOPNOTSUPP;
        return 0;
    }
    if (!mdi_native_recorded(&st) && mdi_native_selectorless(owner,st.st_mode&S_IFMT,uid,gid,mode))
        return mode==(st.st_mode&07777) ? 0 : change_mode(fd,mode);
    struct metadata_buffer buffer;
    r=load(fd,NULL,&st,&buffer,owner);
    if (r) return r;
    const struct metadata *old=buffer.record;
    if (le32toh(old->uid)==uid && le32toh(old->gid)==gid && le32toh(old->mode)==mode
            && (!clear_capability || !old->cap)) { release(&buffer); return 0; }
    struct metadata *next=malloc(bytes(old));
    if (!next) { release(&buffer); return -ENOMEM; }
    memcpy(next,old,bytes(old)); next->uid=htole32(uid); next->gid=htole32(gid); next->mode=htole32(mode);
    if (clear_capability) next->cap=0;
    if (next->acl) md_acl_chmod((struct md_acl *)next->data,le32toh(next->acl),mode,0);
    r=publish(fd,&st,old,next,persistent,owner); free(next); release(&buffer); return r;
}
int mdi_native_metadata(int fd,uint32_t uid,uint32_t gid,mode_t mode,bool persistent,const struct mdi_native_owner *owner) {
    return metadata(fd,uid,gid,mode,0,persistent,owner);
}
int mdi_native_chown(int fd,uint32_t uid,uint32_t gid,mode_t mode,bool persistent,const struct mdi_native_owner *owner) {
    return metadata(fd,uid,gid,mode,1,persistent,owner);
}
int mdi_native_can_detach(int fd,const struct mdi_native_owner *owner) {
    struct stat st;
    int r=physical(fd,&st);
    if (r) return r;
    if (!zero_mode(st.st_mode)) return 1;
    struct metadata saved,expected={.magic=htole32(METADATA_MAGIC),
        .uid=htole32(owner->uid),.gid=htole32(owner->gid)};
    ssize_t n=get(fd,NULL,&saved,sizeof(saved));
    if (n<0 && n!=-ENODATA && n!=-ERANGE) return (int)n;
    return n==sizeof(saved) && !memcmp(&saved,&expected,sizeof(saved));
}
int mdi_native_record_prepare(int fd,const struct mdi_native_owner *current,bool staged) {
    struct stat st;
    int r=physical(fd,&st);
    if (r) return r;
    if (S_ISLNK(st.st_mode) || (!staged && zero_mode(st.st_mode))) return -EOPNOTSUPP;
    if (mdi_native_recorded(&st)) return 0;
    struct metadata record={.magic=htole32(METADATA_MAGIC),.uid=htole32(inherited_uid(current)),
        .gid=htole32(inherited_gid(current)),.mode=htole32(inherited_mode(st.st_mode))};
    r=set(fd,&record);
    return r ? r : 1;
}
int mdi_native_record_select(int fd,bool persistent) {
    int r=persistent ? sync_metadata(fd) : 0;
    return r ? r : change_mode(fd,METADATA_MODE);
}
static int attributes(int fd,struct metadata_buffer *buffer) {
    struct stat st;
    int r=physical(fd,&st);
    if (r) return r;
    if (!mdi_native_recorded(&st) || S_ISLNK(st.st_mode)) return -ENODATA;
    return load(fd,NULL,&st,buffer,NULL);
}
int mdi_native_attributes(int fd,int (*visit)(void *,const void *,size_t,const void *,size_t),void *context) {
    struct metadata_buffer buffer;
    int r=attributes(fd,&buffer);
    if (r) return r==-ENODATA ? 0 : r;
    const struct metadata *p=buffer.record;
    size_t acl=le32toh(p->acl),cap=le32toh(p->cap);
    if (acl || cap) r=visit(context,p->data,acl,p->data+acl,cap);
    release(&buffer);
    return r;
}
ssize_t mdi_native_attribute(int fd,int capability,void *out,size_t capacity) {
    struct metadata_buffer buffer;
    int r=attributes(fd,&buffer);
    if (r) return r;
    const struct metadata *p=buffer.record;
    size_t size=le32toh(capability ? p->cap : p->acl),offset=capability ? le32toh(p->acl) : 0;
    if (!size) r=-ENODATA;
    else if (capacity && (!out || capacity<size)) r=-ERANGE;
    else if (capacity) memcpy(out,p->data+offset,size);
    release(&buffer); return r ? r : (ssize_t)size;
}
int mdi_native_attribute_set(int fd,int capability,const void *value,size_t size,mode_t mode,bool persistent,
        const struct mdi_native_owner *owner) {
    if ((!value && size) || (mode&~07777)) return -EINVAL;
    if (value && !(capability ? md_file_capability_valid(value,size) : md_acl_valid(value,size))) return -EINVAL;
    struct stat st;
    int r=physical(fd,&st);
    if (r) return r;
    struct metadata_buffer buffer;
    r=load(fd,NULL,&st,&buffer,owner);
    if (r) return r;
    const struct metadata *old=buffer.record;
    size_t acl=capability ? le32toh(old->acl) : size,cap=capability ? size : le32toh(old->cap);
    if (acl+cap>65536-sizeof(*old)) { release(&buffer); return -E2BIG; }
    struct metadata *next=malloc(sizeof(*next)+acl+cap);
    if (!next) { release(&buffer); return -ENOMEM; }
    *next=*old; next->acl=htole32(acl); next->cap=htole32(cap); next->mode=htole32(mode);
    if (acl) memcpy(next->data,capability ? old->data : value,acl);
    if (cap) memcpy(next->data+acl,capability ? value : old->data+le32toh(old->acl),cap);
    r=bytes(old)==bytes(next) && !memcmp(old,next,bytes(old)) ? 0 : publish(fd,&st,old,next,persistent,owner);
    free(next); release(&buffer); return r;
}
