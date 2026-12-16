#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_leaf.h"
#include "inode_native.h"
#include "inode_publication.h"
#include "inode_xattr.h"
#include "host_open.h"
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/inotify.h>

void mdi_leaf_admit(struct md_inode_store *s) {
    s->native_files=0;
    if (s->readonly) return;
    int fd=md_inode_temporary(s);
    if (fd<0) return;
    struct stat st;
    int r=mdi_native_metadata(fd,1,1,0,false,NULL);
    if (!r) r=mdi_native_stat(fd,&st,NULL);
    s->native_files=!r && st.st_uid==1 && st.st_gid==1 && !(st.st_mode&07777);
    close(fd);
}
void mdi_leaf_inherited(const struct mdi_node *parent,struct mdi_native_owner *out) {
    *out=parent->root_leaves ? (struct mdi_native_owner){0,0}
        : (struct mdi_native_owner){parent->uid,parent->gid};
}
static int birth_attributes(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        mode_t kind,uint32_t *uid,uint32_t *gid,mode_t *mode) {
    if (!s->native_files || !s->identity || !parent->attached || parent->source)
        return -EOPNOTSUPP;
    int allowed=mdi_overlay_native_name(s,parent,name);
    if (allowed) return allowed;
    struct stat st={.st_mode=parent->mode,.st_uid=parent->uid,.st_gid=parent->gid};
    int r=parent->mode<0 ? mdi_stat(s,parent,&st) : 0;
    if (r) return r;
    *uid=s->identity->uid.fs; *gid=s->identity->gid.fs;
    if (st.st_mode&S_ISGID) { *gid=st.st_gid; if (kind==S_IFDIR) *mode|=S_ISGID; }
    if (kind!=S_IFDIR && (*mode&S_ISGID) && !md_identity_file_capable(s->identity,st.st_uid,st.st_gid,CAP_FSETID)
            && !md_identity_in_group(s->identity,*gid)) *mode&=~S_ISGID;
    if (kind!=S_IFLNK && !(parent->acl_mask&MD_ACL_DEFAULT)) *mode&=~s->creation_mask;
    return 0;
}
/* owner is the inherited owner at the final native name, or NULL for a body
 * which becomes a catalogue object. */
static int prepare_backing(struct md_inode_store *s,const struct mdi_node *parent,int directory,const char *stage,
        int flags,const struct mdi_native_owner *owner,uint32_t uid,uint32_t gid,mode_t mode) {
    if (!mode && owner && uid==owner->uid && gid==owner->gid && !(parent->acl_mask&MD_ACL_DEFAULT)) {
        int fd=mdi_native_prepare_zero(directory,stage,flags,owner);
        if (fd!=-EOPNOTSUPP) return fd;
    }
    int fd=mdi_native_selectorless(owner,S_IFREG,uid,gid,mode)
        ? mdi_native_create_in(directory,NULL,stage,flags,owner,uid,gid,mode)
        : mdi_native_prepare(directory,stage,flags,uid,gid,mode,!s->lifetime->temporary);
    if (fd<0) return fd;
    if (parent->acl_mask&MD_ACL_DEFAULT) {
        struct mdi_node node={.native=1,.descriptor=fd+1,.kind=S_IFREG,.mode=mode,.uid=uid,.gid=gid};
        int r=mdi_acl_inherit(s,parent,&node,mode);
        if (r) { close(fd); unlinkat(directory,stage,0); return r; }
    }
    return fd;
}
static int leaf_path(char out[NAME_MAX+34],const char *parent,const char *name) {
    size_t prefix=strlen(parent),length=strlen(name);
    if (prefix+length+1>=NAME_MAX+34) return -ENAMETOOLONG;
    memcpy(out,parent,prefix); out[prefix]='/'; memcpy(out+prefix+1,name,length+1);
    return 0;
}
/* Callers validate the bounded backing even for an anchored operation.
 * A matching directory pin only shortens the kernel lookup, and never
 * survives the request that supplied it. */
static int leaf_directory(struct md_inode_store *s,const struct mdi_node *parent,
        const char *name,const char *backing,const char **path) {
    int fd=mdi_directory_pin(s,parent);
    *path=fd<0 ? backing : name;
    return fd<0 ? s->objects : fd;
}
/* Native regular-file helpers build and validate their own path. Preserve
 * their error ordering when the original full name would exceed the limit. */
static int regular_directory(struct md_inode_store *s,const struct mdi_node *parent,
        const char *name,const char **prefix) {
    int fd=mdi_directory_pin(s,parent);
    if (fd>=0 && strlen(parent->backing)+strlen(name)+1<NAME_MAX+34) {
        *prefix=NULL;
        return fd;
    }
    *prefix=parent->backing;
    return s->objects;
}
int mdi_leaf_mknod(struct md_inode_store *s,const struct mdi_node *parent,const char *name,mode_t mode) {
    if (parent->mode<0 || (parent->acl_mask&MD_ACL_DEFAULT)) return -EOPNOTSUPP;
    uint32_t uid,gid;
    int r=birth_attributes(s,parent,name,S_IFREG,&uid,&gid,&mode);
    struct mdi_native_owner owner;
    mdi_leaf_inherited(parent,&owner);
    if (r) return r;
    const char *prefix;
    int fd=regular_directory(s,parent,name,&prefix);
    return mdi_native_mknod_in(fd,prefix,name,&owner,uid,gid,mode);
}
int mdi_leaf_create(struct md_inode_store *s,const struct mdi_node *parent,const char *name,int flags,mode_t mode) {
    if (parent->mode<0) return -EOPNOTSUPP;
    uint32_t uid,gid;
    int r=birth_attributes(s,parent,name,S_IFREG,&uid,&gid,&mode);
    if (r) return r;
    flags&=~(O_CREAT|O_EXCL|O_TRUNC|O_NOFOLLOW|O_NOCTTY);
    struct mdi_native_owner owner;
    mdi_leaf_inherited(parent,&owner);
    if (!(parent->acl_mask&MD_ACL_DEFAULT) && mdi_native_selectorless(&owner,S_IFREG,uid,gid,mode)) {
        const char *prefix;
        int fd=regular_directory(s,parent,name,&prefix);
        return mdi_native_create_in(fd,prefix,name,flags,&owner,uid,gid,mode);
    }
    char stage[33],target[NAME_MAX+34];
    r=mdi_name_valid(name);
    if (!r) r=leaf_path(target,parent->backing,name);
    if (r==-ENAMETOOLONG && parent->native) return -EOPNOTSUPP;
    if (!r) r=mdi_random_id(stage);
    int births=r ? r : mdi_births(s);
    if (births<0) return births;
    int fd=prepare_backing(s,parent,births,stage,flags,&owner,uid,gid,mode);
    if (fd<0) return fd;
    /* Only unpublished native births move out of the staging directory. The
     * watch owner uses this exact kernel move cookie to publish CREATE then OPEN. */
    const char *selected;
    int directory=leaf_directory(s,parent,name,target,&selected);
    r=(int)md_host_rename(births,stage,directory,selected,RENAME_NOREPLACE);
    if (r) { close(fd); unlinkat(births,stage,0); }
    return r ? r : fd;
}
/* Native directories and symlinks never enter overlays, physical-permission
 * directories or default-ACL inheritance. EOPNOTSUPP selects the catalogue. */
static int tree_parent(const struct md_inode_store *s,const struct mdi_node *parent) {
    return parent->mode<0 || (parent->acl_mask&MD_ACL_DEFAULT) || s->overlay ? -EOPNOTSUPP : 0;
}
int mdi_leaf_mkdir(struct md_inode_store *s,const struct mdi_node *parent,const char *name,mode_t mode) {
    uint32_t uid,gid;
    int r=tree_parent(s,parent);
    if (!r) r=birth_attributes(s,parent,name,S_IFDIR,&uid,&gid,&mode);
    char target[NAME_MAX+34];
    if (!r) r=mdi_name_valid(name);
    /* Descendant backings must stay bounded: a deeper directory is catalogued. */
    if (!r && leaf_path(target,parent->backing,name)) r=-EOPNOTSUPP;
    if (r) return r;
    struct mdi_native_owner owner;
    mdi_leaf_inherited(parent,&owner);
    const char *selected;
    int directory=leaf_directory(s,parent,name,target,&selected);
    if (mdi_native_selectorless(&owner,S_IFDIR,uid,gid,mode))
        return mkdirat(directory,selected,mode) ? -errno : 0;
    /* An explicit directory record needs a durable staging barrier, which is
     * a filesystem checkpoint on F2FS. Below a catalogue parent the catalogue
     * allocator is cheaper; below a native parent it would promote the chain. */
    if (!parent->native) return -EOPNOTSUPP;
    char stage[33];
    r=mdi_random_id(stage);
    int births=r ? r : mdi_births(s);
    if (births<0) return births;
    r=mdi_native_prepare_directory(births,stage,uid,gid,mode,!s->lifetime->temporary);
    if (!r) {
        r=(int)md_host_rename(births,stage,directory,selected,RENAME_NOREPLACE);
        if (r) unlinkat(births,stage,AT_REMOVEDIR);
    }
    return r;
}
int mdi_leaf_symlink(struct md_inode_store *s,const struct mdi_node *parent,const char *name,const char *target) {
    uint32_t uid,gid;
    mode_t mode=0777;
    int r=tree_parent(s,parent);
    if (!r) r=birth_attributes(s,parent,name,S_IFLNK,&uid,&gid,&mode);
    char path[NAME_MAX+34];
    if (!r) r=mdi_name_valid(name);
    if (!r && leaf_path(path,parent->backing,name)) r=-EOPNOTSUPP;
    if (r) return r;
    struct mdi_native_owner owner;
    mdi_leaf_inherited(parent,&owner);
    if (uid!=owner.uid || gid!=owner.gid) return -EOPNOTSUPP;
    const char *selected;
    int directory=leaf_directory(s,parent,name,path,&selected);
    return symlinkat(target,directory,selected) ? -errno : 0;
}

static int cached(struct md_inode_store *,const char *,int,const struct stat *,struct mdi_node *,struct mdi_node *);
static void resolved_parent(struct md_inode_store *,dev_t,ino_t,const struct mdi_node *,const char *);
struct md_inode_birth {
    struct md_inode_store *store;
    struct mdi_node parent;
    uint64_t parent_epoch;
    struct mdi_dependency parent_backing;
    char stage[33],name[NAME_MAX+1];
    int catalogue,synchronous;
    int reserved;
    uint32_t uid,gid;
    /* Identity of the pinned body used by the open plan. */
    dev_t device; ino_t inode;
};
static void birth_release(struct md_inode_birth *birth) {
    if (!birth) return;
    md_inode_store_close(birth->store);
    free(birth);
}
int mdi_leaf_prepare_birth(struct md_inode_store *s,const struct mdi_node *parent,const char *name,
        int flags,mode_t mode,struct md_inode_birth **out,struct stat *physical) {
    if (!out || *out) return -EINVAL;
    uint32_t uid,gid;
    int r=birth_attributes(s,parent,name,S_IFREG,&uid,&gid,&mode);
    if (!r) r=mdi_name_valid(name);
    char target[NAME_MAX+34];
    if (!r && parent->mode>=0 && leaf_path(target,parent->backing,name))
        r=parent->native ? -EOPNOTSUPP : -ENAMETOOLONG;
    if (r) return r;
    struct md_inode_birth *birth=calloc(1,sizeof(*birth));
    if (!birth) return -ENOMEM;
    birth->store=md_inode_store_retain(s);
    /* An exclusively created, inaccessible staging file below a catalogue
     * directory can start with its final backing. Later hardlinks, chmod
     * and replacement never need to move a native body into the catalogue. */
    birth->reserved=!mode && (flags&O_EXCL) && !parent->native && parent->mode>=0
        && !(parent->acl_mask&MD_ACL_DEFAULT) && !s->overlay && !s->lifetime->temporary;
    birth->catalogue=parent->mode<0 || birth->reserved;
    birth->uid=uid; birth->gid=gid;
    birth->synchronous=!!(flags&O_DSYNC);
    birth->parent=*parent;
    birth->parent.descriptor=0;
    birth->parent.observed=0;
    if (parent->native && mdi_window_retained(s) && mdi_cache_epoch(s)) {
        birth->parent_epoch=s->native_search_epoch;
        birth->parent_backing=mdi_cache_backing(s,parent);
    }
    strcpy(birth->name,name);
    if (!birth->reserved) r=mdi_random_id(birth->stage);
    /* A catalogue body becomes a flat backing; a native leaf is staged apart. */
    int directory=r ? r : birth->catalogue ? s->objects : mdi_births(s);
    if (directory<0) { birth_release(birth); return directory; }
    struct mdi_native_owner owner;
    mdi_leaf_inherited(parent,&owner);
    int pin=-EOPNOTSUPP;
    if (birth->reserved) {
        pin=mdi_reserve_birth(s,birth->stage);
        if (pin<0) { birth_release(birth); return pin; }
    } else if (!birth->catalogue && !(parent->acl_mask&MD_ACL_DEFAULT))
        pin=mdi_native_pin_create(directory,birth->stage,&owner,uid,gid,mode);
    if (pin==-EOPNOTSUPP) {
        flags&=~(O_CREAT|O_EXCL|O_TRUNC|O_NOFOLLOW|O_NOCTTY);
        int fd=prepare_backing(s,parent,directory,birth->stage,flags,birth->catalogue ? NULL : &owner,uid,gid,mode);
        if (fd<0) { birth_release(birth); return fd; }
        /* The real caller owns the data open and descriptor capacity. */
        pin=openat(directory,birth->stage,O_PATH|O_CLOEXEC|O_NOFOLLOW);
        r=pin<0 ? -errno : 0;
        if (!r && birth->catalogue) r=mdi_sync(s,fd);
        close(fd);
    } else if (pin<0) {
        birth_release(birth); return pin;
    }
    /* Hand off cleanup even on a failed pin, sync or stat. The caller uses
     * the same discard path as a failure to finish the store operation. */
    *out=birth;
    if (!r && fstat(pin,physical)) r=-errno;
    if (r) { if (pin>=0) close(pin); return r; }
    birth->device=physical->st_dev; birth->inode=physical->st_ino;
    return pin;
}
static int birth_directory(const struct md_inode_birth *birth) {
    struct md_inode_store *s=birth->store;
    return birth->catalogue ? s->objects : s->births>=0 ? s->births : -EBADF;
}
int md_inode_birth_discard(struct md_inode_birth **owner) {
    if (!owner || !*owner) return 0;
    struct md_inode_birth *birth=*owner;
    int directory=birth_directory(birth);
    if (directory<0) return directory;
    if (unlinkat(directory,birth->stage,0) && errno!=ENOENT) return -errno;
    md_inode_birth_forget(owner); return 0;
}
void md_inode_birth_forget(struct md_inode_birth **owner) {
    if (owner) { birth_release(*owner); *owner=NULL; }
}
static int catalogue_birth(struct md_inode_birth **owner) {
    struct md_inode_birth *birth=*owner;
    struct md_inode_store *s=birth->store;
    char id[33];
    int r=mdi_write(s);
    int move=!birth->reserved || s->recording;
    if (!r && move) r=mdi_random_id(id);
    if (!r && !move) strcpy(id,birth->stage);
    int pin=-1;
    struct stat st;
    if (!r && birth->reserved) {
        if (fstatat(s->objects,birth->stage,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
        else if (!S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_dev!=birth->device
                || st.st_ino!=birth->inode) r=-ESTALE;
        else { st.st_uid=birth->uid; st.st_gid=birth->gid; st.st_mode=S_IFREG; }
    } else if (!r) {
        pin=openat(s->objects,birth->stage,O_PATH|O_CLOEXEC|O_NOFOLLOW);
        r=pin<0 ? -errno : mdi_native_stat(pin,&st,NULL);
    }
    /* A watcher may have arrived after preparation. Publish a new backing
     * ID for it, so it sees the guest open without private staging events. */
    if (!r && move) r=(int)md_host_rename(s->objects,birth->stage,s->objects,id,RENAME_NOREPLACE);
    if (!r && move) strcpy(birth->stage,id);
    struct mdi_node node;
    if (!r) r=mdi_register_object(s,s->lifetime->scope,id,S_IFREG,st.st_mode&07777,st.st_uid,st.st_gid,&st,NULL,&node);
    if (!r && !birth->reserved) r=mdi_leaf_import_attributes(s,&node,pin);
    if (!r) r=mdi_add_name(s,birth->parent.id,birth->name,id);
    if (!r) r=mdi_event(s,birth->parent.id,&node,birth->name,IN_CREATE,NULL);
    if (!r && move) r=mdi_sync(s,s->objects);
    if (!r && birth->synchronous) s->sync_requested=1;
    if (pin>=0) close(pin);
    int committed=0;
    r=mdi_commit_owned(s,r,&committed);
    if (committed) md_inode_birth_forget(owner);
    return r;
}
struct md_inode_store *md_inode_birth_store(const struct md_inode_birth *birth) {
    return birth ? birth->store : NULL;
}
/* The caller's open separates preparation from publication. A directory
 * ownership change pins existing children but cannot see a private birth.
 * Preserve that child's original owner before the final name becomes visible. */
static int birth_owner(const struct md_inode_birth *birth,const struct mdi_node *parent,int directory) {
    struct mdi_native_owner from,to;
    mdi_leaf_inherited(&birth->parent,&from);
    mdi_leaf_inherited(parent,&to);
    if (from.uid==to.uid && from.gid==to.gid) return 0;
    int fd=openat(directory,birth->stage,O_PATH|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -errno;
    int r=mdi_native_record_prepare(fd,&from,true);
    if (r==1) r=mdi_native_record_select(fd,!birth->store->lifetime->temporary);
    close(fd);
    return r;
}
int md_inode_birth_commit(struct md_inode_birth **owner) {
    if (!owner || !*owner) return -EINVAL;
    struct md_inode_birth *birth=*owner;
    struct md_inode_store *s=birth->store;
    int r=mdi_begin(s,0);
    if (r) return r;
    struct mdi_node parent,entry;
    const struct mdi_node *initial=&birth->parent;
    /* The caller may have opened the pin in the same uninterrupted window.
     * Reuse only the native directory proof, never the destination's absence.
     * A gate handoff or directory mutation forces a fresh walk. */
    if (mdi_readonly(s)) r=-EROFS;
    else if (birth->parent_epoch && mdi_window_retained(s)
            && birth->parent_epoch==s->native_search_epoch
            && mdi_cache_dependencies_current(s,&birth->parent_backing,1)) {
        parent=*initial;
        if (s->statistics) ++s->statistics->birth_parent_hits;
    } else if (initial->native) {
        r=mdi_leaf_resolve(s,initial->anchor,initial->backing,&parent);
        if (r==-ESTALE) r=-ENOENT;
    } else r=mdi_node(s,initial->id,&parent);
    if (!r && (!parent.attached || parent.source || strcmp(parent.id,initial->id)
            || strcmp(parent.backing,initial->backing))) r=-ENOENT;
    if (!r && !parent.native) {
        /* Only a catalogue parent can have catalogue names. The revalidated
         * native parent needs only RENAME_NOREPLACE for physical occupancy. */
        int found=birth->catalogue ? mdi_lookup(s,&parent,birth->name,&entry,NULL,NULL)
            : mdi_catalogue_lookup(s,parent.id,birth->name,&entry);
        r=found==-ENOENT ? 0 : found ? found : -EEXIST;
    }
    if (!r) r=mdi_overlay_native_name(s,&parent,birth->name);
    if (!r && birth->catalogue) return catalogue_birth(owner);
    char target[NAME_MAX+34];
    int committed=0;
    if (!r) r=leaf_path(target,initial->backing,birth->name);
    if (!r) {
        int births=birth_directory(birth);
        r=births<0 ? births : birth_owner(birth,&parent,births);
        if (!r) r=(int)md_host_rename(births,birth->stage,s->objects,target,RENAME_NOREPLACE);
        if (!r) committed=1;
    }
    /* The new name's descriptors resolve through the parent this commit proved. */
    if (committed) mdi_leaf_opened(s,&parent,target,birth->device,birth->inode);
    /* Consuming the owner records the accepted rename even if retirement fails.
     * The caller must not replay or discard a committed creation. */
    r=mdi_finish(s,r);
    if (committed) md_inode_birth_forget(owner);
    return r;
}

int mdi_leaf_id(const struct stat *st,const char *scope,char out[33]) {
    static const char hex[]="0123456789abcdef";
    const uint64_t values[]={(uint64_t)st->st_dev,(uint64_t)st->st_ino};
    for (unsigned part=0;part<2;++part) for (unsigned i=0;i<16;++i)
        out[part*16+i]=hex[(values[part]>>(60-4*i))&15];
    out[32]=0;
    if (!strcmp(scope,MDI_ROOT)) return 0;
    /* A backing can be visible in both upper and merged scopes. Preserve the
     * root identity and derive each view's stable identity before promotion. */
    for (unsigned i=0;i<32;++i) {
        const char *digit=strchr(hex,scope[i]);
        if (!scope[i] || !digit) return -EIO;
        out[i]=hex[(strchr(hex,out[i])-hex)^(digit-hex)];
    }
    return 0;
}
static int leaf(struct md_inode_store *s,const struct mdi_node *parent,
        const char *backing,int descriptor,const struct stat *physical,struct mdi_node *out,struct stat *attributes) {
    mode_t type=physical->st_mode&S_IFMT;
    if (type!=S_IFREG && type!=S_IFDIR && type!=S_IFLNK) return -EIO;
    if (type!=S_IFDIR && physical->st_nlink>1) return -EXDEV;
    struct mdi_node node={.native=1,.descriptor=descriptor<0 ? 0 : descriptor+1,
        .kind=type,.device=physical->st_dev,.inode=physical->st_ino,
        .logical_device=physical->st_dev,.logical_inode=physical->st_ino,
        .links=physical->st_nlink,.attached=!!physical->st_nlink,
        .native_parent_inode=parent->native ? parent->logical_inode : 0,
        .observed=s->locked ? s->operation_serial : 0};
    int id=mdi_leaf_id(physical,parent->scope,node.id);
    if (id) return id;
    strcpy(node.parent,parent->id); strcpy(node.scope,parent->scope);
    strcpy(node.anchor,parent->native ? parent->anchor : parent->id);
    strcpy(node.backing,backing);
    struct mdi_native_owner owner;
    mdi_leaf_inherited(parent,&owner);
    node.inherited_uid=owner.uid; node.inherited_gid=owner.gid;
    struct stat logical=*physical;
    if (type!=S_IFLNK && (physical->st_mode&S_ISVTX)) {
        int r=descriptor>=0 ? mdi_native_project(descriptor,&logical,&node.acl_mask,&owner)
            : mdi_native_project_named(s->objects,backing,&logical,&node.acl_mask,&owner);
        if (r) return r;
    } else {
        if (!mdi_native_plain(type,physical->st_mode&07777)) return -EIO;
        node.selectorless=1;
        logical.st_uid=owner.uid; logical.st_gid=owner.gid;
    }
    node.mode=logical.st_mode&07777; node.uid=logical.st_uid; node.gid=logical.st_gid;
    /* Return this lookup's observation, not a second pathname lookup which can
     * select a different object. Nothing survives the enclosing operation. */
    if (attributes) { *attributes=logical; mdi_stat_project(&node,attributes); }
    *out=node; return 0;
}
/* Rebuild a native entry from its catalogue anchor. Every physical component
 * is observed under the store gate; final, when given, is the caller's fd. */
static int resolve_below(struct md_inode_store *s,const struct mdi_node *anchor,const char *backing,
        int fd,const struct stat *final,struct mdi_node *out,struct mdi_node *parent) {
    size_t length=strnlen(backing,NAME_MAX+34);
    if (length<34 || length>=NAME_MAX+34 || backing[32]!='/') return -ESTALE;
    char path[NAME_MAX+34];
    memcpy(path,backing,length+1);
    struct mdi_node current=*anchor;
    int r;
    if (current.kind!=S_IFDIR || current.source || !current.attached || strncmp(current.backing,path,32))
        return -ESTALE;
    /* A deeper entry first tries the parent remembered by an earlier walk:
     * its own and its parent's identities replace one observation per level. */
    struct stat observed;
    if (strchr(path+33,'/') && (!final || final->st_nlink)) {
        if (final) observed=*final;
        else if (fstatat(s->objects,path,&observed,AT_SYMLINK_NOFOLLOW)) return errno==ENOENT ? -ESTALE : -errno;
        final=&observed;
        struct mdi_node known;
        r=cached(s,path,fd,final,out,&known);
        if (r!=-ENOENT) { if (!r && parent) *parent=known; return r; }
    }
    for (size_t at=33;;) {
        char *end=strchr(path+at,'/');
        size_t stop=end ? (size_t)(end-path) : length;
        if (stop==at || stop-at>NAME_MAX) return -EIO;
        char name[NAME_MAX+1];
        memcpy(name,path+at,stop-at); name[stop-at]=0;
        if (mdi_name_valid(name)) return -EIO;
        path[stop]=0;
        struct stat st;
        if (!end && final) st=*final;
        else if (fstatat(s->objects,path,&st,AT_SYMLINK_NOFOLLOW)) return errno==ENOENT ? -ESTALE : -errno;
        if (end && !S_ISDIR(st.st_mode)) return -ESTALE;
        struct mdi_node next;
        r=leaf(s,&current,path,end ? -1 : fd,&st,&next,NULL);
        if (r) return r;
        if (!end) {
            resolved_parent(s,next.device,next.inode,&current,fd>=0 && next.attached ? path : NULL);
            *out=next; if (parent) *parent=current; return 0;
        }
        path[stop]='/';
        current=next; at=stop+1;
    }
}
static int resolve(struct md_inode_store *s,const char *anchor,const char *backing,
        int fd,const struct stat *final,struct mdi_node *out) {
    if (strnlen(anchor,33)!=32) return -EIO;
    struct mdi_node current;
    int r=mdi_node(s,anchor,&current);
    if (r) return r==-ENOENT ? -ESTALE : r;
    return resolve_below(s,&current,backing,fd,final,out,NULL);
}
int mdi_leaf_resolve(struct md_inode_store *s,const char *anchor,const char *backing,struct mdi_node *out) {
    return resolve(s,anchor,backing,-1,NULL,out);
}
int mdi_leaf_parent(struct md_inode_store *s,const struct mdi_node *node,struct mdi_node *out) {
    char parent[33],anchor[33],backing[NAME_MAX+34];
    strcpy(parent,node->parent); strcpy(anchor,node->anchor); strcpy(backing,node->backing);
    char *slash=strrchr(backing,'/');
    if (!slash || slash-backing<32) return -EIO;
    if (slash-backing==32) return mdi_node(s,parent,out);
    *slash=0;
    int r=resolve(s,anchor,backing,-1,NULL,out);
    return !r && strcmp(out->id,parent) ? -ESTALE : r;
}
int mdi_parent(struct md_inode_store *s,const struct mdi_node *node,struct mdi_node *out) {
    return node->native ? mdi_leaf_parent(s,node,out) : mdi_node(s,node->parent,out);
}
enum { SEARCH_SLOTS=32, SEARCH_PROBES=4 };
struct search_directory {
    uint64_t epoch;
    struct mdi_dependency backing;
    struct mdi_node node;
};
static int search_current(struct md_inode_store *s,const struct search_directory *entry) {
    return entry->epoch==s->native_search_epoch
        && mdi_cache_dependencies_current(s,&entry->backing,1);
}
static void search_remember(struct md_inode_store *s,struct search_directory *entry,const struct mdi_node *node) {
    entry->epoch=s->native_search_epoch;
    entry->backing=mdi_cache_backing(s,node);
    entry->node=*node;
    entry->node.descriptor=0;
}
static struct search_directory *search_slot(struct md_inode_store *,const struct mdi_node *,
        const char *,const char *);
int mdi_leaf_lookup(struct md_inode_store *s,const struct mdi_node *parent,const char *name,struct mdi_node *out,struct stat *attributes,struct mdi_path_pin *pin) {
    if (parent->kind!=S_IFDIR || parent->source || !parent->attached) return -ENOENT;
    char path[NAME_MAX+34];
    /* No native entry exists beyond the bounded backing length. */
    if (leaf_path(path,parent->backing,name)) return -ENOENT;
    /* Only plain intermediate directories can carry a search observation
     * across calls within the same uninterrupted store gate. The walker
     * still checks credentials and mount crossings on every component. */
    struct search_directory *entry=NULL;
    if (pin && pin->intermediate && !attributes && s->identity && mdi_window_retained(s) && mdi_cache_epoch(s)) {
        entry=search_slot(s,parent,name,path);
        if (entry && entry->epoch==s->native_search_epoch) {
            *out=entry->node;
            out->observed=s->operation_serial;
            pin->search_hit=1;
            if (s->statistics) ++s->statistics->native_search_hits;
            return 0;
        }
    }
    const char *selected;
    int directory=leaf_directory(s,parent,name,path,&selected);
    struct stat st;
    if (pin && pin->regular_error) {
        /* A known type-only rejection must not open an fd. Even O_PATH
         * publishes OPEN/CLOSE on some kernels. Never authorize by name. */
        if (fstatat(directory,selected,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
        if (!S_ISREG(st.st_mode)) {
            int r=leaf(s,parent,path,-1,&st,out,attributes);
            if (!r && entry && S_ISDIR(st.st_mode) && !(st.st_mode&S_ISVTX))
                search_remember(s,entry,out);
            return r;
        }
        if (st.st_nlink>1) return -EXDEV;
        if (s->mount_boundary && md_inode_mount_contains(s->mount_boundary,st.st_dev,st.st_ino)) return -EXDEV;
        return pin->regular_error;
    }
    if (pin) {
        int fd=openat(directory,selected,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) return -errno;
        int r=fstat(fd,&st) ? -errno : leaf(s,parent,path,fd,&st,out,attributes);
        if (r) close(fd);
        else *pin=(struct mdi_path_pin){.fd=fd,.physical=st};
        return r;
    }
    if (fstatat(directory,selected,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    int r=leaf(s,parent,path,-1,&st,out,attributes);
    /* This terminal lookup also proves the current name for an already
     * open descriptor in the same scope. Only its path is reusable. */
    if (!r) resolved_parent(s,out->device,out->inode,parent,
        out->attached && !strcmp(parent->scope,s->lifetime->scope) ? path : NULL);
    return r;
}
/* Descriptor resolution otherwise walks every component from the anchor.
 * An entry remembers the parent observed by that walk. It stays exact while
 * the descriptor's current path and its parent's identity are unchanged: a
 * selector-less entry inherits its parent's owner, and changing a directory's
 * owner first makes every child's owner explicit (mdi_leaf_pin_children),
 * which retires these entries here and, through the catalogue write, in other
 * connections. The entry's own attributes and record are always read anew. */
enum { NATIVE_CACHE_SLOTS=64 };
struct native_entry {
    uint64_t epoch, generation;
    dev_t device; ino_t inode;
    struct mdi_node parent;
    /* The name is valid for a shorter lifetime than the parent hint. */
    uint64_t gate, moves;
    char backing[NAME_MAX+34];
};
struct mdi_native_cache {
    struct native_entry entries[NATIVE_CACHE_SLOTS];
    struct search_directory search[SEARCH_SLOTS];
    struct search_directory starts[4];
    struct native_entry *recent;
    uint64_t moves;
};
static struct mdi_native_cache *native_cache(struct md_inode_store *s) {
    if (!s->native_cache) s->native_cache=calloc(1,sizeof(*s->native_cache));
    return s->native_cache;
}
static struct search_directory *search_slot(struct md_inode_store *s,const struct mdi_node *parent,
        const char *name,const char *path) {
    struct mdi_native_cache *cache=native_cache(s);
    if (!cache || !s->native_search_epoch) return NULL;
    uint64_t hash=parent->inode;
    for (const unsigned char *p=(const unsigned char *)name;*p;++p) hash=(hash^*p)*UINT64_C(1099511628211);
    /* Ancestors on one route can hash to the same slot. Probe a bounded
     * neighborhood, falling back to the live lookup if all slots are busy. */
    unsigned first=(hash^(hash>>32))%SEARCH_SLOTS;
    for (unsigned i=0;i<SEARCH_PROBES;++i) {
        struct search_directory *entry=&cache->search[(first+i)%SEARCH_SLOTS];
        if (!search_current(s,entry)) { entry->epoch=0; return entry; }
        if (!strcmp(entry->node.backing,path) && !strcmp(entry->node.parent,parent->id)
                && !strcmp(entry->node.scope,parent->scope)) return entry;
    }
    return NULL;
}
void mdi_leaf_forget(struct md_inode_store *s) { ++s->native_generation; }
void mdi_leaf_displaced(struct md_inode_store *s) {
    if (s->native_cache) ++s->native_cache->moves;
}
static unsigned slot(dev_t device,ino_t inode) {
    uint64_t key=((uint64_t)inode*UINT64_C(0x9e3779b97f4a7c15))^(uint64_t)device;
    return (unsigned)(key>>32)%NATIVE_CACHE_SLOTS;
}
void mdi_leaf_unlinked(struct md_inode_store *s,const struct mdi_node *node) {
    /* Native non-directories have a single name; a removed directory was
     * empty. Only this physical entry lost its path. An unlinked descriptor
     * still resolves its former parent and live attributes independently. */
    if (node->kind==S_IFDIR) mdi_cache_rmdir(s,node);
    if (!s->native_cache) return;
    struct native_entry *e=&s->native_cache->entries[slot(node->device,node->inode)];
    if (e->device==node->device && e->inode==node->inode) e->backing[0]=0;
}
/* An operation-owned origin pins the actual directory inode. A negative
 * catalogue lookup has just excluded promotion. Only plain, attached search
 * directories can reuse a path observation under the uninterrupted gate.
 * The caller still checks search permission and fetches terminal attributes. */
int mdi_leaf_start(struct md_inode_store *s,int fd,const struct stat *identity,struct mdi_node *out) {
    struct mdi_native_cache *cache=native_cache(s);
    struct search_directory *entry=cache ? &cache->starts[slot(identity->st_dev,identity->st_ino)%4] : NULL;
    if (entry && search_current(s,entry)
            && entry->node.device==identity->st_dev && entry->node.inode==identity->st_ino) {
        *out=entry->node;
        out->descriptor=fd+1;
        out->observed=s->operation_serial;
        if (s->statistics) ++s->statistics->native_start_hits;
        return 0;
    }
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    if (st.st_dev!=identity->st_dev || st.st_ino!=identity->st_ino || !S_ISDIR(st.st_mode)) return -ESTALE;
    int r=mdi_leaf_descriptor(s,fd,&st,out);
    if (!r && entry && out->native && out->attached && !(st.st_mode&S_ISVTX) && mdi_cache_epoch(s))
        search_remember(s,entry,out);
    return r;
}
static void remember_path(struct md_inode_store *s,struct native_entry *e,const char *backing) {
    e->gate=s->directory_check_epoch;
    e->moves=s->native_cache->moves;
    strcpy(e->backing,backing);
    s->native_cache->recent=e;
}
static void resolved_parent(struct md_inode_store *s,dev_t device,ino_t inode,
        const struct mdi_node *parent,const char *backing) {
    uint64_t epoch=mdi_cache_epoch(s);
    if (!epoch) return;
    if (!native_cache(s)) return;
    struct native_entry *e=&s->native_cache->entries[slot(device,inode)];
    e->backing[0]=0;
    e->epoch=epoch; e->generation=s->native_generation;
    e->device=device; e->inode=inode; e->parent=*parent;
    e->parent.descriptor=0;
    if (backing && mdi_window_retained(s)) remember_path(s,e,backing);
}
void mdi_leaf_opened(struct md_inode_store *s,const struct mdi_node *parent,const char *backing,dev_t device,ino_t inode) {
    if (strcmp(parent->scope,s->lifetime->scope)) return;
    /* A native name proves absence from backings in this view. Cache only
     * that negative row, never attributes or a descriptor number. Promotion
     * retires it through the normal backing dependency / external version. */
    const struct mdi_cache_key key={.query=MDI_FD,.device=device,.inode=inode};
    mdi_cache_put(s,&key,NULL,-ENOENT);
    resolved_parent(s,device,inode,parent,backing);
}
static struct native_entry *remembered(struct md_inode_store *s,const struct stat *st) {
    uint64_t epoch=mdi_cache_epoch(s);
    if (!epoch || !s->native_cache) return NULL;
    struct native_entry *e=&s->native_cache->entries[slot(st->st_dev,st->st_ino)];
    return e->epoch==epoch && e->generation==s->native_generation
        && e->device==st->st_dev && e->inode==st->st_ino ? e : NULL;
}
static int current_path(struct md_inode_store *s,const struct native_entry *e) {
    return e && e->backing[0] && e->gate==s->directory_check_epoch
        && e->moves==s->native_cache->moves && e->generation==s->native_generation
        && e->epoch==mdi_cache_epoch(s);
}
static int same_parent(const struct native_entry *e,const char *backing,const char *slash) {
    size_t length=(size_t)(slash-backing);
    return !strncmp(backing,e->parent.backing,length) && !e->parent.backing[length];
}
static int cached(struct md_inode_store *s,const char *backing,int fd,const struct stat *st,
        struct mdi_node *out,struct mdi_node *parent_out) {
    const char *slash=strrchr(backing,'/');
    if (!slash || !s->native_cache) return -ENOENT;
    /* A live descriptor's current proc path identifies its parent. Siblings
     * can share the proof of that directory while the gate excludes moves,
     * even if their own slots collide. Always project the new leaf's stat. */
    struct native_entry *e=s->native_cache->recent;
    if (fd>=0 && st->st_nlink && mdi_window_retained(s) && current_path(s,e)
            && same_parent(e,backing,slash)) {
        int r=leaf(s,&e->parent,backing,fd,st,out,NULL);
        if (!r) {
            if (parent_out) *parent_out=e->parent;
            resolved_parent(s,st->st_dev,st->st_ino,&e->parent,backing);
        }
        return r;
    }
    e=remembered(s,st);
    if (!e || !same_parent(e,backing,slash)) return -ENOENT;
    struct stat parent;
    if (fstatat(s->objects,e->parent.backing,&parent,AT_SYMLINK_NOFOLLOW)) return errno==ENOENT ? -ENOENT : -errno;
    if (parent.st_dev!=e->parent.device || parent.st_ino!=e->parent.inode || !S_ISDIR(parent.st_mode)) return -ENOENT;
    if (parent_out) *parent_out=e->parent;
    int r=leaf(s,&e->parent,backing,fd,st,out,NULL);
    if (!r && fd>=0 && st->st_nlink && mdi_window_retained(s)) remember_path(s,e,backing);
    return r;
}
static int fdpath(int fd,char *out,size_t size) {
    char proc[64]; snprintf(proc,sizeof(proc),"/proc/self/fd/%d",fd);
    ssize_t n=readlink(proc,out,size);
    if (n<0) return -errno;
    if ((size_t)n>=size) return -ENAMETOOLONG;
    out[n]=0; return 0;
}
int mdi_leaf_descriptor(struct md_inode_store *s,int fd,const struct stat *st,struct mdi_node *out) {
    mode_t type=st->st_mode&S_IFMT;
    if (type==S_IFREG || type==S_IFLNK ? st->st_nlink>1 : type!=S_IFDIR) return -EXDEV;
    /* The gate excludes peer moves. Local rename/unlink retire the path,
     * write admission changes the gate epoch and promotion invalidates the
     * catalogue proof. Use the live FD stat and read its selector again. */
    if (st->st_nlink && mdi_window_retained(s)) {
        const struct native_entry *e=remembered(s,st);
        if (current_path(s,e)) {
            if (s->statistics) ++s->statistics->native_path_hits;
            return leaf(s,&e->parent,e->backing,fd,st,out,NULL);
        }
    }
    char path[PATH_MAX];
    int r=fdpath(fd,path,sizeof(path));
    if (r) return r;
    for (int fresh=!s->objects_path;;fresh=1) {
        if (fresh) {
            char root[PATH_MAX];
            r=fdpath(s->objects,root,sizeof(root));
            if (r) return r;
            char *copy=strdup(root);
            if (!copy) return -ENOMEM;
            free(s->objects_path); s->objects_path=copy;
        }
        size_t length=strlen(s->objects_path);
        if (!strncmp(path,s->objects_path,length) && path[length]=='/') {
            memmove(path,path+length,strlen(path+length)+1);
            break;
        }
        if (fresh) return -EXDEV;
    }
    char *parent=path+1,*name=strchr(parent,'/');
    if (!name || name-parent!=32) return -EXDEV;
    *name++=0;
    if (strspn(parent,"0123456789abcdef")!=32) return -EXDEV;
    /* The kernel appends this suffix only after final unlink. A real filename
     * ending in the same bytes is left untouched while it still has a link. */
    size_t size=strlen(name);
    const char suffix[]=" (deleted)";
    if (!st->st_nlink && size>=sizeof(suffix)-1 && !strcmp(name+size-(sizeof(suffix)-1),suffix))
        name[size-(sizeof(suffix)-1)]=0;
    for (char *component=name;;) {
        char *end=strchr(component,'/');
        if (end) *end=0;
        int invalid=mdi_name_valid(component);
        if (end) *end='/';
        if (invalid) return -EXDEV;
        if (!end) break;
        component=end+1;
    }
    struct mdi_node directory;
    r=mdi_node(s,parent,&directory);
    if (!r && !strcmp(directory.scope,s->lifetime->scope) && !strcmp(directory.backing,parent))
        goto selected;
    if (r && r!=-ENOENT) return r;
    sqlite3_stmt *q=NULL;
    r=mdi_query_acquire(s,MDI_BACKING_OBJECT,&q);
    if (!r) r=mdi_bind_id(q,1,parent);
    if (!r) r=mdi_sql_error(sqlite3_bind_int(q,2,0));
    char id[33];
    if (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_ROW && sqlite3_column_bytes(q,0)==32) memcpy(id,sqlite3_column_text(q,0),33);
        else r=next==SQLITE_DONE ? -ENOENT : -EIO;
    }
    r=mdi_query_release(q,r);
    if (!r) r=mdi_node(s,id,&directory);
    if (r) return r==-ENOENT ? -EXDEV : r;
selected:
    if (directory.kind!=S_IFDIR || directory.source || strcmp(directory.scope,s->lifetime->scope)
            || strcmp(directory.backing,parent)) return -EXDEV;
    char selected[NAME_MAX+34];
    if (leaf_path(selected,parent,name)) return -EXDEV;
    /* A remembered parent's observation also proves the anchor backing. */
    if (st->st_nlink) {
        r=cached(s,selected,fd,st,out,NULL);
        if (r!=-ENOENT) return r;
    }
    struct stat actual;
    r=mdi_backing_stat(s,&directory,&actual);
    if (r) return r;
    if (st->st_nlink) {
        /* The proc path must still name this inode under the store gate. */
        r=resolve_below(s,&directory,selected,fd,NULL,out,NULL);
        if (!r && (out->device!=st->st_dev || out->inode!=st->st_ino)) r=-ESTALE;
        return r;
    }
    /* An unlinked entry keeps the owner made explicit before its removal; its
     * former parent chain may no longer exist. */
    if (strchr(name,'/')) {
        struct mdi_node chain;
        char *slash=strrchr(selected,'/');
        *slash=0;
        r=resolve_below(s,&directory,selected,-1,NULL,&chain,NULL);
        *slash='/';
        if (!r && chain.kind==S_IFDIR) return leaf(s,&chain,selected,fd,st,out,NULL);
        directory.root_leaves=1;
    }
    return leaf(s,&directory,selected,fd,st,out,NULL);
}
/* Promote the highest native ancestor first: catalogue entries need catalogue
 * parents. Each step moves that body to the backing root, shortening every
 * descendant backing, then rebuilds the requested node at its new location. */
int mdi_leaf_promote(struct md_inode_store *s,struct mdi_node *node) {
    if (!node->native) return 0;
    if (!node->attached) return -ENOENT;
    int descriptor=node->descriptor;
    for (;;) {
        struct mdi_node top=*node,parent;
        int r;
        for (;;) {
            r=mdi_leaf_parent(s,&top,&parent);
            if (r || !parent.native) break;
            top=parent;
        }
        if (r) return r;
        size_t old=strlen(top.backing);
        int self=!strcmp(top.id,node->id);
        char suffix[NAME_MAX+34];
        strcpy(suffix,node->backing+old);
        struct stat st;
        r=mdi_backing_stat(s,&top,&st);
        if (!r) r=mdi_publication_promote(s,&parent,strrchr(top.backing,'/')+1,&st,&top);
        if (r) return r;
        if (self) { *node=top; return 0; }
        char backing[NAME_MAX+34];
        if (strlen(top.backing)+strlen(suffix)>=sizeof(backing)) return -EIO;
        strcpy(backing,top.backing); strcat(backing,suffix);
        struct mdi_node moved;
        r=resolve(s,top.id,backing,-1,NULL,&moved);
        if (!r && strcmp(moved.id,node->id)) r=-ESTALE;
        if (r) return r;
        moved.descriptor=descriptor;
        *node=moved;
    }
}
ssize_t mdi_leaf_attribute(struct md_inode_store *s,const struct mdi_node *node,int cap,void *out,size_t size) {
    if (node->descriptor) return mdi_native_attribute(node->descriptor-1,cap,out,size);
    int fd=mdi_backing_open(s,node,O_PATH);
    if (fd<0) return fd;
    ssize_t r=mdi_native_attribute(fd,cap,out,size);
    close(fd); return r;
}
int mdi_leaf_owner(struct md_inode_store *s,const struct mdi_node *node,struct mdi_native_owner *out) {
    /* Unlinking made any non-root inherited owner explicit first. */
    if (!node->attached) { *out=(struct mdi_native_owner){0,0}; return 0; }
    /* This operation's own observation already resolved the parent. */
    if (node->observed && node->observed==s->operation_serial && s->locked) {
        *out=(struct mdi_native_owner){node->inherited_uid,node->inherited_gid};
        return 0;
    }
    struct mdi_node parent;
    int r=mdi_leaf_parent(s,node,&parent);
    if (!r) mdi_leaf_inherited(&parent,out);
    return r;
}
int mdi_leaf_attribute_set(struct md_inode_store *s,const struct mdi_node *node,int cap,
        const void *value,size_t size,mode_t mode) {
    if (node->kind==S_IFDIR) mdi_native_search_reset(s);
    struct mdi_native_owner owner;
    int r=mdi_leaf_owner(s,node,&owner);
    if (r) return r;
    int fd=mdi_backing_open(s,node,O_PATH);
    if (fd<0) return fd;
    r=mdi_native_attribute_set(fd,cap,value,size,mode,!s->lifetime->temporary,&owner);
    close(fd); return r;
}
struct attribute_target { struct md_inode_store *store; const struct mdi_node *node; };
static int import_record(void *context,const void *acl,size_t acl_size,const void *cap,size_t cap_size) {
    const struct attribute_target *target=context;
    int r=acl_size ? mdi_acl_store(target->store,target->node,MD_ACL_ACCESS,acl,acl_size) : 0;
    if (!r && cap_size) r=mdi_file_capability(target->store,target->node,cap,cap_size);
    return r;
}
int mdi_leaf_import_attributes(struct md_inode_store *s,const struct mdi_node *node,int fd) {
    struct attribute_target target={s,node};
    int r=mdi_native_attributes(fd,import_record,&target);
    if (r) return r;
    struct mdi_node native=*node; native.native=1; native.descriptor=fd+1;
    return mdi_xattr_virtual_copy(s,node,s,&native);
}
int mdi_leaf_list(struct md_inode_store *s,const struct mdi_node *parent,int (*visit)(const char *,void *),void *context) {
    /* Real-permission directories never allocate native guest leaves. They may
     * be mode 000, and removing an empty one must not require read access. */
    if (parent->mode<0) return 0;
    int fd=mdi_backing_open(s,parent,O_RDONLY|O_DIRECTORY);
    if (fd<0) return fd;
    DIR *dir=fdopendir(fd);
    if (!dir) { int r=-errno; close(fd); return r; }
    int r=0;
    while (!r) {
        errno=0; struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
        int type=entry->d_type;
        if (type==DT_UNKNOWN) {
            struct stat st;
            if (fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)) { r=-errno; break; }
            type=S_ISREG(st.st_mode) ? DT_REG : S_ISDIR(st.st_mode) ? DT_DIR : S_ISLNK(st.st_mode) ? DT_LNK : DT_UNKNOWN;
        }
        if ((type!=DT_REG && type!=DT_DIR && type!=DT_LNK) || mdi_name_valid(entry->d_name)) { r=-EIO; break; }
        r=visit(entry->d_name,context);
    }
    closedir(dir); return r;
}
int mdi_leaf_pin_owner(struct md_inode_store *s,const struct mdi_node *node,const struct mdi_native_owner *current) {
    int fd=mdi_backing_open(s,node,O_PATH);
    if (fd<0) return fd;
    int r=mdi_native_record_prepare(fd,current,false);
    if (r==1) r=mdi_native_record_select(fd,!s->lifetime->temporary);
    close(fd); return r;
}
struct pinned_children {
    struct md_inode_store *store;
    const struct mdi_node *parent;
    struct mdi_native_owner owner;
    char (*names)[NAME_MAX+1];
    size_t count,capacity,promotions;
};
static int remember(struct pinned_children *p,const char *name,int promote) {
    if (p->count==p->capacity) {
        size_t size=p->capacity ? p->capacity*2 : 16;
        void *grown=realloc(p->names,size*sizeof(*p->names));
        if (!grown) return -ENOMEM;
        p->names=grown; p->capacity=size;
    }
    /* Selectors fill from the front. Entries needing promotion follow. */
    if (promote) { memcpy(p->names[p->count++],name,strlen(name)+1); ++p->promotions; return 0; }
    size_t at=p->count-p->promotions;
    if (p->promotions) memcpy(p->names[p->count],p->names[at],sizeof(*p->names));
    memcpy(p->names[at],name,strlen(name)+1);
    ++p->count; return 0;
}
static int pin_child(const char *name,void *data) {
    struct pinned_children *p=data;
    char path[NAME_MAX+34];
    int r=leaf_path(path,p->parent->backing,name);
    int fd=r ? -1 : openat(p->store->objects,path,O_PATH|O_NOFOLLOW|O_CLOEXEC);
    if (!r && fd<0) r=-errno;
    if (!r) r=mdi_native_record_prepare(fd,&p->owner,false);
    if (fd>=0) close(fd);
    if (r==-EOPNOTSUPP) return remember(p,name,1);
    return r==1 ? remember(p,name,0) : r;
}
int mdi_leaf_pin_children(struct md_inode_store *s,struct mdi_node *directory) {
    struct pinned_children p={.store=s,.parent=directory};
    mdi_leaf_inherited(directory,&p.owner);
    int r=mdi_leaf_list(s,directory,pin_child,&p);
    size_t records=p.count-p.promotions;
    /* One filesystem barrier makes every record durable before any selector. */
    if (!r && records && !s->lifetime->temporary && syncfs(s->objects)) r=-errno;
    for (size_t i=0;!r && i<records;++i) {
        char path[NAME_MAX+34];
        r=leaf_path(path,directory->backing,p.names[i]);
        int fd=r ? -1 : openat(s->objects,path,O_PATH|O_NOFOLLOW|O_CLOEXEC);
        if (!r && fd<0) r=-errno;
        if (!r) r=mdi_native_record_select(fd,false);
        if (fd>=0) close(fd);
    }
    if (!r && p.promotions) r=mdi_leaf_promote(s,directory);
    for (size_t i=records;!r && i<p.count;++i) {
        struct mdi_node child;
        r=mdi_leaf_lookup(s,directory,p.names[i],&child,NULL,NULL);
        if (!r) r=mdi_leaf_promote(s,&child);
    }
    free(p.names);
    /* Retire remembered inherited owners here and in other connections. */
    if (!r && p.count) {
        mdi_leaf_forget(s);
        r=mdi_write(s);
        if (!r) r=mdi_sql(s,"INSERT INTO properties VALUES('native-owner-epoch',1) "
            "ON CONFLICT(key) DO UPDATE SET value=value+1");
    }
    return r;
}
struct materialize {
    struct md_inode_store *store;
    const struct mdi_node *parent;
    char (*promoted)[33];
    size_t count,capacity;
};
static int promote_name(const char *name,void *data) {
    struct materialize *m=data;
    struct mdi_node node;
    int r=mdi_leaf_lookup(m->store,m->parent,name,&node,NULL,NULL);
    if (!r) r=mdi_leaf_promote(m->store,&node);
    if (r || node.kind!=S_IFDIR) return r;
    if (m->count==m->capacity) {
        size_t size=m->capacity ? m->capacity*2 : 16;
        void *grown=realloc(m->promoted,size*sizeof(*m->promoted));
        if (!grown) return -ENOMEM;
        m->promoted=grown; m->capacity=size;
    }
    memcpy(m->promoted[m->count++],node.id,33);
    return 0;
}
/* Promotes every native entry below parent. Promoted directories are queued
 * rather than recursed into, so deep native trees use bounded stack. */
int mdi_leaf_materialize_directory(struct md_inode_store *s,const struct mdi_node *parent) {
    if (!parent->attached) return 0;
    struct materialize m={.store=s,.parent=parent};
    int r=mdi_leaf_list(s,parent,promote_name,&m);
    for (size_t next=0;!r && next<m.count;++next) {
        struct mdi_node directory;
        r=mdi_node(s,m.promoted[next],&directory);
        m.parent=&directory;
        if (!r) r=mdi_leaf_list(s,&directory,promote_name,&m);
    }
    free(m.promoted);
    return r;
}
static int materialize_directories(struct md_inode_store *s,const char *sql,const char *id) {
    sqlite3_stmt *q=NULL;
    int r=mdi_prepare(s,sql,&q);
    if (!r) r=mdi_bind_id(q,1,id);
    char (*ids)[33]=NULL;
    size_t count=0,capacity=0;
    while (!r) {
        int next=mdi_step(s,q);
        if (next==SQLITE_DONE) break;
        if (next!=SQLITE_ROW) { r=mdi_sql_failure(next); break; }
        if (sqlite3_column_bytes(q,0)!=32) { r=-EIO; break; }
        if (count==capacity) {
            if (capacity>SIZE_MAX/2/sizeof(*ids)) { r=-ENOMEM; break; }
            size_t size=capacity ? capacity*2 : 16;
            void *grown=realloc(ids,size*sizeof(*ids));
            if (!grown) { r=-ENOMEM; break; }
            ids=grown; capacity=size;
        }
        memcpy(ids[count++],sqlite3_column_text(q,0),33);
    }
    sqlite3_finalize(q);
    /* Promotion temporarily commits its recovery journal. Snapshot directory
     * identities and close the cursor before crossing that transaction boundary. */
    for (size_t i=0;!r && i<count;++i) {
        struct mdi_node parent;
        r=mdi_node(s,ids[i],&parent);
        if (!r) r=mdi_leaf_materialize_directory(s,&parent);
    }
    free(ids); return r;
}
int mdi_leaf_materialize_tree(struct md_inode_store *s,const struct mdi_node *root) {
    return materialize_directories(s,"WITH RECURSIVE dirs(object) AS (SELECT ?1 UNION "
        "SELECT n.object FROM names n JOIN dirs d ON n.parent=d.object "
        "JOIN objects o ON o.object=n.object WHERE o.kind=16384) SELECT object FROM dirs",root->id);
}
int mdi_leaf_materialize(struct md_inode_store *s) {
    return materialize_directories(s,
        "SELECT object FROM objects WHERE kind=16384 AND scope=?1",s->lifetime->scope);
}
