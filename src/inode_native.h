#ifndef MD_INODE_NATIVE_H
#define MD_INODE_NATIVE_H
#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

/* Native leaves belong to an admitted private directory, never an arbitrary
 * host bind. Callers own namespace locking, permissions and watch publication.
 * Regular root-owned files use their native mode without an attribute lookup.
 * A private selector distinguishes recorded and zero-access modes. Guest
 * sticky and set-ID bits live in the record, never as kernel privileges. */
#define MDI_NATIVE_METADATA "user.shroot.metadata"
int mdi_native_private_attribute(const char *);
/* A selector-less entry inherits the logical owner of its physical parent:
 * a native directory, or a catalogue directory without root_leaves. NULL
 * selects root:root, the owner of selector-less leaves in older directories. */
struct mdi_native_owner { uint32_t uid, gid; };
int mdi_native_recorded(const struct stat *st);
int mdi_native_plain(mode_t kind, mode_t mode);
int mdi_native_selectorless(const struct mdi_native_owner *, mode_t kind, uint32_t uid, uint32_t gid, mode_t mode);
int mdi_native_eligible(uint32_t uid, uint32_t gid, mode_t mode);
/* The process umask is zero; mode already includes the guest creation mask.
 * Ineligible requests have no side effects and use the catalogue allocator. */
int mdi_native_create(int directory, const char *name, int flags,
        uint32_t uid, uint32_t gid, mode_t mode);
/* parent is a catalogue backing optionally followed by native directories.
 * Requests that need a record have no side effects and return EOPNOTSUPP. */
int mdi_native_create_in(int objects,const char *parent,const char *name,int flags,
        const struct mdi_native_owner *,uint32_t uid,uint32_t gid,mode_t mode);
int mdi_native_mkdir_in(int objects,const char *parent,const char *name,
        const struct mdi_native_owner *,uint32_t uid,uint32_t gid,mode_t mode);
/* The owner of a native symlink is always inherited. */
int mdi_native_symlink_in(int objects,const char *parent,const char *name,const char *target);
/* Unpublished ordinary regular file, without a data-open effect. Returns an
 * owned O_PATH pin; EOPNOTSUPP leaves no name and permits prepare/open fallback. */
int mdi_native_pin_create(int directory,const char *name,const struct mdi_native_owner *,
        uint32_t uid,uint32_t gid,mode_t mode);
int mdi_native_mknod_in(int directory,const char *parent,const char *name,
        const struct mdi_native_owner *,uint32_t uid,uint32_t gid,mode_t mode);
/* Prepare exceptional metadata under a private, unpublished staging name.
 * The caller publishes by rename only after this succeeds. Persistent storage
 * requires ordered disk publication; temporary stores retain live ordering
 * without flushing their disposable backing filesystem. */
int mdi_native_prepare(int objects,const char *name,int flags,
        uint32_t uid,uint32_t gid,mode_t mode,bool persistent);
/* Only for an unpublished regular file with inherited ownership, no ACL
 * and logical mode 0000. The caller supplies a private staging name. */
int mdi_native_prepare_zero(int directory,const char *stage,int flags,const struct mdi_native_owner *owner);
/* The same staging contract for a directory with an explicit record. */
int mdi_native_prepare_directory(int objects,const char *name,uint32_t uid,uint32_t gid,mode_t mode,bool persistent);
/* Borrow a validated native FD, including O_PATH and unlinked descriptions.
 * Native directories and symlinks use the same projection; symlinks never
 * carry a record and always report their inherited owner. */
int mdi_native_stat(int fd, struct stat *, const struct mdi_native_owner *);
/* Fresh fstat observation of the same retained FD, under the store owner.
 * Reads mutable metadata without a second fstat or pathname resolution. */
int mdi_native_project(int fd, struct stat *, unsigned *acl, const struct mdi_native_owner *);
int mdi_native_project_named(int objects,const char *backing,struct stat *,unsigned *acl,
        const struct mdi_native_owner *);
/* EOPNOTSUPP: a symlink cannot represent a different owner natively. */
int mdi_native_metadata(int fd, uint32_t uid, uint32_t gid, mode_t mode,bool persistent,
        const struct mdi_native_owner *);
int mdi_native_chown(int fd, uint32_t uid, uint32_t gid, mode_t mode,bool persistent,
        const struct mdi_native_owner *);
/* Return 0 if the retained owner needs catalogue promotion before removal. */
int mdi_native_can_detach(int fd,const struct mdi_native_owner *owner);
/* Make an inherited owner explicit before the inheritance can change. prepare
 * writes the current state as an inert record and returns 1 when a selector is
 * still needed; select publishes it after the record is durable (persistent
 * syncs this entry; a caller may instead sync the whole filesystem once).
 * Symlinks and published zero selectors request promotion with EOPNOTSUPP. */
int mdi_native_record_prepare(int fd, const struct mdi_native_owner *current,bool staged);
int mdi_native_record_select(int fd, bool persistent);
ssize_t mdi_native_attribute(int fd, int capability, void *, size_t);
/* The visitor borrows the ACL and file capability from one validated record. */
int mdi_native_attributes(int fd,int (*visit)(void *,const void *,size_t,const void *,size_t),void *);
int mdi_native_attribute_set(int fd, int capability, const void *, size_t, mode_t,bool persistent,
        const struct mdi_native_owner *);
#endif
