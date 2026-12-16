#ifndef MD_INODE_LEAF_H
#define MD_INODE_LEAF_H
#include <sys/stat.h>
#include <sys/types.h>
struct md_inode_store;
struct mdi_node;
struct mdi_path_pin;
struct md_inode_birth;
int mdi_leaf_id(const struct stat *,const char *scope,char out[33]);
/* Owner inherited by selector-less physical children of parent. */
struct mdi_native_owner;
void mdi_leaf_inherited(const struct mdi_node *parent,struct mdi_native_owner *);
/* Native entry at backing below catalogue directory anchor. ESTALE: absent. */
int mdi_leaf_resolve(struct md_inode_store *,const char *anchor,const char *backing,struct mdi_node *);
/* Inherited owner of a native entry, from its current physical parent. */
int mdi_leaf_owner(struct md_inode_store *,const struct mdi_node *,struct mdi_native_owner *);
/* Make the inherited owner of node, or of every selector-less child of a
 * directory, explicit before that inheritance changes. Symlinks and zero
 * selectors are promoted, which can promote the directory itself. */
int mdi_leaf_pin_owner(struct md_inode_store *,const struct mdi_node *,const struct mdi_native_owner *current);
/* Retire remembered native descriptor resolutions in this connection. */
void mdi_leaf_forget(struct md_inode_store *);
int mdi_leaf_pin_children(struct md_inode_store *,struct mdi_node *directory);
int mdi_leaf_parent(struct md_inode_store *,const struct mdi_node *,struct mdi_node *);
int mdi_leaf_mkdir(struct md_inode_store *,const struct mdi_node *,const char *,mode_t);
int mdi_leaf_symlink(struct md_inode_store *,const struct mdi_node *,const char *,const char *target);
int mdi_leaf_lookup(struct md_inode_store *,const struct mdi_node *parent,const char *name,struct mdi_node *,struct stat *,struct mdi_path_pin *);
int mdi_leaf_descriptor(struct md_inode_store *,int,const struct stat *,struct mdi_node *);
int mdi_leaf_start(struct md_inode_store *,int,const struct stat *,struct mdi_node *);
int mdi_leaf_promote(struct md_inode_store *,struct mdi_node *);
ssize_t mdi_leaf_attribute(struct md_inode_store *,const struct mdi_node *,int capability,void *,size_t);
int mdi_leaf_attribute_set(struct md_inode_store *,const struct mdi_node *,int capability,const void *,size_t,mode_t);
int mdi_leaf_import_attributes(struct md_inode_store *,const struct mdi_node *,int fd);
int mdi_leaf_list(struct md_inode_store *,const struct mdi_node *,int (*)(const char *,void *),void *);
int mdi_leaf_materialize(struct md_inode_store *);
int mdi_leaf_materialize_directory(struct md_inode_store *,const struct mdi_node *);
int mdi_leaf_materialize_tree(struct md_inode_store *,const struct mdi_node *);
void mdi_leaf_admit(struct md_inode_store *);
int mdi_leaf_create(struct md_inode_store *,const struct mdi_node *,const char *,int flags,mode_t);
void mdi_leaf_opened(struct md_inode_store *,const struct mdi_node *,const char *backing,dev_t,ino_t);
void mdi_leaf_displaced(struct md_inode_store *);
void mdi_leaf_unlinked(struct md_inode_store *,const struct mdi_node *);
int mdi_leaf_mknod(struct md_inode_store *,const struct mdi_node *,const char *,mode_t);
int mdi_leaf_prepare_birth(struct md_inode_store *,const struct mdi_node *,const char *,
        int flags,mode_t,struct md_inode_birth **,struct stat *);
#endif
