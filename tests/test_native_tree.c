#define _GNU_SOURCE
#include "test_format.h"
#include "inode_internal.h"
#include "inode_native.h"
#include "inode_leaf.h"
#include "inode_watch.h"
#include "fs_operation.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

/* Native directory trees: guest directories and symlinks below a catalogue
 * directory are physical entries of its backing, with no per-entry SQL. */

static sqlite3_int64 scalar(struct md_inode_store *s,const char *sql) {
    sqlite3_stmt *q=NULL; assert(sqlite3_prepare_v2(s->db,sql,-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW); sqlite3_int64 value=sqlite3_column_int64(q,0);
    assert(sqlite3_finalize(q)==SQLITE_OK); return value;
}
static struct md_inode_store *open_store(const char *path,int create) {
    struct md_inode_store *s=NULL; int r=md_inode_store_open(path,create,&s);
    if (r) fprintf(stderr,"open %s: %d\n",path,r);
    assert(!r);
    return s;
}
static struct mdi_node node_at(struct md_inode_store *s,const char *path,int follow) {
    struct mdi_location loc;
    assert(!mdi_begin(s,0));
    assert(!mdi_walk(s,-1,path,follow ? MDI_FOLLOW : MDI_NOFOLLOW,0,&loc));
    assert(!mdi_finish(s,0));
    return loc.node;
}
static int native(struct md_inode_store *s,const char *path) { return node_at(s,path,0).native; }
/* Physical backing observation of a native entry. */
static struct stat physical(struct md_inode_store *s,const char *path) {
    struct mdi_node node=node_at(s,path,0);
    struct stat st; assert(!fstatat(s->objects,node.backing,&st,AT_SYMLINK_NOFOLLOW));
    return st;
}
static int recorded(struct md_inode_store *s,const char *path) {
    struct mdi_node node=node_at(s,path,0);
    char proc[PATH_MAX]; test_format(proc,sizeof(proc),"/proc/self/fd/%d/%s",s->objects,node.backing);
    char value[256];
    return lgetxattr(proc,MDI_NATIVE_METADATA,value,sizeof(value))>0;
}
static struct stat attributes(struct md_inode_store *s,const char *path,int flags) {
    struct stat st; int r=md_inode_stat(s,-1,path,flags,&st);
    if (r) { fprintf(stderr,"stat %s: %d\n",path,r); abort(); }
    return st;
}
static void owner(struct md_inode_store *s,const char *path,uint32_t uid,uint32_t gid,int flags) {
    struct md_fs_request q={.operation=MD_FS_CHOWN,.directory={-1,-1},.path={path,NULL},
        .flags=flags,.attributes={.uid=uid,.gid=gid}};
    assert(!md_inode_metadata(s,&q));
}
static void audit(struct md_inode_store *s) {
    struct md_inode_audit result; assert(!md_inode_audit(s,&result) && !result.untracked);
}
struct entry { char name[NAME_MAX+1]; uint64_t inode; unsigned type; };
static unsigned entries(struct md_inode_store *s,const char *path,struct entry *out,unsigned capacity) {
    int fd=md_inode_open(s,-1,path,O_RDONLY|O_DIRECTORY,0); assert(fd>=0);
    unsigned count=0;
    union { uint64_t align; char data[512]; } buffer; /* Small batches cross cookie boundaries. */
    ssize_t n;
    while ((n=md_inode_getdents(s,fd,buffer.data,sizeof(buffer.data)))>0) {
        for (ssize_t at=0;at<n;) {
            const struct { uint64_t ino; int64_t off; unsigned short reclen; unsigned char type; char name[]; } *d=(void *)(buffer.data+at);
            assert(count<capacity);
            strcpy(out[count].name,d->name); out[count].inode=d->ino; out[count].type=d->type; ++count;
            at+=d->reclen;
        }
    }
    assert(!n && !close(fd));
    return count;
}
static const struct entry *find(const struct entry *list,unsigned count,const char *name) {
    for (unsigned i=0;i<count;++i) if (!strcmp(list[i].name,name)) return &list[i];
    return NULL;
}

/* Directory link counts follow the backing filesystem. Without them (btrfs
 * reports 1), native directories report 1 and catalogue directories count
 * only catalogue subdirectories. */
static int counted_links=1;
static nlink_t directory_links(nlink_t counted) { return counted_links ? counted : 1; }
static nlink_t catalogue_links(nlink_t counted,nlink_t catalogued) { return counted_links ? counted : catalogued; }
static void trees(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    assert(s->native_files);
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755)); close(top);
    nlink_t links=attributes(s,"/",0).st_nlink;
    sqlite3_int64 objects=scalar(s,"SELECT count(*) FROM objects"),names=scalar(s,"SELECT count(*) FROM names");
    sqlite3_int64 changes=sqlite3_total_changes64(s->db);
    assert(!md_inode_mkdir(s,-1,"/a",0755) && !md_inode_mkdir(s,-1,"/a/b",0750) && !md_inode_mkdir(s,-1,"/a/b/c",0700));
    assert(!md_inode_symlink(s,"b/c",-1,"/a/link"));
    int fd=md_inode_open(s,-1,"/a/link/file",O_CREAT|O_EXCL|O_RDWR,0640); assert(fd>=0);
    assert(write(fd,"data",4)==4 && !close(fd));
    assert(sqlite3_total_changes64(s->db)==changes);
    assert(scalar(s,"SELECT count(*) FROM objects")==objects && scalar(s,"SELECT count(*) FROM names")==names);
    assert(native(s,"/a") && native(s,"/a/b") && native(s,"/a/b/c") && native(s,"/a/link") && native(s,"/a/b/c/file"));
    struct stat st=attributes(s,"/a/b",0);
    assert(S_ISDIR(st.st_mode) && (st.st_mode&07777)==0750 && !st.st_uid && !st.st_gid && st.st_nlink==directory_links(3));
    assert(attributes(s,"/",0).st_nlink==catalogue_links(links+1,links) && attributes(s,"/a",0).st_nlink==directory_links(3));
    st=attributes(s,"/a/link",AT_SYMLINK_NOFOLLOW);
    assert(S_ISLNK(st.st_mode) && (st.st_mode&07777)==0777 && st.st_size==3 && !st.st_uid);
    char target[16]; assert(md_inode_readlink(s,-1,"/a/link",target,sizeof(target))==3 && !memcmp(target,"b/c",3));
    st=attributes(s,"/a/link/file",0);
    assert(S_ISREG(st.st_mode) && st.st_size==4 && (st.st_mode&07777)==0640);
    assert(attributes(s,"/a/b/c/../../b/c/file",0).st_ino==st.st_ino);
    char resolved[PATH_MAX];
    assert(!md_inode_realpath(s,-1,"/a/link/..",resolved,sizeof(resolved)) && !strcmp(resolved,"/a/b"));
    puts("PASS native mkdir/symlink/create below a catalogue directory: zero catalogue writes, nested lookup, .. and links");

    struct entry list[16];
    unsigned count=entries(s,"/a",list,16);
    assert(count==4 && find(list,count,".") && find(list,count,".."));
    assert(find(list,count,"b")->type==DT_DIR && find(list,count,"b")->inode==attributes(s,"/a/b",0).st_ino);
    assert(find(list,count,"link")->type==DT_LNK);
    assert(find(list,count,"..")->inode==attributes(s,"/",0).st_ino);
    count=entries(s,"/",list,16);
    assert(find(list,count,"a") && find(list,count,"a")->type==DT_DIR);
    count=entries(s,"/a/b/c",list,16);
    assert(count==3 && find(list,count,"file")->type==DT_REG && find(list,count,"..")->inode==attributes(s,"/a/b",0).st_ino);
    puts("PASS getdents: native directory and symlink types in catalogue and native directories, with parent inodes");

    int b=md_inode_open(s,-1,"/a/b",O_RDONLY|O_DIRECTORY,0); assert(b>=0);
    struct stat opened; assert(!md_inode_fstat(s,b,&opened) && opened.st_ino==attributes(s,"/a/b",0).st_ino);
    assert(!md_inode_path(s,b,resolved,sizeof(resolved)) && !strcmp(resolved,"/a/b"));
    fd=md_inode_open(s,b,"c/file",O_RDONLY,0); assert(fd>=0);
    char data[8]; assert(read(fd,data,sizeof(data))==4 && !memcmp(data,"data",4) && !close(fd));
    assert(!md_inode_stat(s,b,"..",0,&st) && st.st_ino==attributes(s,"/a",0).st_ino);
    char id[33]; assert(!md_inode_object_id(s,b,id) && !strcmp(id,node_at(s,"/a/b",0).id));
    puts("PASS native directory descriptors: fstat, relative opens, .., identity and reconstructed path");

    /* Directory renames that keep descendant backings bounded stay physical.
     * (Enumeration above may map large host cookies.) */
    changes=sqlite3_total_changes64(s->db);
    assert(!md_inode_rename(s,-1,"/a/b",-1,"/a/d",0));
    assert(md_inode_stat(s,-1,"/a/b",0,&st)==-ENOENT);
    assert(!md_inode_path(s,b,resolved,sizeof(resolved)) && !strcmp(resolved,"/a/d"));
    assert(md_inode_rename(s,-1,"/a/d",-1,"/a/d/c/i",0)==-EINVAL);
    assert(!md_inode_rename(s,-1,"/a/d/c",-1,"/c",0));
    assert(!md_inode_stat(s,-1,"/c/file",0,&st) && st.st_size==4);
    assert(attributes(s,"/a/d",0).st_nlink==directory_links(2) && attributes(s,"/",0).st_nlink==catalogue_links(links+2,links));
    assert(!md_inode_rename(s,-1,"/a",-1,"/c",RENAME_EXCHANGE));
    assert(!md_inode_stat(s,-1,"/a/file",0,&st) && !md_inode_stat(s,-1,"/c/d",0,&st));
    assert(!md_inode_path(s,b,resolved,sizeof(resolved)) && !strcmp(resolved,"/c/d"));
    assert(!md_inode_mkdir(s,-1,"/e",0755));
    assert(md_inode_rename(s,-1,"/e",-1,"/a",0)==-ENOTEMPTY);
    assert(!md_inode_rename(s,-1,"/c/d",-1,"/e",0));
    assert(md_inode_unlink(s,-1,"/a",AT_REMOVEDIR)==-ENOTEMPTY && md_inode_unlink(s,-1,"/e",0)==-EISDIR);
    assert(md_inode_mkdir(s,-1,"/a",0755)==-EEXIST && md_inode_symlink(s,"x",-1,"/a")==-EEXIST);
    assert(!md_inode_unlink(s,-1,"/e",AT_REMOVEDIR));
    assert(!md_inode_fstat(s,b,&opened) && !opened.st_nlink);
    assert(md_inode_path(s,b,resolved,sizeof(resolved))==-ENOENT);
    assert(md_inode_open(s,b,"new",O_CREAT|O_RDWR,0644)<0);
    assert(sqlite3_total_changes64(s->db)==changes);
    close(b);
    puts("PASS native rename/exchange/replace/rmdir: kernel cycle and emptiness checks, live descriptor paths, removed directories");

    audit(s);
    md_inode_store_close(s);
    s=open_store(path,0); s->identity=&root;
    assert(!md_inode_stat(s,-1,"/a/file",0,&st) && st.st_size==4 && native(s,"/a/file"));
    assert(attributes(s,"/c/link",AT_SYMLINK_NOFOLLOW).st_size==3);
    audit(s);
    md_inode_store_close(s);
    puts("PASS native trees survive reconnect and keep the catalogue audit clean");
}

static void ownership(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755)); close(top);
    assert(!md_inode_mkdir(s,-1,"/home",0755) && !md_inode_mkdir(s,-1,"/home/user",0755));
    owner(s,"/home/user",1000,1000,0);
    assert(recorded(s,"/home/user") && (physical(s,"/home/user").st_mode&07777)==01700);
    s->identity=&user;
    sqlite3_int64 changes=sqlite3_total_changes64(s->db);
    assert(!md_inode_mkdir(s,-1,"/home/user/p",0755) && !md_inode_mkdir(s,-1,"/home/user/p/q",0700));
    int fd=md_inode_open(s,-1,"/home/user/p/q/f",O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0 && !close(fd));
    assert(!md_inode_symlink(s,"q/f",-1,"/home/user/p/l"));
    assert(sqlite3_total_changes64(s->db)==changes);
    const char *inherited[]={"/home/user/p","/home/user/p/q","/home/user/p/q/f","/home/user/p/l"};
    for (unsigned i=0;i<4;++i) {
        struct stat st=attributes(s,inherited[i],AT_SYMLINK_NOFOLLOW);
        assert(st.st_uid==1000 && st.st_gid==1000);
        if (i<3) assert(!recorded(s,inherited[i]) && !(physical(s,inherited[i]).st_mode&S_ISVTX));
    }
    fd=md_inode_open(s,-1,"/home/user/p/q/f",O_RDONLY,0); assert(fd>=0);
    struct stat st; assert(!md_inode_fstat(s,fd,&st) && st.st_uid==1000 && st.st_gid==1000);
    puts("PASS selector-less native entries inherit their directory owner: no record, sync or catalogue write");

    s->identity=&root;
    owner(s,"/home/user/p",2000,2000,0);
    assert(attributes(s,"/home/user/p",0).st_uid==2000);
    assert(attributes(s,"/home/user/p/q",0).st_uid==1000 && recorded(s,"/home/user/p/q"));
    assert(attributes(s,"/home/user/p/q/f",0).st_uid==1000 && !recorded(s,"/home/user/p/q/f"));
    st=attributes(s,"/home/user/p/l",AT_SYMLINK_NOFOLLOW);
    assert(S_ISLNK(st.st_mode) && st.st_uid==1000 && !native(s,"/home/user/p/l"));
    assert(!md_inode_fstat(s,fd,&st) && st.st_uid==1000 && !close(fd));
    puts("PASS directory chown pins inherited child owners; symlink children are catalogued");

    s->identity=&user;
    fd=md_inode_open(s,-1,"/home/user/moved",O_CREAT|O_EXCL|O_RDWR,0600); assert(fd>=0 && !close(fd));
    s->identity=&root;
    assert(!md_inode_rename(s,-1,"/home/user/moved",-1,"/home/user/p/moved",0));
    assert(attributes(s,"/home/user/p/moved",0).st_uid==1000 && recorded(s,"/home/user/p/moved"));
    assert(native(s,"/home/user/p/moved"));
    fd=md_inode_open(s,-1,"/home/user/rootfile",O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0 && !close(fd));
    assert(attributes(s,"/home/user/rootfile",0).st_uid==0 && recorded(s,"/home/user/rootfile"));
    /* The catalogued symlink child promoted its parent chain. */
    assert(!native(s,"/home/user") && native(s,"/home/user/p/q"));
    assert(!md_inode_mkdir(s,-1,"/home/user/rootdir",0755));
    assert(attributes(s,"/home/user/rootdir",0).st_uid==0 && !native(s,"/home/user/rootdir"));
    assert(!md_inode_mkdir(s,-1,"/home/user/p/q/rootdir",0755));
    st=attributes(s,"/home/user/p/q/rootdir",0);
    assert(!st.st_uid && (st.st_mode&07777)==0755 && native(s,"/home/user/p/q/rootdir") && recorded(s,"/home/user/p/q/rootdir"));
    puts("PASS cross-owner rename and foreign births record explicit owners");

    /* Revision 8 keeps root-owned selector-less leaves in older non-root directories. */
    int saved=s->native_files; s->native_files=0;
    assert(!md_inode_mkdir(s,-1,"/legacy",0755)); s->native_files=saved;
    owner(s,"/legacy",1000,1000,0);
    assert(!native(s,"/legacy") && !scalar(s,"SELECT root_leaves FROM objects WHERE uid=1000 AND kind=16384"));
    assert(sqlite3_exec(s->db,"UPDATE objects SET root_leaves=1 WHERE uid=1000 AND kind=16384",NULL,NULL,NULL)==SQLITE_OK);
    md_inode_store_close(s);
    s=open_store(path,0); s->identity=&root;
    fd=md_inode_open(s,-1,"/legacy/root",O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0 && !close(fd));
    assert(attributes(s,"/legacy/root",0).st_uid==0 && !recorded(s,"/legacy/root"));
    s->identity=&user;
    fd=md_inode_open(s,-1,"/legacy/user",O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0 && !close(fd));
    assert(attributes(s,"/legacy/user",0).st_uid==1000 && recorded(s,"/legacy/user"));
    assert(!md_inode_mkdir(s,-1,"/legacy/dir",0755) && !native(s,"/legacy/dir"));
    assert(attributes(s,"/legacy/dir",0).st_uid==1000);
    s->identity=&root;
    audit(s);
    md_inode_store_close(s);
    puts("PASS legacy directories keep root-owned selector-less leaves; their user subdirectories are catalogued");
}

/* Descriptor resolution remembers inherited owners; owner changes retire them. */
static void descriptors(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755)); close(top);
    assert(!md_inode_mkdir(s,-1,"/g",0755) && !md_inode_mkdir(s,-1,"/g/p",0755) && !md_inode_mkdir(s,-1,"/g/p/c",0755));
    owner(s,"/g",1000,1000,0);
    assert(attributes(s,"/g/p",0).st_uid==0 && attributes(s,"/g/p/c",0).st_uid==0);
    struct md_inode_store *peer=open_store(path,0); peer->identity=&root;
    int c=md_inode_open(s,-1,"/g/p/c",O_RDONLY|O_DIRECTORY,0); assert(c>=0);
    int other=md_inode_open(peer,-1,"/g/p/c",O_RDONLY|O_DIRECTORY,0); assert(other>=0);
    struct stat st;
    for (int i=0;i<2;++i) {
        assert(!md_inode_fstat(s,c,&st) && !st.st_uid);
        assert(!md_inode_fstat(peer,other,&st) && !st.st_uid);
    }
    /* p's owner changes: c is pinned to its old owner. */
    owner(s,"/g/p",2000,2000,0);
    assert(!md_inode_fstat(s,c,&st) && !st.st_uid && recorded(s,"/g/p/c"));
    assert(!md_inode_fstat(peer,other,&st) && !st.st_uid);
    /* c takes p's new owner and returns to inheriting it. */
    owner(s,"/g/p/c",2000,2000,0);
    assert(!recorded(s,"/g/p/c") || !(physical(s,"/g/p/c").st_mode&S_ISVTX));
    assert(!md_inode_fstat(s,c,&st) && st.st_uid==2000 && st.st_gid==2000);
    assert(!md_inode_fstat(peer,other,&st) && st.st_uid==2000 && st.st_gid==2000);
    int f=md_inode_open(s,c,"f",O_CREAT|O_EXCL|O_RDWR,0644); assert(f>=0);
    assert(!md_inode_fstat(s,f,&st) && !st.st_uid && recorded(s,"/g/p/c/f"));
    int plain=md_inode_open(s,c,"plain",O_CREAT|O_EXCL|O_RDWR,0644); assert(plain>=0);
    owner(s,"/g/p/c/plain",2000,2000,0);
    assert(!md_inode_fstat(s,plain,&st) && st.st_uid==2000);
    assert(!(physical(s,"/g/p/c/plain").st_mode&S_ISVTX) && !close(plain));
    /* Moving the directory changes its path and parent. */
    assert(!md_inode_rename(s,-1,"/g/p/c",-1,"/c",0));
    assert(!md_inode_fstat(s,c,&st) && st.st_uid==2000 && recorded(s,"/c"));
    char resolved[PATH_MAX];
    assert(!md_inode_path(peer,other,resolved,sizeof(resolved)) && !strcmp(resolved,"/c"));
    close(f); close(c); close(other); md_inode_store_close(peer);
    puts("PASS remembered descriptor resolution follows owner changes, pinning and moves in every connection");

    /* Trusted metadata import keeps selector-less children's owners, as chown does. */
    assert(!md_inode_mkdir(s,-1,"/i",0755) && !md_inode_mkdir(s,-1,"/i/child",0755));
    int i=md_inode_open(s,-1,"/i",O_RDONLY|O_DIRECTORY,0); assert(i>=0);
    assert(!md_inode_import_metadata(s,i,1000,1000,0755) && !close(i));
    assert(attributes(s,"/i",0).st_uid==1000 && attributes(s,"/i/child",0).st_uid==0);
    audit(s);
    md_inode_store_close(s);
    puts("PASS trusted metadata import pins inherited child owners");
}
static int change_mode(struct md_inode_store *s,int fd,const char *path,unsigned mode) {
    struct md_fs_request q={.operation=MD_FS_CHMOD,.directory={fd,-1},.path={path,NULL},.mode=mode};
    return md_inode_metadata(s,&q);
}
static void pending_owner(const char *path) {
    struct md_inode_store *s=open_store(path,1),*peer=open_store(path,0);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    peer->identity=&root;
    s->identity=&user;
    int top=md_inode_open(peer,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(peer,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(peer,-1,"/parent",0777));
    for (int plain=0;plain<2;++plain) {
        owner(peer,"/parent",1000,1000,0);
        struct md_inode_birth *birth=NULL;
        unsigned mode=plain ? 0600 : 0;
        int pin=md_inode_plan_open(s,-1,"/parent/new",O_CREAT|O_EXCL|O_RDWR,mode,0,
            &(struct md_open_completion){0},1,&birth);
        assert(pin>=0 && birth && native(peer,"/parent"));
        owner(peer,"/parent",2000,2000,0);
        assert(!md_inode_birth_commit(&birth) && !birth);
        struct stat st=attributes(peer,"/parent/new",0);
        assert(st.st_uid==1000 && st.st_gid==1000 && (st.st_mode&07777)==mode);
        assert(!md_inode_fstat_origin(s,pin,&st,1) && st.st_uid==1000 && st.st_gid==1000);
        assert(!md_inode_unlink(peer,-1,"/parent/new",0) && !close(pin));
    }
    audit(s); md_inode_store_close(s); md_inode_store_close(peer);
    puts("PASS pending native births retain their creator across peer parent ownership changes");
}
static void zero_access(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/home",0755) && !md_inode_mkdir(s,-1,"/other",0755));
    owner(s,"/home",1000,1000,0);
    assert(!md_inode_mkdir(s,-1,"/scratch",0755));
    owner(s,"/scratch",1000,1000,0);
    s->identity=&user;
    int fd=md_inode_open(s,-1,"/home/live",O_CREAT|O_EXCL|O_RDWR,0);
    assert(fd>=0 && write(fd,"x",1)==1 && recorded(s,"/home/live"));
    assert((physical(s,"/home/live").st_mode&07777)==01600);
    struct stat st=attributes(s,"/home/live",0);
    assert(st.st_uid==1000 && st.st_gid==1000 && !(st.st_mode&07777) && st.st_size==1);
    ino_t ino=st.st_ino;
    assert(!md_inode_fstat_origin(s,fd,&st,1) && st.st_uid==1000 && st.st_ino==ino && !(st.st_mode&07777));
    assert(md_inode_open(s,-1,"/home/live",O_RDONLY,0)==-EACCES);
    for (int lost=0;lost<3;++lost) for (int replace=0;replace<2;++replace) {
        assert(!md_inode_mkdir(s,-1,"/scratch/sub",0700));
        int held=md_inode_open(s,-1,"/scratch/sub/file",O_CREAT|O_EXCL|O_RDWR,0);
        assert(held>=0);
        /* A power loss can drop the unselected snapshot. Named permissions
         * and ownership must remain complete without it. */
        if (lost==1) assert(!fremovexattr(held,MDI_NATIVE_METADATA));
        if (lost==2) assert(!fsetxattr(held,MDI_NATIVE_METADATA,"stale",5,0));
        struct stat before,after;
        assert(!md_inode_fstat_origin(s,held,&before,1) && before.st_uid==1000 && !(before.st_mode&07777));
        struct md_inode_store *peer=open_store(path,0);
        peer->identity=&user;
        int dir=md_inode_open(peer,-1,"/scratch/sub",O_RDONLY|O_DIRECTORY,0);
        int watch=md_inode_watch_create(peer,IN_NONBLOCK);
        assert(dir>=0 && watch>=0 && md_inode_watch_add(peer,watch,dir,IN_ATTRIB|IN_DELETE|IN_MOVED_TO)>0);
        if (replace) {
            int next=md_inode_create(s,-1,"/scratch/sub/new",0640);
            assert(next>=0 && !close(next));
            assert(!md_inode_rename(s,-1,"/scratch/sub/new",-1,"/scratch/sub/file",0));
        }
        assert(!md_inode_unlink(s,-1,"/scratch/sub/file",0));
        union { struct inotify_event align; char data[4096]; } observed;
        ssize_t count=md_inode_watch_read(peer,watch,observed.data,sizeof(observed.data),NULL,NULL);
        assert(count>0);
        unsigned removed=0,moved=0;
        for (size_t off=0;off<(size_t)count;) {
            struct inotify_event *event=(void *)(observed.data+off);
            assert(!(event->mask&IN_ATTRIB));
            assert(event->len && !strcmp(event->name,"file"));
            removed+=!!(event->mask&IN_DELETE);
            moved+=!!(event->mask&IN_MOVED_TO);
            off+=sizeof(*event)+event->len;
        }
        assert(removed==1 && moved==(unsigned)replace);
        assert(!close(watch) && !close(dir));
        assert(!md_inode_unlink(s,-1,"/scratch/sub",AT_REMOVEDIR));
        assert(!md_inode_fstat(peer,held,&after) && !after.st_nlink && after.st_ino==before.st_ino);
        assert(after.st_uid==1000 && after.st_gid==1000 && !(after.st_mode&07777));
        assert(!change_mode(peer,held,NULL,0640));
        assert(!md_inode_fstat_origin(s,held,&after,1) && (after.st_mode&07777)==0640 && after.st_uid==1000);
        assert(!close(held));
        md_inode_store_close(peer);
    }
    struct md_inode_birth *birth=NULL;
    int pin=md_inode_plan_open(s,-1,"/home/born",O_CREAT|O_EXCL|O_RDWR,0,0,&(struct md_open_completion){0},1,&birth);
    assert(pin>=0 && birth && md_inode_stat(s,-1,"/home/born",0,&st)==-ENOENT);
    assert(!md_inode_birth_commit(&birth) && !birth && recorded(s,"/home/born"));
    assert((physical(s,"/home/born").st_mode&07777)==01600);
    assert(!md_inode_fstat_origin(s,pin,&st,1) && st.st_uid==1000 && !(st.st_mode&07777));
    md_inode_store_close(s); s=open_store(path,0); s->identity=&root;
    assert(!md_inode_rename(s,-1,"/home/live",-1,"/other/moved",0));
    assert(!md_inode_fstat(s,fd,&st) && st.st_uid==1000 && st.st_ino==ino && !(st.st_mode&07777));
    owner(s,"/home",2000,2000,0);
    st=attributes(s,"/home/born",0);
    assert(st.st_uid==1000 && st.st_gid==1000 && !(st.st_mode&07777));
    assert(!md_inode_link(s,-1,"/home/born",-1,"/alias",0));
    assert(!md_inode_fstat(s,pin,&st) && st.st_nlink==2 && st.st_uid==1000 && !(st.st_mode&07777));
    assert(!change_mode(s,fd,NULL,0640) && !md_inode_unlink(s,-1,"/other/moved",0));
    assert(!md_inode_fstat(s,fd,&st) && !st.st_nlink && st.st_uid==1000 && (st.st_mode&07777)==0640);
    assert(!close(fd) && !close(pin));
    audit(s); md_inode_store_close(s);
    puts("PASS mode zero keeps inherited ownership, access checks, pinned creation, promotion and open descriptions");
}
static unsigned names_in(int directory,const char *name) {
    int fd=openat(directory,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd<0) { assert(errno==ENOENT); return 0; }
    DIR *d=fdopendir(fd); assert(d);
    unsigned n=0;
    for (struct dirent *e; (e=readdir(d));) n+=strcmp(e->d_name,".") && strcmp(e->d_name,"..");
    assert(!closedir(d)); return n;
}
static struct md_inode_birth *birth_at(struct md_inode_store *s,int dir,const char *name,int *pin) {
    struct md_inode_birth *birth=NULL;
    *pin=md_inode_plan_open(s,dir,name,O_CREAT|O_EXCL|O_RDWR,0644,0,&(struct md_open_completion){0},1,&birth);
    assert(*pin>=0 && birth);
    return birth;
}
static int protected_plan(struct md_inode_store *s,const char *name,struct md_inode_birth **birth,int extra) {
    int pin=md_inode_plan_open(s,-1,name,O_CREAT|O_EXCL|O_RDWR|extra,0,0,&(struct md_open_completion){0},1,birth);
    assert(pin>=0 && *birth);
    char path[64]; test_format(path,sizeof(path),"/proc/self/fd/%d",pin);
    int fd=open(path,O_RDWR|O_CLOEXEC);
    assert(fd>=0 && !close(pin));
    return fd;
}
static void catalogue_attributes(const char *path) {
    struct md_inode_store *s=open_store(path,1),*peer=open_store(path,0);
    struct md_identity root=md_identity_new(0,0),other=md_identity_new(1000,1000);
    s->identity=peer->identity=&root;
    struct md_inode_birth *birth=NULL;
    int fd=protected_plan(s,"/attributes",&birth,0);
    assert(!md_inode_birth_commit(&birth) && !change_mode(s,fd,NULL,0644));
    assert(!native(s,"/attributes"));
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    struct md_fs_request times={.operation=MD_FS_UTIMENS,.directory={fd,-1},
        .attributes={.seconds={0,1700000000},.nanos={UTIME_OMIT,1234}}};
    s->identity=&other;
    assert(md_inode_metadata(s,&times)==-EPERM);
    s->identity=&root;
    assert(!md_inode_read_scope_begin(s));
    assert(md_inode_metadata(s,&times)==-EDEADLK);
    assert(!md_inode_read_scope_end(s));
    assert(!md_inode_metadata(s,&times));
    struct stat st=attributes(peer,"/attributes",0);
    assert(st.st_mtim.tv_sec==1700000000 && st.st_mtim.tv_nsec==1234);
    times.path[0]="/attributes"; times.directory[0]=-1;
    times.attributes.nanos[1]=1235;
    assert(!md_inode_metadata(s,&times) && !stats.write_admissions);
    assert(!md_inode_fstat_origin(peer,fd,&st,1) && st.st_mtim.tv_nsec==1235);
    int watch=md_inode_watch_create(peer,IN_NONBLOCK);
    assert(watch>=0 && md_inode_watch_add(peer,watch,fd,IN_ATTRIB)>0);
    times.attributes.nanos[1]=1236;
    assert(!md_inode_metadata(s,&times) && stats.write_admissions==1);
    union { struct inotify_event align; char data[4096]; } events;
    ssize_t n=md_inode_watch_read(peer,watch,events.data,sizeof(events.data),NULL,NULL);
    assert(n>=(ssize_t)sizeof(events.align) && events.align.mask==IN_ATTRIB);
    assert(!close(watch));
    md_inode_store_close(peer);
    struct md_fs_request cap={.operation=MD_FS_SETCAP,.directory={fd,-1},.capacity=20};
    uint32_t value[5]={0x02000001,1,0,0,0},data[5];
    for (unsigned i=0;i<3;++i) {
        value[1]=1u<<i;
        memcpy(cap.attributes.capability,value,sizeof(value));
        cap.operation=MD_FS_SETCAP;
        assert(!md_inode_capability(s,&cap,NULL,0));
        cap.operation=MD_FS_GETCAP;
        assert(md_inode_capability(s,&cap,data,sizeof(data))==(int)sizeof(data));
        assert(!memcmp(data,value,sizeof(data)));
        if (i==1) {
            cap.operation=MD_FS_REMOVECAP;
            assert(!md_inode_capability(s,&cap,NULL,0));
        } else owner(s,"/attributes",0,0,0);
        cap.operation=MD_FS_GETCAP;
        assert(md_inode_capability(s,&cap,data,sizeof(data))==-ENODATA);
    }
    assert(!close(fd));
    audit(s); md_inode_store_close(s);
    puts("PASS private catalogue times, peer watch registration and repeated capability changes");
}
static void reserved_births(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0777));
    struct md_inode_store *peer=open_store(path,0);
    s->identity=peer->identity=&user;
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    struct md_inode_birth *a=NULL,*b=NULL;
    int fd=protected_plan(s,"/fresh",&a,O_DSYNC);
    int other=protected_plan(peer,"/fresh",&b,0);
    struct stat st,os;
    assert(!fstat(fd,&st) && !fstat(other,&os) && st.st_ino!=os.st_ino);
    assert(md_inode_stat(peer,-1,"/fresh",0,&st)==-ENOENT);
    assert(!md_inode_birth_commit(&a) && !a && stats.checkpoint.calls==1);
    assert(md_inode_birth_commit(&b)==-EEXIST && b && !md_inode_birth_discard(&b));
    assert(!fstat(other,&os) && !os.st_nlink && !close(other));
    assert(!native(s,"/fresh") && !md_inode_fstat_origin(peer,fd,&st,1));
    assert(!(st.st_mode&07777) && st.st_uid==1000 && st.st_gid==1000 && st.st_nlink==1);
    assert(md_inode_open(peer,-1,"/fresh",O_RDONLY,0)==-EACCES);
    assert(write(fd,"data",4)==4 && !change_mode(s,fd,NULL,0640));
    assert(!md_inode_link(peer,-1,"/fresh",-1,"/alias",0));
    assert(!md_inode_rename(s,-1,"/fresh",-1,"/moved",0));
    assert(!md_inode_fstat_origin(peer,fd,&os,1) && os.st_ino==st.st_ino && os.st_nlink==2);
    assert(!close(fd));
    fd=protected_plan(s,"/drop",&a,0);
    assert(!md_inode_birth_discard(&a) && !fstat(fd,&st) && !st.st_nlink && !close(fd));
    uint64_t barriers=stats.sync_directory.calls;
    for (int i=0;i<35;i++) {
        char name[32]; test_format(name,sizeof(name),"/private-%d",i);
        fd=protected_plan(s,name,&a,0);
        assert(!md_inode_birth_commit(&a) && !fstat(fd,&st) && !st.st_size && !close(fd));
    }
    assert(stats.sync_directory.calls>barriers && stats.sync_directory.calls-barriers<8);
    assert(!scalar(s,"SELECT count(*) FROM allocation_reserve WHERE kind=32768"));
    assert(scalar(s,"SELECT count(DISTINCT substr(backing,1,4)) FROM objects WHERE kind=32768")==1);
    assert(scalar(s,"SELECT count(DISTINCT backing) FROM objects WHERE kind=32768")==36);
    /* A new watcher between prepare and commit requires the publication move. */
    fd=protected_plan(s,"/seen",&a,0);
    int watch=md_inode_watch_create(peer,IN_NONBLOCK);
    assert(watch>=0 && md_inode_watch_add(peer,watch,top,IN_CREATE|IN_OPEN|IN_ATTRIB)>0);
    assert(!md_inode_birth_commit(&a) && !close(fd));
    union { struct inotify_event align; char data[4096]; } events;
    ssize_t count=md_inode_watch_read(peer,watch,events.data,sizeof(events.data),NULL,NULL);
    unsigned creates=0,opens=0;
    for (ssize_t at=0;at<count;) {
        struct inotify_event *ev=(void *)(events.data+at); at+=(ssize_t)(sizeof(*ev)+ev->len);
        assert(ev->len && !strcmp(ev->name,"seen"));
        if (ev->mask==IN_CREATE) ++creates;
        else { assert(ev->mask==IN_OPEN); ++opens; }
    }
    assert(creates==1 && opens==1 && !close(watch) && !close(top));
    md_inode_store_close(peer); md_inode_store_close(s);
    s=open_store(path,0); s->identity=&user;
    fd=md_inode_open(s,-1,"/alias",O_RDONLY,0);
    char data[4]; assert(fd>=0 && read(fd,data,4)==4 && !memcmp(data,"data",4) && !close(fd));
    st=attributes(s,"/seen",0);
    assert(!(st.st_mode&07777) && st.st_uid==1000 && st.st_gid==1000);
    audit(s); md_inode_store_close(s);
    puts("PASS private catalogue births, racing plans, discard, durable aliases, watched publication and cleanup");
}
/* Native births are staged outside the flat backing root. Nodes, owners and
 * permissions observed by one operation are never reused by the next. */
static void births(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000),other=md_identity_new(2000,2000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755)); close(top);
    assert(!md_inode_mkdir(s,-1,"/b",0755));
    owner(s,"/b",1000,1000,0);
    s->identity=&user;
    assert(!md_inode_mkdir(s,-1,"/b/d",0755) && !md_inode_mkdir(s,-1,"/b/d/e",0755));
    assert(native(s,"/b/d/e"));
    int e=md_inode_open(s,-1,"/b/d/e",O_RDONLY|O_DIRECTORY,0); assert(e>=0);
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    assert(md_inode_watch_add(s,observer,e,IN_CREATE|IN_OPEN)>0);
    unsigned backings=names_in(s->objects,".");

    int pin;
    struct md_inode_birth *birth=birth_at(s,e,"born",&pin);
    assert(names_in(s->objects,".")==backings && names_in(s->objects,MDI_BIRTHS)==1);
    struct stat st; assert(md_inode_stat(s,e,"born",0,&st)==-ENOENT);
    char proc[64]; test_format(proc,sizeof(proc),"/proc/self/fd/%d",pin);
    int fd=open(proc,O_RDWR|O_CLOEXEC); assert(fd>=0 && !close(pin));
    assert(!md_inode_birth_commit(&birth) && !birth);
    assert(!names_in(s->objects,MDI_BIRTHS) && names_in(s->objects,".")==backings);
    assert(!md_inode_fstat(s,fd,&st) && st.st_uid==1000 && st.st_gid==1000 && (st.st_mode&07777)==0644);
    assert(!change_mode(s,fd,NULL,0640) && !md_inode_fstat(s,fd,&st) && (st.st_mode&07777)==0640);
    assert(!recorded(s,"/b/d/e/born") && !close(fd));
    union { struct inotify_event align; char data[4096]; } events;
    ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL); assert(count>0);
    const unsigned expected[]={IN_CREATE,IN_OPEN}; unsigned n=0;
    for (ssize_t at=0;at<count;) {
        struct inotify_event *ev=(void *)(events.data+at); at+=(ssize_t)(sizeof(*ev)+ev->len);
        assert(n<2 && ev->mask==expected[n] && ev->len && !strcmp(ev->name,"born")); ++n;
    }
    assert(n==2 && !close(observer));
    puts("PASS native births stage outside the backing root and publish CREATE then OPEN once");

    birth=birth_at(s,e,"dropped",&pin);
    assert(names_in(s->objects,MDI_BIRTHS)==1 && !close(pin));
    assert(!md_inode_birth_discard(&birth) && !birth && !names_in(s->objects,MDI_BIRTHS));
    assert(md_inode_stat(s,e,"dropped",0,&st)==-ENOENT);
    birth=birth_at(s,e,"lost",&pin); close(pin);
    md_inode_birth_forget(&birth);
    struct md_inode_audit report; assert(!md_inode_audit(s,&report) && report.untracked==1);

    /* Each operation observes the directory again. */
    s->identity=&other;
    assert(!md_inode_stat(s,-1,"/b/d/e/born",0,&st));
    s->identity=&user;
    assert(!change_mode(s,-1,"/b/d",0700));
    s->identity=&other;
    assert(md_inode_stat(s,-1,"/b/d/e/born",0,&st)==-EACCES);
    assert(md_inode_unlink(s,-1,"/b/d/e/born",0)==-EACCES);
    s->identity=&user;
    assert(!md_inode_stat(s,-1,"/b/d/e/born",0,&st));
    s->identity=&other;
    assert(change_mode(s,e,NULL,0750)==-EPERM);
    s->identity=&root;
    owner(s,"/b/d/e",2000,2000,0);
    s->identity=&other;
    assert(!change_mode(s,e,NULL,0750) && !md_inode_fstat(s,e,&st) && st.st_uid==2000 && (st.st_mode&07777)==0750);
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/b/d/e/born",0,&st)==-EACCES);
    s->identity=&root;
    assert(attributes(s,"/b/d/e/born",0).st_uid==1000);
    close(e);
    md_inode_store_close(s);
    puts("PASS operation-local observations: permission and owner changes apply to the next operation");

    assert(!md_inode_store_open_exclusive(path,&s)); s->identity=&root;
    audit(s);
    assert(!names_in(s->objects,MDI_BIRTHS));
    md_inode_store_close(s);
    puts("PASS exclusive maintenance collects an orphaned staged birth");
}
/* A native directory has no catalogue children. First visits and the first
 * fstat of a pinned file must not need speculative SQL. Promotion, including
 * by another connection, must still win over these observations. */
static void native_queries(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/tree",0755) && !md_inode_mkdir(s,-1,"/tree/sub",0755));
    assert(native(s,"/tree/sub"));
    struct stat st;
    struct md_inode_statistics stats={0};
    assert(!md_inode_operation_window_begin(s));
    md_inode_measure(s,&stats);
    assert(md_inode_stat(s,-1,"/tree/sub/missing",0,&st)==-ENOENT);
    assert(!md_inode_mkdir(s,-1,"/tree/sub/new",0755));
    int pin;
    struct md_inode_birth *birth=birth_at(s,-1,"/tree/sub/new/f",&pin);
    assert(!md_inode_birth_commit(&birth) && !birth);
    assert(stats.birth_parent_hits==1);
    assert(!md_inode_fstat(s,pin,&st) && st.st_nlink==1 && !s->objects_path);
    /* No free worker slot is needed to reject an existing exclusive name.
     * A regular data plan still needs its own real endpoint. */
    struct rlimit limit;
    assert(!getrlimit(RLIMIT_NOFILE,&limit));
    struct rlimit full=limit; full.rlim_cur=0;
    assert(!setrlimit(RLIMIT_NOFILE,&full));
    struct md_open_completion plan;
    int collision=md_inode_plan_open(s,-1,"/tree/sub/new/f",O_CREAT|O_EXCL|O_RDWR,0644,0,&plan,1,&birth);
    int data=md_inode_plan_open(s,-1,"/tree/sub/new/f",O_RDONLY,0,0,&plan,1,NULL);
    assert(!setrlimit(RLIMIT_NOFILE,&limit));
    assert(collision==-EEXIST && !birth && data==-EMFILE);
    puts("PASS exclusive collision needs no spare worker FD while a data open still needs one");
    ino_t ino=st.st_ino;
    assert(!stats.step.calls && !stats.descriptor.calls);
    md_inode_measure(s,NULL);
    assert(!md_inode_operation_window_end(s));
    struct md_inode_store *other=open_store(path,0); other->identity=&root;
    int dir=md_inode_open(other,-1,"/tree/sub/new",O_RDONLY|O_DIRECTORY,0);
    assert(dir>=0);
    md_inode_measure(other,&stats);
    assert(!md_inode_fstat(other,dir,&st) && S_ISDIR(st.st_mode));
    int fd=md_inode_open(other,dir,"f",O_RDONLY,0); assert(fd>=0);
    assert(!md_inode_fstat(other,fd,&st) && st.st_ino==ino && !stats.descriptor.calls);
    md_inode_measure(other,NULL);
    assert(!md_inode_link(other,dir,"f",dir,"alias",0));
    assert(!md_inode_fstat(other,fd,&st) && st.st_nlink==2 && st.st_ino==ino);
    assert(!md_inode_fstat(s,pin,&st) && st.st_nlink==2 && st.st_ino==ino);
    assert(!md_inode_stat(s,dir,"alias",0,&st) && st.st_ino==ino);
    assert(!close(fd) && !close(pin) && !close(dir));
    md_inode_store_close(other);
    audit(s);
    md_inode_store_close(s);
    puts("PASS native lookup, birth and descriptor SQL avoidance with local and remote hardlink promotion");
}
static int planned(struct md_inode_store *s,const char *path,int flags) {
    return md_inode_plan_open(s,-1,path,flags,0,0,&(struct md_open_completion){0},1,NULL);
}
static void link_pins(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755));
    int file=md_inode_open(s,-1,"/data",O_CREAT|O_EXCL|O_RDWR,0644);
    assert(file>=0 && write(file,"x",1)==1 && !close(file));
    assert(!md_inode_mkdir(s,-1,"/links",0755));
    assert(!md_inode_symlink(s,"../data",-1,"/links/relative"));
    assert(!md_inode_symlink(s,"/links/relative",-1,"/links/absolute"));
    assert(!md_inode_symlink(s,"missing",-1,"/links/dangling"));
    assert(!md_inode_symlink(s,"loop",-1,"/links/loop"));
    for (int promoted=0;promoted<=1;++promoted) {
        if (promoted) assert(!md_inode_link(s,-1,"/data",-1,"/alias",0));
        assert(native(s,"/data")==!promoted && native(s,"/links/relative"));
        struct stat target=physical(s,"/data"),st;
        int pin=planned(s,"/links/absolute",O_RDONLY);
        assert(pin>=0 && !fstat(pin,&st) && st.st_dev==target.st_dev && st.st_ino==target.st_ino);
        char c;
        int fd=md_open_pinned(pin,O_RDONLY);
        assert(fd>=0 && read(fd,&c,1)==1 && c=='x' && !close(fd) && !close(pin));
    }
    /* A chain ending in another native entry can return the right inode
     * while leaking all the intermediate pins. Check after warming the store. */
    unsigned before=names_in(AT_FDCWD,"/proc/self/fd");
    for (int i=0;i<3;++i) {
        int pin=planned(s,"/links/absolute",O_RDONLY);
        assert(pin>=0 && !close(pin));
        assert(planned(s,"/links/loop",O_RDONLY)==-ELOOP);
        assert(planned(s,"/links/dangling",O_RDONLY)==-ENOENT);
        assert(planned(s,"/links/relative",O_RDONLY|O_NOFOLLOW)==-ELOOP);
    }
    assert(names_in(AT_FDCWD,"/proc/self/fd")==before && !close(top));
    int link=md_inode_open(s,-1,"/links/absolute",O_PATH|O_NOFOLLOW,0);
    struct stat st;
    assert(link>=0 && !fstat(link,&st) && S_ISLNK(st.st_mode) && !close(link));
    audit(s); md_inode_store_close(s);
    puts("PASS planned opens retain only the final native or catalogue target of a link chain");
}
static void retained_open(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/a",0755) && !md_inode_mkdir(s,-1,"/b",0755));
    assert(!md_inode_mkdir(s,-1,"/a/sub",0755));
    struct md_inode_store *peer=open_store(path,0); peer->identity=&root;
    assert(!md_inode_operation_window_begin(s));
    int dir=md_inode_open(s,-1,"/a/sub",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    int alias=dup(dir); assert(alias>=0 && !close(dir));
    struct stat st;
    /* Only the full descriptor path resolution initializes objects_path. */
    assert(!md_inode_fstat(s,alias,&st) && S_ISDIR(st.st_mode) && !s->objects_path);
    assert(!change_mode(s,alias,NULL,0700));
    s->identity=&user;
    assert(!md_inode_fstat(s,alias,&st) && (st.st_mode&07777)==0700);
    assert(md_inode_stat(s,alias,"missing",0,&st)==-EACCES);
    s->identity=&root;
    char name[PATH_MAX];
    assert(!md_inode_rename(s,-1,"/a",-1,"/b",RENAME_EXCHANGE));
    assert(!md_inode_path(s,alias,name,sizeof(name)) && !strcmp(name,"/b/sub") && s->objects_path);
    dir=md_inode_open(s,-1,"/b/sub",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    assert(!md_inode_operation_window_pause(s));
    assert(!md_inode_rename(peer,-1,"/b",-1,"/c",0));
    assert(!md_inode_path(s,dir,name,sizeof(name)) && !strcmp(name,"/c/sub"));
    assert(!md_inode_operation_window_end(s));
    assert(!md_inode_operation_window_begin(s));
    assert(!md_inode_path(s,alias,name,sizeof(name)) && !strcmp(name,"/c/sub"));
    assert(!md_inode_unlink(s,-1,"/c/sub",AT_REMOVEDIR));
    assert(!md_inode_fstat(s,dir,&st) && !st.st_nlink && md_inode_path(s,dir,name,sizeof(name))==-ENOENT);
    assert(!md_inode_operation_window_end(s));
    assert(!close(dir) && !close(alias)); md_inode_store_close(peer);
    audit(s); md_inode_store_close(s);
    puts("PASS retained open follows live permissions, local exchange, peer rename after pause and removal");
}
static void retained_birth(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/a",0755) && !md_inode_mkdir(s,-1,"/b",0755));
    assert(native(s,"/a") && native(s,"/b"));
    struct md_inode_store *peer=open_store(path,0); peer->identity=&root;
    struct md_inode_statistics stats={0};
    md_inode_measure(s,&stats);
    assert(!md_inode_operation_window_begin(s));
    int pin;
    struct md_inode_birth *b=birth_at(s,-1,"/a/f",&pin);
    int other=md_inode_open(s,-1,"/a/f",O_EXCL|O_CREAT|O_RDWR,0600); assert(other>=0);
    assert(md_inode_birth_commit(&b)==-EEXIST && b && stats.birth_parent_hits==1);
    assert(!md_inode_birth_discard(&b) && !close(pin) && !close(other));
    b=birth_at(s,-1,"/a/g",&pin);
    assert(!md_inode_rename(s,-1,"/a",-1,"/b",RENAME_EXCHANGE));
    assert(md_inode_birth_commit(&b)==-ENOENT && b && stats.birth_parent_hits==1);
    assert(!md_inode_birth_discard(&b) && !close(pin));
    b=birth_at(s,-1,"/a/g",&pin);
    assert(!md_inode_operation_window_pause(s));
    assert(!md_inode_rename(peer,-1,"/a",-1,"/b",RENAME_EXCHANGE));
    assert(!md_inode_operation_window_end(s) && !md_inode_operation_window_begin(s));
    assert(md_inode_birth_commit(&b)==-ENOENT && b && stats.birth_parent_hits==1);
    assert(!md_inode_birth_discard(&b) && !close(pin));
    struct stat st;
    assert(md_inode_stat(s,-1,"/a/g",0,&st)==-ENOENT && md_inode_stat(s,-1,"/b/g",0,&st)==-ENOENT);
    assert(!md_inode_stat(s,-1,"/a/f",0,&st) && (st.st_mode&0777)==0600);
    assert(!md_inode_operation_window_end(s));
    md_inode_measure(s,NULL); md_inode_store_close(peer); audit(s); md_inode_store_close(s);
    puts("PASS retained birth rejects competing names and local or peer parent exchange");
}
static void retained_search(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/a",0755) && !md_inode_mkdir(s,-1,"/b",0700));
    assert(!md_inode_mkdir(s,-1,"/a/d",0755));
    int fd=md_inode_open(s,-1,"/a/d/file",O_RDWR|O_CREAT|O_EXCL,0644);
    int dir=md_inode_open(s,-1,"/a/d",O_RDONLY|O_DIRECTORY,0);
    assert(fd>=0 && dir>=0 && native(s,"/a/d"));
    struct md_inode_store *peer=open_store(path,0); peer->identity=&root;
    assert(!md_inode_operation_window_begin(s));
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    struct stat st;
    assert(md_inode_stat(s,-1,"/a/missing",0,&st)==-ENOENT);
    assert(md_inode_stat(s,-1,"/a/missing",0,&st)==-ENOENT && stats.native_search_hits);
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st) && !st.st_size);
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st) && !st.st_size);
    uint64_t prefixes=stats.path_prefix_hits,singles=stats.native_search_hits;
    assert(write(fd,"abc",3)==3);
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st) && st.st_size==3);
    assert(stats.path_prefix_hits==prefixes+1 && stats.native_search_hits==singles);
    s->identity=NULL;
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st) && st.st_size==3);
    assert(stats.path_prefix_hits==prefixes+1);
    s->identity=&root;
    assert(!md_inode_stat(s,-1,"/a/d/.",0,&st) && st.st_nlink==directory_links(2));

    assert(!md_inode_mkdir(s,-1,"/a/d/added",0755));
    prefixes=stats.path_prefix_hits;
    assert(!md_inode_stat(s,-1,"/a/d/.",0,&st) && st.st_nlink==directory_links(3));
    assert(stats.path_prefix_hits==prefixes+1);
    assert(md_inode_mkdir(s,-1,"/a/d/added",0755)==-EEXIST);
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st) && st.st_size==3);
    assert(!md_inode_unlink(s,-1,"/a/d/added",AT_REMOVEDIR));
    assert(!md_inode_stat(s,-1,"/a/d/.",0,&st) && st.st_nlink==directory_links(2));

    assert(!md_inode_mkdir(s,dir,"l1",0755) && !md_inode_mkdir(s,dir,"l1/l2",0755));
    int alternate=md_inode_open(s,-1,"/b",O_RDONLY|O_DIRECTORY,0); assert(alternate>=0);
    for (unsigned i=0;i<2;++i) assert(md_inode_stat(s,dir,"l1/l2/absent",0,&st)==-ENOENT);
    prefixes=stats.path_prefix_hits;
    assert(md_inode_stat(s,dir,"l1/l2/absent",0,&st)==-ENOENT && stats.path_prefix_hits==prefixes+1);
    assert(md_inode_stat(s,alternate,"l1/l2/absent",0,&st)==-ENOENT && stats.path_prefix_hits==prefixes+1);
    assert(!change_mode(s,dir,"l1",0700));
    for (unsigned i=0;i<3;++i) assert(md_inode_stat(s,dir,"l1/l2/absent",0,&st)==-ENOENT);
    s->identity=&user;
    assert(md_inode_stat(s,dir,"l1/l2/absent",0,&st)==-EACCES);
    s->identity=&root;
    /* Keep the new backing shorter so both parents stay native. */
    assert(!md_inode_rename(s,dir,"l1",alternate,"mv",0));
    assert(native(s,"/a/d") && native(s,"/b/mv"));
    assert(md_inode_stat(s,dir,"l1/l2/.",0,&st)==-ENOENT);
    assert(!md_inode_stat(s,alternate,"mv/l2/.",0,&st));
    assert(!md_inode_unlink(s,alternate,"mv/l2",AT_REMOVEDIR));
    assert(!md_inode_unlink(s,alternate,"mv",AT_REMOVEDIR) && !close(alternate));
    assert(!md_inode_mkdir(s,-1,"/a/d/child",0755));
    assert(!md_inode_stat(s,-1,"/a/d/.",0,&st) && st.st_nlink==directory_links(3));
    assert(!md_inode_unlink(s,-1,"/a/d/child",AT_REMOVEDIR));
    assert(!md_inode_stat(s,-1,"/a/d/.",0,&st) && st.st_nlink==directory_links(2));

    struct stat physical_dir; assert(!fstat(dir,&physical_dir));
    int copy=dup(dir); assert(copy>=0);
    struct mdi_directory_pins pins={.count=1,.entries={{dir,physical_dir.st_dev,physical_dir.st_ino}}};
    s->directory_pins=&pins;
    assert(!md_inode_stat(s,dir,"file",0,&st) && !stats.native_start_hits);
    pins.entries[0].fd=copy;
    assert(!md_inode_stat(s,copy,"file",0,&st) && st.st_size==3 && stats.native_start_hits==1);
    struct mdi_location here;
    assert(!mdi_begin(s,0) && !mdi_walk(s,copy,".",MDI_FOLLOW,0,&here));
    assert(here.node.descriptor==copy+1 && !mdi_finish(s,0));
    pins.entries[0].fd=dir;
    assert(!close(copy));
    assert(!change_mode(s,dir,NULL,0700));
    uint64_t starts=stats.native_start_hits;
    s->identity=&user;
    assert(md_inode_stat(s,dir,"file",0,&st)==-EACCES && stats.native_start_hits==starts);
    s->identity=&root;
    assert(!md_inode_stat(s,dir,"file",0,&st) && stats.native_start_hits==starts+1);
    s->directory_pins=NULL;
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st));
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/a/d/file",0,&st)==-EACCES);
    s->identity=&root;
    assert(!change_mode(s,-1,"/a/d",0755));
    assert(!md_inode_stat(s,-1,"/a/d/file",0,&st));
    struct { uint32_t version; struct md_acl_entry entries[5]; } acl={.version=2,.entries={
        {MD_ACL_USER_OBJ,7,UINT32_MAX},{MD_ACL_USER,0,1000},{MD_ACL_GROUP_OBJ,5,UINT32_MAX},
        {MD_ACL_MASK,5,UINT32_MAX},{MD_ACL_OTHER,5,UINT32_MAX}}};
    struct md_fs_request q={.operation=MD_FS_SETACL,.directory={dir,-1},.mode=MD_ACL_ACCESS,
        .value=&acl,.value_size=sizeof(acl),.capacity=sizeof(acl)};
    struct md_fs_result result={0}; md_inode_acl(s,&q,&result,NULL); assert(!result.error);
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/a/d/file",0,&st)==-EACCES);
    s->identity=&root;
    assert(!md_inode_rename(s,-1,"/a",-1,"/b",RENAME_EXCHANGE));
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/a/d/file",0,&st)==-EACCES);
    s->identity=&root;
    assert(!md_inode_stat(s,-1,"/b/d/file",0,&st) && st.st_size==3);
    assert(!md_inode_link(s,-1,"/b/d/file",-1,"/alias",0));
    assert(!md_inode_stat(s,-1,"/b/d/file",0,&st) && st.st_nlink==2);
    assert(!md_inode_mkdir(s,-1,"/fresh",0755));
    assert(!md_inode_mkdir(s,-1,"/owned",0700));
    assert(md_inode_stat(s,-1,"/owned/none",0,&st)==-ENOENT);
    owner(s,"/owned",1000,1000,0);
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/owned/none",0,&st)==-ENOENT);
    s->identity=&root;
    assert(md_inode_stat(s,-1,"/fresh/missing",0,&st)==-ENOENT);
    assert(!md_inode_operation_window_pause(s));
    assert(!change_mode(peer,-1,"/fresh",0700));
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/fresh/missing",0,&st)==-EACCES);
    assert(!md_inode_operation_window_end(s));
    assert(!md_inode_operation_window_begin(s));
    assert(md_inode_stat(s,-1,"/fresh/missing",0,&st)==-EACCES);
    assert(!md_inode_operation_window_end(s));
    md_inode_measure(s,NULL); s->identity=&root;
    assert(!close(fd) && !close(dir)); md_inode_store_close(peer);
    audit(s); md_inode_store_close(s);
    puts("PASS native search rechecks identities, permissions, ACL, links, exchange, promotion and gate handoff");
}
static void removed_directory(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/top",0755) && !md_inode_mkdir(s,-1,"/top/sub",0755));
    assert(native(s,"/top/sub") && !md_inode_operation_window_begin(s));
    int old=md_inode_open(s,-1,"/top/sub",O_RDONLY|O_DIRECTORY,0),pin;
    struct stat st,identity;
    assert(old>=0 && !fstat(old,&identity));
    struct mdi_directory_pins pins={.count=1,.entries={{old,identity.st_dev,identity.st_ino}}};
    s->directory_pins=&pins;
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    for (unsigned i=0;i<4;++i) {
        assert(md_inode_stat(s,-1,"/top/sub/absent",0,&st)==-ENOENT);
        assert(md_inode_stat(s,old,"absent",0,&st)==-ENOENT);
    }
    assert(stats.path_prefix_hits && stats.native_start_hits);
    struct md_inode_birth *pending=birth_at(s,old,"pending",&pin);
    uint64_t epoch=s->native_search_epoch;
    assert(md_inode_unlink(s,-1,"/top",AT_REMOVEDIR)==-ENOTEMPTY);
    assert(!md_inode_unlink(s,-1,"/top/sub",AT_REMOVEDIR));
    assert(!md_inode_mkdir(s,-1,"/top/sub",0700) && s->native_search_epoch==epoch);
    assert(md_inode_birth_commit(&pending)==-ENOENT && pending && !stats.birth_parent_hits);
    assert(!md_inode_birth_discard(&pending) && !close(pin));
    assert(md_inode_create(s,old,"through-old",0644)==-ENOENT);
    assert(!md_inode_stat(s,old,".",0,&st) && !st.st_nlink && st.st_ino==identity.st_ino);
    s->identity=&user;
    assert(md_inode_stat(s,-1,"/top/sub/absent",0,&st)==-EACCES);
    s->identity=&root;
    assert(md_inode_stat(s,-1,"/top/sub/pending",0,&st)==-ENOENT);
    assert(md_inode_stat(s,-1,"/top/sub/through-old",0,&st)==-ENOENT);
    assert(!md_inode_stat(s,-1,"/top/sub/.",0,&st) && st.st_ino!=identity.st_ino);
    s->directory_pins=NULL;
    assert(!close(old) && !md_inode_operation_window_end(s));
    md_inode_measure(s,NULL); audit(s); md_inode_store_close(s);
    puts("PASS rmdir retires the removed directory's prefix, origin and pending birth across name reuse");
}
static void retained_set(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/a",0755));
    enum { COUNT=80 };
    int fd[COUNT]; ino_t ino[COUNT]; char name[PATH_MAX],actual[PATH_MAX];
    struct stat st;
    assert(!md_inode_operation_window_begin(s));
    for (unsigned i=0;i<COUNT;++i) {
        test_format(name,sizeof(name),"/a/file%u",i);
        int created=md_inode_create(s,-1,name,0644); assert(created>=0 && !close(created));
        fd[i]=md_inode_open(s,-1,name,O_RDONLY,0);
        assert(fd[i]>=0 && !md_inode_fstat(s,fd[i],&st));
        ino[i]=st.st_ino;
    }
    /* More live objects than slots, then replacement of an FD number. */
    for (unsigned i=0;i<COUNT;++i) {
        test_format(name,sizeof(name),"/a/file%u",i);
        assert(!md_inode_path(s,fd[i],actual,sizeof(actual)) && !strcmp(name,actual));
        assert(!md_inode_fstat(s,fd[i],&st) && st.st_ino==ino[i]);
    }
    assert(dup2(fd[0],fd[1])==fd[1]);
    assert(!md_inode_fstat(s,fd[1],&st) && st.st_ino==ino[0]);
    struct md_inode_statistics stats={0};
    md_inode_measure(s,&stats);
    assert(!md_inode_stat(s,-1,"/a/file0",0,&st) && st.st_ino==ino[0]);
    assert(!md_inode_fstat(s,fd[1],&st) && stats.native_path_hits==1);
    /* An unrelated removal leaves this path usable unless its physical
     * identity collides with the same bounded slot. */
    int retained=0;
    for (unsigned i=3;i<COUNT && !retained;++i) {
        assert(!md_inode_stat(s,-1,"/a/file0",0,&st));
        test_format(name,sizeof(name),"/a/file%u",i);
        assert(!md_inode_unlink(s,-1,name,0));
        uint64_t before=stats.native_path_hits;
        assert(!md_inode_fstat(s,fd[1],&st) && st.st_ino==ino[0] && st.st_nlink==1);
        retained=stats.native_path_hits>before;
        assert(!md_inode_fstat(s,fd[i],&st) && st.st_ino==ino[i] && !st.st_nlink);
    }
    assert(retained);
    md_inode_measure(s,NULL);
    assert(!md_inode_rename(s,-1,"/a",-1,"/b",0));
    assert(!md_inode_path(s,fd[1],actual,sizeof(actual)) && !strcmp(actual,"/b/file0"));
    assert(!md_inode_unlink(s,-1,"/b/file0",0));
    assert(!md_inode_fstat(s,fd[0],&st) && !st.st_nlink && st.st_ino==ino[0]);
    assert(!md_inode_link(s,-1,"/b/file2",-1,"/alias",0));
    assert(!md_inode_fstat(s,fd[2],&st) && st.st_nlink==2 && st.st_ino==ino[2]);
    for (unsigned i=0;i<COUNT;++i) assert(!close(fd[i]));
    assert(!md_inode_operation_window_end(s));
    audit(s); md_inode_store_close(s);
    puts("PASS retained descriptor paths survive eviction, FD reuse, ancestor rename, unlink and promotion");
}
static int reject_batch(void *context,const void *data,size_t size) {
    int fd=*(int *)context;
    assert(data && size>48 && lseek(fd,0,SEEK_CUR)==0);
    return -EFAULT;
}
static void native_cursors(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    assert(!md_inode_mkdir(s,-1,"/old",0755) && !md_inode_mkdir(s,-1,"/new",0755));
    assert(!md_inode_mkdir(s,-1,"/old/d",0755));
    int dir=md_inode_open(s,-1,"/old/d",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    int alias=dup(dir); assert(alias>=0);
    int fd=md_inode_create(s,dir,"file",0644); assert(fd>=0 && !close(fd));
    union { uint64_t align; char bytes[256]; } buf;
    assert(md_inode_getdents_deliver(s,dir,buf.bytes,sizeof(buf.bytes),reject_batch,&alias)==-EFAULT);
    assert(lseek(alias,0,SEEK_CUR)==0);
    assert(md_inode_getdents(s,dir,buf.bytes,23)==-EINVAL && lseek(alias,0,SEEK_CUR)==0);
    assert(md_inode_getdents(s,dir,buf.bytes,24)==24 && lseek(alias,0,SEEK_CUR)==1);
    struct md_inode_store *peer=open_store(path,0); peer->identity=&root;
    assert(!md_inode_rename(peer,-1,"/old/d",-1,"/new/d",0));
    assert(native(peer,"/new/d"));
    ino_t parent=attributes(peer,"/new",0).st_ino;
    assert(parent!=attributes(peer,"/old",0).st_ino);
    int64_t next=-1;
    assert(md_inode_getdents_prepare(s,alias,buf.bytes,24,&next)==24 && next==2);
    struct md_directory_entry entry;
    assert(md_directory_record_read(buf.bytes,24,&entry)==2 && entry.inode==parent);
    assert(lseek(dir,0,SEEK_CUR)==1);
    assert(md_inode_getdents(s,dir,buf.bytes,24)==24 && lseek(alias,0,SEEK_CUR)==2);
    ssize_t n=md_inode_getdents(peer,alias,buf.bytes,sizeof(buf.bytes));
    assert(n>0 && md_directory_record_read(buf.bytes,(size_t)n,&entry)==4);
    assert(entry.inode==attributes(s,"/new/d/file",0).st_ino);
    assert(md_inode_getdents(s,dir,buf.bytes,sizeof(buf.bytes))==0);
    assert(lseek(alias,0,SEEK_CUR)==entry.next);
    assert(!md_inode_seekdir(s,alias,0,SEEK_SET) && lseek(dir,0,SEEK_CUR)==0);
    /* A guest buffer larger than the private read may span several short
     * batches. Resume through the other description of the same OFD. */
    unsigned seen[96]={0},count=0,batches=0;
    for (unsigned i=0;i<96;++i) {
        char name[201]; test_format(name,sizeof(name),"%0200u",i);
        fd=md_inode_create(s,dir,name,0644); assert(fd>=0 && !close(fd));
    }
    union { uint64_t align; char bytes[32768]; } large;
    while ((n=md_inode_getdents(s,batches%2 ? alias : dir,large.bytes,sizeof(large.bytes)))>0) {
        ++batches;
        for (ssize_t at=0;at<n;at+=entry.size) {
            size_t length=md_directory_record_read(large.bytes+at,(size_t)(n-at),&entry);
            assert(length && ++count<=99);
            if (length!=200) continue;
            const char *name=large.bytes+at+offsetof(struct md_directory_entry,name);
            unsigned long index=strtoul(name,NULL,10);
            assert(index<96 && !seen[index]++);
        }
    }
    assert(!n && count==99 && batches>=2);
    for (unsigned i=0;i<96;++i) assert(seen[i]==1);
    assert(!close(alias) && !close(dir)); md_inode_store_close(peer); md_inode_store_close(s);
    puts("PASS native directory cursor: private preparation, rejected delivery, shared offsets and live parent after rename");
}
static void promotion(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755)); close(top);
    assert(!md_inode_mkdir(s,-1,"/p",0755) && !md_inode_mkdir(s,-1,"/p/a",0755));
    assert(!md_inode_mkdir(s,-1,"/p/a/b",0711) && !md_inode_mkdir(s,-1,"/p/a/b/c",0755));
    int fd=md_inode_open(s,-1,"/p/a/b/c/f",O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0);
    assert(write(fd,"x",1)==1);
    assert(!md_inode_symlink(s,"c/f",-1,"/p/a/b/l"));
    const char *paths[]={"/p","/p/a","/p/a/b","/p/a/b/c","/p/a/b/c/f"};
    ino_t inodes[5];
    for (unsigned i=0;i<5;++i) inodes[i]=attributes(s,paths[i],0).st_ino;
    int watched=md_inode_open(s,-1,"/p/a/b/c",O_RDONLY|O_DIRECTORY,0); assert(watched>=0);
    int observer=md_inode_watch_create(s,IN_NONBLOCK); assert(observer>=0);
    int wd=md_inode_watch_add(s,observer,watched,IN_CREATE|IN_DELETE|IN_DELETE_SELF); assert(wd>0);
    assert(native(s,"/p/a/b/c"));
    assert(!md_inode_mknod(s,-1,"/p/a/b/fifo",S_IFIFO|0600,0));
    assert(!native(s,"/p") && !native(s,"/p/a") && !native(s,"/p/a/b") && !native(s,"/p/a/b/fifo"));
    assert(native(s,"/p/a/b/c") && native(s,"/p/a/b/l"));
    for (unsigned i=0;i<5;++i) assert(attributes(s,paths[i],0).st_ino==inodes[i]);
    struct stat st=attributes(s,"/p/a/b",0);
    assert((st.st_mode&07777)==0711 && st.st_nlink==catalogue_links(3,2));
    assert(attributes(s,"/p/a/b/l",0).st_ino==inodes[4]);
    assert(!md_inode_fstat(s,fd,&st) && st.st_ino==inodes[4] && st.st_size==1);
    char resolved[PATH_MAX];
    assert(!md_inode_path(s,watched,resolved,sizeof(resolved)) && !strcmp(resolved,"/p/a/b/c"));
    puts("PASS a catalogue child promotes its native parent chain top-down, retaining identities, modes and descriptors");

    int g=md_inode_open(s,-1,"/p/a/b/c/g",O_CREAT|O_EXCL|O_RDWR,0644); assert(g>=0 && !close(g));
    assert(!md_inode_mkdir(s,-1,"/p/a/b/c/d",0755));
    assert(!md_inode_unlink(s,-1,"/p/a/b/c/g",0));
    assert(native(s,"/p/a/b/c"));
    union { struct inotify_event align; char data[4096]; } events;
    ssize_t count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL); assert(count>0);
    const unsigned masks[]={IN_CREATE,IN_CREATE|IN_ISDIR,IN_DELETE};
    const char *names[]={"g","d","g"};
    unsigned n=0;
    for (size_t at=0;at<(size_t)count;) {
        struct inotify_event *e=(void *)(events.data+at); at+=sizeof(*e)+e->len;
        assert(n<3 && e->wd==wd && e->mask==masks[n] && !strcmp(e->name,names[n])); ++n;
    }
    assert(n==3);
    assert(!md_inode_unlink(s,-1,"/p/a/b/c/d",AT_REMOVEDIR));
    assert(!md_inode_unlink(s,-1,"/p/a/b/l",0) && !md_inode_unlink(s,-1,"/p/a/b/c/f",0));
    /* As in Linux, self deletion follows the last reference to the directory. */
    close(watched); close(fd);
    assert(!md_inode_unlink(s,-1,"/p/a/b/c",AT_REMOVEDIR));
    count=md_inode_watch_read(s,observer,events.data,sizeof(events.data),NULL,NULL); assert(count>0);
    int deleted_self=0;
    for (size_t at=0;at<(size_t)count;) {
        struct inotify_event *e=(void *)(events.data+at); at+=sizeof(*e)+e->len;
        deleted_self|=e->wd==wd && (e->mask&IN_DELETE_SELF);
    }
    assert(deleted_self);
    close(observer);
    puts("PASS native directory watches stay in place: physical child events and self deletion");

    assert(!md_inode_mkdir(s,-1,"/m",0755) && !md_inode_mkdir(s,-1,"/m/n",0755) && !md_inode_mkdir(s,-1,"/m/n/o",0755));
    fd=md_inode_open(s,-1,"/m/n/o/f",O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0 && !close(fd));
    assert(!md_inode_symlink(s,"o",-1,"/m/n/l"));
    ino_t deep=attributes(s,"/m/n/o/f",0).st_ino;
    assert(!mdi_begin(s,0) && !mdi_leaf_materialize(s) && !mdi_finish(s,0));
    assert(!native(s,"/m") && !native(s,"/m/n") && !native(s,"/m/n/o") && !native(s,"/m/n/o/f") && !native(s,"/m/n/l"));
    assert(attributes(s,"/m/n/l/f",0).st_ino==deep);
    struct entry list[8]; assert(entries(s,"/m/n",list,8)==4);
    audit(s);
    md_inode_store_close(s);
    puts("PASS materialization promotes complete native trees, including symlinks, for snapshots and backups");
}

static void limits(const char *path) {
    struct md_inode_store *s=open_store(path,1);
    struct md_identity root=md_identity_new(0,0); s->identity=&root;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(top>=0);
    assert(!md_inode_import_metadata(s,top,0,0,0755)); close(top);
    char name[61]; memset(name,'n',60); name[60]=0;
    char deep[PATH_MAX]="";
    unsigned catalogued=0;
    for (unsigned depth=0;depth<12;++depth) {
        strcat(deep,"/"); strcat(deep,name);
        assert(!md_inode_mkdir(s,-1,deep,0755));
        struct mdi_node node=node_at(s,deep,0);
        assert(strlen(node.backing)<NAME_MAX+34);
        catalogued+=!node.native;
    }
    assert(catalogued);
    char file[PATH_MAX]; test_format(file,sizeof(file),"%s/file",deep);
    int fd=md_inode_open(s,-1,file,O_CREAT|O_EXCL|O_RDWR,0644); assert(fd>=0 && !close(fd));
    assert(!md_inode_stat(s,-1,file,0,&(struct stat){0}));
    puts("PASS bounded native backings: deeper directories promote their chain and continue in the catalogue");

    assert(!md_inode_mkdir(s,-1,"/s",0755) && !md_inode_mkdir(s,-1,"/s/t",0755));
    char long_name[201]; memset(long_name,'l',200); long_name[200]=0;
    char nested[PATH_MAX]; test_format(nested,sizeof(nested),"/s/t/%s",long_name);
    assert(!md_inode_mkdir(s,-1,nested,0755) && native(s,nested));
    char longer[PATH_MAX]; test_format(longer,sizeof(longer),"/s/%sx",long_name);
    char moved[PATH_MAX]; test_format(moved,sizeof(moved),"%s/%s",longer,long_name);
    assert(!md_inode_rename(s,-1,"/s/t",-1,longer,0));
    assert(!native(s,longer) && native(s,moved) && strlen(node_at(s,moved,0).backing)<NAME_MAX+34);
    audit(s);
    md_inode_store_close(s);
    puts("PASS renaming a native directory to a longer backing promotes it instead of exceeding descendant bounds");
}

int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IOLBF,0);
    assert(argc==2 && argv[1][0]=='/' && !mkdir(argv[1],0700)); umask(0);
    char store[PATH_MAX];
    test_format(store,sizeof(store),"%s/probe",argv[1]); assert(!mkdir(store,0700));
    char child[PATH_MAX]; test_format(child,sizeof(child),"%s/child",store); assert(!mkdir(child,0700));
    struct stat probe; assert(!stat(store,&probe)); counted_links=probe.st_nlink==3;
    test_format(store,sizeof(store),"%s/trees",argv[1]); trees(store);
    test_format(store,sizeof(store),"%s/ownership",argv[1]); ownership(store);
    test_format(store,sizeof(store),"%s/pending-owner",argv[1]); pending_owner(store);
    test_format(store,sizeof(store),"%s/zero",argv[1]); zero_access(store);
    test_format(store,sizeof(store),"%s/descriptors",argv[1]); descriptors(store);
    test_format(store,sizeof(store),"%s/births",argv[1]); births(store);
    test_format(store,sizeof(store),"%s/reserved",argv[1]); reserved_births(store);
    test_format(store,sizeof(store),"%s/attributes",argv[1]); catalogue_attributes(store);
    test_format(store,sizeof(store),"%s/queries",argv[1]); native_queries(store);
    test_format(store,sizeof(store),"%s/links",argv[1]); link_pins(store);
    test_format(store,sizeof(store),"%s/retained",argv[1]); retained_open(store);
    test_format(store,sizeof(store),"%s/search",argv[1]); retained_search(store);
    test_format(store,sizeof(store),"%s/window-birth",argv[1]); retained_birth(store);
    test_format(store,sizeof(store),"%s/removed-directory",argv[1]); removed_directory(store);
    test_format(store,sizeof(store),"%s/set",argv[1]); retained_set(store);
    test_format(store,sizeof(store),"%s/cursors",argv[1]); native_cursors(store);
    test_format(store,sizeof(store),"%s/promotion",argv[1]); promotion(store);
    test_format(store,sizeof(store),"%s/limits",argv[1]); limits(store);
    return 0;
}
