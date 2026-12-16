#define _GNU_SOURCE
#include "inode_internal.h"
#include "inode_native.h"
#include "inode_watch.h"
#include "directory_record.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/inotify.h>
#include <unistd.h>

static int fail_fd=-1, failures, sync_calls;
static struct {
    sqlite3_file *file;
    const sqlite3_io_methods *original;
    sqlite3_io_methods failed;
} database_faults[2];
static struct md_identity identity;
int __real_fsync(int);
int __real_fdatasync(int);
int __real_syncfs(int);
static int fail_sync(int fd) {
    ++sync_calls;
    int fail=fd==fail_fd;
    if (fail) { ++failures; errno=EIO; }
    return fail;
}
int __wrap_fsync(int fd) { return fail_sync(fd) ? -1 : __real_fsync(fd); }
int __wrap_fdatasync(int fd) { return fail_sync(fd) ? -1 : __real_fdatasync(fd); }
int __wrap_syncfs(int fd) { return fail_sync(fd) ? -1 : __real_syncfs(fd); }
static int fail_database_sync(sqlite3_file *file,int flags) {
    (void)file; (void)flags;
    ++failures; errno=EIO;
    return SQLITE_IOERR_FSYNC;
}
static int scalar(struct md_inode_store *s,const char *sql) {
    sqlite3_stmt *q=NULL;
    assert(sqlite3_prepare_v2(s->db,sql,-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW);
    int result=sqlite3_column_int(q,0);
    assert(sqlite3_finalize(q)==SQLITE_OK); return result;
}
static void audit(struct md_inode_store *s) {
    struct md_inode_audit a; assert(!md_inode_audit(s,&a));
    assert(!scalar(s,"SELECT count(*) FROM allocation_reserve r JOIN backings b ON r.backing=b.backing WHERE b.source=0"));
}
static void copy(int directory,const char *from,const char *to) {
    int a=openat(directory,from,O_RDONLY|O_CLOEXEC), b=openat(directory,to,O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC,0600);
    assert(a>=0 && b>=0);
    char buffer[16384]; ssize_t n;
    while ((n=read(a,buffer,sizeof(buffer)))>0) assert(write(b,buffer,(size_t)n)==n);
    assert(n==0 && !__real_fsync(b)); close(a); close(b);
}
static void barriers(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    s->identity=&identity;
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    int fd=md_inode_create(s,-1,"value",0600); assert(fd>=0);
    assert(write(fd,"durable",7)==7);
    assert(!md_inode_link(s,-1,"value",-1,"alias",0));
    assert(!md_inode_rename(s,-1,"value",-1,"renamed",0));
    assert(!stats.checkpoint.calls);
    assert(!md_inode_sync(s,fd,MD_INODE_SYNC_DATA) && stats.checkpoint.calls==1);
    struct md_inode_store *other;
    assert(!md_inode_store_open(path,0,&other));
    other->identity=&identity;
    assert(!md_inode_unlink(other,-1,"renamed",0));
    int dir=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    assert(!md_inode_sync(s,dir,MD_INODE_SYNC_FILE) && stats.checkpoint.calls==2);
    int opath=md_inode_open(s,-1,"alias",O_PATH,0); assert(opath>=0);
    assert(md_inode_sync(s,opath,MD_INODE_SYNC_FILE)==-EBADF);
    close(opath);
    assert(!md_inode_sync(s,fd,MD_INODE_SYNC_FILESYSTEM) && stats.checkpoint.calls==3);
    fail_fd=fd;
    assert(md_inode_sync(s,fd,MD_INODE_SYNC_FILE)==-EIO && failures==1);
    assert(stats.checkpoint.calls==3); fail_fd=-1;
    assert(!md_inode_unlink(other,-1,"alias",0));
    assert(!md_inode_sync(s,fd,MD_INODE_SYNC_FILE));
    char contents[8]={0}; assert(pread(fd,contents,7,0)==7 && !strcmp(contents,"durable"));
    assert(!md_inode_mkfifo(s,-1,"fifo",0600));
    opath=md_inode_open(s,-1,"fifo",O_PATH,0); assert(opath>=0);
    assert(md_inode_sync(s,opath,MD_INODE_SYNC_DATA)==-EBADF); close(opath);
    uint64_t before=stats.checkpoint.calls;
    int synchronous=md_inode_open(s,-1,"sync",O_CREAT|O_RDWR|O_DSYNC,0600);
    assert(synchronous>=0 && stats.checkpoint.calls==before+1); close(synchronous);
    assert(!md_inode_link(s,-1,"sync",-1,"sync-alias",0));
    /* The VFS boundary also reaches an integrator's shared SQLite library. */
    const int controls[]={SQLITE_FCNTL_FILE_POINTER,SQLITE_FCNTL_JOURNAL_POINTER};
    for (unsigned i=0;i<2;++i) {
        assert(sqlite3_file_control(s->db,"main",controls[i],&database_faults[i].file)==SQLITE_OK);
        sqlite3_file *file=database_faults[i].file;
        assert(file && file->pMethods);
        database_faults[i].original=file->pMethods; database_faults[i].failed=*file->pMethods;
        database_faults[i].failed.xSync=fail_database_sync;
        file->pMethods=&database_faults[i].failed;
    }
    int previous=failures;
    int result=md_inode_sync(s,dir,MD_INODE_SYNC_FILE);
    if (result!=-EIO || failures==previous)
        fprintf(stderr,"checkpoint fault result=%d failures=%d previous=%d\n",result,failures,previous);
    assert(result==-EIO && failures>previous);
    for (unsigned i=0;i<2;++i) {
        assert(database_faults[i].file->pMethods==&database_faults[i].failed);
        database_faults[i].file->pMethods=database_faults[i].original;
    }
    close(dir); close(fd); md_inode_store_close(other); md_inode_store_close(s);
    assert(!md_inode_store_open(path,0,&s)); audit(s); md_inode_store_close(s);
    puts("PASS data/namespace barriers, other writer, hardlink/rename/unlinked FD, O_DSYNC and propagated data/WAL IO failures");
}
static void publication_batch(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    assert(mdi_sync_batch_begin(s)==-EDEADLK);
    for (int failed=1;failed>=0;--failed) {
        struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
        assert(!mdi_begin(s,1) && !mdi_sync_batch_begin(s));
        struct mdi_node node; int fd;
        assert(!mdi_allocate(s,S_IFREG,0600,O_RDWR,NULL,NULL,&node,&fd));
        assert(write(fd,"durable",7)==7 && !mdi_sync(s,fd)); close(fd);
        assert(!mdi_add_name(s,MDI_ROOT,"file",node.id));
        assert(!mdi_allocate(s,S_IFLNK,0600,0,"file",NULL,&node,&fd));
        assert(!mdi_add_name(s,MDI_ROOT,"link",node.id));
        assert(stats.sync_object.calls==2 && !stats.sync_directory.calls);
        fail_fd=failed ? s->objects : -1;
        int r=mdi_sync_batch_end(s,0);
        fail_fd=-1;
        assert(r==(failed ? -EIO : 0) && !s->directory_sync_batch);
        assert(stats.sync_directory.calls==1 && mdi_commit(s,r)==r);
        struct stat st;
        assert(md_inode_stat(s,MD_INODE_ROOT,"file",0,&st)==(failed ? -ENOENT : 0));
        assert(md_inode_stat(s,MD_INODE_ROOT,"link",0,&st)==(failed ? -ENOENT : 0));
        md_inode_measure(s,NULL);
    }
    md_inode_store_close(s);
    puts("PASS publication batch: data barriers retained, one directory sync, failure rolls back names and resets the batch");
}
static void reserve_failures(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    s->identity=&identity;
    fail_fd=s->objects;
    assert(md_inode_create(s,-1,"failed",0600)==-EIO); fail_fd=-1;
    assert(!scalar(s,"SELECT count(*) FROM allocation_reserve"));
    struct md_inode_audit a;
    assert(!md_inode_audit(s,&a) && a.untracked==MDI_RESERVE_INITIAL && a.names==0);
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    unsigned names=0, batches=0;
    const unsigned sizes[]={2,4,8,16,32,32};
    for (unsigned n=0;n<sizeof(sizes)/sizeof(*sizes);++n) {
        unsigned size=sizes[n];
        for (unsigned i=0;i<size;++i) {
            char name[32]; snprintf(name,sizeof(name),"file-%u",names++);
            int fd=md_inode_create(s,-1,name,0600); assert(fd>=0); close(fd);
            if (!i) assert(scalar(s,"SELECT count(*) FROM allocation_reserve")==((int)size-1));
        }
        assert(!scalar(s,"SELECT count(*) FROM allocation_reserve"));
        ++batches; assert(stats.sync_directory.calls==batches);
    }
    /* Several refills use the same index range without sharing identities. */
    assert(scalar(s,"SELECT count(DISTINCT substr(backing,1,4)) FROM objects WHERE kind=32768")==1);
    assert(scalar(s,"SELECT count(DISTINCT backing) FROM objects WHERE kind=32768")== (int)names);
    int reader=md_inode_watch_create(s,IN_NONBLOCK); assert(reader>=0);
    int root=md_inode_open(s,-1,"/",O_PATH|O_DIRECTORY,0); assert(root>=0);
    int wd=md_inode_watch_add(s,reader,root,IN_ALL_EVENTS); assert(wd>0);
    int watched=md_inode_create(s,-1,"watched",0600); assert(watched>=0);
    close(watched);
    assert(stats.sync_directory.calls==batches+1);
    assert(!scalar(s,"SELECT count(*) FROM allocation_reserve"));
    assert(!md_inode_watch_pump(s));
    char events[4096]; ssize_t size=md_inode_watch_read(s,reader,events,sizeof(events),NULL,NULL);
    assert(size>0);
    unsigned created=0,opened=0,closed=0;
    for (ssize_t i=0;i<size;) {
        struct inotify_event *event=(void *)(events+i);
        assert(event->wd==wd && !strcmp(event->name,"watched"));
        assert(!(event->mask&(IN_MODIFY|IN_ATTRIB)));
        created+=!!(event->mask&IN_CREATE); opened+=!!(event->mask&IN_OPEN); closed+=!!(event->mask&IN_CLOSE_WRITE);
        i+=sizeof(*event)+event->len;
    }
    assert(created==1 && opened==1 && closed==1);
    close(root); close(reader); assert(!md_inode_watch_pump(s));
    audit(s); md_inode_store_close(s);
    assert(!md_inode_store_open_exclusive(path,&s));
    assert(!md_inode_audit(s,&a) && a.untracked==0 && a.names==names+1);
    md_inode_store_close(s);
    puts("PASS reserve failures, batched directory sync, clean directory watch events and exclusive orphan cleanup");
}
static void planned_inventory(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    s->identity=&identity;
    int top=md_inode_open(s,-1,"/",O_RDONLY|O_DIRECTORY,0);
    assert(top>=0 && !md_inode_import_metadata(s,top,0,0,0755) && !close(top));
    const int flags=O_CREAT|O_EXCL|O_RDWR;
    struct md_inode_birth *birth=NULL;
    fail_fd=s->objects;
    int prior=failures;
    assert(md_inode_plan_open(s,-1,"lost",flags,0,0,&(struct md_open_completion){0},1,&birth)==-EIO);
    assert(!birth && failures==prior+1);
    fail_fd=-1;
    struct stat st; assert(md_inode_stat(s,-1,"lost",0,&st)==-ENOENT);
    assert(!scalar(s,"SELECT count(*) FROM allocation_reserve"));
    md_inode_store_close(s);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!md_inode_store_open(path,0,&s));
        s->identity=&identity;
        int fd=md_inode_plan_open(s,-1,"kept",flags|O_DSYNC,0,0,&(struct md_open_completion){0},1,&birth);
        assert(fd>=0 && !md_inode_birth_commit(&birth) && !close(fd));
        fd=md_inode_plan_open(s,-1,"lost",flags,0,0,&(struct md_open_completion){0},1,&birth);
        assert(fd>=0 && birth);
        /* Kill the owner with one open plan and another unused private body. */
        kill(getpid(),SIGKILL); _exit(97);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    assert(!md_inode_store_open_exclusive(path,&s)); s->identity=&identity;
    struct md_inode_audit a;
    assert(!md_inode_audit(s,&a) && !a.untracked && a.names==1);
    assert(!md_inode_stat(s,-1,"kept",0,&st) && !(st.st_mode&07777));
    assert(md_inode_stat(s,-1,"lost",0,&st)==-ENOENT);
    assert(!scalar(s,"SELECT count(*) FROM allocation_reserve"));
    md_inode_store_close(s);
    puts("PASS planned catalogue births propagate directory sync failures and survive killed owners without reusing pending pins");
}
static void watch_names(struct md_inode_store *s,int reader,int wd,const char *const *names,unsigned count) {
    assert(!md_inode_watch_pump(s));
    char events[4096]; ssize_t size=md_inode_watch_read(s,reader,events,sizeof(events),NULL,NULL);
    assert(size>0);
    unsigned created[8]={0};
    for (ssize_t i=0;i<size;) {
        struct inotify_event *event=(void *)(events+i);
        assert(event->wd==wd && !(event->mask&(IN_MODIFY|IN_ATTRIB)));
        unsigned j=0;
        while (j<count && strcmp(event->name,names[j])) ++j;
        assert(j<count && (event->mask&IN_CREATE));
        ++created[j]; i+=sizeof(*event)+event->len;
    }
    for (unsigned j=0;j<count;++j) assert(created[j]==1);
}
static void inventory(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    s->identity=&identity;
    struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
    /* Directory and carrier inventories each need one barrier per refill, and
     * their claims none. */
    unsigned refills=0;
    for (unsigned i=0;i<MDI_RESERVE_INITIAL+1;++i) {
        char name[32]; snprintf(name,sizeof(name),"dir-%u",i);
        assert(!md_inode_mkdir(s,-1,name,0755));
        snprintf(name,sizeof(name),"link-%u",i);
        assert(!md_inode_symlink(s,"dir-0/target",-1,name));
    }
    refills=4; assert(stats.sync_directory.calls==refills);
    assert(scalar(s,"SELECT count(*) FROM allocation_reserve WHERE kind=16384")==2*MDI_RESERVE_INITIAL-1);
    assert(scalar(s,"SELECT count(*) FROM allocation_reserve WHERE kind=40960")==2*MDI_RESERVE_INITIAL-1);
    assert(scalar(s,"SELECT count(*) FROM symlink_targets")==MDI_RESERVE_INITIAL+1);
    /* A carrier is a symlink to every logical observer. */
    struct stat st;
    assert(!md_inode_stat(s,-1,"link-0",AT_SYMLINK_NOFOLLOW,&st));
    assert(S_ISLNK(st.st_mode) && st.st_size==12 && !st.st_blocks && !st.st_rdev && st.st_nlink==1);
    char target[64]={0};
    assert(md_inode_readlink(s,-1,"link-0",target,sizeof(target))==12 && !strcmp(target,"dir-0/target"));
    memset(target,0,sizeof(target));
    assert(md_inode_readlink(s,-1,"link-0",target,5)==5 && !strcmp(target,"dir-0"));
    int file=md_inode_create(s,-1,"dir-0/target",0600); assert(file>=0);
    assert(write(file,"through",7)==7); close(file);
    assert(!md_inode_stat(s,-1,"link-1",0,&st) && S_ISREG(st.st_mode) && st.st_size==7);
    assert(md_inode_stat(s,-1,"link-1/",0,&st)==-ENOTDIR);
    int opath=md_inode_open(s,-1,"link-0",O_PATH|O_NOFOLLOW,0); assert(opath>=0);
    assert(!md_inode_fstat(s,opath,&st) && S_ISLNK(st.st_mode) && st.st_size==12);
    memset(target,0,sizeof(target));
    assert(md_inode_readlink(s,opath,"",target,sizeof(target))==12 && !strcmp(target,"dir-0/target"));
    assert(md_inode_open(s,-1,"link-0",O_RDONLY|O_NOFOLLOW,0)==-ELOOP);
    close(opath);
    /* Hardlinks and renames keep the catalogued target; unlink retires it. */
    assert(!md_inode_link(s,-1,"link-0",-1,"link-alias",0));
    assert(!md_inode_rename(s,-1,"link-alias",-1,"dir-1/moved",0));
    memset(target,0,sizeof(target));
    assert(md_inode_readlink(s,-1,"dir-1/moved",target,sizeof(target))==12 && !strcmp(target,"dir-0/target"));
    assert(!md_inode_unlink(s,-1,"dir-1/moved",0) && !md_inode_unlink(s,-1,"link-0",0));
    assert(!md_inode_unlink(s,-1,"link-2",0));
    assert(!md_inode_sync(s,-1,MD_INODE_SYNC_FILESYSTEM));
    /* Claims stamp times and reset directories before the catalogue birth;
     * watchers receive only the guest creation. */
    int reader=md_inode_watch_create(s,IN_NONBLOCK); assert(reader>=0);
    int root=md_inode_open(s,-1,"/",O_PATH|O_DIRECTORY,0); assert(root>=0);
    int wd=md_inode_watch_add(s,reader,root,IN_ALL_EVENTS); assert(wd>0);
    unsigned before=stats.sync_directory.calls;
    assert(!md_inode_mkdir(s,-1,"watched-dir",0755));
    assert(!md_inode_symlink(s,"watched-dir",-1,"watched-link"));
    assert(stats.sync_directory.calls==before);
    static const char *const watched[]={"watched-dir","watched-link"};
    watch_names(s,reader,wd,watched,2);
    close(root); close(reader); assert(!md_inode_watch_pump(s));
    audit(s); md_inode_store_close(s);
    assert(!md_inode_store_open(path,0,&s)); audit(s);
    memset(target,0,sizeof(target));
    assert(md_inode_readlink(s,-1,"watched-link",target,sizeof(target))==11 && !strcmp(target,"watched-dir"));
    md_inode_store_close(s);
    puts("PASS directory and symlink-carrier inventory: batched barriers, symlink projection, links, renames and clean watch events");
}
static void recovery(const char *path,int durable) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    s->identity=&identity;
    int fd=md_inode_create(s,-1,"base",0600); assert(fd>=0); close(fd);
    /* Leaves one durable directory and carrier for the lost claims below. */
    assert(!md_inode_mkdir(s,-1,"base-dir",0755));
    assert(!md_inode_symlink(s,"base",-1,"base-link"));
    assert(!md_inode_sync(s,-1,MD_INODE_SYNC_FILESYSTEM));
    md_inode_store_close(s);
    int directory=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
    copy(directory,"namespace.db","frontier");
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        assert(!md_inode_store_open(path,0,&s));
        s->identity=&identity;
        assert(sqlite3_wal_autocheckpoint(s->db,0)==SQLITE_OK);
        fd=md_inode_create(s,-1,"pending",0600); assert(fd>=0);
        assert(write(fd,"old contents",12)==12);
        assert(!fsetxattr(fd,"user.previous","old",3,0));
        assert(!md_inode_link(s,-1,"pending",-1,"alias",0));
        assert(!md_inode_rename(s,-1,"pending",-1,"renamed",0));
        assert(!md_inode_unlink(s,-1,"base",0));
        assert(!md_inode_mkdir(s,-1,"pending-dir",0755));
        int leaf=md_inode_create(s,-1,"pending-dir/leaf",0600); assert(leaf>=0);
        assert(write(leaf,"lost",4)==4); close(leaf);
        /* A native tree below the claimed directory. */
        assert(!md_inode_mkdir(s,-1,"pending-dir/tree",0755) && !md_inode_mkdir(s,-1,"pending-dir/tree/nested",0755));
        leaf=md_inode_create(s,-1,"pending-dir/tree/nested/leaf",0600); assert(leaf>=0); close(leaf);
        assert(!md_inode_symlink(s,"lost-target",-1,"pending-link"));
        if (durable) assert(!md_inode_sync(s,fd,MD_INODE_SYNC_DATA));
        /* No SQLite close/checkpoint. This process-death boundary also leaves
         * native bodies for the modeled loss of the uncheckpointed WAL below. */
        kill(getpid(),SIGKILL); _exit(90);
    }
    int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    if (!durable) copy(directory,"frontier","namespace.db");
    assert(!unlinkat(directory,"namespace.db-wal",0));
    assert(!unlinkat(directory,"namespace.db-shm",0));
    close(directory);
    assert(!md_inode_store_open(path,0,&s)); audit(s);
    s->identity=&identity;
    struct stat st;
    if (durable) {
        assert(md_inode_stat(s,-1,"base",0,&st)==-ENOENT);
        assert(!md_inode_stat(s,-1,"renamed",0,&st) && st.st_nlink==2 && st.st_size==12);
        assert(!md_inode_stat(s,-1,"alias",0,&st) && st.st_nlink==2);
        char target[32]={0};
        assert(md_inode_readlink(s,-1,"pending-link",target,sizeof(target))==11 && !strcmp(target,"lost-target"));
        assert(!md_inode_stat(s,-1,"pending-dir/leaf",0,&st) && st.st_size==4);
        assert(!md_inode_stat(s,-1,"pending-dir/tree/nested/leaf",0,&st) && S_ISREG(st.st_mode));
    } else {
        assert(!md_inode_stat(s,-1,"base",0,&st));
        assert(md_inode_stat(s,-1,"renamed",0,&st)==-ENOENT);
        fd=md_inode_create(s,-1,"fresh",0640); assert(fd>=0);
        assert(!md_inode_fstat(s,fd,&st) && !st.st_size && (st.st_mode&0777)==0640);
        char value[8]; assert(fgetxattr(fd,"user.previous",value,sizeof(value))<0 && errno==ENODATA);
        close(fd);
        /* The lost claims return to their inventory; reissue starts empty. */
        assert(md_inode_stat(s,-1,"pending-dir",0,&st)==-ENOENT);
        assert(!md_inode_mkdir(s,-1,"fresh-dir",0700));
        int dir=md_inode_open(s,-1,"fresh-dir",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
        char entries[4096]; ssize_t n=md_inode_getdents(s,dir,entries,sizeof(entries));
        unsigned count=0;
        for (ssize_t i=0;i<n;) { struct md_directory_entry *e=(void *)(entries+i); ++count; i+=e->size; }
        assert(n>0 && count==2 && md_inode_getdents(s,dir,entries,sizeof(entries))==0);
        close(dir);
        assert(!md_inode_stat(s,-1,"fresh-dir",0,&st) && (st.st_mode&07777)==0700);
        assert(!md_inode_symlink(s,"fresh-target",-1,"fresh-link"));
        char target[32]={0};
        assert(md_inode_readlink(s,-1,"fresh-link",target,sizeof(target))==12 && !strcmp(target,"fresh-target"));
        assert(!md_inode_stat(s,-1,"fresh-link",AT_SYMLINK_NOFOLLOW,&st) && st.st_size==12);
        assert(!scalar(s,"SELECT count(*) FROM allocation_reserve WHERE kind!=32768"));
        audit(s);
    }
    md_inode_store_close(s);
}
static void writers(const char *path) {
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s)); md_inode_store_close(s);
    pid_t children[4];
    for (unsigned i=0;i<4;++i) {
        children[i]=fork(); assert(children[i]>=0);
        if (!children[i]) {
            assert(!md_inode_store_open(path,0,&s)); s->identity=&identity;
            for (unsigned j=0;j<40;++j) {
                char name[32], alias[32];
                snprintf(name,sizeof(name),"writer-%u-%u",i,j);
                snprintf(alias,sizeof(alias),"alias-%u-%u",i,j);
                int fd=md_inode_create(s,-1,name,0600); assert(fd>=0);
                assert(write(fd,name,strlen(name))==(ssize_t)strlen(name));
                assert(!md_inode_link(s,-1,name,-1,alias,0));
                assert(!md_inode_unlink(s,-1,name,0));
                if (!(j%8)) assert(!md_inode_sync(s,fd,MD_INODE_SYNC_DATA));
                close(fd);
            }
            md_inode_store_close(s); _exit(0);
        }
    }
    for (unsigned i=0;i<4;++i) {
        int status; assert(waitpid(children[i],&status,0)==children[i]);
        assert(WIFEXITED(status) && !WEXITSTATUS(status));
    }
    assert(!md_inode_store_open(path,0,&s)); audit(s);
    assert(!md_inode_sync(s,-1,MD_INODE_SYNC_FILESYSTEM));
    assert(scalar(s,"SELECT count(*) FROM names")==160);
    md_inode_store_close(s);
    puts("PASS four concurrent reserve writers, hardlinks and shared metadata barriers");
}
static void snapshot(const char *source,const char *target) {
    struct md_inode_store *a,*b;
    assert(!md_inode_store_open(source,1,&a)); a->identity=&identity;
    int fd=md_inode_create(a,-1,"image",0600); assert(fd>=0);
    assert(write(fd,"image",5)==5); close(fd);
    assert(scalar(a,"SELECT count(*) FROM allocation_reserve")==MDI_RESERVE_INITIAL-1);
    assert(!md_inode_symlink(a,"image",-1,"image-link"));
    assert(scalar(a,"SELECT count(*) FROM symlink_targets")==1);
    assert(!md_inode_store_seal(a));
    /* Sealed sources hold native symlinks only, and no retired carrier. */
    assert(!scalar(a,"SELECT count(*) FROM symlink_targets"));
    assert(!scalar(a,"SELECT count(*) FROM objects WHERE kind=40960 AND rdev!=0"));
    struct md_inode_audit report; assert(!md_inode_audit(a,&report) && !report.untracked);
    char link[16]={0};
    assert(md_inode_readlink(a,-1,"image-link",link,sizeof(link))==5 && !strcmp(link,"image"));
    assert(!md_inode_store_open(target,1,&b));
    assert(!md_inode_snapshot(a,b));
    assert(!scalar(b,"SELECT count(*) FROM allocation_reserve")); audit(b);
    memset(link,0,sizeof(link));
    assert(md_inode_readlink(b,-1,"image-link",link,sizeof(link))==5 && !strcmp(link,"image"));
    b->identity=&identity;
    fd=md_inode_create(b,-1,"new",0600); assert(fd>=0); close(fd);
    assert(!md_inode_sync(b,-1,MD_INODE_SYNC_FILESYSTEM)); audit(a); audit(b);
    md_inode_store_close(b); md_inode_store_close(a);
    puts("PASS sealed image durability and snapshot-local allocation reserve");
}
static void temporary(const char *path) {
    int parent=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(parent>=0);
    struct md_inode_store *s;
    assert(!md_inode_store_transient(parent,NULL,&s));
    s->identity=&identity;
    int before=sync_calls;
    assert(s->native_files && scalar(s,"PRAGMA synchronous")==0);
    assert(!md_inode_mkdir(s,-1,"work",0777));
    int dir=md_inode_open(s,-1,"work",O_RDONLY|O_DIRECTORY,0); assert(dir>=0);
    int fd=md_inode_create(s,dir,"native",0644); assert(fd>=0);
    assert(write(fd,"temporary",9)==9);
    assert(!md_inode_import_metadata(s,fd,42,43,0640));
    struct stat st; assert(!md_inode_fstat(s,fd,&st) && st.st_uid==42 && st.st_gid==43);
    /* Link promotes the native leaf through the common publication journal. */
    assert(!md_inode_link(s,dir,"native",dir,"alias",0));
    assert(!md_inode_fstat(s,fd,&st) && st.st_nlink==2);
    assert(scalar(s,"PRAGMA synchronous")==0);
    struct md_identity user=md_identity_new(42,43); s->identity=&user;
    int exceptional=md_inode_create(s,dir,"owned",0400); assert(exceptional>=0);
    assert(!md_inode_fstat(s,exceptional,&st) && st.st_uid==42 && (st.st_mode&07777)==0400);
    close(exceptional); s->identity=&identity; md_identity_release(&user);
    for (int mode=MD_INODE_SYNC_FILE;mode<=MD_INODE_SYNC_FILESYSTEM;++mode)
        assert(!md_inode_sync(s,fd,(enum md_inode_sync_mode)mode));
    assert(!md_inode_sync(s,dir,MD_INODE_SYNC_FILE));
    assert(!md_inode_sync(s,MD_INODE_ROOT,MD_INODE_SYNC_FILESYSTEM));
    int opath=md_inode_open(s,dir,"alias",O_PATH,0); assert(opath>=0);
    assert(md_inode_sync(s,opath,MD_INODE_SYNC_FILE)==-EBADF); close(opath);
    assert(md_inode_sync(s,-2,MD_INODE_SYNC_FILE)==-EBADF);
    assert(sync_calls==before);
    close(fd); close(dir); md_inode_store_close(s); close(parent);
    puts("PASS temporary metadata, exceptional birth, hardlink publication and explicit sync retain live semantics without disk barriers");
}
int main(int argc,char **argv) {
    assert(argc==2 && argv[1][0]=='/' && !mkdir(argv[1],0700));
    identity=md_identity_new(0,0);
    char path[PATH_MAX];
    snprintf(path,sizeof(path),"%s/barriers",argv[1]); barriers(path);
    snprintf(path,sizeof(path),"%s/batch",argv[1]); publication_batch(path);
    snprintf(path,sizeof(path),"%s/reserve",argv[1]); reserve_failures(path);
    snprintf(path,sizeof(path),"%s/planned",argv[1]); planned_inventory(path);
    snprintf(path,sizeof(path),"%s/inventory",argv[1]); inventory(path);
    snprintf(path,sizeof(path),"%s/lost",argv[1]); recovery(path,0);
    snprintf(path,sizeof(path),"%s/durable",argv[1]); recovery(path,1);
    puts("PASS modeled WAL loss: reserved-body reset and durable hardlink/rename/unlink frontier (not a physical power-cut test)");
    snprintf(path,sizeof(path),"%s/writers",argv[1]); writers(path);
    char target[PATH_MAX];
    snprintf(path,sizeof(path),"%s/image",argv[1]);
    snprintf(target,sizeof(target),"%s/instance",argv[1]); snapshot(path,target);
    temporary(argv[1]);
    md_identity_release(&identity);
}
