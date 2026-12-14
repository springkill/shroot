#define _GNU_SOURCE
#include "inode_internal.h"
#include "process_memory.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Component workload, not guest interception: independent store per run,
 * ordinary root/user leaves, unchanged publication barriers and live IO. */
static unsigned long gets,syncs;
ssize_t __real_fgetxattr(int,const char *,void *,size_t);
ssize_t __wrap_fgetxattr(int fd,const char *name,void *value,size_t size) {
    ++gets; return __real_fgetxattr(fd,name,value,size);
}
ssize_t __real_getxattr(const char *,const char *,void *,size_t);
ssize_t __wrap_getxattr(const char *path,const char *name,void *value,size_t size) {
    ++gets; return __real_getxattr(path,name,value,size);
}
int __real_fsync(int);
int __wrap_fsync(int fd) { ++syncs; return __real_fsync(fd); }
/* Optional per-statement elapsed time, keyed by prepared SQL text. */
#define PROFILED 64
static struct { const char *sql; unsigned long long calls, nanoseconds; } profiled[PROFILED];
static int profile(unsigned type,void *context,void *statement,void *elapsed) {
    (void)type; (void)context;
    const char *sql=sqlite3_sql(statement);
    for (unsigned i=0;i<PROFILED;++i) if (!profiled[i].sql || profiled[i].sql==sql || !strcmp(profiled[i].sql,sql)) {
        profiled[i].sql=sql; ++profiled[i].calls; profiled[i].nanoseconds+=*(sqlite3_int64 *)elapsed; break;
    }
    return 0;
}
static unsigned long long wal_commits,wal_frames;
static int wal_size(void *context,sqlite3 *db,const char *name,int frames) {
    static int previous; (void)context; (void)db; (void)name;
    ++wal_commits; wal_frames+=(unsigned)(frames>previous ? frames-previous : frames); previous=frames;
    return SQLITE_OK;
}
static double now(clockid_t clock) {
    struct timespec time; assert(!clock_gettime(clock,&time));
    return time.tv_sec+time.tv_nsec/1e9;
}
struct frequency { int cpu; unsigned khz; };
static struct frequency frequency(void) {
    struct frequency sample={.cpu=sched_getcpu()};
    char path[128];
    snprintf(path,sizeof(path),"/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq",sample.cpu);
    FILE *file=fopen(path,"r");
    if (file) { if (fscanf(file,"%u",&sample.khz)!=1) sample.khz=0; fclose(file); }
    return sample;
}
int main(int argc,char **argv) {
    md_process_memory_policy();
    assert(argc==4 || argc==5);
    unsigned count=(unsigned)strtoul(argv[3],NULL,10);
    assert(count && count<=8192);
    int native=!strcmp(argv[2],"native");
    assert(native || !strcmp(argv[2],"root") || !strcmp(argv[2],"user"));
    int measured=argc==5 && (!strcmp(argv[4],"--statistics") || !strcmp(argv[4],"--sql-profile"));
    int sql_profile=argc==5 && !strcmp(argv[4],"--sql-profile");
    assert(argc==4 || measured);
    assert(!mkdir(argv[1],0700));
    int directory=open(argv[1],O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
    struct md_inode_store *store=NULL;
    struct md_identity identity=md_identity_new(!strcmp(argv[2],"user") ? 1000 : 0,
        !strcmp(argv[2],"user") ? 1000 : 0);
    if (!native) {
        char path[4096]; assert(snprintf(path,sizeof(path),"%s/store",argv[1])<(int)sizeof(path));
        int opened=md_inode_store_open(path,1,&store);
        if (opened) fprintf(stderr,"store open: %s\n",strerror(-opened));
        assert(!opened);
        int root=md_inode_open(store,-1,"/",O_RDONLY|O_DIRECTORY,0); assert(root>=0);
        assert(!md_inode_import_metadata(store,root,identity.uid.fs,identity.gid.fs,0700)); close(root);
        store->identity=&identity;
        if (sql_profile) assert(sqlite3_trace_v2(store->db,SQLITE_TRACE_PROFILE,profile,NULL)==SQLITE_OK);
        /* Replaces automatic checkpoints: diagnostic frame counts only. */
        if (sql_profile) sqlite3_wal_hook(store->db,wal_size,NULL);
    }
    const char *dirs[]={"home","home/user","home/user/library","home/user/library/staging","home/user/library/installed"};
    for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);++i)
        assert(!(native ? mkdirat(directory,dirs[i],0700) : md_inode_mkdir(store,-1,dirs[i],0700)));
    const char *phases[]={"create","open-stat-close","rename","unlink","mkdir","symlink"};
    for (unsigned phase=0;phase<6;++phase) {
        struct md_inode_statistics statistics={0};
        if (store && measured) md_inode_measure(store,&statistics);
        gets=syncs=0;
        struct frequency first=frequency();
        double wall=now(CLOCK_MONOTONIC),cpu=now(CLOCK_PROCESS_CPUTIME_ID);
        for (unsigned i=0;i<count;++i) {
            char source[128],target[128];
            snprintf(source,sizeof(source),"home/user/library/staging/file-%u",i);
            snprintf(target,sizeof(target),"home/user/library/installed/file-%u",i);
            if (phase>=4) {
                snprintf(source,sizeof(source),"home/user/library/staging/%s-%u",phase==4 ? "directory" : "link",i);
                if (phase==4) assert(!(native ? mkdirat(directory,source,0755) : md_inode_mkdir(store,-1,source,0755)));
                else assert(!(native ? symlinkat("target",directory,source) : md_inode_symlink(store,"target",-1,source)));
            } else if (phase<2) {
                int flags=phase ? O_RDONLY : O_CREAT|O_EXCL|O_RDWR;
                int fd=native ? openat(directory,source,flags|O_CLOEXEC,0644)
                    : md_inode_open(store,-1,source,flags,0644);
                assert(fd>=0);
                if (!phase) assert(write(fd,"data",4)==4);
                else {
                    char bytes[4]; struct stat st;
                    assert(!(native ? fstat(fd,&st) : md_inode_fstat(store,fd,&st)));
                    assert(st.st_size==4 && st.st_uid==(native ? getuid() : identity.uid.fs));
                    assert(read(fd,bytes,sizeof(bytes))==4 && !memcmp(bytes,"data",4));
                }
                assert(!close(fd));
            } else if (phase==2) assert(!(native ? renameat(directory,source,directory,target)
                : md_inode_rename(store,-1,source,-1,target,0)));
            else assert(!(native ? unlinkat(directory,target,0) : md_inode_unlink(store,-1,target,0)));
        }
        cpu=now(CLOCK_PROCESS_CPUTIME_ID)-cpu; wall=now(CLOCK_MONOTONIC)-wall;
        struct frequency last=frequency();
        printf("FILE_BATCH mode=%s phase=%s count=%u wall_ms=%.3f cpu_ms=%.3f xattr_calls=%lu fsync_calls=%lu prefix_hits=%llu sql_steps=%llu "
            "step_ms=%.3f commit_ms=%.3f checkpoint_ms=%.3f directory_syncs=%llu directory_sync_ms=%.3f object_sync_ms=%.3f "
            "cpu_start=%d khz_start=%u cpu_end=%d khz_end=%u\n",
            argv[2],phases[phase],count,wall*1000,cpu*1000,gets,syncs,
            (unsigned long long)statistics.path_prefix_hits,(unsigned long long)statistics.step.calls,
            statistics.step.nanoseconds/1e6,statistics.commit.nanoseconds/1e6,statistics.checkpoint.nanoseconds/1e6,
            (unsigned long long)statistics.sync_directory.calls,statistics.sync_directory.nanoseconds/1e6,
            statistics.sync_object.nanoseconds/1e6,first.cpu,first.khz,last.cpu,last.khz);
        if (store) md_inode_measure(store,NULL);
        if (sql_profile) printf("  WAL %llu commits %.1f frames/commit\n",wal_commits,wal_commits ? (double)wal_frames/wal_commits : 0);
        wal_commits=wal_frames=0;
        for (unsigned i=0;sql_profile && i<PROFILED && profiled[i].sql;++i) {
            if (profiled[i].calls) printf("  SQL %8.3f ms %6llu calls  %.150s\n",profiled[i].nanoseconds/1e6,profiled[i].calls,profiled[i].sql);
            profiled[i].calls=profiled[i].nanoseconds=0;
        }
    }
    if (store) { store->identity=NULL; md_inode_store_close(store); }
    md_identity_release(&identity); close(directory);
}
