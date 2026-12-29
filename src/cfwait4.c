// Read-only change hints from /proc. No cmdlines or credentials leave this
// helper. The shell must do a fresh cfscan and membership verification.
#ifdef HOST_TEST
#define _GNU_SOURCE
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <errno.h>
#include <time.h>
#define ROOT "proc"
static long call4(long n,long a,long b,long c,long d) {
    long r=syscall(n,a,b,c,d); return r<0 ? -errno : r;
}
#else
#define ROOT "/proc"
#define SYS_openat 56
#define SYS_close 57
#define SYS_getdents64 61
#define SYS_write 64
#define SYS_newfstatat 79
#define SYS_nanosleep 101
#define SYS_exit 93
struct stat { unsigned long dev,st_ino; unsigned mode,nlink,st_uid; unsigned char pad[160]; };
_Static_assert(__builtin_offsetof(struct stat,st_uid)==24,"Linux arm64 stat");
struct timespec { long tv_sec,tv_nsec; };
static inline long call4(long n,long a,long b,long c,long d) {
    register long x0 asm("x0")=a,x1 asm("x1")=b,x2 asm("x2")=c,x3 asm("x3")=d,nr asm("x8")=n;
    asm volatile("svc 0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(nr):"memory","cc");
    return x0;
}
#endif

static int number(const char *s,int max) {
    int v=0;
    for(int i=0;i<max && i<=7;i++) {
        if(!s[i])return v;
        if(s[i]<'0'||s[i]>'9')return 0;
        v=v*10+s[i]-'0';
    }
    return 0;
}
// A change hint only. A missed change is covered by the bounded rescan.
// The helper never opens any cgroup and cannot select a migration target.
static int collect(unsigned long *hint) {
    unsigned long state=1;
    static unsigned char buf[32768];
    long dir=call4(SYS_openat,-100,(long)ROOT,0,0);
    if(dir<0)return -1;
    int n=0,init=0;
    for(;;) {
        long size=call4(SYS_getdents64,dir,(long)buf,sizeof buf,0);
        if(size==-4)continue;
        if(size<0)return -2;
        if(!size)break;
        for(long p=0;p<size;) {
            unsigned char *rec=buf+p;
            if(size-p<20)return -3;
            int len=rec[16]+256*rec[17];
            if(len<20 || len>size-p)return -3;
            p+=len;
            const char *name=(char*)rec+19;
            int pid=number(name,len-19);
            if(!pid)continue;
            struct stat st;
            long r=call4(SYS_newfstatat,dir,(long)name,(long)&st,0x100);
            if(r==-2||r==-3)continue;
            if(r<0)return -4;
            if(pid==1){init=1;continue;}
#ifdef HOST_TEST
            if(st.st_uid==getuid())st.st_uid=10000;
#endif
            if(st.st_uid<10000||st.st_uid>=20000)continue;
            if(n>=4096)return -5;
            state=state*1000003u+(unsigned)pid;
            state=state*1000003u+st.st_uid;
            state=state*1000003u+st.st_ino;
            n++;
        }
    }
    call4(SYS_close,dir,0,0,0);
    *hint=state;
    return init ? 0 : -6;
}
static int run(long argc,char **argv) {
    if(argc!=3 || argv[2][0]<'0'||argv[2][0]>'9'||argv[2][1])return 9;
    int remaining=argv[2][0]-'0';
    unsigned long previous=0;
    if(remaining){
        for(int i=0;i<16;i++){
            unsigned char c=argv[1][i];
            if(c>='0'&&c<='9')c-='0';
            else if(c>='a'&&c<='f')c=c-'a'+10;
            else return 9;
            previous=(previous<<4)|c;
        }
        if(argv[1][16])return 9;
    }
    // Check immediately too: a PID may have arrived during shell processing.
    for(;;){
        unsigned long hint;
        int rc=collect(&hint);
        if(rc)return -rc;
        if(!remaining||hint!=previous){
            char msg[17];
            for(int i=15;i>=0;i--){msg[i]="0123456789abcdef"[hint&15];hint>>=4;}
            msg[16]='\n';
            return call4(SYS_write,1,(long)msg,17,0)==17 ? 0 : 7;
        }
        struct timespec t={0,800000000};
        if(call4(SYS_nanosleep,(long)&t,0,0,0)<0)return 8;
        remaining--;
    }
}
#ifdef HOST_TEST
int main(int argc,char **argv){return run(argc,argv);}
#else
asm(".text\n.global _start\n_start:\n ldr x0,[sp]\n add x1,sp,#8\n b start_c\n");
__attribute__((noreturn,used)) void start_c(long argc,char **argv){
    call4(SYS_exit,run(argc,argv),0,0,0);
    __builtin_unreachable();
}
#endif
