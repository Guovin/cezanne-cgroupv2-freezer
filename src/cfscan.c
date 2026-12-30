// Only the host simulator can override the existing device filter.
#if defined(HOST_TEST) && defined(TEST_IMAGE_INDEX)
#define IMAGE_INDEX TEST_IMAGE_INDEX
#else
#define IMAGE_INDEX 219
#endif
// Read-only UID census for PackageManager census. Args are UID:package, no writable files.
// Output UID, PID, starttime, safe argv0 or fixed reason code, and a final sentinel. Not an authorization check.
#ifdef HOST_TEST
#define _GNU_SOURCE
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
static long sys(long no,long a,long b,long c) {
    long r=syscall(no,a,b,c);
    return r<0 ? -errno : r;
}
#define ROOT "proc"
#else
#define ROOT "/proc"
#define SYS_openat 56
#define SYS_close 57
#define SYS_getdents64 61
#define SYS_read 63
#define SYS_write 64
static inline long sys(long no,long a,long b,long c) {
    register long r0 asm("x0")=a, r1 asm("x1")=b, r2 asm("x2")=c, nr asm("x8")=no;
    asm volatile("svc 0":"+r"(r0):"r"(r1),"r"(r2),"r"(nr):"memory","cc");
    return r0;
}
#endif
static long io(long no,long fd,void *buf,long cap) {
    long r;
    do r=sys(no,fd,(long)buf,cap); while(r==-4);
    return r;
}
static long openro(long fd,const char *name) {
    return io(SYS_openat,fd,(void *)name,0);
}
static void closefd(long fd) { sys(SYS_close,fd,0,0); }
static int readone(long dir,const char *path,char *v) {
    long fd=openro(dir,path);
    if(fd<0) return (int)fd;
    long n=io(SYS_read,fd,v,2047);
    closefd(fd);
    if(n<0) return (int)n;
    v[n]=0;
    return (int)n;
}
static int digit(char c){return c>='0' && c<='9';}
static int space(char c){return c==' ' || c=='\t';}
static int match(const char *p,const char *s) {
    while(*s) if(*p++!=*s++)return 0;
    return 1;
}
static int word(char c) {
    return digit(c)||(c>='a'&&c<='z')||(c>='A'&&c<='Z')||
        c=='.'||c==':'||c=='_'||c=='-';
}
// Never print unrecognized argv, arguments or arbitrary bytes from procfs.
static const char *classify(char *v,int n,const char *pkg,int weibo) {
    if(n==-2 || n==-3)return "!gone";
    if(n<0)return "!unreadable";
    if(!n || !*v)return "!empty";
    int k=0;
    while(k<n && k<160 && v[k]){
        if(!word(v[k]))return "!format";
        k++;
    }
    if(k==n || k>=160)return "!length";
    if(weibo && match(v,"com.sina.weibo.image") && !v[sizeof("com.sina.weibo.image")-1])return v;
    if(!match(v,pkg))return "!other";
    char *original=v;
    while(*pkg++)v++;
    if(!*v || (v[0]==':' && v[1]))return original;
    return *v=='.'?"!dotted":"!suffix";
}
static int scan(long argc, char **argv) {
    if(argc<2 || argc>10001)return 12;
    static const char *names[10000];
    for(int a=1;a<argc;a++){
        const char *spec=argv[a];
        int key=0;
        if(spec[0]!='1')return 12;
        for(int k=1;k<5;k++){
            if(!digit(spec[k]))return 12;
            key=10*key+spec[k]-'0';
        }
        if(spec[5]!=':'||!spec[6]||names[key])return 12;
        names[key]=spec+6;
        for(int k=6;spec[k];k++)
            if(k>=146 || !word(spec[k]) || spec[k]==':' || spec[k]=='-')return 12;
    }
    unsigned char buf[16384];
    char path[32],v[2048],out[256];
    long dir=openro(-100,ROOT);
    int init=0;
    if(dir<0)return 2;
    for(;;) {
        long size=io(SYS_getdents64,dir,buf,sizeof buf);
        if(size<0)return 3;
        if(!size)break;
        for(long pos=0;pos<size;) {
            unsigned char *rec=buf+pos;
            if(size-pos<20)return 4;
            int len=rec[16]+256*rec[17];
            if(len<20 || len>size-pos)return 4;
            pos+=len;
            char *id=(char*)rec+19;
            int i=0;
            while(i<10 && i<len-19 && digit(id[i])){path[i]=id[i];i++;}
            if(!i || i>=len-19 || id[i])continue;
            char *q=path+i;
            const char *suffix="/status";
            while((*q++=*suffix++)){}
            int n=readone(dir,path,v);
            if(n==-2 || n==-3)continue;
            if(n<=0)return 5;
            char *u=v;
            while(*u && !((u==v || u[-1]=='\n') && match(u,"Uid:")))u++;
            if(!*u)return 6;
            u+=4;
            while(space(*u))u++;
            if(i==1 && *id=='1' && *u=='0' && space(u[1])) init=1;
            int idx=0;
            if(*u!='1')continue;
            int z=1;
            for(;z<5 && digit(u[z]);z++)idx=idx*10+u[z]-'0';
            if(z!=5 || !space(u[5]) || !names[idx])continue;
            int same=1;
            char *col=u;
            for(int z=0;z<4;z++){
                while(space(*col))col++;
                for(int k=0;k<5;k++)if(col[k]!=u[k]){same=0;break;}
                if(!same)break;
                col+=5;
                if(z<3 ? !space(*col) : (*col!='\n' && !space(*col))) {same=0;break;}
            }
            int j=0;
            for(int k=0;k<5;k++)out[j++]=u[k];
            out[j++]=' ';
            for(int k=0;k<i;k++)out[j++]=id[k];
            out[j++]=' ';
            path[i+5]=0; // /stat
            n=readone(dir,path,v);
            if(n==-2 || n==-3)continue;
            if(n<=0)return 7;
            int off=n;
            while(off && v[off-1]!=')')off--;
            if(!off)return 8;
            char *t=v+off;
            int zombie=0;
            for(int field=3;field<=22;field++){
                while(space(*t))t++;
                if(!*t)return 8;
                if(field==3 && *t=='Z')zombie=1;
                if(field==22)break;
                while(*t && !space(*t))t++;
            }
            if(!digit(*t))return 9;
            while(digit(*t) && j<70)out[j++]=*t++;
            if(!space(*t))return 9;
            q=path+i; suffix="/cmdline";
            while((*q++=*suffix++)){}
            const char *tag;
            if(!same)tag="!credentials";
            else if(zombie)tag="!zombie";
            else {
                int bytes=readone(dir,path,v);
                tag=classify(v,bytes,names[idx],idx==IMAGE_INDEX && match(names[idx],"com.sina.weibo") && !names[idx][sizeof("com.sina.weibo")-1]);
            }
            out[j++]=' ';
            while(*tag)out[j++]=*tag++;
            out[j++]='\n';
            if(io(SYS_write,1,out,j)!=j)return 10;
        }
    }
    closefd(dir);
    if(!init)return 11;
    return io(SYS_write,1,"OK\n",3)==3 ? 0 : 10;
}
#ifdef HOST_TEST
int main(int argc,char **argv) {return scan(argc,argv);}
#else
asm(".text\n.global _start\n_start:\n ldr x0,[sp]\n add x1,sp,#8\n b start_c\n");
__attribute__((noreturn,used)) void start_c(long argc, char **argv) {
    sys(93,scan(argc,argv),0,0);
    __builtin_unreachable();
}
#endif
