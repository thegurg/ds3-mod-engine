#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <tlhelp32.h>

#define RVA_WCM 0x4768E78u
#define RVA_MGRDBG 0x4768F98u

static int ieq(const char*a,const char*b){while(*a&&*b){char x=*a,y=*b;if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return 0;a++;b++;}return *a==*b;}
static int find_pid(DWORD *out){HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);PROCESSENTRY32 pe={.dwSize=sizeof(pe)};int ok=0;if(Process32First(s,&pe)){do{if(ieq(pe.szExeFile,"DarkSoulsIII.exe")){*out=pe.th32ProcessID;ok=1;break;}}while(Process32Next(s,&pe));}CloseHandle(s);return ok;}
static uintptr_t mod_base(DWORD pid){HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);MODULEENTRY32 me={.dwSize=sizeof(me)};uintptr_t b=0;if(Module32First(s,&me)){do{if(ieq(me.szModule,"DarkSoulsIII.exe")){b=(uintptr_t)me.modBaseAddr;break;}}while(Module32Next(s,&me));}CloseHandle(s);return b;}
static int rd(HANDLE p,uintptr_t a,void*b,size_t n){SIZE_T g=0;if(!ReadProcessMemory(p,(void*)a,b,n,&g)||g!=n)return 0;return 1;}
static int wr(HANDLE p,uintptr_t a,const void*b,size_t n){SIZE_T g=0;if(!WriteProcessMemory(p,(void*)a,b,n,&g)||g!=n)return 0;return 1;}
static uintptr_t q(HANDLE p,uintptr_t a){uintptr_t v=0;rd(p,a,&v,8);return v;}
static uint32_t d32(HANDLE p,uintptr_t a){uint32_t v=0;rd(p,a,&v,4);return v;}
static int wr32(HANDLE p,uintptr_t a,uint32_t v){return wr(p,a,&v,4);}
static int wrf(HANDLE p,uintptr_t a,float v){return wr(p,a,&v,4);}
static float fr(HANDLE p,uintptr_t a){float v=0;rd(p,a,&v,4);return v;}
static void pstr16(HANDLE p,uintptr_t a,char*out,size_t cap){uint16_t b[64]={0};rd(p,a,b,sizeof(b)-2);size_t i=0;for(;i+1<cap&&b[i];i++){uint16_t c=b[i];out[i]=(c<128&&c>=32)?(char)c:'?';}out[i]=0;}
static int hex2(const char*s,uint8_t*out,size_t cap,size_t*n){*n=0;while(*s){while(*s==' '||*s=='\t')s++;if(!*s)break;if(*n>=cap)return 0;char h[3]={s[0],s[1],0};if(!s[0]||!s[1])return 0;char*e;long v=strtol(h,&e,16);if(*e||v<0||v>255)return 0;out[(*n)++]=(uint8_t)v;s+=2;}return 1;}

/* remote thread call: fn(a1,a2,a3,a4), no return capture, 10s wait */
static int remotecall(HANDLE p,uintptr_t fn,uint64_t a1,uint64_t a2,uint64_t a3,uint64_t a4){
    uint8_t page[0x400]; memset(page,0,sizeof(page));
    memcpy(page+0,&fn,8); memcpy(page+8,&a1,8); memcpy(page+0x10,&a2,8); memcpy(page+0x18,&a3,8); memcpy(page+0x20,&a4,8);
    uint8_t *c=page+0x100; size_t n=0;
    c[n++]=0x4C;c[n++]=0x8B;c[n++]=0xD1;                       /* mov r10,rcx */
    c[n++]=0x48;c[n++]=0x83;c[n++]=0xEC;c[n++]=0x28;           /* sub rsp,0x28 */
    c[n++]=0x49;c[n++]=0x8B;c[n++]=0x02;                       /* mov rax,[r10] */
    c[n++]=0x49;c[n++]=0x8B;c[n++]=0x4A;c[n++]=0x08;           /* mov rcx,[r10+8] */
    c[n++]=0x49;c[n++]=0x8B;c[n++]=0x52;c[n++]=0x10;           /* mov rdx,[r10+0x10] */
    c[n++]=0x4D;c[n++]=0x8B;c[n++]=0x42;c[n++]=0x18;           /* mov r8,[r10+0x18] */
    c[n++]=0x4D;c[n++]=0x8B;c[n++]=0x4A;c[n++]=0x20;           /* mov r9,[r10+0x20] */
    c[n++]=0xFF;c[n++]=0xD0;                                   /* call rax */
    c[n++]=0x48;c[n++]=0x83;c[n++]=0xC4;c[n++]=0x28;           /* add rsp,0x28 */
    c[n++]=0x31;c[n++]=0xC0;c[n++]=0xC3;                       /* xor eax,eax; ret */
    void *remote=VirtualAllocEx(p,NULL,0x1000,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
    if(!remote){printf("VirtualAllocEx fail %lu\n",GetLastError());return 0;}
    SIZE_T w=0; if(!WriteProcessMemory(p,remote,page,sizeof(page),&w)){printf("write fail %lu\n",GetLastError());VirtualFreeEx(p,remote,0,MEM_RELEASE);return 0;}
    HANDLE th=CreateRemoteThread(p,NULL,0,(LPTHREAD_START_ROUTINE)((uint8_t*)remote+0x100),remote,0,NULL);
    if(!th){printf("thread fail %lu\n",GetLastError());VirtualFreeEx(p,remote,0,MEM_RELEASE);return 0;}
    DWORD wait=WaitForSingleObject(th,10000);
    if(wait!=WAIT_OBJECT_0){printf("call wait %lu\n",(unsigned long)wait);CloseHandle(th);return 0;}
    DWORD ec=0;GetExitCodeThread(th,&ec);CloseHandle(th);VirtualFreeEx(p,remote,0,MEM_RELEASE);
    return 1;
}

static uintptr_t get_wcm(HANDLE p,uintptr_t base){return q(p,base+RVA_WCM);}
static uintptr_t get_T(HANDLE p,uintptr_t base){uintptr_t mgr=q(p,base+RVA_MGRDBG); return mgr?q(p,mgr+0x150):0;}

static void print_state(HANDLE p,uintptr_t base){
    uintptr_t wcm=get_wcm(p,base);
    uintptr_t P=q(p,wcm+0x80);
    uintptr_t Q=P?q(p,P+0x30):0;
    uintptr_t R=P?q(p,P+0x1F90):0;
    uintptr_t A=R?q(p,R+8):0, S=R?q(p,R+0x18):0;
    uintptr_t Tv=get_T(p,base);
    printf("base=%p wcm=%p P=%p Q=%p R=%p A=%p S=%p mgrT=%p\n",(void*)base,(void*)wcm,(void*)P,(void*)Q,(void*)R,(void*)A,(void*)S,(void*)Tv);
    if(Q){char s[32];pstr16(p,Q+0x28,s,sizeof(s));printf("Q+28 model='%s'\n",s);}
    if(P){uint8_t b1=0,b2=0;rd(p,P+0x1EE8,&b1,1);rd(p,P+0x1EE9,&b2,1);printf("P+1EE8=%02X P+1EE9=%02X chrType=%u team=%u charId=%u\n",b1,b2,d32(p,P+0x70),d32(p,P+0x74),d32(p,P+0x68));}
    if(S){uint8_t e=0;rd(p,S+0x2098,&e,1);printf("S+2098 EnableChrAsm=%02X\n",e);}
    uintptr_t begin=q(p,wcm+0x2FF8), end=q(p,wcm+0x3000);
    printf("chrvec begin=%p end=%p count=%lld\n",(void*)begin,(void*)end,(long long)(begin&&end?(end-begin)/8:-1));
    if(begin&&end&&end>begin){uintptr_t newest=q(p,end-8);char s[32];uintptr_t qq=newest?q(p,newest+0x30):0;if(qq)pstr16(p,qq+0x28,s,sizeof(s));else s[0]=0;printf("newest=%p model='%s' T+1EE8=%08x\n",(void*)newest,s,d32(p,newest+0x1EE8));}
    uintptr_t sp=q(p,wcm+0x3018);
    if(sp)printf("spawner=%p think=%u npc=%u chrid=%u dist=%g height=%g angle=%g\n",(void*)sp,d32(p,sp+0x124),d32(p,sp+0x128),d32(p,sp+0x1B0),fr(p,sp+0x1B4),fr(p,sp+0x1B8),fr(p,sp+0x1BC));
}

static void print_ctl(HANDLE p,uintptr_t base){
    uintptr_t T=get_T(p,base);
    uintptr_t wcm=get_wcm(p,base);
    if(!T){uintptr_t begin=q(p,wcm+0x2FF8),end=q(p,wcm+0x3000); if(begin&&end&&end>begin)T=q(p,end-8);}
    printf("T=%p\n",(void*)T);
    if(!T)return;
    uintptr_t ctrl=q(p,T+0x50), X=q(p,T+0x58);
    uintptr_t R=q(p,T+0x1F90), A=R?q(p,R+0x80):0;
    printf("ctrl=%p X=%p R=%p A=%p\n",(void*)ctrl,(void*)X,(void*)R,(void*)A);
    if(ctrl){
        printf(" ctrl vt=%p c48=%p pad110=%p pad318=%p\n",(void*)q(p,ctrl),(void*)q(p,ctrl+0x48),(void*)q(p,ctrl+0x110),(void*)q(p,ctrl+0x318));
        printf(" ctrl +180=%08x +182=%08x +18a=%u +8(T)=%p\n",d32(p,ctrl+0x180),d32(p,ctrl+0x182),(unsigned)(uint8_t)(d32(p,ctrl+0x18a)&0xff), (void*)q(p,ctrl+8));
        uintptr_t d=q(p,ctrl+0x318); if(d)printf(" D vt=%p D+2D8=%p\n",(void*)q(p,d),(void*)q(p,d+0x2D8));
        uintptr_t p110=q(p,ctrl+0x110); if(p110)printf(" pad110 vt=%p +2D8=%p\n",(void*)q(p,p110),(void*)q(p,p110+0x2D8));
        uintptr_t c48=q(p,ctrl+0x48); if(c48)printf(" c48 vt=%p +110=%08x +2c4=%08x +2c8=%d +277=%u\n",(void*)q(p,c48),d32(p,c48+0x110),d32(p,c48+0x2C4),(int32_t)d32(p,c48+0x2C8),(unsigned)(uint8_t)(d32(p,c48+0x277)&0xff));
    }
    if(X){
        uintptr_t B=q(p,X+0x320);
        printf(" X vt=%p X+2D8=%p B=%p X+328=%p X+330=%p X+338=%p\n",(void*)q(p,X),(void*)q(p,X+0x2D8),(void*)B,(void*)q(p,X+0x328),(void*)q(p,X+0x330),(void*)q(p,X+0x338));
        printf(" X +10=(%g %g %g %g) +20=(%g %g %g %g) +40=(%g %g %g %g) +60=(%g %g %g %g) +70=(%g %g %g %g) +2d0=%g +360=(%g %g %g %g)\n",
            fr(p,X+0x10),fr(p,X+0x14),fr(p,X+0x18),fr(p,X+0x1C),fr(p,X+0x20),fr(p,X+0x24),fr(p,X+0x28),fr(p,X+0x2C),
            fr(p,X+0x40),fr(p,X+0x44),fr(p,X+0x48),fr(p,X+0x4C),fr(p,X+0x60),fr(p,X+0x64),fr(p,X+0x68),fr(p,X+0x6C),
            fr(p,X+0x70),fr(p,X+0x74),fr(p,X+0x78),fr(p,X+0x7C),fr(p,X+0x2D0),fr(p,X+0x360),fr(p,X+0x364),fr(p,X+0x368),fr(p,X+0x36C));
        if(B)printf(" B +73d0=(%g %g %g %g) +73e0=(%g %g %g %g)\n",fr(p,B+0x73D0),fr(p,B+0x73D4),fr(p,B+0x73D8),fr(p,B+0x73DC),fr(p,B+0x73E0),fr(p,B+0x73E4),fr(p,B+0x73E8),fr(p,B+0x73EC));
        if(B)printf(" B +7410=%u +7414=%d +7418=%u +741c=%u +7420=%p +7434=%d +7438=%d +743c=%u +7440=%u +7458=%u\n",
            (unsigned)(uint8_t)(d32(p,B+0x7410)&0xff),(int32_t)d32(p,B+0x7414),(unsigned)(uint8_t)(d32(p,B+0x7418)&0xff),d32(p,B+0x741C),
            (void*)q(p,B+0x7420),(int32_t)d32(p,B+0x7434),(int32_t)d32(p,B+0x7438),d32(p,B+0x743C),
            (unsigned)(uint8_t)(d32(p,B+0x7440)&0xff),(unsigned)(uint8_t)(d32(p,B+0x7458)&0xff));
    }
    if(A)printf(" A vt=%p A+114=%d A+118=%d A+110=%d A+12c=%08x A+10..38=(%08x %08x %08x %08x %08x %08x)\n",(void*)q(p,A),(int32_t)d32(p,A+0x114),(int32_t)d32(p,A+0x118),(int32_t)d32(p,A+0x110),d32(p,A+0x12C),d32(p,A+0x10),d32(p,A+0x18),d32(p,A+0x20),d32(p,A+0x28),d32(p,A+0x30),d32(p,A+0x38));
    printf(" T+1EE8=%08x\n",d32(p,T+0x1EE8));
    if(R){uintptr_t O=q(p,R+0x68); if(O)printf(" posCam(R+68+80)=%g %g %g\n",fr(p,O+0x80),fr(p,O+0x84),fr(p,O+0x88)); else printf(" R+68=0\n");
         uintptr_t rv=q(p,R); printf(" R vt=%p [Rvt+58]=%08x bit18=%u\n",(void*)rv, rv?d32(p,rv+0x58):0, rv?((d32(p,rv+0x58)>>18)&1):0);}
    {uintptr_t Q=q(p,T+0x30); char s[32]; if(Q){pstr16(p,Q+0x28,s,sizeof(s));printf(" model='%s'\n",s);}}
}

int main(int argc,char**argv){
    DWORD pid=0;if(!find_pid(&pid)){printf("no game\n");return 1;}
    uintptr_t base=mod_base(pid); if(!base){printf("no base\n");return 1;}
    HANDLE p=OpenProcess(PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_VM_OPERATION|PROCESS_CREATE_THREAD|PROCESS_QUERY_INFORMATION,FALSE,pid);
    if(!p){printf("open fail %lu\n",(unsigned long)GetLastError());return 1;}
    printf("pid=%lu base=%p\n",(unsigned long)pid,(void*)base);
    if(argc<2){print_state(p,base);return 0;}
    if(!strcmp(argv[1],"state")){print_state(p,base);return 0;}
    if(!strcmp(argv[1],"ctl")){print_ctl(p,base);return 0;}
    if(!strcmp(argv[1],"read") && argc>=4){
        uint64_t addr=strtoull(argv[2],0,0); size_t len=strtoull(argv[3],0,0); if(addr<0x10000000ULL)addr+=base;
        uint8_t *buf=malloc(len); SIZE_T g=0; if(!ReadProcessMemory(p,(void*)addr,buf,len,&g)){printf("read fail %lu at %p\n",(unsigned long)GetLastError(),(void*)addr);return 1;}
        for(size_t i=0;i<g;i+=16){printf("%p: ",(void*)(addr+i));for(size_t j=0;j<16&&i+j<g;j++)printf("%02x ",buf[i+j]);printf(" ");for(size_t j=0;j<16&&i+j<g;j++){uint8_t ch=buf[i+j];putchar(ch>=32&&ch<127?ch:'.');}printf("\n");}
        free(buf); return 0;
    }
    if(!strcmp(argv[1],"write") && argc>=4){
        uint64_t addr=strtoull(argv[2],0,0); if(addr<0x10000000ULL)addr+=base;
        uint8_t buf[512]; size_t n=0; if(!hex2(argv[3],buf,sizeof(buf),&n)){printf("bad hex\n");return 1;}
        printf("write %zu bytes at %p: %s\n",n,(void*)addr,wr(p,addr,buf,n)?"ok":"FAIL");return 0;
    }
    if(!strcmp(argv[1],"patch") && argc>=4){
        uint64_t addr=strtoull(argv[2],0,0); if(addr<0x10000000ULL)addr+=base;
        uint8_t buf[512]; size_t n=0; if(!hex2(argv[3],buf,sizeof(buf),&n)){printf("bad hex\n");return 1;}
        DWORD old=0; if(!VirtualProtectEx(p,(void*)addr,n,PAGE_EXECUTE_READWRITE,&old)){printf("vprotect fail %lu\n",(unsigned long)GetLastError());return 1;}
        int ok=wr(p,addr,buf,n); DWORD tmp=0; VirtualProtectEx(p,(void*)addr,n,old,&tmp);
        printf("patch %zu bytes at %p: %s\n",n,(void*)addr,ok?"ok":"FAIL"); return ok?0:1;
    }
    if(!strcmp(argv[1],"dumpmem") && argc>=5){
        uint64_t addr=strtoull(argv[2],0,0); size_t len=strtoull(argv[3],0,0); if(addr<0x10000000ULL)addr+=base;
        uint8_t *buf=malloc(len); SIZE_T g=0;
        if(!ReadProcessMemory(p,(void*)addr,buf,len,&g)){printf("read fail %lu\n",(unsigned long)GetLastError());free(buf);return 1;}
        FILE*f=fopen(argv[4],"wb"); if(!f){printf("open out fail\n");free(buf);return 1;}
        fwrite(buf,1,g,f);fclose(f);printf("dumped %zu bytes from %p to %s\n",(size_t)g,(void*)addr,argv[4]);free(buf);return 0;
    }
    if(!strcmp(argv[1],"chrlist")){
        uintptr_t wcm=get_wcm(p,base); uintptr_t begin=q(p,wcm+0x2FF8), end=q(p,wcm+0x3000);
        printf("wcm=%p begin=%p end=%p count=%lld\n",(void*)wcm,(void*)begin,(void*)end,(long long)(begin&&end?(end-begin)/8:-1));
        if(begin&&end)for(uintptr_t a=begin;a<end;a+=8){uintptr_t c=q(p,a); char s[32]=""; uintptr_t qq=c?q(p,c+0x30):0; if(qq)pstr16(p,qq+0x28,s,sizeof(s)); printf(" [%lld] %p model='%s' type=%u id=%u\n",(long long)((a-begin)/8),(void*)c,s,c?d32(p,c+0x70):0,c?d32(p,c+0x68):0);}
        return 0;
    }
    if(!strcmp(argv[1],"spawn") && argc>=8){
        uint32_t chrid=strtoul(argv[2],0,0), think=strtoul(argv[3],0,0), npc=strtoul(argv[4],0,0);
        float dist=strtof(argv[5],0), height=strtof(argv[6],0), angle=strtof(argv[7],0);
        uintptr_t wcm=get_wcm(p,base); uintptr_t sp=q(p,wcm+0x3018);
        if(!sp){printf("no spawner\n");return 1;}
        uintptr_t b0=q(p,wcm+0x2FF8), e0=q(p,wcm+0x3000); long long n0=(b0&&e0)?(long long)((e0-b0)/8):0;
        wr32(p,sp+0x124,think); wr32(p,sp+0x128,npc); wr32(p,sp+0x1B0,chrid); wrf(p,sp+0x1B4,dist); wrf(p,sp+0x1B8,height); wrf(p,sp+0x1BC,angle);
        printf("spawner=%p set chrid=%u think=%u npc=%u dist=%g h=%g ang=%g (before count=%lld)\n",(void*)sp,chrid,think,npc,dist,height,angle,n0);
        int ok=remotecall(p,base+0xA07E60,sp,1,0,0);
        printf("A07E60 create ret=%d\n",ok); Sleep(800);
        uintptr_t b1=q(p,wcm+0x2FF8), e1=q(p,wcm+0x3000); long long n1=(b1&&e1)?(long long)((e1-b1)/8):0;
        printf("after count=%lld begin=%p end=%p\n",n1,(void*)b1,(void*)e1);
        if(b1&&e1&&e1>b1&&(n1>n0||1)){uintptr_t newest=q(p,e1-8); char s[32]=""; uintptr_t qq=newest?q(p,newest+0x30):0; if(qq)pstr16(p,qq+0x28,s,sizeof(s)); printf("newest=%p model='%s'\n",(void*)newest,s);}
        return ok?0:1;
    }
    if(!strcmp(argv[1],"delspawn")){
        uintptr_t wcm=get_wcm(p,base); uintptr_t sp=q(p,wcm+0x3018);
        if(!sp){printf("no spawner\n");return 1;}
        int ok=remotecall(p,base+0xA07E60,sp,2,0,0);
        printf("A07E60 delete ret=%d\n",ok); Sleep(500); print_state(p,base); return ok?0:1;
    }
    if(!strcmp(argv[1],"take") && argc>=3){
        uint64_t T=strtoull(argv[2],0,0); if(T<0x100000000ULL)T+=base;
        int ok=remotecall(p,base+0x88A700,T,0,0,0);
        printf("88A700 take T=%p ret=%d\n",(void*)T,ok); Sleep(300); print_ctl(p,base); return ok?0:1;
    }
    if(!strcmp(argv[1],"setctl") && argc>=4){
        uint64_t T=strtoull(argv[2],0,0); if(T<0x100000000ULL)T+=base;
        uint64_t mode=strtoull(argv[3],0,0);
        int ok=remotecall(p,base+0x88A700,T,mode,0,0);
        printf("88A700 T=%p mode=%llx ret=%d\n",(void*)T,(unsigned long long)mode,ok); Sleep(300); print_ctl(p,base); return ok?0:1;
    }
    if(!strcmp(argv[1],"returnctl")){
        uint64_t a1=0; if(argc>=3){a1=strtoull(argv[2],0,0); if(a1&&a1<0x100000000ULL)a1+=base;}
        int ok=remotecall(p,base+0x88A700,a1,0x28,0,0);
        printf("88A700 return a1=%p mode=28 ret=%d\n",(void*)a1,ok); Sleep(300); print_state(p,base); print_ctl(p,base); return ok?0:1;
    }
    if(!strcmp(argv[1],"call") && argc>=6){
        uint64_t fn=strtoull(argv[2],0,0); if(fn<0x100000000ULL)fn+=base;
        uint64_t a1=strtoull(argv[3],0,0),a2=strtoull(argv[4],0,0),a3=strtoull(argv[5],0,0),a4=argc>=7?strtoull(argv[6],0,0):0;
        if(a1&&a1<0x100000000ULL)a1+=base; /* heuristic: small addrs are RVA-based; pass 0 to skip */
        int ok=remotecall(p,fn,a1,a2,a3,a4);
        printf("call fn=%p ret=%d\n",(void*)fn,ok); return ok?0:1;
    }
    if(!strcmp(argv[1],"hook") && argc>=4){
        uint64_t target=strtoull(argv[2],0,0); size_t len=strtoull(argv[3],0,0);
        if(target<0x10000000ULL)target+=base;
        if(len<5||len>64){printf("bad len\n");return 1;}
        uint8_t orig[64]; if(!rd(p,target,orig,len)){printf("read target fail %lu\n",(unsigned long)GetLastError());return 1;}
        uintptr_t found=0; uintptr_t a=0x10000; MEMORY_BASIC_INFORMATION mbi;
        while(VirtualQueryEx(p,(LPCVOID)a,&mbi,sizeof(mbi))==sizeof(mbi)){
            uintptr_t rstart=(uintptr_t)mbi.BaseAddress, rsize=mbi.RegionSize;
            if(mbi.State==MEM_FREE && rsize>=0x1000){
                for(uintptr_t cand=(rstart+0xffff)&~0xffffULL; cand<rstart+rsize; cand+=0x10000){
                    int64_t diff=(int64_t)(cand+0x100)-(int64_t)target;
                    if(diff>-0x70000000LL && diff<0x70000000LL){
                        void*m=VirtualAllocEx(p,(void*)cand,0x1000,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);
                        if(m){found=(uintptr_t)m;break;}
                    }
                    if(cand>rstart+rsize-0x10000)break;
                }
                if(found)break;
            }
            uintptr_t next=rstart+rsize; if(next<=a)break; a=next;
        }
        if(!found){printf("near alloc fail\n");return 1;}
        uint8_t *stub=calloc(1,0x1000);
        uint8_t *c=stub+0x100; size_t n=0;
        uint64_t data=found+0x800;
        #define EMITB(b) do{ c[n++]=(uint8_t)(b); }while(0)
        EMITB(0x9c); EMITB(0x50); EMITB(0x51); EMITB(0x52); EMITB(0x41);EMITB(0x50); EMITB(0x41);EMITB(0x51);
        EMITB(0x48); EMITB(0xb8); memcpy(c+n,&data,8); n+=8;                 /* mov rax,data */
        EMITB(0xff); EMITB(0x00);                                            /* inc dword [rax] */
        EMITB(0x48);EMITB(0x8b);EMITB(0x4c);EMITB(0x24);EMITB(0x18);          /* mov rcx,[rsp+0x18] orig rcx */
        EMITB(0x48);EMITB(0x89);EMITB(0x48);EMITB(0x08);                     /* mov [rax+8],rcx */
        EMITB(0x48);EMITB(0x8b);EMITB(0x4c);EMITB(0x24);EMITB(0x10);          /* mov rcx,[rsp+0x10] orig rdx */
        EMITB(0x48);EMITB(0x89);EMITB(0x48);EMITB(0x10);                     /* mov [rax+0x10],rcx */
        EMITB(0x48);EMITB(0x8b);EMITB(0x4c);EMITB(0x24);EMITB(0x08);          /* mov rcx,[rsp+8] orig r8 */
        EMITB(0x48);EMITB(0x89);EMITB(0x48);EMITB(0x18);                     /* mov [rax+0x18],rcx */
        EMITB(0x48);EMITB(0x8b);EMITB(0x0c);EMITB(0x24);                     /* mov rcx,[rsp] orig r9 */
        EMITB(0x48);EMITB(0x89);EMITB(0x48);EMITB(0x20);                     /* mov [rax+0x20],rcx */
        EMITB(0xf3);EMITB(0x0f);EMITB(0x11);EMITB(0x48);EMITB(0x28);          /* movss [rax+0x28],xmm1 */
        EMITB(0x41);EMITB(0x59); EMITB(0x41);EMITB(0x58); EMITB(0x5a); EMITB(0x59); EMITB(0x58); EMITB(0x9d);
        memcpy(c+n,orig,len); n+=len;
        uint64_t retaddr=target+len;
        EMITB(0x50);                                                     /* push rax (preserve post-orig rax) */
        EMITB(0x48); EMITB(0xb8); memcpy(c+n,&retaddr,8); n+=8;          /* mov rax,retaddr */
        EMITB(0x48);EMITB(0x87);EMITB(0x04);EMITB(0x24);                  /* xchg rax,[rsp] */
        EMITB(0xc3);                                                     /* ret */
        SIZE_T w=0;
        if(!WriteProcessMemory(p,(void*)found,stub,0x1000,&w)){printf("write stub fail %lu\n",(unsigned long)GetLastError());free(stub);return 1;}
        uint8_t patch[64]; memset(patch,0x90,len);
        patch[0]=0xe9; int32_t rel=(int32_t)((found+0x100)-(target+5)); memcpy(patch+1,&rel,4);
        DWORD old=0;
        if(!VirtualProtectEx(p,(void*)target,len,PAGE_EXECUTE_READWRITE,&old)){printf("vprotect target fail %lu\n",(unsigned long)GetLastError());free(stub);return 1;}
        /* suspend all game threads so nobody executes the half-written jmp */
        HANDLE ths[256]; int nth=0;
        HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
        THREADENTRY32 te={.dwSize=sizeof(te)};
        if(snap!=INVALID_HANDLE_VALUE && Thread32First(snap,&te)){
            do{ if(te.th32OwnerProcessID==pid && nth<256){ HANDLE th=OpenThread(THREAD_SUSPEND_RESUME,FALSE,te.th32ThreadID); if(th){ SuspendThread(th); ths[nth++]=th; } } }while(Thread32Next(snap,&te));
        }
        if(snap!=INVALID_HANDLE_VALUE)CloseHandle(snap);
        int ok=wr(p,target,patch,len);
        for(int i=0;i<nth;i++){ ResumeThread(ths[i]); CloseHandle(ths[i]); }
        DWORD tmp=0; VirtualProtectEx(p,(void*)target,len,old,&tmp);
        printf("hook target=%p len=%zu stub=%p data=%p patch=%s orig=",(void*)target,len,(void*)found,(void*)data,ok?"ok":"FAIL");
        for(size_t i=0;i<len;i++)printf("%02x",orig[i]);
        printf("\n"); free(stub); return ok?0:1;
    }
    if(!strcmp(argv[1],"watchctl") && argc>=4){
        int totalms=atoi(argv[2]), ms=atoi(argv[3]); if(ms<1)ms=1; if(totalms<0)totalms=0;
        uintptr_t T=get_T(p,base);
        if(!T){printf("no T\n");return 1;}
        uintptr_t ctrl=q(p,T+0x50), X=q(p,T+0x58), B=X?q(p,X+0x320):0;
        uintptr_t R=q(p,T+0x1F90), A=R?q(p,R+0x80):0;
        printf("T=%p ctrl=%p X=%p B=%p A=%p totalms=%d ms=%d\n",(void*)T,(void*)ctrl,(void*)X,(void*)B,(void*)A,totalms,ms);
        struct { uint32_t a114,a118,a12c,a10,a18,a20,b7410,b7414,b7418,b7434,b7438,b7440,b7458,b73d0[4],b73e0[4],x10[4],x20[4],x40[4],x60[4],x70[4],x360[4],x2d0,c_180,c_182,t1ee8; } st,pr;
        memset(&st,0,sizeof(st));
        #define RDALL() do{ \
            st.a114=d32(p,A+0x114); st.a118=d32(p,A+0x118); st.a12c=d32(p,A+0x12c); st.a10=d32(p,A+0x10); st.a18=d32(p,A+0x18); st.a20=d32(p,A+0x20); \
            st.b7410=d32(p,B+0x7410); st.b7414=d32(p,B+0x7414); st.b7418=d32(p,B+0x7418); st.b7434=d32(p,B+0x7434); st.b7438=d32(p,B+0x7438); st.b7440=d32(p,B+0x7440); st.b7458=d32(p,B+0x7458); \
            rd(p,B+0x73d0,st.b73d0,16); rd(p,B+0x73e0,st.b73e0,16); \
            rd(p,X+0x10,st.x10,16); rd(p,X+0x20,st.x20,16); rd(p,X+0x40,st.x40,16); rd(p,X+0x60,st.x60,16); rd(p,X+0x70,st.x70,16); rd(p,X+0x360,st.x360,16); st.x2d0=d32(p,X+0x2d0); \
            st.c_180=d32(p,ctrl+0x180); st.c_182=d32(p,ctrl+0x182); st.t1ee8=d32(p,T+0x1ee8); \
        }while(0)
        RDALL(); pr=st;
        printf("init a114=%d b7410=%u b7414=%d b7434=%d c180=%08x c182=%08x t1ee8=%08x\n",(int32_t)st.a114,st.b7410,(int32_t)st.b7414,(int32_t)st.b7434,st.c_180,st.c_182,st.t1ee8);
        for(int t=ms;t<=totalms;t+=ms){
            Sleep(ms); RDALL();
            if(memcmp(&st,&pr,sizeof(st))){
                printf("t=%dms",t);
                if(st.a114!=pr.a114)printf(" a114=%d",(int32_t)st.a114);
                if(st.a118!=pr.a118)printf(" a118=%d",(int32_t)st.a118);
                if(st.a12c!=pr.a12c)printf(" a12c=%08x",st.a12c);
                if(st.a10!=pr.a10)printf(" a10=%08x",st.a10);
                if(st.a18!=pr.a18)printf(" a18=%08x",st.a18);
                if(st.a20!=pr.a20)printf(" a20=%08x",st.a20);
                if(st.b7410!=pr.b7410)printf(" b7410=%u",st.b7410);
                if(st.b7414!=pr.b7414)printf(" b7414=%d",(int32_t)st.b7414);
                if(st.b7418!=pr.b7418)printf(" b7418=%u",st.b7418);
                if(st.b7434!=pr.b7434)printf(" b7434=%d",(int32_t)st.b7434);
                if(st.b7438!=pr.b7438)printf(" b7438=%d",(int32_t)st.b7438);
                if(st.b7440!=pr.b7440)printf(" b7440=%u",st.b7440);
                if(st.b7458!=pr.b7458)printf(" b7458=%u",st.b7458);
                if(memcmp(st.b73d0,pr.b73d0,16))printf(" b73d0=(%.2f,%.2f,%.2f,%.2f)",((float*)st.b73d0)[0],((float*)st.b73d0)[1],((float*)st.b73d0)[2],((float*)st.b73d0)[3]);
                if(memcmp(st.b73e0,pr.b73e0,16))printf(" b73e0=(%.2f,%.2f,%.2f,%.2f)",((float*)st.b73e0)[0],((float*)st.b73e0)[1],((float*)st.b73e0)[2],((float*)st.b73e0)[3]);
                if(memcmp(st.x10,pr.x10,16))printf(" x10=(%.2f,%.2f,%.2f,%.2f)",((float*)st.x10)[0],((float*)st.x10)[1],((float*)st.x10)[2],((float*)st.x10)[3]);
                if(memcmp(st.x20,pr.x20,16))printf(" x20=(%.2f,%.2f,%.2f,%.2f)",((float*)st.x20)[0],((float*)st.x20)[1],((float*)st.x20)[2],((float*)st.x20)[3]);
                if(memcmp(st.x40,pr.x40,16))printf(" x40=(%.2f,%.2f,%.2f,%.2f)",((float*)st.x40)[0],((float*)st.x40)[1],((float*)st.x40)[2],((float*)st.x40)[3]);
                if(memcmp(st.x60,pr.x60,16))printf(" x60=(%.2f,%.2f,%.2f,%.2f)",((float*)st.x60)[0],((float*)st.x60)[1],((float*)st.x60)[2],((float*)st.x60)[3]);
                if(memcmp(st.x70,pr.x70,16))printf(" x70=(%.2f,%.2f,%.2f,%.2f)",((float*)st.x70)[0],((float*)st.x70)[1],((float*)st.x70)[2],((float*)st.x70)[3]);
                if(memcmp(st.x360,pr.x360,16))printf(" x360=(%.2f,%.2f,%.2f,%.2f)",((float*)st.x360)[0],((float*)st.x360)[1],((float*)st.x360)[2],((float*)st.x360)[3]);
                if(st.x2d0!=pr.x2d0)printf(" x2d0=%.3f",*(float*)&st.x2d0);
                if(st.c_180!=pr.c_180)printf(" c180=%08x",st.c_180);
                if(st.c_182!=pr.c_182)printf(" c182=%08x",st.c_182);
                if(st.t1ee8!=pr.t1ee8)printf(" t1ee8=%08x",st.t1ee8);
                printf("\n"); fflush(stdout); pr=st;
            }
        }
        return 0;
    }
    printf("unknown cmd\n");return 1;
}
