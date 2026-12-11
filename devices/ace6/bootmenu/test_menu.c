/* Invoke the actual EFI entry with standard services recorded by a fake firmware. */
#define ACE6_HOST_FIXTURE 1
#include "menu.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static uint16_t order_[4],current_,next_;static uint8_t secure_,setup_;
static int writes,resets,watchdog,have_next,fail_write,bad_read,duplicate,bad_dp;
static int wrong_menu,wrong_android,same_devices,changed_args;
static uint8_t menu_bytes[180],android_bytes[180],xnu_bytes[180];
static int readpos;static const char *keys;
static const char16 *android_name=W("PLQ110 Android A"),*xnu_name=W("PLQ110 XNU");
static int eq(const char16 *a,const char16 *b){while(*a && *a==*b){a++;b++;}return *a==*b;}
static efi_status emit(void *buf,uint64_t *len,const void *src,unsigned n){
 if(*len<n){*len=n;return ERR(5);}memcpy(buf,src,n);*len=n;return 0;
}
/* A synthetic UEFI GPT hard-drive path, different partition GUID per role.
 * Optional data is deliberately present: identical paths/labels but altered
 * launch arguments must not gain authority. No device or test key is used. */
static unsigned blob(uint8_t *opt,const char16 *label,unsigned slot){
 memset(opt,0,180);opt[0]=1;opt[4]=46;unsigned j=6;
 do{uint16_t x=*label;opt[j++]=x&255;opt[j++]=x>>8;}while(*label++);
 unsigned k=j;opt[k]=4;opt[k+1]=1;opt[k+2]=42;opt[k+4]=slot;
 opt[k+9]=0x20;opt[k+17]=0x40;opt[k+24]=slot;opt[k+39]=0xf1;
 opt[k+40]=2;opt[k+41]=2;opt[k+42]=0x7f;opt[k+43]=0xff;opt[k+44]=4;
 opt[k+46]=0x5a;return k+47;
}
static efi_status read_(const char16 *n,const efi_guid *g,uint32_t *attr,uint64_t *z,void *out){
 (void)g;(void)attr;
 if(eq(n,W("BootCurrent")))return emit(out,z,&current_,2);
 if(eq(n,W("BootOrder")))return emit(out,z,order_,sizeof(order_));
 if(eq(n,W("SecureBoot")))return emit(out,z,&secure_,1);
 if(eq(n,W("SetupMode")))return emit(out,z,&setup_,1);
 if(eq(n,W("BootNext"))){if(!have_next)return ERR(14);uint16_t val=next_+bad_read;return emit(out,z,&val,2);}
 const char16 *label=eq(n,W("Boot0001"))?W("PLQ110 Menu B"):eq(n,W("Boot0002"))?android_name:
   eq(n,W("Boot0003"))?xnu_name:eq(n,W("Boot0004"))?(duplicate?android_name:W("Recovery")):NULL;
 if(!label)return ERR(14);
 unsigned path=eq(n,W("Boot0001"))?(wrong_menu?2:1):
    eq(n,W("Boot0002"))?(wrong_android?3:same_devices?1:2):eq(n,W("Boot0003"))?3:4;
 uint8_t opt[180];unsigned len=blob(opt,label,path);
 if(bad_dp)opt[len-3]=3;
 if(changed_args&&eq(n,W("Boot0002")))opt[len-1]^=1;
 return emit(out,z,opt,len);
}
static efi_status write_(const char16 *n,const efi_guid *g,uint32_t attr,uint64_t z,void *buf){
 assert(eq(n,W("BootNext")) && g==&global_guid && attr==7 && z==2);
 writes++;if(fail_write)return ERR(8);next_=*(uint16_t *)buf;have_next=1;return 0;
}
static void reset_(int type,efi_status r,uint64_t z,void *p){assert(type==0&&!r&&!z&&!p);resets++;}
static efi_status wait_(uint64_t n,void **e,uint64_t *i){assert(n==1&&*e);*i=0;return keys[readpos]?0:ERR(7);}
static efi_status key_(input *i,key_t_efi *k){(void)i;unsigned c=(unsigned char)keys[readpos++];k->scan=c=='^'?1:c=='v'?2:0;k->ch=k->scan?0:c;return 0;}
static efi_status print_(efi_text_output *c,const char16 *s){(void)c;(void)s;return 0;}
static efi_status dog_(uint64_t t,uint64_t c,uint64_t z,char16 *p){assert(!t&&!c&&!z&&!p);watchdog++;return 0;}
static efi_runtime_services rt;static efi_boot_services bs;static efi_system_table sys;static input con;static efi_text_output out_;
static void clean(const char *s){
 wrong_menu=wrong_android=same_devices=changed_args=0;
 routes.menu_b=(route_pin){menu_bytes,blob(menu_bytes,W("PLQ110 Menu B"),1)};
 routes.android_a=(route_pin){android_bytes,blob(android_bytes,android_name,2)};
 routes.xnu=(route_pin){xnu_bytes,blob(xnu_bytes,xnu_name,3)};
 keys=s;readpos=0;writes=resets=watchdog=have_next=fail_write=bad_read=duplicate=bad_dp=0;
 secure_=1;setup_=0;current_=1;next_=0;for(int i=0;i<4;i++)order_[i]=i+1;
 rt.get_variable=(void *)read_;rt.set_variable=(void *)write_;rt.reset_system=reset_;
 bs.wait_for_event=(void *)wait_;bs.set_watchdog_timer=dog_;
 con.read=key_;con.event=&con;out_.output_string=print_;
 sys.rt=&rt;sys.bs=&bs;sys.con_in=&con;sys.con_out=&out_;
}
static void run(void){(void)efi_main(0,&sys);}
int main(void){
 clean("");run();assert(watchdog==1&&!writes&&!resets);
 clean("\r\033");run();assert(!writes&&!resets);
 clean("\r\r");run();assert(next_==2&&writes==1&&resets==1&&order_[0]==current_);
 clean("v\r\r");run();assert(next_==3&&writes==1&&resets==1&&order_[0]==1);
 clean("2\r1\r\033");run();assert(!writes&&!resets);
 clean("\r\r\033");have_next=1;next_=4;run();assert(!writes&&!resets&&next_==4);
 clean("\r\r\033");secure_=0;run();assert(!writes&&!resets);
 clean("\r\r\033");setup_=1;run();assert(!writes&&!resets);
 clean("\r\r\033");order_[0]=2;run();assert(!writes&&!resets);
 clean("\r\r\033");duplicate=1;run();assert(!writes&&!resets);
 clean("\r\r\033");bad_dp=1;run();assert(!writes&&!resets);
 clean("\r\r\033");fail_write=1;run();assert(writes==1&&!resets);
 clean("\r\r");bad_read=1;run();assert(writes==1&&!resets);
 clean("2\r\r");sys.rt=0;run();assert(!writes&&!resets);
 clean("\r\r\033");routes=(board_routes){0};run();assert(!writes&&!resets);
 clean("\r\r\033");wrong_menu=1;run();assert(!writes&&!resets);
 clean("\r\r\033");wrong_android=1;run();assert(!writes&&!resets);
 clean("\r\r\033");changed_args=1;run();assert(!writes&&!resets);
 clean("\r\r\033");same_devices=1;routes.android_a.len=blob(android_bytes,android_name,1);run();assert(!writes&&!resets);
 clean("2\r\r\033");routes.xnu=(route_pin){0};run();assert(!writes&&!resets);
 clean("1\r\r");routes.xnu=(route_pin){0};run();assert(next_==2&&writes==1&&resets==1);
 puts("21 EFI-entry scenarios passed");
}
