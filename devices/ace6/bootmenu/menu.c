/* Standalone UEFI application. Delegate OS loading to the platform Boot Manager.
 * No raw storage, slot manipulation, embedded kernel or custom signature policy. */
#include "efi.h"
#define W(s) ((const char16 *)L##s)
#define ERR(n) (EFI_ERROR_BIT | (n))
#define VAR_ATTR 7u
#define MAX_ORDER 128
#define OPT_CAP 4096
static const efi_guid global_guid = {0x8be4df61,0x93ca,0x11d2,{0xaa,0x0d,0,0xe0,0x98,3,0x2b,0x8c}};
typedef efi_status (*get_t)(const char16 *,const efi_guid *,uint32_t *,uint64_t *,void *);
typedef efi_status (*set_t)(const char16 *,const efi_guid *,uint32_t,uint64_t,void *);
typedef struct {uint16_t scan, ch;} key_t_efi;
typedef struct input input;
struct input {void *reset; efi_status (*read)(input *,key_t_efi *); void *event;};
typedef efi_status (*wait_t)(uint64_t,void **,uint64_t *);
static uint16_t le16(const uint8_t *p){return (uint16_t)(p[0]|((uint16_t)p[1]<<8));}
static int equal16(const uint8_t *s,unsigned n,const char16 *name){
 unsigned i=0;while(name[i] && i<n && le16(s+2*i)==name[i])++i;
 return i==n && !name[i];
}
/* EFI_LOAD_OPTION. Match labels only if the entry is active, boot category,
 * and has a bounded, structurally complete, single-device path. */
static int option_matches(const uint8_t *o,unsigned n,const char16 *name){
 if(n<12 || !(o[0]&1) || (o[1]&0x1f))return 0;
 unsigned pathlen=le16(o+4),i=6;
 while(i+1<n && le16(o+i))i+=2;
 if(i+1>=n || !equal16(o+6,(i-6)/2,name))return 0;
 i+=2;if(pathlen<8 || pathlen>n-i)return 0;
 unsigned start=i,end=i+pathlen;
 while(i+4<=end){
  unsigned l=le16(o+i+2);if(l<4||l>end-i)return 0;
  if(o[i]==0x7f)return i!=start && o[i+1]==0xff && l==4 && i+4==end;
  i+=l;
 }
 return 0;
}
/* Pins are complete, platform-verified EFI_LOAD_OPTION blobs, including optional
 * data. A human-readable label, slot bit or a generic reset is not a route.
 * Production deliberately has no pins until the actual OEM paths are proven.
 * The test fixture exists only in the native, non-firmware build. */
typedef struct {const uint8_t *data;unsigned len;} route_pin;
typedef struct {route_pin menu_b, android_a, xnu;} board_routes;
#if defined(ACE6_HOST_FIXTURE) && !defined(_WIN32)
static board_routes routes;
#else
static const board_routes routes={0};
#endif
static int pinned(const uint8_t *v,unsigned n,route_pin pin){
 if(!pin.data || !pin.len || pin.len!=n || n>OPT_CAP)return 0;
 for(unsigned i=0;i<n;i++)if(v[i]!=pin.data[i])return 0;
 return 1;
}
static int same_path(const uint8_t *a,const uint8_t *b){
 /* Called only on option_matches-validated records. */
 unsigned an=le16(a+4),bn=le16(b+4),i=6,j=6;
 if(an!=bn)return 0;
 while(le16(a+i))i+=2;
 while(le16(b+j))j+=2;
 for(unsigned k=0;k<an;k++)if(a[i+2+k]!=b[j+2+k])return 0;
 return 1;
}
static void boot_name(uint16_t id,char16 n[9]){
 const char16 *h=W("0123456789ABCDEF");n[0]='B';n[1]='o';n[2]='o';n[3]='t';n[8]=0;
 for(unsigned i=0;i<4;i++)n[7-i]=h[(id>>(i*4))&15];
}
static efi_status readvar(efi_system_table *st,const char16 *n,void *d,uint64_t *size){
 return ((get_t)st->rt->get_variable)(n,&global_guid,0,size,d);
}
static int exact(efi_system_table *s,const char16 *n,void *p,uint64_t size){
 uint64_t z=size;return readvar(s,n,p,&z)==0 && z==size;
}
static int target(efi_system_table *s,int choice,uint16_t *result){
 uint16_t order[MAX_ORDER],current,next;uint8_t secure,setup;uint64_t n=sizeof(order),z=sizeof(next);
 if(!exact(s,W("SecureBoot"),&secure,1)||secure!=1||!exact(s,W("SetupMode"),&setup,1)||setup!=0)return 0;
 if(!exact(s,W("BootCurrent"),&current,2)||readvar(s,W("BootOrder"),order,&n)!=0||
    n<4||(n%2)||n>sizeof(order)||order[0]!=current)return 0;
 if(readvar(s,W("BootNext"),&next,&z)!=ERR(14))return 0;
 const char16 *requested=choice?W("PLQ110 XNU"):W("PLQ110 Android A");
 route_pin requested_pin=choice?routes.xnu:routes.android_a;
 int found=0;static uint8_t opt[OPT_CAP];char16 name[9];
 boot_name(current,name);z=sizeof(opt);
 if(!routes.menu_b.len||!requested_pin.len||readvar(s,name,opt,&z)!=0||z>sizeof(opt)||
    !option_matches(opt,(unsigned)z,W("PLQ110 Menu B"))||
    !pinned(opt,(unsigned)z,routes.menu_b))return 0;
 for(unsigned i=1;i<n/2;i++){
  boot_name(order[i],name);z=sizeof(opt);efi_status r=readvar(s,name,opt,&z);
  if(r!=0||z>sizeof(opt))return 0;
  if(option_matches(opt,(unsigned)z,requested)){
   if(found||order[i]==current||!pinned(opt,(unsigned)z,requested_pin)||
      same_path(routes.menu_b.data,opt))return 0;
   *result=order[i];found=1;
  }
 }
 return found;
}
static void say(efi_system_table *s,const char16 *v){s->con_out->output_string(s->con_out,v);}
efi_status EFIAPI efi_main(efi_handle image,efi_system_table *s){
 (void)image;
 if(!s||!s->bs||!s->rt||!s->con_in||!s->con_out||!s->con_out->output_string)return ERR(3);
 input *in=(input *)s->con_in;
 if(!in->read||!in->event||!s->bs->wait_for_event||!s->bs->set_watchdog_timer||
    !s->rt->get_variable||!s->rt->set_variable||!s->rt->reset_system){
   say(s,W("PLQ110: firmware menu services unavailable.\r\n"));return ERR(3);
 }
 if(s->bs->set_watchdog_timer(0,0,0,0)!=0)return ERR(3);
 int choice=0,armed=0;uint16_t armed_id=0;
 say(s,W("\r\nXNU loader / OnePlus Ace 6\r\nUp/Down or 1/2 selects; Enter confirms twice. Esc returns.\r\n> Android A\r\n"));
 for(;;){
  uint64_t event=0;key_t_efi key={0,0};
  if(((wait_t)s->bs->wait_for_event)(1,&in->event,&event)!=0)return ERR(7);
  if(in->read(in,&key)!=0)continue;
  if(key.scan==23||key.ch==27)return 0;
  if(key.scan==1||key.scan==2||key.ch=='1'||key.ch=='2'){
   choice=(key.ch=='1')?0:(key.ch=='2')?1:!choice;
   armed=0;say(s,choice?W("> XNU\r\n"):W("> Android A\r\n"));continue;
  }
  if(key.ch!=13)continue;
  uint16_t id=0;
  if(!target(s,choice,&id)){armed=0;say(s,W("Unavailable: no verified handoff from menu B to this target. No reboot.\r\n"));continue;}
  if(!armed || armed_id!=id){armed=1;armed_id=id;say(s,W("Enter again to boot once, or change selection.\r\n"));continue;}armed=0;
  if(((set_t)s->rt->set_variable)(W("BootNext"),&global_guid,VAR_ATTR,2,&id)!=0){say(s,W("BootNext rejected; staying in menu.\r\n"));continue;}
  uint16_t check=0;
  if(!exact(s,W("BootNext"),&check,2)||check!=id){say(s,W("BootNext readback failed; no reset requested.\r\n"));return ERR(7);}
  s->rt->reset_system(0,0,0,0);
  say(s,W("Firmware reset returned; check BootNext before retrying.\r\n"));return ERR(7);
 }
}
