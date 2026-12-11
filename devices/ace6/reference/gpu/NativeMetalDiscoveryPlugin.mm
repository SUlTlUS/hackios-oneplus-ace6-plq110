// SPDX-License-Identifier: MIT
// Discovery wrapper for the pinned AdrenoMetal frontend, not its original
// platform's vendor-service/scanout wrapper. Metal creates this class itself.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <IOKit/IOKitLib.h>
#include <sys/sysctl.h>
#include <objc/runtime.h>
#include <dispatch/dispatch.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
#include "NativeBridgeMetalFrontend.h"
#include "MetalDiscoveryPolicy.h"
#include "DesktopRenderWire.h"
@interface _MTLDevice : NSObject
@end
@interface NativeAdrenoMetalDevice : _MTLDevice
- (id)initWithAcceleratorPort:(unsigned)port;
@end
static uint64_t opened_registry;
static unsigned opens;
static std::atomic<unsigned> missing_calls;
static bool desktop;
static constexpr char desktop_metallib[]="/redwood/share/ca-share/QuartzCore-default.metallib";
static void missing(const char *cls,const char *method){
 const unsigned count=++missing_calls;
 if(!desktop)std::printf("ACE6 SYSTEM METAL MISSING %s %s\n",cls,method);
 else if(count<=12)std::fprintf(stderr,"ACE6 DESKTOP METAL MISSING pid=%d %s %s\n",getpid(),cls,method);
}
static void desktop_sample(unsigned tick){
 if(tick>24)return;
 dispatch_after(dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC),
                dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
  char status[512]{},formats[256]{};
  native_bridge_metal_status(status,sizeof(status));
  native_bridge_metal_formats(formats,sizeof(formats));
  std::fprintf(stderr,"ACE6 DESKTOP METAL SAMPLE pid=%d tick=%u missing=%u %s | %s\n",
               getpid(),tick,missing_calls.load(),status,formats);
  desktop_sample(tick+1);
 });
}
extern "C" uint64_t ace6_metal_discovery_registry(){return opened_registry;}
extern "C" unsigned ace6_metal_discovery_opens(){return opens;}
extern "C" unsigned ace6_metal_discovery_missing(){return missing_calls;}
@implementation NativeAdrenoMetalDevice
- (id)initWithAcceleratorPort:(unsigned)port {
 // ARC releases an initializer's self even when an early refusal returns nil.
 // _MTLDevice dealloc requires the base initializer to have run first.
 self=[super init];if(!self)return nil;
 char args[2048]{};size_t size=sizeof(args)-1;
 const char *process=getprogname();
 if(sysctlbyname("kern.bootargs",args,&size,nullptr,0)||!Ace6MetalDiscoveryEnabled(args,process))return nil;
 const bool system_desktop=Ace6DesktopMetalEnabled(args,process);
 Class base=objc_getClass("_MTLDevice");
 if(!port||!base||class_getInstanceSize(base)!=528)return nil;
 uint64_t registry=0;if(IORegistryEntryGetRegistryEntryID(port,&registry)||!registry)return nil;
 if(system_desktop&&(!Ace6MetalBootToken(args,"ca_metallib=/redwood/share/ca-share/QuartzCore-default.metallib")||
                    access(desktop_metallib,R_OK)!=0)){
  std::fprintf(stderr,"ACE6 DESKTOP METAL FALLBACK pid=%d reason=quartzcore-library-unavailable\n",getpid());
  return nil;
 }
 desktop=system_desktop;
 if(system_desktop){setenv("ACE6_DESKTOP_METAL","1",1);setenv("NMB_LOG_STDERR","1",1);}
 setenv("TU_DARWIN_SERVICE","Ace6NativeVmDiagnostic",1);
 setenv("TU_DARWIN_OPEN_TYPE",system_desktop?ACE6_DESKTOP_RENDER_TYPE_TEXT:"2",1);
 setenv("TU_DARWIN_BO_CACHE","0",1);setenv("MESA_SHADER_CACHE_DISABLE","true",1);
 setenv("METAL2VULKAN_SHADER_CACHE_OPTIONAL","1",1);setenv("TU_DEBUG","sysmem,noubwc,nocb",1);
 id device=native_bridge_metal_open("/redwood/lib/libvulkan_freedreno.dylib","/tmp/ace6-m2v-cache",registry,missing);
 if(system_desktop){
  std::fprintf(stderr,"ACE6 DESKTOP METAL DEVICE pid=%d registry=%llu opened=%d\n",getpid(),
               (unsigned long long)registry,device!=nil);
  if(device&&!opens)desktop_sample(1);
 }
 if(device){opened_registry=registry;++opens;}
 std::printf("ACE6 SYSTEM METAL PLUGIN port=%u registry=%llu opens=%u device=%s\n",port,(unsigned long long)registry,opens,device?[[device name] UTF8String]:"nil");
 return device;
}
@end
