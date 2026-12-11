#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <IOKit/IOKitLib.h>
#include <objc/runtime.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <mach/mach_time.h>
#include <atomic>
#include "NativeBridgeMetalFrontend.h"
static unsigned missing_calls;
static void missing(const char *c,const char *m){++missing_calls;std::printf("ACE6 METAL FRONTEND MISSING class=%s selector=%s\n",c,m);}
static int run(){
 Class base=objc_getClass("_MTLDevice");const size_t bytes=base?class_getInstanceSize(base):0;
 std::printf("ACE6 METAL FRONTEND ABI bytes=%zu expected=528\n",bytes);if(bytes!=528)return 1;
 id<MTLDevice> device=native_bridge_metal_open("/redwood/lib/libvulkan_freedreno.dylib","/tmp/ace6-m2v-cache",0,missing);
 if(!device||![[device name] containsString:@"830"]||![device conformsToProtocol:@protocol(MTLDevice)])return 2;
 std::printf("ACE6 METAL FRONTEND DEVICE class=%s name=%s\n",object_getClassName(device),[[device name] UTF8String]);
 id<MTLBuffer> buffer=[device newBufferWithLength:1048576 options:MTLResourceStorageModeShared];
 if(!buffer||buffer.length!=1048576||!buffer.contents||![buffer conformsToProtocol:@protocol(MTLBuffer)])return 3;
 buffer.label=@"Ace6 frontend memory";if(![buffer.label isEqualToString:@"Ace6 frontend memory"])return 4;
 auto *p=static_cast<volatile uint32_t *>(buffer.contents);uint64_t hash=0xcbf29ce484222325ULL;
 for(unsigned n=0;n<262144;++n)p[n]=(n*17u)^0x4d544c31u;
 for(unsigned n=0;n<262144;++n){const uint32_t v=p[n];if(v!=((n*17u)^0x4d544c31u))return 5;for(unsigned k=0;k<4;++k)hash=(hash^((v>>(8*k))&255))*0x100000001b3ULL;}
 id<MTLCommandQueue> queue=[device newCommandQueue];if(!queue||![queue conformsToProtocol:@protocol(MTLCommandQueue)])return 6;
 id<MTLCommandBuffer> command=[queue commandBuffer];if(!command||command.status!=MTLCommandBufferStatusNotEnqueued||![command conformsToProtocol:@protocol(MTLCommandBuffer)])return 7;

 for(unsigned round=0;round<2;++round){
  id<MTLCommandBuffer> work=[queue commandBuffer];id<MTLBlitCommandEncoder> blit=[work blitCommandEncoder];if(!work||!blit)return 10;
  if(round==0)[blit fillBuffer:buffer range:NSMakeRange(65536,65536) value:0x6a];
  else [blit copyFromBuffer:buffer sourceOffset:65536 toBuffer:buffer destinationOffset:262144 size:65536];
  [blit endEncoding];[work commit];mach_timebase_info_data_t tb{};mach_timebase_info(&tb);const uint64_t began=mach_absolute_time();
  for(;;){const auto status=work.status;if(status==MTLCommandBufferStatusCompleted)break;if(status==MTLCommandBufferStatusError){std::printf("ACE6 METAL BLIT ERROR %s\n",[[work.error description] UTF8String]);return 11;}if((mach_absolute_time()-began)*tb.numer/tb.denom>15000000000ULL)return 12;usleep(1000);}
  const auto *out=static_cast<const volatile uint32_t *>(buffer.contents);uint64_t result=0xcbf29ce484222325ULL;
  for(unsigned n=0;n<262144;++n){const bool changed=(n>=16384&&n<32768)||(round&&n>=65536&&n<81920);const uint32_t expected=changed?0x6a6a6a6au:((n*17u)^0x4d544c31u),value=out[n];if(value!=expected){std::printf("ACE6 METAL BLIT MISMATCH round=%u offset=%u expected=%x actual=%x\n",round,n*4,expected,value);return 13;}for(unsigned k=0;k<4;++k)result=(result^((value>>(8*k))&255))*0x100000001b3ULL;}
  std::printf("ACE6 METAL BLIT ROUND PASS round=%u bytes=1048576 changed=65536 fnv=%llx status=%lu\n",round,(unsigned long long)result,(unsigned long)work.status);
 }
 char problem[1024]{};const uint64_t problems=native_bridge_metal_first_problem(problem,sizeof problem);if(problem[0]||missing_calls){std::printf("ACE6 METAL FRONTEND PROBLEM count=%llu text=%s\n",(unsigned long long)problems,problem);return 8;}
 std::printf("ACE6 METAL FRONTEND DIAGNOSTICS notes=%llu real-error=0 missing=%u\n",(unsigned long long)problems,missing_calls);
 std::printf("ACE6 METAL FRONTEND BUFFER bytes=1048576 words=262144 fnv=%llx queue=1 uncommitted=1\n",(unsigned long long)hash);return 0;
}
int main(){setvbuf(stdout,nullptr,_IONBF,0);if(geteuid())return 1;setenv("TU_DARWIN_SERVICE","Ace6NativeVmDiagnostic",1);setenv("TU_DARWIN_OPEN_TYPE","2",1);setenv("TU_DARWIN_BO_CACHE","0",1);setenv("MESA_SHADER_CACHE_DISABLE","true",1);setenv("METAL2VULKAN_SHADER_CACHE_OPTIONAL","1",1);
 for(unsigned n=0;;++n){io_service_t service=IOServiceGetMatchingService(MACH_PORT_NULL,IOServiceNameMatching("Ace6NativeVmDiagnostic"));if(service){IOObjectRelease(service);break;}if(n==600)return 2;usleep(100000);}
 int status=0;@autoreleasepool{status=run();}if(status)std::printf("ACE6 METAL BLIT FAILED stage=%d\n",status);else std::puts("ACE6 METAL BLIT PASS; Metal fill/copy and full guards verified; process exit follows.");_exit(status);
}
