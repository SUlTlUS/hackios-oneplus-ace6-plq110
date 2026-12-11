"""Package the reviewed local backend memory patch for native XNU compilation."""
from pathlib import Path
import hashlib,json,re,sys
port=Path(__file__).resolve().parents[1];root=port.parents[2]
native_client='--native-client-diagnostic' in sys.argv
native_vm='--native-vm-diagnostic' in sys.argv or native_client
source=Path('/home/hakios/build/ace6-a830-native16-v8/driver' if native_vm else '/home/hakios/build/ace6-a830-native16-v3/driver')
out=port/'drivers/gpu';records={};inputs={}
kit=root/'references/UniXNU-A830-kitset/kits'
roots=[source,source/'platform/sm8750',kit/'ArmSmmu4K',kit/'AdrenoPM4',root/'references/UniXNU-main/kits/Sm8750Platform']
def package(file):
 seen=set()
 def inline(p):
  p=p.resolve()
  if p in seen:return '/* Already included: '+p.name+' */'+chr(10)
  seen.add(p);data=p.read_text();inputs[str(p)]=hashlib.sha256(p.read_bytes()).hexdigest();result=[]
  # Flattened headers otherwise acquire the main file's unused-static warning.
  # Annotate header helpers only, preserving their bodies and source files.
  if p.suffix=='.h':data=data.replace('static inline ','static __attribute__((unused)) inline ')
  for line in data.splitlines(keepends=True):
   if line.strip()=='#pragma once':continue
   match=re.match(r'\s*#\s*include\s+"([^"]+)"',line)
   if match:
    name=match[1];candidates=[p.parent/name]+[r/name for r in roots];target=next((q for q in candidates if q.is_file()),None)
    if target:result.append(inline(target));continue
   result.append(line)
  return '/* Input: '+str(p)+' */'+chr(10)+''.join(result)+chr(10)
 return '#define NATIVE_ADRENO_XNU16K 1'+chr(10)+('#define HAKIOS_ACE6_GPU_NATIVE_VM 1'+chr(10) if native_vm else '')+('#define HAKIOS_ACE6_GPU_NATIVE_CLIENT 1'+chr(10) if native_client else '')+inline(file)
for name,file in [('hakios.ace6_gpu_memory.cpp',source/'NativeAdrenoMemory.cpp'),('hakios.ace6_gpu_cpu.cpp',source/'NativeAdrenoCpu.cpp')]:
 target=out/name;target.write_text(package(file));records[name]=hashlib.sha256(target.read_bytes()).hexdigest()
target=out/'hakios.ace6_gpu_memory_probe.cpp';probe=port/'gpu/XnuNativeMemoryProbe.cpp.inc'
target.write_text(package(source/'NativeAdrenoMemory.h')+probe.read_text());inputs[str(probe)]=hashlib.sha256(probe.read_bytes()).hexdigest();records[target.name]=hashlib.sha256(target.read_bytes()).hexdigest()
context=port/'gpu/XnuSmmuContextMemory.cpp.inc';abi=port/'gpu/SmmuContextMemory.h'
gmu=port/'gpu/GmuStage.h'
live=port/'gpu/GmuLiveMemory.h'
hfi=port/'gpu/HfiProtocol.h'
with target.open('a') as f:f.write(chr(10)+hfi.read_text().replace('#pragma once','')+chr(10))
with target.open('a') as f:f.write(chr(10)+abi.read_text().replace('#pragma once','')+chr(10)+gmu.read_text().replace('#pragma once','').replace('static inline ','static __attribute__((unused)) inline ')+chr(10)+live.read_text().replace('#pragma once','').replace('#include "GmuStage.h"','/* GMU view inlined above. */').replace('static inline ','static __attribute__((unused)) inline ')+chr(10)+context.read_text().replace('#include "SmmuContextMemory.h"','/* ABI inlined above. */').replace('#include "GmuStage.h"','/* GMU view inlined above. */').replace('#include "GmuLiveMemory.h"','/* Live memory inlined above. */'))
data=target.read_text().replace('#include "CpMemoryService.h"',package(port/'gpu/CpMemoryService.h'))
data=data.replace('#include "HfiProtocol.h"','/* HFI ABI inlined above. */');target.write_text(data)
for q in [context,abi,gmu,live,hfi]:inputs[str(q)]=hashlib.sha256(q.read_bytes()).hexdigest()
with target.open('a') as f:f.write(chr(10)+package(port/'gpu/XnuZapService.cpp.inc'))
with target.open('a') as f:f.write(chr(10)+package(port/'gpu/XnuCpMemoryService.cpp.inc'))
records[target.name]=hashlib.sha256(target.read_bytes()).hexdigest()
if native_vm:
 for name,files in [
  ('hakios.ace6_gpu_native_vm.cpp',[port/'gpu/XnuNativeVmService.cpp.inc']),
  ('hakios.ace6_gpu_native_vm_core.cpp',[source/'NativeAdrenoSmmuMemory.cpp',source/'NativeAdrenoVm.cpp']),
  ('hakios.ace6_gpu_native_vm_live.c',[kit/'ArmSmmu4K/ArmSmmu4KLive.c']),
  ('hakios.ace6_gpu_native_vm_program.c',[kit/'ArmSmmu4K/ArmSmmu4KProgram.c']),
  ('hakios.ace6_gpu_native_vm_streams.c',[kit/'ArmSmmu4K/ArmSmmu4KStreams.c'])
 ]:
  f=out/name;f.write_text(chr(10).join(package(p) for p in files));records[name]=hashlib.sha256(f.read_bytes()).hexdigest()

if native_client:
 # S0 already links the unchanged Ring and the two PM4 header builders.
 # Remove only prior generator-owned duplicate outputs, after digest checks.
 previous=out/'native-memory-source-manifest.json'
 old_outputs=json.loads(previous.read_text())['outputs'] if previous.exists() else {}
 for name in ['hakios.ace6_gpu_native_client_ring.cpp','hakios.ace6_gpu_native_client_pm4.c']:
  f=out/name
  if f.exists():
   assert f.parent.resolve()==out.resolve() and hashlib.sha256(f.read_bytes()).hexdigest()==old_outputs.get(name),'Unexpected duplicate output drift: '+name
   f.unlink()
 for name,file in [
  ('hakios.ace6_gpu_native_client_iokit.cpp',port/'gpu/XnuNativeClientIokit.cpp.inc'),
  ('hakios.ace6_gpu_native_client_boot.cpp',port/'gpu/XnuNativeClientBootstrap.cpp.inc'),
  ('hakios.ace6_gpu_native_client_submit.cpp',source/'NativeAdrenoSubmit.cpp'),
  ('hakios.ace6_gpu_native_client_core.cpp',source/'NativeAdrenoUserClient.cpp'),
  ('hakios.ace6_gpu_native_client_timer.cpp',source/'NativeAdrenoTimer.cpp')]:
  f=out/name;f.write_text(package(file));records[name]=hashlib.sha256(f.read_bytes()).hexdigest()

(out/'native-memory-source-manifest.json').write_text(json.dumps({'profile':'NATIVE_ADRENO_XNU16K','source_revision':'1a1321056ffc5428ae925f4680093718b46ca7c2','patch':('gpu/patches/a830-native16k-client-final-v2.patch' if native_vm else 'gpu/patches/a830-native16k-memory.patch'),'source_backend':str(source),'native_vm_diagnostic':native_vm,'native_client_diagnostic':native_client,'gpu_execution_permitted':False,'outputs':records,'inputs':inputs,'gpu_hardware_enabled':False},indent=2)+chr(10))
print('Generated native16 backend CPU/memory/probe sources; no accelerator or GPU startup')
