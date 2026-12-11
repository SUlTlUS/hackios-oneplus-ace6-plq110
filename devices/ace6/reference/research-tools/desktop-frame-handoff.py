"""Connect Metal target ownership to the ACE6 framebuffer presenter."""


def edit(source, before, after):
    assert source.count(before) == 1, before
    return source.replace(before, after)


def gpu(source):
    anchor = 'extern "C" IOReturn ace6_native_client_iokit_start(const Ace6NativeClientIokitPlatform *platform){'
    return edit(source, anchor, '''extern "C" bool Ace6DesktopPresentCaller(task_t task) {
 return task==current_task() && desktopRenderCaller(task);
}

''' + anchor)


def surface_header(source):
    anchor = '\tstruct minisurf_result          info;'
    source = edit(source, anchor, '''	uint32_t                        desktopWriters, desktopReaders;
	bool                            desktopInvalid;
''' + anchor)
    anchor = 'MiniIOSurface * MiniIOSurfaceCreateSimple('
    return edit(source, anchor, '''bool            MiniIOSurfaceAcquireDesktopRead(MiniIOSurface **, unsigned, uint64_t deadline);
void            MiniIOSurfaceReleaseDesktopRead(MiniIOSurface **, unsigned);
''' + anchor)


def surface(source):
    source = edit(source, '#include <kern/thread_call.h>', '#include <kern/thread_call.h>\n#include <kern/clock.h>')
    anchor = '\tkSurfaceMethodSetOwnershipIdentity = 44,'
    source = edit(source, anchor, anchor + '''
	kSurfaceMethodDesktopBegin      = 0xace601,
	kSurfaceMethodDesktopFinish     = 0xace602,''')
    anchor = 'static uint32_t         gSurfaceNext = 1;'
    source = edit(source, anchor, '''static uint8_t          gDesktopWake;
extern "C" bool Ace6DesktopPresentCaller(task_t task);
''' + anchor)
    anchor = 'class IOCoreSurfaceRoot : public IOService'
    source = edit(source, anchor, '''// The render server announces writes before committing them. Display reads
// and new GPU writes are mutually exclusive; waiting for a GPU writer is
// done only on the framebuffer worker, after freeing the swap queue slot.
bool
MiniIOSurfaceAcquireDesktopRead(MiniIOSurface **surfaces, unsigned count, uint64_t deadline)
{
	IOLockLock(gSurfaceLock);
	for (;;) {
		bool waiting = false, invalid = false;
		for (unsigned i = 0; i < count; i++) {
			if (!surfaces[i]) continue;
			waiting |= surfaces[i]->desktopWriters != 0;
			invalid |= surfaces[i]->desktopWriters == 0 && surfaces[i]->desktopInvalid;
		}
		if (invalid || (waiting && mach_absolute_time() >= deadline)) {
			IOLockUnlock(gSurfaceLock);
			return false;
		}
		if (!waiting) break;
		IOLockSleepDeadline(gSurfaceLock, &gDesktopWake, deadline, THREAD_UNINT);
	}
	for (unsigned i = 0; i < count; i++) if (surfaces[i]) ++surfaces[i]->desktopReaders;
	IOLockUnlock(gSurfaceLock);
	return true;
}

void
MiniIOSurfaceReleaseDesktopRead(MiniIOSurface **surfaces, unsigned count)
{
	IOLockLock(gSurfaceLock);
	for (unsigned i = 0; i < count; i++) if (surfaces[i]) --surfaces[i]->desktopReaders;
	IOLockWakeup(gSurfaceLock, &gDesktopWake, false);
	IOLockUnlock(gSurfaceLock);
}

struct DesktopSurfaceJob {
	enum : unsigned { MaxTargets = 32, MaxJobs = 64 };
	uint64_t token = 0;
	unsigned count = 0;
	IOSurfaceSendRight *rights[MaxTargets]{};
	DesktopSurfaceJob *next = nullptr;
	~DesktopSurfaceJob() {
		for (unsigned i = 0; i < count; i++) rights[i]->release();
	}
	// Caller holds gSurfaceLock. Errors and disconnects never publish pixels.
	void end(bool valid) {
		for (unsigned i = 0; i < count; i++) {
			auto *s = rights[i]->surface;
			s->desktopInvalid |= !valid;
			--s->desktopWriters;
		}
	}
};

''' + anchor)
    anchor = '\tIOExternalTrap                  fTraps[kSurfaceTrapCount];'
    source = edit(source, anchor, anchor + '''
	DesktopSurfaceJob *fDesktopJobs = nullptr;
	uint64_t fDesktopToken = 0;
	unsigned fDesktopCount = 0;
	bool fDesktopAllowed = false, fDesktopClosing = false;
	IOReturn desktopBegin(IOExternalMethodArguments *args);
	IOReturn desktopFinish(IOExternalMethodArguments *args);
	void desktopClose();''')
    # Use a dedicated connection type so ordinary IOSurface opens do not need
    # to resolve the system executable path or query an entitlement.
    anchor = '\tfTask = owningTask;\n\treturn true;'
    source = edit(source, anchor, '''	fTask = owningTask;
	if (type == 0xace6) {
		fDesktopAllowed = Ace6DesktopPresentCaller(owningTask);
		if (!fDesktopAllowed) return false;
	}
	return true;''')
    anchor = 'IOReturn\nIOSurfaceRootUserClient::clientClose(void)\n{'
    source = edit(source, anchor, '''IOReturn
IOSurfaceRootUserClient::desktopBegin(IOExternalMethodArguments *args)
{
	if (!fDesktopAllowed || current_task() != fTask) return kIOReturnNotPermitted;
	const auto bytes = args->structureInputSize;
	const auto *ports = static_cast<const mach_port_name_t *>(args->structureInput);
	if (!ports || bytes == 0 || bytes % sizeof(*ports) || bytes / sizeof(*ports) > DesktopSurfaceJob::MaxTargets ||
	    args->scalarInputCount != 0 || args->scalarOutputCount != 1) return kIOReturnBadArgument;
	auto *job = new DesktopSurfaceJob;
	if (!job) return kIOReturnNoMemory;
	for (unsigned i = 0; i < bytes / sizeof(*ports); i++) {
		OSObject *obj = nullptr;
		const auto status = copyObjectForPortNameInTask(fTask, ports[i], &obj);
		auto *right = OSDynamicCast(IOSurfaceSendRight, obj);
		bool valid = status == kIOReturnSuccess && right && right->surface;
		for (unsigned j = 0; valid && j < job->count; j++)
			valid = job->rights[j]->surface != right->surface;
		if (!valid) {
			OSSafeReleaseNULL(obj);
			delete job;
			return kIOReturnBadArgument;
		}
		job->rights[job->count++] = right;
	}
	uint64_t deadline;
	clock_interval_to_deadline(30, NSEC_PER_MSEC, &deadline);
	IOReturn result = kIOReturnNoResources;
	IOLockLock(gSurfaceLock);
	while (!fDesktopClosing && fDesktopCount < DesktopSurfaceJob::MaxJobs && fDesktopToken != UINT64_MAX) {
		bool reading = false;
		for (unsigned i = 0; i < job->count; i++) reading |= job->rights[i]->surface->desktopReaders != 0;
		if (reading) {
			if (mach_absolute_time() >= deadline) { result = kIOReturnTimeout; break; }
			IOLockSleepDeadline(gSurfaceLock, &gDesktopWake, deadline, THREAD_UNINT);
			continue;
		}
		for (unsigned i = 0; i < job->count; i++) {
			auto *s = job->rights[i]->surface;
			if (s->desktopWriters++ == 0) s->desktopInvalid = false;
		}
		job->token = ++fDesktopToken;
		job->next = fDesktopJobs;
		fDesktopJobs = job;
		++fDesktopCount;
		args->scalarOutput[0] = job->token;
		result = kIOReturnSuccess;
		break;
	}
	IOLockUnlock(gSurfaceLock);
	if (result != kIOReturnSuccess) delete job;
	return result;
}

IOReturn
IOSurfaceRootUserClient::desktopFinish(IOExternalMethodArguments *args)
{
	if (!fDesktopAllowed || current_task() != fTask) return kIOReturnNotPermitted;
	if (args->scalarInputCount != 2 || !args->scalarInput[0] || args->scalarInput[1] > 1)
		return kIOReturnBadArgument;
	IOLockLock(gSurfaceLock);
	DesktopSurfaceJob **link = &fDesktopJobs;
	while (*link && (*link)->token != args->scalarInput[0]) link = &(*link)->next;
	auto *job = *link;
	if (job) {
		*link = job->next;
		--fDesktopCount;
		job->end(args->scalarInput[1] == 1);
		IOLockWakeup(gSurfaceLock, &gDesktopWake, false);
	}
	IOLockUnlock(gSurfaceLock);
	if (!job) return kIOReturnNotFound;
	delete job;
	return kIOReturnSuccess;
}

void
IOSurfaceRootUserClient::desktopClose()
{
	if (!fDesktopAllowed) return;
	IOLockLock(gSurfaceLock);
	fDesktopClosing = true;
	auto *jobs = fDesktopJobs;
	fDesktopJobs = nullptr;
	fDesktopCount = 0;
	for (auto *job = jobs; job; job = job->next) job->end(false);
	IOLockWakeup(gSurfaceLock, &gDesktopWake, false);
	IOLockUnlock(gSurfaceLock);
	while (jobs) {
		auto *next = jobs->next;
		delete jobs;
		jobs = next;
	}
}

''' + anchor + '\n\tdesktopClose();')
    anchor = 'IOSurfaceRootUserClient::free(void)\n{'
    source = edit(source, anchor, anchor + '\n\tdesktopClose();')
    anchor = '\tswitch (selector) {\n\tcase kSurfaceMethodInit:'
    return edit(source, anchor, '''	switch (selector) {
	case kSurfaceMethodDesktopBegin:
		return desktopBegin(args);
	case kSurfaceMethodDesktopFinish:
		return desktopFinish(args);
	case kSurfaceMethodInit:''')


def framebuffer(source):
    anchor = 'static TUNABLE(uint32_t, gFilter, "fb_filter", 2);'
    source = edit(source, anchor, anchor + '\nstatic TUNABLE(uint32_t, gDesktopMetalDisplay, "ace6_desktop_metal", 0);')
    source = edit(source, '\t\tunsettled = gFilter == 2 && !fFilterFrame;',
                  '\t\tunsettled = gDesktopMetalDisplay != 1 && gFilter == 2 && !fFilterFrame;')
    anchor = '\tfStatWaiting += mach_absolute_time() - began;\n\tbegan = ready = mach_absolute_time();'
    source = edit(source, anchor, '''	const auto popSwap = [&] {
		IOLockLock(fSwapLock);
		fSwapFirst = (fSwapFirst + 1) % SWAP_QUEUE;
		fSwapsWaiting--;
		IOLockWakeup(fSwapLock, &fSwapsWaiting, true);
		IOLockUnlock(fSwapLock);
	};
	const bool desktop = gDesktopMetalDisplay == 1;
	const bool desktopRead = desktop && !tracked;
	const uint64_t handoffBegan = mach_absolute_time();
	if (desktopRead) {
		popSwap();
		uint64_t deadline;
		clock_interval_to_deadline(120, NSEC_PER_MSEC, &deadline);
		if (!MiniIOSurfaceAcquireDesktopRead(surfaces, SWAP_LAYERS, deadline)) {
			hakios_tl("ACE6 DESKTOP DISPLAY RETAIN swap=%u wait_us=%llu layers=%u,%u,%u,%u\\n",
			    swapWord(swap, SWAP_ID), micros(mach_absolute_time() - handoffBegan),
			    swapWord(swap, SWAP_SURFACE(0)), swapWord(swap, SWAP_SURFACE(1)),
			    swapWord(swap, SWAP_SURFACE(2)), swapWord(swap, SWAP_SURFACE(3)));
			return;
		}
	}
	const uint64_t handoffWait = micros(mach_absolute_time() - handoffBegan);
''' + anchor)
    source = edit(source, '''	/* its turn has come: the swap after it may be handed over */
	IOLockLock(fSwapLock);
	fSwapFirst = (fSwapFirst + 1) % SWAP_QUEUE;
	fSwapsWaiting--;
	IOLockWakeup(fSwapLock, &fSwapsWaiting, true);
	IOLockUnlock(fSwapLock);''', '''	/* its turn has come: the swap after it may be handed over */
	if (!desktopRead) popSwap();''')
    source = edit(source, '''	static int desktop = -1;
	if (desktop < 0) {
		int value = 0;
		desktop = PE_parse_boot_argn("ace6_desktop_metal", &value, sizeof(value)) && value == 1;
	}
''', '')
    anchor = '\tif (recorded != NULL) {\n\t\trecord(recorded);\n\t}\n\tfSwapsShown++;'
    source = edit(source, anchor, anchor.replace('\tfSwapsShown++;',
                  '\tif (desktopRead) MiniIOSurfaceReleaseDesktopRead(surfaces, SWAP_LAYERS);\n\tfSwapsShown++;'))
    return edit(source, 'cpu_layers=%u,%u,%u,%u\\n",\n\t\t    swapWord(swap, SWAP_ID), micros(drawn), drawnSurfaces[0], drawnSurfaces[1],\n\t\t    drawnSurfaces[2], drawnSurfaces[3]);',
                'cpu_layers=%u,%u,%u,%u handoff_us=%llu\\n",\n\t\t    swapWord(swap, SWAP_ID), micros(drawn), drawnSurfaces[0], drawnSurfaces[1],\n\t\t    drawnSurfaces[2], drawnSurfaces[3], handoffWait);')


def frontend(source):
    anchor = '#import <IOSurface/IOSurfaceRef.h>'
    source = edit(source, anchor, anchor + '\n#import <IOKit/IOKitLib.h>')
    anchor = ' std::array<uint32_t,16> desktopSurfaces;'
    source = edit(source, anchor, anchor + '''
 NSMutableDictionary<NSNumber *, NBTexture *> *desktopWriteTargets;
 uint64_t desktopWriteToken;''')
    anchor = '#define HM_CA_PIPELINELIB'
    source = edit(source, anchor, '''// Use existing IOSurface send rights, not system-wide numeric surface IDs.
static io_connect_t desktopPresentConnection() {
 static const io_connect_t connection=[] {
  io_connect_t result=IO_OBJECT_NULL;
  io_service_t service=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceNameMatching("IOCoreSurfaceRoot"));
  if(service) {
   if(IOServiceOpen(service,mach_task_self(),0xace6,&result)!=KERN_SUCCESS)result=IO_OBJECT_NULL;
   IOObjectRelease(service);
  }
  return result;
 }();
 return connection;
}

static bool desktopBeginWrites(NSDictionary<NSNumber *,NBTexture *> *targets, uint64_t &token) {
 if(!targets.count)return true;
 const auto connection=desktopPresentConnection();
 std::array<mach_port_t,32> ports{};
 if(!connection || targets.count>ports.size())return false;
 size_t count=0;
 bool valid=true;
 for(NBTexture *texture in targets.objectEnumerator) {
  mach_port_t port=IOSurfaceCreateMachPort(texture.surface);
  if(!MACH_PORT_VALID(port)){valid=false;break;}
  ports[count++]=port;
 }
 uint32_t outputs=1;
 const auto status=valid?IOConnectCallMethod(connection,0xace601,nullptr,0,ports.data(),
    count*sizeof(ports[0]),&token,&outputs,nullptr,nullptr):KERN_INVALID_ARGUMENT;
 for(size_t i=0;i<count;i++)mach_port_deallocate(mach_task_self(),ports[i]);
 return status==KERN_SUCCESS && outputs==1 && token!=0;
}

''' + anchor)
    source = edit(source, '@property(nonatomic,copy) NSSet<NSNumber *> *desktopTargets;',
                  '@property(nonatomic,copy) NSDictionary<NSNumber *,NBTexture *> *desktopTargets;')
    anchor = ' if(desktopMetal() && self.commandBuffer->encodedWork.draws>self.desktopDrawsBefore) {'
    source = edit(source, anchor, ''' if(self.desktopTargets.count) {
  NBCommandBuffer *command=self.commandBuffer;
  if(!command->desktopWriteTargets)command->desktopWriteTargets=[NSMutableDictionary dictionary];
  [command->desktopWriteTargets addEntriesFromDictionary:self.desktopTargets];
 }
''' + anchor)
    source = edit(source, '   NSMutableSet<NSNumber *> *targets=[NSMutableSet set];',
                  '   NSMutableDictionary<NSNumber *,NBTexture *> *targets=[NSMutableDictionary dictionary];')
    source = edit(source, '    if(surface)[targets addObject:@(IOSurfaceGetID(surface))];',
                  '    if(surface)targets[@(IOSurfaceGetID(surface))]=(NBTexture *)candidate;')
    anchor = ' @synchronized(gInFlight){[gInFlight addObject:self];}\n frontStage(traceNumber,self.commitIndex,2);'
    source = edit(source, anchor, ''' @synchronized(gInFlight){[gInFlight addObject:self];}
 if(!self.encodeFailure && !desktopBeginWrites(desktopWriteTargets,desktopWriteToken)) {
  fprintf(stderr,"ACE6 DESKTOP HANDOFF BEGIN FAILED commit=%u targets=%lu\\n",self.commitIndex,
      (unsigned long)desktopWriteTargets.count);
  [self refuse:@"IOSurface display handoff begin"];
 }
 frontStage(traceNumber,self.commitIndex,2);''')
    anchor = ' if(freezeWallpaperOn() && !self.failedLocally && self.status==MTLCommandBufferStatusCompleted &&'
    return edit(source, anchor, '''
 if(desktopWriteToken) {
  // The runtime reports Completed only after the kernel fence wait and
  // the imported BO's physical CPU-cache acquisition have both succeeded.
  const bool valid=!self.failedLocally && nmb_command_buffer_status(_handle)==MTLCommandBufferStatusCompleted;
  const uint64_t scalars[]={desktopWriteToken,uint64_t(valid)};
  const auto status=IOConnectCallScalarMethod(desktopPresentConnection(),0xace602,scalars,2,nullptr,nullptr);
  if(status!=KERN_SUCCESS || !valid)
   fprintf(stderr,"ACE6 DESKTOP HANDOFF FINISH commit=%u valid=%u status=%x\\n",self.commitIndex,unsigned(valid),status);
  desktopWriteToken=0;
 }
 [desktopWriteTargets removeAllObjects];
''' + anchor)
