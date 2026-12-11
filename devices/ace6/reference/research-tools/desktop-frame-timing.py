"""Carry the timing of a GPU write through the IOSurface display read."""

from pathlib import Path
from runpy import run_path


edit = run_path(str(Path(__file__).with_name('desktop-frame-handoff.py')))['edit']


def frontend(source):
    source = edit(source, 'uint64_t &token) {\n if(!targets.count)',
                  'uint64_t created, uint64_t committed, uint64_t &token) {\n if(!targets.count)')
    source = edit(source, ' const auto status=valid?IOConnectCallMethod(connection,0xace601,nullptr,0,ports.data(),',
                  ' const uint64_t timing[]={created,committed};\n'
                  ' const auto status=valid?IOConnectCallMethod(connection,0xace601,timing,2,ports.data(),')
    source = edit(source, 'desktopBeginWrites(desktopWriteTargets,desktopWriteToken)',
                  'desktopBeginWrites(desktopWriteTargets,createdUs,self.committedUs,desktopWriteToken)')
    source = edit(source, 'createdUs=nowUs();createCpu=', 'createCpu=')
    source = edit(source, '- (id<MTLCommandBuffer>)commandBuffer {\n NmbCommandBuffer *handle=',
                  '- (id<MTLCommandBuffer>)commandBuffer {\n const uint64_t created=nowUs();\n NmbCommandBuffer *handle=')
    return edit(source, 'commandBuffer.handle=handle;commandBuffer.queue=self;return',
                'commandBuffer->createdUs=created;commandBuffer.handle=handle;commandBuffer.queue=self;return')


def surface_header(source):
    source = edit(source, 'class MiniIOSurface : public OSObject', '''struct MiniDesktopWriteTiming {
	uint64_t generation, createdUs, committedUs, readyUs;
	uint32_t seed;
	bool shown;
};

class MiniIOSurface : public OSObject''')
    source = edit(source, '\tbool                            desktopInvalid;',
                  '\tbool                            desktopInvalid;\n'
                  '\tMiniDesktopWriteTiming          desktopTiming;')
    return edit(source, 'unsigned, uint64_t deadline);\nvoid            MiniIOSurfaceReleaseDesktopRead(MiniIOSurface **, unsigned);',
                'unsigned, uint64_t deadline, MiniDesktopWriteTiming *);\n'
                'void            MiniIOSurfaceReleaseDesktopRead(MiniIOSurface **, unsigned, uint32_t drawn, MiniDesktopWriteTiming *);')


def surface(source):
    source = edit(source, 'static uint8_t          gDesktopWake;',
                  'static uint8_t          gDesktopWake;\nstatic uint64_t         gDesktopGeneration;')
    source = edit(source, '// The render server announces writes before committing them.', '''static uint64_t
desktopNowUs()
{
	uint64_t ns;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}

// The render server announces writes before committing them.''')
    source = edit(source, 'unsigned count, uint64_t deadline)\n{', 'unsigned count, uint64_t deadline, MiniDesktopWriteTiming *timing)\n{')
    source = edit(source, '\tfor (unsigned i = 0; i < count; i++) if (surfaces[i]) ++surfaces[i]->desktopReaders;',
                  '''	for (unsigned i = 0; i < count; i++) {
		auto *s = surfaces[i];
		if (!s) continue;
		++s->desktopReaders;
		if (s->desktopTiming.readyUs && s->desktopTiming.seed == s->shared()->seed)
			timing[i] = s->desktopTiming;
	}''')
    source = edit(source, '''MiniIOSurfaceReleaseDesktopRead(MiniIOSurface **surfaces, unsigned count)
{
	IOLockLock(gSurfaceLock);
	for (unsigned i = 0; i < count; i++) if (surfaces[i]) --surfaces[i]->desktopReaders;''',
                  '''MiniIOSurfaceReleaseDesktopRead(MiniIOSurface **surfaces, unsigned count, uint32_t drawn,
    MiniDesktopWriteTiming *timing)
{
	IOLockLock(gSurfaceLock);
	for (unsigned i = 0; i < count; i++) {
		auto *s = surfaces[i];
		if (!s) continue;
		--s->desktopReaders;
		if (!(drawn & (1u << i)) || s->shared()->seed != timing[i].seed) {
			timing[i] = {};
		} else if (timing[i].readyUs) {
			s->desktopTiming.shown = true;
		}
	}''')
    source = edit(source, '''	void end(bool valid) {
		for (unsigned i = 0; i < count; i++) {''',
                  '''	void end(bool valid) {
		const uint64_t ready = valid ? desktopNowUs() : 0;
		for (unsigned i = 0; i < count; i++) {''')
    source = edit(source, '\t\t\t--s->desktopWriters;', '''			if (--s->desktopWriters == 0 && !s->desktopInvalid && s->desktopTiming.generation) {
				s->desktopTiming.readyUs = ready;
				s->desktopTiming.seed = s->shared()->seed;
			}''')
    source = edit(source, '''	    args->scalarInputCount != 0 || args->scalarOutputCount != 1) return kIOReturnBadArgument;
	auto *job = new DesktopSurfaceJob;''',
                  '''	    (args->scalarInputCount != 0 && args->scalarInputCount != 2) ||
	    args->scalarOutputCount != 1) return kIOReturnBadArgument;
	const uint64_t created = args->scalarInputCount == 2 ? args->scalarInput[0] : 0;
	const uint64_t committed = args->scalarInputCount == 2 ? args->scalarInput[1] : 0;
	const bool timed = created && created <= committed && committed <= desktopNowUs();
	auto *job = new DesktopSurfaceJob;''')
    return edit(source, '''		for (unsigned i = 0; i < job->count; i++) {
			auto *s = job->rights[i]->surface;
			if (s->desktopWriters++ == 0) s->desktopInvalid = false;
		}''',
                '''		const uint64_t generation = timed ? ++gDesktopGeneration : 0;
		for (unsigned i = 0; i < job->count; i++) {
			auto *s = job->rights[i]->surface;
			// Overlapping writers cannot be attributed to a single command.
			s->desktopTiming = {};
			if (s->desktopWriters++ == 0) {
				s->desktopInvalid = false;
				s->desktopTiming = {generation, created, committed, 0, 0, false};
			}
		}''')


def framebuffer(source):
    source = edit(source, 'void drawLayer(MiniIOSurface', 'bool drawLayer(MiniIOSurface')
    first = source.index('void\nIOMobileFramebuffer::drawLayer(')
    last = source.index('\n}\n', first)
    method = source[first:last].replace('void\n', 'bool\n', 1).replace('return;', 'return false;')
    method = edit(method, 'drawRows(&job, job.ry0, job.ry1, fBlendRow);\n\t\treturn false;',
                  'drawRows(&job, job.ry0, job.ry1, fBlendRow);\n\t\treturn true;')
    source = source[:first] + method + '\n\treturn true;' + source[last:]
    source = edit(source, '\tconst uint64_t handoffBegan = mach_absolute_time();',
                  '\tMiniDesktopWriteTiming writeTiming[SWAP_LAYERS] = {};\n'
                  '\tconst uint64_t handoffBegan = mach_absolute_time();')
    source = edit(source, 'MiniIOSurfaceAcquireDesktopRead(surfaces, SWAP_LAYERS, deadline)',
                  'MiniIOSurfaceAcquireDesktopRead(surfaces, SWAP_LAYERS, deadline, writeTiming)')
    source = edit(source, '\tuint32_t drawnSurfaces[4] = {};', '\tuint32_t drawnSurfaces[4] = {};\n\tuint32_t drawnMask = 0;')
    source = edit(source, '''			drawLayer(s, src, dst);
			if (desktop && layer < 4) drawnSurfaces[layer] = sid;''',
                  '''			if (drawLayer(s, src, dst)) {
				drawnMask |= 1u << layer;
				if (desktop && layer < 4) drawnSurfaces[layer] = sid;
			}''')
    begin = source.index('\tif (desktop && (fSwapsShown < 1024')
    end = source.index('\n\tfSwapsShown++;', begin)
    return source[:begin] + r'''	if (recorded != NULL) {
		record(recorded);
	}
	if (desktopRead) MiniIOSurfaceReleaseDesktopRead(surfaces, SWAP_LAYERS, drawnMask, writeTiming);
	if (desktop && (fSwapsShown < 1024 || fSwapsShown % 30 == 0)) {
		MiniDesktopWriteTiming first = {};
		uint64_t allReady = 0;
		uint32_t fresh = 0, reused = 0;
		for (unsigned i = 0; i < SWAP_LAYERS; i++) {
			const auto &timing = writeTiming[i];
			if (!timing.readyUs) continue;
			if (timing.shown) {
				reused |= 1u << i;
			} else {
				fresh |= 1u << i;
				if (!first.createdUs || timing.createdUs < first.createdUs) first = timing;
				if (timing.readyUs > allReady) allReady = timing.readyUs;
			}
		}
		hakios_tl("ACE6 DESKTOP DISPLAY swap=%u us=%llu cpu_layers=%u,%u,%u,%u handoff_us=%llu"
		    " generation=%llu create_us=%llu commit_us=%llu ready_us=%llu"
		    " fresh=%x reused=%x unknown=%x skipped=%x\n",
		    swapWord(swap, SWAP_ID), micros(drawn), drawnSurfaces[0], drawnSurfaces[1],
		    drawnSurfaces[2], drawnSurfaces[3], handoffWait, first.generation, first.createdUs,
		    first.committedUs, allReady, fresh, reused, drawnMask & ~(fresh | reused), layers & ~drawnMask);
	}''' + source[end:]
