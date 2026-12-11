/*
 * libannibale-sgtrace.dylib: the touch stream clients' side of system gesture arbitration,
 * in the kernel log.
 *
 * A touch stream client (on this boot the one _UISystemGestureWindow in SpringBoard, the only
 * registrant) answers backboardd's ambiguity question through BKSTouchStream: it creates the
 * stream and then reports, per arbitration round, whether it takes the touches (process) or
 * defers them. BKSTouchStream is a thin client wrapper around a mach channel -- its methods are
 * never invoked inside backboardd, so this library belongs to the client process, and bbtrace
 * (its backboardd counterpart) sees the same answers arrive. Comparing the two timelines says
 * whether an answer was never sent or was sent and then lost in the server.
 *
 * The three replacements (method_setImplementation, as inject_sb26_rate.c does; the originals
 * are kept and always called):
 *
 *   -[BKSTouchStream initWithContextID:displayUUID:identifier:policy:]
 *       one line with the context, the object and the stream reference token the creation wrote
 *       into the object at +8, the key bbtrace's answer lines carry as "stream".
 *   -[BKSTouchStream setEventDispatchMode:ambiguityRecommendation:lastTouchTimestamp:]
 *       one line per full answer.
 *   -[BKSTouchStream setEventDispatchMode:lastTouchTimestamp:]
 *       one line per short answer. The original forwards to the full setter with recommendation 0
 *       through objc_msgSend, so every short answer also produces a full-answer line; a full line
 *       with no short line before it is one the client sent with an explicit recommendation.
 *
 * The implementations live in the shared cache's BackBoardServices, so the expected addresses
 * move with the cache slide. Addresses, encodings and prologue bytes are 23G90's
 * (out/rca-2026-12-01/g35-bbtrace-probe-report.md); a method that does not match exactly is left
 * alone and named in the log. BKSTouchStream is realized as its image loads, so the install is
 * retried from dyld's add-image callback when the class is not there yet; a validation failure is
 * final -- the same binary cannot become a different one.
 *
 * Line formats:
 *   sgtrace init us=US ctx=C ident=I obj=O stream=S      the stream created, S the +8 token
 *   sgtrace dm us=US mode=M rec=R ts=TS/HEX stream=S obj=O     a full answer
 *   sgtrace dms us=US mode=M ts=TS/HEX stream=S obj=O          a short answer
 * mode 0 unspecified, 1 ignoring, 2 sending, 3 stealing; rec 0 unspecified, 1 defer, 2 process.
 * us is microseconds of mach_absolute_time, the units of input26's tl: lines and bbtrace's us.
 */
#include <objc/runtime.h>
#include <mach/mach_time.h>
#include <mach-o/dyld.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

static void
say(const char *format, ...)
{
	char line[256];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if (n >= (int)sizeof(line))
		n = (int)sizeof(line) - 1;
	(void)sysctlbyname("kern.annibale.say", NULL, NULL, line, (size_t)n + 1);
}

/* Microseconds of mach_absolute_time, the units input26's tl: lines use. */
static mach_timebase_info_data_t sg_timebase;

static unsigned long long
sg_now(void)
{
	if (sg_timebase.denom == 0)
		mach_timebase_info(&sg_timebase);
	return (unsigned long long)(mach_absolute_time() * sg_timebase.numer / sg_timebase.denom / 1000);
}

static uintptr_t
code_address(IMP implementation)
{
	return (uintptr_t)ptrauth_strip(implementation, ptrauth_key_function_pointer);
}

/* The stream reference token, written into the object at +8 by the creation
 * (g35-bbtrace-probe-report.md section 7: +0 isa, +8 uint32, and the server's
 * forTouchStreamIdentifier: argument is the same value). */
static unsigned int
stream_reference(id object)
{
	unsigned int reference = 0;

	if (object != nil)
		memcpy(&reference, (const char *)object + 8, sizeof(reference));
	return reference;
}

/* ---- initWithContextID:displayUUID:identifier:policy: ----------------------------------------- */

static id (*stream_init_original)(id, SEL, unsigned int, id, unsigned char, id);

static id
sg_stream_init(id self, SEL selector, unsigned int context, id uuid, unsigned char identifier, id policy)
{
	id result = stream_init_original(self, selector, context, uuid, identifier, policy);

	say("sgtrace init us=%llu ctx=%u ident=%u obj=%p stream=%x", sg_now(), context,
	    (unsigned)identifier, (void *)result, stream_reference(result));
	return result;
}

/* ---- setEventDispatchMode:ambiguityRecommendation:lastTouchTimestamp: ------------------------- */

static void (*stream_answer_original)(id, SEL, unsigned char, unsigned char, double);

static void
sg_stream_answer(id self, SEL selector, unsigned char mode, unsigned char rec, double timestamp)
{
	union { double d; unsigned long long u; } ts = { .d = timestamp };

	say("sgtrace dm us=%llu mode=%u rec=%u ts=%.17g/%llx stream=%x obj=%p", sg_now(),
	    (unsigned)mode, (unsigned)rec, timestamp, ts.u, stream_reference(self), (void *)self);
	stream_answer_original(self, selector, mode, rec, timestamp);
}

/* ---- setEventDispatchMode:lastTouchTimestamp: -------------------------------------------------- */

static void (*stream_answer_short_original)(id, SEL, unsigned char, double);

static void
sg_stream_answer_short(id self, SEL selector, unsigned char mode, double timestamp)
{
	union { double d; unsigned long long u; } ts = { .d = timestamp };

	say("sgtrace dms us=%llu mode=%u ts=%.17g/%llx stream=%x obj=%p", sg_now(),
	    (unsigned)mode, timestamp, ts.u, stream_reference(self), (void *)self);
	stream_answer_short_original(self, selector, mode, timestamp);
}

/* ---- installation ----------------------------------------------------------------------------- */

struct hook_target {
	const char *selector_name;
	const char *encoding;
	uintptr_t cache_vmaddr;         /* the 23G90 cache's own address, before the slide */
	unsigned char bytes[16];
	IMP replacement;
	IMP *original_out;
	const char *tag;
	int state;                      /* 0 untried, 1 installed, -1 refused */
};

static struct hook_target sg_targets[] = {
	{
		"initWithContextID:displayUUID:identifier:policy:",
		"@40@0:8I16@20C28@32", 0x1869b41c8UL,
		{ 0x7f, 0x23, 0x03, 0xd5, 0xfa, 0x67, 0xbb, 0xa9, 0xf8, 0x5f, 0x01, 0xa9, 0xf6, 0x57, 0x02, 0xa9 },
		(IMP)sg_stream_init, (IMP *)&stream_init_original, "init", 0,
	},
	{
		"setEventDispatchMode:ambiguityRecommendation:lastTouchTimestamp:",
		"v32@0:8C16C20d24", 0x186953c58UL,
		{ 0x7f, 0x23, 0x03, 0xd5, 0xe9, 0x23, 0xbc, 0x6d, 0xf6, 0x57, 0x01, 0xa9, 0xf4, 0x4f, 0x02, 0xa9 },
		(IMP)sg_stream_answer, (IMP *)&stream_answer_original, "answer", 0,
	},
	{
		"setEventDispatchMode:lastTouchTimestamp:",
		"v28@0:8C16d20", 0x1869b41c0UL,
		/* Eight bytes of function and the first eight of the next one, stable for the same binary. */
		{ 0x03, 0x00, 0x80, 0x52, 0xf7, 0xec, 0x00, 0x14, 0x7f, 0x23, 0x03, 0xd5, 0xfa, 0x67, 0xbb, 0xa9 },
		(IMP)sg_stream_answer_short, (IMP *)&stream_answer_short_original, "answerShort", 0,
	},
};

#define CACHE_UNSLIDEN_BASE 0x180000000UL

extern const void *_dyld_get_shared_cache_range(size_t *);

static void
sg_install(void)
{
	size_t length = 0;
	uintptr_t cache = (uintptr_t)_dyld_get_shared_cache_range(&length);
	Class cls = objc_getClass("BKSTouchStream");

	for (unsigned i = 0; i < sizeof(sg_targets) / sizeof(sg_targets[0]); i++) {
		struct hook_target *target = &sg_targets[i];
		Method method;
		const char *encoding;
		IMP implementation;
		uintptr_t address, expected;
		int encodings_match, fingerprint_match;

		if (target->state != 0)
			continue;
		if (!cls || !cache)
			continue;   /* the image is not there yet; the next add-image callback retries */
		method = class_getInstanceMethod(cls, sel_registerName(target->selector_name));
		encoding = method ? method_getTypeEncoding(method) : NULL;
		implementation = method ? method_getImplementation(method) : NULL;
		address = implementation ? code_address(implementation) : 0;
		expected = target->cache_vmaddr + (cache - CACHE_UNSLIDEN_BASE);
		encodings_match = encoding && !strcmp(encoding, target->encoding);
		fingerprint_match = address && !memcmp((const void *)address, target->bytes, 16);
		if (!method || !encodings_match || address != expected || !fingerprint_match) {
			target->state = -1;
			say("sgtrace: %s not hooked (encoding %s, address %lx want %lx, prologue %s)",
			    target->tag, encoding ? encoding : "missing", (unsigned long)address,
			    (unsigned long)expected, fingerprint_match ? "match" : "differs");
			continue;
		}
		*target->original_out = method_setImplementation(method, target->replacement);
		target->state = *target->original_out != NULL ? 1 : -1;
		say("sgtrace: %s hooked (original %lx)", target->tag,
		    (unsigned long)code_address(*target->original_out));
	}
}

static void
sg_image_added(const struct mach_header *header, intptr_t slide)
{
	(void)header;
	(void)slide;
	sg_install();
}

__attribute__((constructor)) static void
sgtrace_start(void)
{
	(void)sg_now();
	/* Registration replays the callback for every image already loaded, so the class is found
	 * whenever BackBoardServices is there, now or later. */
	_dyld_register_func_for_add_image(sg_image_added);
	sg_install();
}
