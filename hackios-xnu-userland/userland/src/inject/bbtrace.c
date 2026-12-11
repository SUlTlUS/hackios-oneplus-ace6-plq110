/*
 * libannibale-bbtrace.dylib: backboardd's touch event dispatch and the arrival of the clients'
 * dispatch-mode answers, in the kernel log.
 *
 * The G35 question is whether injected touch move events are held back inside backboardd's system
 * gesture arbitration (the latent/defer paths of BKDigitizerTouchStreamAggregate) instead of
 * reaching the client. The arbitration itself logs at DEBUG level, which the console cannot show,
 * but its input and output are objective-c messages, and every call site goes through objc_msgSend:
 *
 *   -[BKHIDEventHitTestDispatcher sendEvent:toClientTaskPort:]   every hit-tested event leaves
 *      backboardd for its client through this one method (or is dropped here for a dead port), and
 *   -[BKHIDDirectTouchEventProcessor setEventDispatchMode:ambiguityRecommendation:lastTouchTimestamp:forTouchStreamIdentifier:]
 *      is where the client's answer to the ambiguity question arrives.
 *
 * This library replaces the two implementations (method_setImplementation, as inject_sb26_rate.c
 * does; the originals are kept and always called, so the system behaves as without the probe) and
 * writes one line per event sample or answer to kern.annibale.say. The addresses, type encodings
 * and prologue bytes are the 23G90 backboardd's (out/rca-2026-12-01/g35-bbtrace-probe-report.md);
 * a method whose encoding, address or first 16 bytes does not match is left alone, so the library
 * can only ever be silent on another build, never wrong.
 *
 * sendEvent carries every hit-tested event, not only touches, so the lines are sampled: the first
 * of a burst (100 ms of quiet ends it) and then every eighth, each with the event type so the
 * reader can filter. say accepts at most 200 lines a second across the whole system, and one
 * sampled line per event keeps the worst case near 15 a second for a 120 Hz drag.
 *
 * Line formats:
 *   bbtrace ev n=N us=US ets=US ev=P t=T ph=PH m=M x=X y=Y port=P[ inv]
 *       n the sample count, us the hook's own time, ets the event's timestamp, both in microseconds
 *       of mach_absolute_time -- the units of input26's "tl: i ... posted ... read ... sent ..."
 *       lines, so an injected sample can be followed from the kernel stamp to this dispatch; t the
 *       IOHIDEvent type (11 digitizer), ph/m the phase and event mask of the first finger child
 *       when the event is a collection, x/y its position, port the client task port, inv when the
 *       port is one the original would refuse.
 *   bbtrace dm us=US mode=M rec=R ts=TS/HEX stream=S
 *       a client's dispatch-mode answer as it reaches backboardd: mode 0 unspecified, 1 ignoring,
 *       2 sending, 3 stealing; rec 0 unspecified, 1 defer, 2 process; ts the answer's
 *       lastTouchTimestamp as passed (units unverified, hex bits alongside); stream the touch
 *       stream reference sgtrace's init line announces for the client object.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <objc/runtime.h>
#include <mach/mach_time.h>
#include <mach-o/dyld.h>
#include <ptrauth.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

/* IOKit's private hid event access, exported by the shared cache's IOKit on 23G90: backboardd
 * itself imports each of these. Declared after inject_touch.inc's manner. */
typedef struct __IOHIDEvent *IOHIDEventRef;
extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern uint64_t IOHIDEventGetTimeStamp(IOHIDEventRef event);
extern uint32_t IOHIDEventGetPhase(IOHIDEventRef event);
extern CFArrayRef IOHIDEventGetChildren(IOHIDEventRef event);
extern double IOHIDEventGetFloatValue(IOHIDEventRef event, uint32_t field);
extern long IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);

#define EVENT_TYPE_DIGITIZER    11      /* kIOHIDEventTypeDigitizer */
#define FIELD_DIGITIZER_X       0xb0000 /* IOHIDEventFieldBase(11) + 0 */
#define FIELD_DIGITIZER_Y       0xb0001
#define FIELD_DIGITIZER_EVENT_MASK 0xb0007

#define EV_SAMPLE_STRIDE    8
#define EV_QUIET_US         100000      /* 100 ms: a gap this long ends a burst */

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
static mach_timebase_info_data_t bb_timebase;

static unsigned long long
bb_micros(uint64_t absolute)
{
	if (bb_timebase.denom == 0)
		mach_timebase_info(&bb_timebase);
	return (unsigned long long)(absolute * bb_timebase.numer / bb_timebase.denom / 1000);
}

static unsigned long long
bb_now(void)
{
	return bb_micros(mach_absolute_time());
}

static uintptr_t
code_address(IMP implementation)
{
	return (uintptr_t)ptrauth_strip(implementation, ptrauth_key_function_pointer);
}

/* ---- sendEvent:toClientTaskPort: ------------------------------------------------------------- */

static void (*send_event_original)(id, SEL, IOHIDEventRef, unsigned int);
static _Atomic unsigned ev_count;
static _Atomic unsigned long long ev_last_us;

static int
ev_should_log(unsigned long long now, unsigned *n_out)
{
	unsigned n = atomic_fetch_add_explicit(&ev_count, 1, memory_order_relaxed) + 1;
	unsigned long long previous = atomic_exchange_explicit(&ev_last_us, now, memory_order_relaxed);

	*n_out = n;
	return n % EV_SAMPLE_STRIDE == 1 || now - previous > EV_QUIET_US;
}

/* The first finger child when the event collects per-finger children, else the event itself:
 * backboardd's digitizer events carry position, mask and phase on the children. */
static IOHIDEventRef
finger_source(IOHIDEventRef event)
{
	CFArrayRef children = IOHIDEventGetChildren(event);

	if (children != NULL && CFGetTypeID(children) == CFArrayGetTypeID() && CFArrayGetCount(children) > 0)
		return (IOHIDEventRef)CFArrayGetValueAtIndex(children, 0);
	return event;
}

static void
bb_send_event(id self, SEL selector, IOHIDEventRef event, unsigned int port)
{
	unsigned long long now = bb_now();
	unsigned n = 0;

	if (event != NULL && ev_should_log(now, &n)) {
		IOHIDEventRef src = finger_source(event);
		uint32_t type = IOHIDEventGetType(event);
		uint32_t phase = IOHIDEventGetPhase(src);
		long mask = 0;
		double x = 0, y = 0;

		if (type == EVENT_TYPE_DIGITIZER) {
			x = IOHIDEventGetFloatValue(src, FIELD_DIGITIZER_X);
			y = IOHIDEventGetFloatValue(src, FIELD_DIGITIZER_Y);
			mask = IOHIDEventGetIntegerValue(src, FIELD_DIGITIZER_EVENT_MASK);
		}
		say("bbtrace ev n=%u us=%llu ets=%llu ev=%p t=%u ph=%x m=%lx x=%.2f y=%.2f port=%x%s",
		    n, now, bb_micros(IOHIDEventGetTimeStamp(event)), (void *)event, type, phase, mask,
		    x, y, port, (port == 0 || port == 0xffffffffu) ? " inv" : "");
	}
	send_event_original(self, selector, event, port);
}

/* ---- setEventDispatchMode:ambiguityRecommendation:lastTouchTimestamp:forTouchStreamIdentifier:  */

static void (*dispatch_mode_original)(id, SEL, unsigned char, unsigned char, double, unsigned int);

static void
bb_dispatch_mode(id self, SEL selector, unsigned char mode, unsigned char rec, double timestamp,
    unsigned int stream)
{
	union { double d; unsigned long long u; } ts = { .d = timestamp };

	say("bbtrace dm us=%llu mode=%u rec=%u ts=%.17g/%llx stream=%x", bb_now(),
	    (unsigned)mode, (unsigned)rec, timestamp, ts.u, stream);
	dispatch_mode_original(self, selector, mode, rec, timestamp, stream);
}

/* ---- installation ----------------------------------------------------------------------------- */

struct hook_target {
	const char *class_name;
	const char *selector_name;
	const char *encoding;
	uint32_t offset;                /* vmaddr - 0x100000000 in the 23G90 backboardd */
	unsigned char bytes[16];
	IMP replacement;
	IMP *original_out;
	const char *tag;
};

static struct hook_target bb_targets[] = {
	{
		"BKHIDEventHitTestDispatcher", "sendEvent:toClientTaskPort:",
		"v28@0:8^{__IOHIDEvent=}16I24", 0x621c,
		{ 0x7f, 0x23, 0x03, 0xd5, 0xff, 0xc3, 0x00, 0xd1, 0xf4, 0x4f, 0x01, 0xa9, 0xfd, 0x7b, 0x02, 0xa9 },
		(IMP)bb_send_event, (IMP *)&send_event_original, "sendEvent",
	},
	{
		"BKHIDDirectTouchEventProcessor",
		"setEventDispatchMode:ambiguityRecommendation:lastTouchTimestamp:forTouchStreamIdentifier:",
		"v36@0:8C16C20d24I32", 0x521c,
		{ 0x7f, 0x23, 0x03, 0xd5, 0xff, 0x83, 0x02, 0xd1, 0xfd, 0x7b, 0x09, 0xa9, 0xfd, 0x43, 0x02, 0x91 },
		(IMP)bb_dispatch_mode, (IMP *)&dispatch_mode_original, "dispatchMode",
	},
};

/* One method: replace only when the class, the encoding, the address and the first 16 bytes are
 * exactly the 23G90 backboardd's. Anything else is named in the log and left as it was. */
static void
hook_install(struct hook_target *target, uintptr_t slide)
{
	Class cls = objc_getClass(target->class_name);
	Method method = cls ? class_getInstanceMethod(cls, sel_registerName(target->selector_name)) : NULL;
	const char *encoding = method ? method_getTypeEncoding(method) : NULL;
	IMP implementation = method ? method_getImplementation(method) : NULL;
	uintptr_t address = implementation ? code_address(implementation) : 0;
	uintptr_t expected = 0x100000000UL + target->offset + slide;
	int encodings_match = encoding && !strcmp(encoding, target->encoding);
	int fingerprint_match = address && !memcmp((const void *)address, target->bytes, 16);

	if (!method || !encodings_match || address != expected || !fingerprint_match) {
		say("bbtrace: %s not hooked (class %s, encoding %s, address %lx want %lx, prologue %s)",
		    target->tag, cls ? "found" : "missing", encoding ? encoding : "missing",
		    (unsigned long)address, (unsigned long)expected, fingerprint_match ? "match" : "differs");
		return;
	}
	*target->original_out = method_setImplementation(method, target->replacement);
	say("bbtrace: %s hooked (original %lx)", target->tag,
	    (unsigned long)code_address(*target->original_out));
}

/*
 * backboardd is a rootfs executable, not a shared cache image, so the methods' runtime addresses
 * move with the main executable's own dyld slide. The slide is computed from the image header
 * pointer itself (preferred vmaddr 0x100000000) instead of _dyld_get_image_vmaddr_slide(0):
 * in the 23G90 boot that function reported a value 0x100168000 too high for image 0 and both
 * hooks refused while encodings and prologues matched at the real addresses. The image list is
 * printed once so a future mismatch can be diagnosed from the log alone. In any other process
 * the addresses and prologues cannot match, the methods stay unhooked and only the refusal
 * lines appear.
 */
__attribute__((constructor)) static void
bbtrace_start(void)
{
	uintptr_t slide = 0;
	int found = 0;

	(void)bb_now();
	uint32_t count = _dyld_image_count();
	for (uint32_t i = 0; i < count && i < 8; i++) {
		const char *name = _dyld_get_image_name(i);
		say("bbtrace: image %u %s at %lx", i, name ? name : "?",
		    (unsigned long)(uintptr_t)_dyld_get_image_header(i));
	}
	for (uint32_t i = 0; i < count; i++) {
		const char *name = _dyld_get_image_name(i);
		if (name && (strstr(name, "/backboardd") || strstr(name, "backboardd.app"))) {
			slide = (uintptr_t)_dyld_get_image_header(i) - 0x100000000UL;
			found = 1;
			break;
		}
	}
	if (!found) {
		slide = (uintptr_t)_dyld_get_image_header(0) - 0x100000000UL;
		say("bbtrace: backboardd image not found by name, using image 0 header");
	}
	say("bbtrace: slide %lx", (unsigned long)slide);
	for (unsigned i = 0; i < sizeof(bb_targets) / sizeof(bb_targets[0]); i++)
		hook_install(&bb_targets[i], slide);
}
