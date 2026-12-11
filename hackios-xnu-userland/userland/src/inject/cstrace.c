/*
 * libannibale-cstrace.dylib: the consumer side of the G35 keyboard chain,
 * inside Preferences, SpringBoard and InputUI, in the kernel log.
 *
 * The touch part watches UIKit events leave the application dispatch path. The g35e activation
 * part watches the complete keyboard activation chain: the Preferences arbiter client, the
 * KeyboardArbiter service inside SpringBoard, SpringBoard's focus/scene coordinators, and
 * InputUI's scene/session entry points. Every replacement calls the original implementation;
 * the probe observes the chain without changing what the chain does.
 *
 * Hook addresses, type encodings and prologue bytes are 23G90's. Cache images use unslid cache
 * vmaddrs plus the cache slide. KeyboardArbiter targets use the KeyboardArbiter image's own
 * slide when the image is visible in dyld's image list, never SpringBoard's main executable
 * base. InputUI is a rootfs executable with preferred imagebase 0x100000000. Collision groups
 * from out/rca-2026-12-01/g35-activation-chain.md §6 are validated with 32 bytes; the bytes
 * after byte 16 were read directly from the same 23G90 cache or InputUI binary, not inferred.
 * The empty IUISessionCoordinator prepare method is validated by its four-byte RET only.
 *
 * High-frequency event hooks use bbtrace's sampling rule: the first call of a burst (100 ms of
 * quiet ends it) and then every eighth. Activation and lifecycle hooks log every call. The
 * three-process line budget is 8192: Preferences 3072, SpringBoard 3072, InputUI 2048. In each
 * process the last 512 lines are reserved for activation/installation lines, so sampled touch
 * traffic cannot consume the activation budget first.
 *
 * Hook installation lines have the form:
 *   cstrace PROC hook proc=PROC image=IMAGE point=TAG status=hooked|failed|waiting ...
 * Every target has a unique point tag; the target table below maps it to class and selector.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <mach/mach_time.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <errno.h>
#include <ptrauth.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

/* IOKit's private hid event access, exported by the shared cache's IOKit on 23G90. */
typedef struct __IOHIDEvent *IOHIDEventRef;
extern uint32_t IOHIDEventGetType(IOHIDEventRef event);
extern uint64_t IOHIDEventGetTimeStamp(IOHIDEventRef event);
extern uint32_t IOHIDEventGetPhase(IOHIDEventRef event);
extern CFArrayRef IOHIDEventGetChildren(IOHIDEventRef event);
extern double IOHIDEventGetFloatValue(IOHIDEventRef event, uint32_t field);
extern long IOHIDEventGetIntegerValue(IOHIDEventRef event, uint32_t field);

#define EVENT_TYPE_DIGITIZER        11
#define FIELD_DIGITIZER_X           0xb0000
#define FIELD_DIGITIZER_Y           0xb0001
#define FIELD_DIGITIZER_EVENT_MASK  0xb0007

#define CACHE_UNSLIDEN_BASE         0x180000000UL
#define INPUTUI_UNSLIDEN_BASE       0x100000000UL
#define KBARBITER_UNSLIDEN_BASE     0x25e0fe000UL

#define PREFERENCES_LINES           3072
#define SPRINGBOARD_LINES           3072
#define INPUTUI_LINES               2048
#define ACTIVATION_RESERVE_LINES    512

#define SAMPLE_STRIDE               8
#define SAMPLE_QUIET_US             100000  /* 100 ms */

#define PROCESS_PREFERENCES         1u
#define PROCESS_INPUTUI             2u
#define PROCESS_SPRINGBOARD         4u
#define PROCESS_TOUCH               (PROCESS_PREFERENCES | PROCESS_INPUTUI)

#define ADDRESS_CACHE               0
#define ADDRESS_INPUTUI             1
#define ADDRESS_KBARBITER           2

static void
cs_diagf(const char *format, ...)
{
	char line[192];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if (n >= (int)sizeof(line))
		n = (int)sizeof(line) - 1;
	(void)write(2, line, (size_t)n);
}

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
	(void)sysctlbyname("kern.annibale.say", NULL, NULL, (void *)line, (size_t)n + 1);
}

static mach_timebase_info_data_t cs_timebase;
static const char *process_name = "?";
static unsigned process_kind;
static unsigned line_budget = INPUTUI_LINES;
static unsigned high_line_budget = INPUTUI_LINES - ACTIVATION_RESERVE_LINES;
static _Atomic unsigned line_count;
static _Atomic unsigned high_line_count;

static unsigned long long
cs_micros(uint64_t absolute)
{
	if (cs_timebase.denom == 0)
		mach_timebase_info(&cs_timebase);
	return (unsigned long long)(absolute * cs_timebase.numer / cs_timebase.denom / 1000);
}

static unsigned long long
cs_now(void)
{
	return cs_micros(mach_absolute_time());
}

/* One bounded kernel-log line. The limit line itself is outside the budget so a process that used
 * every regular line still says why the timeline stops. */
static void
csayv(const char *format, va_list ap)
{
	char detail[232];
	char line[256];
	unsigned n;

	n = atomic_fetch_add_explicit(&line_count, 1, memory_order_relaxed);
	if (n >= line_budget) {
		if (n == line_budget)
			say("cstrace %s line limit reached, later lines are not forwarded", process_name);
		return;
	}
	(void)vsnprintf(detail, sizeof(detail), format, ap);
	(void)snprintf(line, sizeof(line), "cstrace %s %s", process_name, detail);
	say("%s", line);
	/* say's kernel-wide 200 lines a second budget starves exactly the activation burst these
	 * lines exist to record (the hooked keyboard flood and the victim lines are causally
	 * synchronous). stderr has no such budget: with applog it reaches the loader log through
	 * the console path, which blocks rather than drops. The fd channel mirrors it there too. */
	{
		char mirror[300];
		int mn = snprintf(mirror, sizeof(mirror), "%s\n", line);
		if (mn > 0)
			(void)write(STDERR_FILENO, mirror, strlen(mirror));
	}
}

static void
csay(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	csayv(format, ap);
	va_end(ap);
}

/* Sampled touch traffic has its own ceiling. The difference between it and line_budget is the
 * activation reserve documented at the top. */
static void
csay_high(const char *format, ...)
{
	va_list ap;
	unsigned n = atomic_fetch_add_explicit(&high_line_count, 1, memory_order_relaxed);

	if (n >= high_line_budget) {
		if (n == high_line_budget)
			csay("high-frequency line budget reached, activation lines remain forwarded");
		return;
	}
	va_start(ap, format);
	csayv(format, ap);
	va_end(ap);
}

static uintptr_t
code_address(IMP implementation)
{
	return (uintptr_t)ptrauth_strip(implementation, ptrauth_key_function_pointer);
}

static const char *
object_class(id object)
{
	return object != nil ? object_getClassName(object) : "nil";
}

struct sampler {
	_Atomic unsigned count;
	_Atomic unsigned long long last_us;
};

static int
sampled(struct sampler *sampler, unsigned long long now, unsigned *n_out)
{
	unsigned n = atomic_fetch_add_explicit(&sampler->count, 1, memory_order_relaxed) + 1;
	unsigned long long previous = atomic_exchange_explicit(&sampler->last_us, now, memory_order_relaxed);

	*n_out = n;
	return n % SAMPLE_STRIDE == 1 || now - previous > SAMPLE_QUIET_US;
}

/* The first finger child when the event collects per-finger children, else the event itself. */
static IOHIDEventRef
finger_source(IOHIDEventRef event)
{
	CFArrayRef children = IOHIDEventGetChildren(event);

	if (children != NULL && CFGetTypeID(children) == CFArrayGetTypeID() && CFArrayGetCount(children) > 0)
		return (IOHIDEventRef)CFArrayGetValueAtIndex(children, 0);
	return event;
}

static int
object_responds(id object, const char *name)
{
	SEL selector;
	Class cls;

	if (object == nil)
		return 0;
	selector = sel_registerName(name);
	cls = object_getClass(object);
	return cls != Nil && class_getInstanceMethod(cls, selector) != NULL;
}

/* Read one no-argument integer property only when the object's class really implements it. */
static long
object_integer(id object, const char *name, long missing)
{
	SEL selector;

	if (!object_responds(object, name))
		return missing;
	selector = sel_registerName(name);
	return ((long (*)(id, SEL))objc_msgSend)(object, selector);
}

static double
object_double(id object, const char *name, double missing)
{
	SEL selector;

	if (!object_responds(object, name))
		return missing;
	selector = sel_registerName(name);
	return ((double (*)(id, SEL))objc_msgSend)(object, selector);
}

static id
object_object(id object, const char *name)
{
	SEL selector;

	if (!object_responds(object, name))
		return nil;
	selector = sel_registerName(name);
	return ((id (*)(id, SEL))objc_msgSend)(object, selector);
}

/* Make one printable, whitespace-free token. Kernel-log consumers split fields on spaces. */
static void
clean_text(const char *text, char *buffer, size_t size)
{
	size_t in = 0, out = 0;

	if (size == 0)
		return;
	if (text == NULL || text[0] == '\0') {
		(void)snprintf(buffer, size, "-");
		return;
	}
	while (text[in] != '\0' && out + 1 < size) {
		unsigned char c = (unsigned char)text[in++];

		if (c <= 32 || c == 127)
			c = '_';
		else if (c >= 128)
			c = '?';
		buffer[out++] = (char)c;
	}
	buffer[out] = '\0';
	if (out == 0)
		(void)snprintf(buffer, size, "-");
}

static void
string_text(id string, char *buffer, size_t size)
{
	SEL selector = sel_registerName("UTF8String");
	const char *text;

	if (!object_responds(string, "UTF8String")) {
		(void)snprintf(buffer, size, "-");
		return;
	}
	text = ((const char * (*)(id, SEL))objc_msgSend)(string, selector);
	clean_text(text, buffer, size);
}

/* descriptionForLog is the compact private form when present. Plain description is used only
 * for value objects known to implement it locally; calling it on arbitrary scene or service objects
 * can take locks the activation path already holds. */
static int
description_is_probe_safe(id object)
{
	const char *name = object != nil ? object_getClassName(object) : "";
	static const char *const names[] = {
		"_UIKeyboardArbiterSceneFocusRequest",
		"_UIKeyboardArbiterSceneFocusChange",
		"FBSSceneIdentity",
		"FBSMutableSceneIdentity",
		"FBSSceneIdentityToken",
		"UIKBArbiterClientFocusContext",
	};

	for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (strcmp(name, names[i]) == 0)
			return 1;
	return 0;
}

static void
object_description_text(id object, char *buffer, size_t size)
{
	id text_object;

	if (object_responds(object, "UTF8String")) {
		string_text(object, buffer, size);
		return;
	}
	text_object = object_object(object, "descriptionForLog");
	if (text_object == nil && description_is_probe_safe(object))
		text_object = object_object(object, "description");
	string_text(text_object, buffer, size);
}

static void
object_brief(id object, char *buffer, size_t size)
{
	if (object == nil)
		(void)snprintf(buffer, size, "nil");
	else
		(void)snprintf(buffer, size, "%p/%s", (void *)object, object_class(object));
}

static void
object_detail(id object, char *buffer, size_t size)
{
	char brief[72];
	char text[88];

	if (object == nil) {
		(void)snprintf(buffer, size, "nil");
		return;
	}
	object_brief(object, brief, sizeof(brief));
	object_description_text(object, text, sizeof(text));
	if (strcmp(text, "-") == 0)
		(void)snprintf(buffer, size, "%s", brief);
	else
		(void)snprintf(buffer, size, "%s#%s", brief, text);
}

static void
error_summary(id error, char *buffer, size_t size)
{
	char brief[64];
	char domain[40];
	long code = object_integer(error, "code", -1);
	id domain_object = object_object(error, "domain");

	object_brief(error, brief, sizeof(brief));
	string_text(domain_object, domain, sizeof(domain));
	(void)snprintf(buffer, size, "%s code=%ld domain=%s", brief, code, domain);
}

/* FBSSceneIdentity carries identifier/workspaceIdentifier strings. They are stable across
 * processes, unlike object pointers, so activation lines use them whenever the object exposes them. */
static void
scene_identity_summary(id identity, char *buffer, size_t size)
{
	char brief[52];
	char identifier[72];
	char workspace[44];
	id identifier_object = object_object(identity, "identifier");
	id workspace_object = object_object(identity, "workspaceIdentifier");

	object_brief(identity, brief, sizeof(brief));
	string_text(identifier_object, identifier, sizeof(identifier));
	string_text(workspace_object, workspace, sizeof(workspace));
	if (strcmp(identifier, "-") == 0) {
		id token = object_object(identity, "stringRepresentation");

		string_text(token, identifier, sizeof(identifier));
	}
	if (strcmp(identifier, "-") == 0 && strcmp(workspace, "-") == 0)
		object_detail(identity, buffer, size);
	else
		(void)snprintf(buffer, size, "%s id=%s ws=%s", brief, identifier, workspace);
}

static void
scene_summary(id scene, char *buffer, size_t size)
{
	char brief[52];
	char identifier[72];
	char workspace[44];
	id scene_identity = object_object(scene, "identity");
	id identifier_object;
	id workspace_object;

	if (scene_identity == nil) {
		object_detail(scene, buffer, size);
		return;
	}
	identifier_object = object_object(scene_identity, "identifier");
	workspace_object = object_object(scene_identity, "workspaceIdentifier");
	object_brief(scene, brief, sizeof(brief));
	string_text(identifier_object, identifier, sizeof(identifier));
	string_text(workspace_object, workspace, sizeof(workspace));
	(void)snprintf(buffer, size, "%s id=%s ws=%s", brief, identifier, workspace);
}

static void
focus_change_summary(id change, char *buffer, size_t size)
{
	char identity[112];
	long pid = object_integer(change, "pid", -1);
	id scene_identity = object_object(change, "sceneIdentity");

	scene_identity_summary(scene_identity, identity, sizeof(identity));
	(void)snprintf(buffer, size, "pid=%ld sid=%s", pid, identity);
}

static void
focus_context_summary(id context, char *buffer, size_t size)
{
	char identity[100];
	long context_id = object_integer(context, "contextID", -1);
	id scene_identity = object_object(context, "sceneIdentity");

	scene_identity_summary(scene_identity, identity, sizeof(identity));
	(void)snprintf(buffer, size, "ctxid=%ld sid=%s", context_id, identity);
}

static void
identity_summary(id identity, char *buffer, size_t size)
{
	char brief[56];
	char bundle[48];
	long pid = object_integer(identity, "pid", -1);
	id bundle_object = object_object(identity, "bundleIdentifier");
	id handle;

	if (pid < 0)
		pid = object_integer(identity, "processIdentifier", -1);
	handle = object_object(identity, "processHandle");
	if (pid < 0 && handle != nil)
		pid = object_integer(handle, "pid", -1);
	object_brief(identity, brief, sizeof(brief));
	string_text(bundle_object, bundle, sizeof(bundle));
	(void)snprintf(buffer, size, "%s pid=%ld bundle=%s", brief, pid, bundle);
}

/* UIWindow sendEvent:'s own EventDispatch log prints the context id it reads from the window. The
 * selector reference used for that read resolves to _contextId on 23G90; keep the public spelling as
 * a fallback and print -1 when neither exists rather than letting an absent optional field silence
 * the hook. */
static void
window_context_description(id window, char *buffer, size_t size)
{
	long context = object_integer(window, "_contextId", -1);

	if (context < 0)
		context = object_integer(window, "contextId", -1);
	if (context < 0)
		(void)snprintf(buffer, size, "-1");
	else
		(void)snprintf(buffer, size, "%lx", (unsigned long)context);
}

/* A compact UIEvent description. Missing type/subtype print as -1, a missing timestamp as ets=0. */
static void
event_description(id event, char *buffer, size_t size)
{
	long type, subtype;
	double timestamp;
	unsigned long long ets = 0;

	if (event == nil) {
		(void)snprintf(buffer, size, "ev=nil ec=nil t=-1 st=-1 ets=0");
		return;
	}
	type = object_integer(event, "type", -1);
	subtype = object_integer(event, "subtype", -1);
	timestamp = object_double(event, "timestamp", -1.0);
	if (timestamp > 0.0)
		ets = (unsigned long long)(timestamp * 1000000.0);
	(void)snprintf(buffer, size, "ev=%p ec=%s t=%ld st=%ld ets=%llu",
	    (void *)event, object_class(event), type, subtype, ets);
}

/* ---- UIApplication _handleHIDEvent: ----------------------------------------------------------- */

static void (*hid_original)(id, SEL, IOHIDEventRef);
static struct sampler hid_samples;

static void
cs_handle_hid(id self, SEL selector, IOHIDEventRef event)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (event != NULL && IOHIDEventGetType(event) == EVENT_TYPE_DIGITIZER &&
	    sampled(&hid_samples, now, &n)) {
		IOHIDEventRef source = finger_source(event);
		uint32_t phase = IOHIDEventGetPhase(source);
		long mask = IOHIDEventGetIntegerValue(source, FIELD_DIGITIZER_EVENT_MASK);
		double x = IOHIDEventGetFloatValue(source, FIELD_DIGITIZER_X);
		double y = IOHIDEventGetFloatValue(source, FIELD_DIGITIZER_Y);

		csay_high("hid n=%u us=%llu ets=%llu ev=%p t=%u ph=%x m=%lx x=%.2f y=%.2f self=%s",
		    n, now, cs_micros(IOHIDEventGetTimeStamp(event)), (void *)event,
		    IOHIDEventGetType(event), phase, mask, x, y, object_class(self));
	}
	hid_original(self, selector, event);
}

/* ---- UIApplication sendEvent: ------------------------------------------------------------------ */

static void (*app_send_original)(id, SEL, id);
static struct sampler app_send_samples;

static void
cs_app_send_event(id self, SEL selector, id event)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (event != nil && sampled(&app_send_samples, now, &n)) {
		char description[128];

		event_description(event, description, sizeof(description));
		csay_high("appse n=%u us=%llu self=%s %s", n, now, object_class(self), description);
	}
	app_send_original(self, selector, event);
}

/* ---- UIWindow sendEvent: ----------------------------------------------------------------------- */

static void (*window_send_original)(id, SEL, id);
static struct sampler window_send_samples;

static void
cs_window_send_event(id self, SEL selector, id event)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (event != nil && sampled(&window_send_samples, now, &n)) {
		char description[128];
		char context[24];

		event_description(event, description, sizeof(description));
		window_context_description(self, context, sizeof(context));
		csay_high("winse n=%u us=%llu win=%p wc=%s ctx=%s %s", n, now, (void *)self,
		    object_class(self), context, description);
	}
	window_send_original(self, selector, event);
}

/* ---- UIWindow _sendTouchesForEvent: ------------------------------------------------------------- */

static void (*touches_original)(id, SEL, id);
static struct sampler touches_samples;

static void
cs_send_touches(id self, SEL selector, id event)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (event != nil && sampled(&touches_samples, now, &n)) {
		char description[128];
		char context[24];

		event_description(event, description, sizeof(description));
		window_context_description(self, context, sizeof(context));
		csay_high("touch n=%u us=%llu win=%p wc=%s ctx=%s %s", n, now, (void *)self,
		    object_class(self), context, description);
	}
	touches_original(self, selector, event);
}

/* ---- _UIResponderChainFixerUpper deliverTouchesEvent:toResponder: ------------------------------- */

static void (*deliver_original)(id, SEL, id, id);
static struct sampler deliver_samples;

static void
cs_deliver_touches(id self, SEL selector, id event, id responder)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (sampled(&deliver_samples, now, &n)) {
		char description[128];

		event_description(event, description, sizeof(description));
		csay_high("deliver n=%u us=%llu %s resp=%p rc=%s", n, now, description,
		    (void *)responder, object_class(responder));
	}
	deliver_original(self, selector, event, responder);
}

/* ---- _UIRemoteKeyboardsEventObserver _trackTouch: ----------------------------------------------- */

static void (*track_touch_original)(id, SEL, id);
static struct sampler track_touch_samples;

static void
cs_track_touch(id self, SEL selector, id touch)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (touch != nil && sampled(&track_touch_samples, now, &n)) {
		id window = object_object(touch, "window");
		long phase = object_integer(touch, "phase", -1);

		csay_high("kbdobs n=%u us=%llu touch=%p tc=%s ph=%ld win=%s", n, now,
		    (void *)touch, object_class(touch), phase, object_class(window));
	}
	track_touch_original(self, selector, touch);
}

/* ---- UIKeyboardImpl performHitTestForTouchEvent:executionContextPassingNSNumber: ----------------- */

static void (*keyboard_hit_original)(id, SEL, id, id);
static struct sampler keyboard_hit_samples;

static void
cs_keyboard_hit(id self, SEL selector, id event, id context)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (sampled(&keyboard_hit_samples, now, &n)) {
		char description[128];

		event_description(event, description, sizeof(description));
		csay_high("kbdhit n=%u us=%llu %s ctx=%p cc=%s", n, now, description,
		    (void *)context, object_class(context));
	}
	keyboard_hit_original(self, selector, event, context);
}

/* ---- TUIKeyplaneView setState:forKey: ------------------------------------------------------------- */

static void (*key_state_original)(id, SEL, int, id);
static struct sampler key_state_samples;

static void
cs_key_state(id self, SEL selector, int state, id key)
{
	unsigned long long now = cs_now();
	unsigned n = 0;

	if (sampled(&key_state_samples, now, &n))
		csay_high("tuistate n=%u us=%llu state=%d key=%p kc=%s", n, now, state,
		    (void *)key, object_class(key));
	key_state_original(self, selector, state, key);
}

/* ---- target table and activation-chain hooks ---------------------------------------------------- */

struct hook_target {
	unsigned processes;
	int address_kind;
	int class_method;
	const char *image_name;
	const char *class_name;
	const char *selector_name;
	const char *encoding;           /* NULL where the InputUI method-table encoding is not extracted */
	uintptr_t vmaddr;               /* cache vmaddr, or InputUI's unslid vmaddr for ADDRESS_INPUTUI */
	const char *fingerprint;        /* lowercase hex, normally 32 bytes on g35e */
	IMP replacement;
	IMP *original_out;
	const char *tag;
	int state;                      /* 0 untried, 1 installed, -1 refused */
};

#include "cstrace_g35e.inc"

/* ---- installation -------------------------------------------------------------------------------- */

extern const void *_dyld_get_shared_cache_range(size_t *);

static uintptr_t inputui_slide;
static int inputui_found;
static int inputui_reported;
static uintptr_t kbarbiter_slide;
static int kbarbiter_found;
static int kbarbiter_reported;

static const char *
image_leaf(const char *path)
{
	const char *slash = path != NULL ? strrchr(path, '/') : NULL;

	return slash != NULL ? slash + 1 : path != NULL ? path : "unknown";
}

/* Find one image by path fragment. Image 0 is deliberately not a fallback: the probes are tied to
 * exact runtime addresses, so accepting the wrong image would only create a misleading refusal. */
static void
find_named_image(const char *fragment, uintptr_t unslid_base, uintptr_t *slide_out,
    int *found_out, int *reported, const char *label)
{
	uint32_t count = _dyld_image_count();

	for (uint32_t i = 0; i < count; i++) {
		const char *name = _dyld_get_image_name(i);

		if (name != NULL && strstr(name, fragment) != NULL) {
			*slide_out = (uintptr_t)_dyld_get_image_header(i) - unslid_base;
			*found_out = 1;
			if (!*reported) {
				csay("image %s index=%u path=%s slide=%lx", label, i, name,
				    (unsigned long)*slide_out);
				*reported = 1;
			}
			return;
		}
	}
}

static void
find_inputui_image(void)
{
	if (!inputui_found)
		find_named_image("InputUI.app/InputUI", INPUTUI_UNSLIDEN_BASE,
		    &inputui_slide, &inputui_found, &inputui_reported, "InputUI");
}

static void
find_kbarbiter_image(void)
{
	if (!kbarbiter_found)
		find_named_image("KeyboardArbiter.framework/KeyboardArbiter", KBARBITER_UNSLIDEN_BASE,
		    &kbarbiter_slide, &kbarbiter_found, &kbarbiter_reported, "KeyboardArbiter");
}

static int
hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

static int
fingerprint_matches(uintptr_t address, const char *hex)
{
	const unsigned char *bytes = (const unsigned char *)address;
	size_t length = strlen(hex);

	if ((length & 1) != 0 || length > 64)
		return 0;
	for (size_t i = 0; i < length / 2; i++) {
		int high = hex_nibble(hex[i * 2]);
		int low = hex_nibble(hex[i * 2 + 1]);

		if (high < 0 || low < 0 || bytes[i] != (unsigned char)((high << 4) | low))
			return 0;
	}
	return 1;
}

static uintptr_t
target_expected_address(struct hook_target *target, uintptr_t cache_slide)
{
	if (target->address_kind == ADDRESS_INPUTUI)
		return target->vmaddr + inputui_slide;
	if (target->address_kind == ADDRESS_KBARBITER)
		return target->vmaddr + (kbarbiter_found ? kbarbiter_slide : cache_slide);
	return target->vmaddr + cache_slide;
}

static void
install_one(struct hook_target *target, uintptr_t cache_slide)
{
	Class cls;
	Method method;
	SEL selector;
	const char *encoding;
	IMP implementation;
	uintptr_t address, expected;
	int encodings_match, fingerprint_match;
	const char *actual_image = "unknown";

	if ((target->processes & process_kind) == 0 || target->state != 0)
		return;
	if (target->address_kind == ADDRESS_INPUTUI) {
		find_inputui_image();
		if (!inputui_found) {
			target->state = -1;
			csay("hook proc=%s image=%s point=%s status=failed reason=inputui-image-missing",
			    process_name, target->image_name, target->tag);
			return;
		}
	}
	if (target->address_kind == ADDRESS_KBARBITER)
		find_kbarbiter_image();
	cls = objc_getClass(target->class_name);
	if (cls == Nil)
		return;        /* its image can still arrive; the add-image callback retries */
	selector = sel_registerName(target->selector_name);
	method = target->class_method ? class_getClassMethod(cls, selector) : class_getInstanceMethod(cls, selector);
	encoding = method ? method_getTypeEncoding(method) : NULL;
	implementation = method ? method_getImplementation(method) : NULL;
	address = implementation ? code_address(implementation) : 0;
	expected = target_expected_address(target, cache_slide);
	encodings_match = target->encoding == NULL || (encoding && !strcmp(encoding, target->encoding));
	fingerprint_match = address && fingerprint_matches(address, target->fingerprint);
	if (implementation != NULL) {
		Dl_info info;

		if (dladdr((const void *)address, &info) && info.dli_fname != NULL)
			actual_image = image_leaf(info.dli_fname);
	}

	if (!method || !encodings_match || address != expected || !fingerprint_match) {
		target->state = -1;
		csay("hook proc=%s image=%s point=%s status=failed method=%s enc=%s addr=%lx want=%lx fp=%s actual=%s",
		    process_name, target->image_name, target->tag, method ? "yes" : "no",
		    encoding ? encoding : "missing", (unsigned long)address, (unsigned long)expected,
		    fingerprint_match ? "match" : "differs", actual_image);
		return;
	}
	*target->original_out = method_setImplementation(method, target->replacement);
	target->state = *target->original_out != NULL ? 1 : -1;
	if (target->state == 1)
		csay("hook proc=%s image=%s point=%s status=hooked actual=%s original=%lx",
		    process_name, target->image_name, target->tag, actual_image,
		    (unsigned long)code_address(*target->original_out));
	else
		csay("hook proc=%s image=%s point=%s status=failed reason=no-original actual=%s",
		    process_name, target->image_name, target->tag, actual_image);
}

static void
cs_install(void)
{
	size_t length = 0;
	uintptr_t cache = (uintptr_t)_dyld_get_shared_cache_range(&length);
	uintptr_t cache_slide;

	if (cache == 0)
		return;
	cache_slide = cache - CACHE_UNSLIDEN_BASE;
	for (unsigned i = 0; i < sizeof(cs_targets) / sizeof(cs_targets[0]); i++)
		install_one(&cs_targets[i], cache_slide);
}

static void
cs_image_added(const struct mach_header *header, intptr_t slide)
{
	(void)header;
	(void)slide;
	cs_install();
}

static void
report_pending(void)
{
	for (unsigned i = 0; i < sizeof(cs_targets) / sizeof(cs_targets[0]); i++) {
		struct hook_target *target = &cs_targets[i];

		if ((target->processes & process_kind) != 0 && target->state == 0) {
			/* The activation chain's images are launch-time images in these three processes. A
			 * missing class there is an installation failure, not a reason to stay silent. TextInputUI
			 * may arrive after InputUI launches, so its consumption probe keeps the retryable state. */
			if (strcmp(target->image_name, "TextInputUI") != 0) {
				target->state = -1;
				csay("hook proc=%s image=%s point=%s status=failed reason=class-missing class=%s",
				    process_name, target->image_name, target->tag, target->class_name);
			} else {
				csay("hook proc=%s image=%s point=%s status=waiting class=%s",
				    process_name, target->image_name, target->tag, target->class_name);
			}
		}
	}
}

static void
cs_probe_say_sysctl(void)
{
	static const char probe[] = "cstrace say sysctl probe";
	int rc, error;

	errno = 0;
	rc = sysctlbyname("kern.annibale.say", NULL, NULL, (void *)probe, sizeof(probe));
	error = errno;
	cs_diagf("cstrace: say sysctl probe rc=%d errno=%d\n", rc, error);
}

__attribute__((constructor)) static void
cstrace_start(void)
{
	const char *name = getprogname();

	cs_diagf("cstrace: constructor entered prog=%s\n", name != NULL ? name : "(null)");
	cs_probe_say_sysctl();
	(void)cs_now();
	process_name = name != NULL ? name : "?";
	if (strcmp(process_name, "Preferences") == 0) {
		process_kind = PROCESS_PREFERENCES;
		line_budget = PREFERENCES_LINES;
	} else if (strcmp(process_name, "InputUI") == 0) {
		process_kind = PROCESS_INPUTUI;
		line_budget = INPUTUI_LINES;
	} else if (strcmp(process_name, "SpringBoard") == 0) {
		process_kind = PROCESS_SPRINGBOARD;
		line_budget = SPRINGBOARD_LINES;
	} else {
		process_kind = 0;
	}
	high_line_budget = line_budget - ACTIVATION_RESERVE_LINES;
	if (process_kind == 0) {
		csay("inactive in this process");
		return;
	}
	if (process_kind == PROCESS_INPUTUI)
		find_inputui_image();
	if (process_kind == PROCESS_SPRINGBOARD)
		find_kbarbiter_image();
	csay("start us=%llu lines=%u high=%u", cs_now(), line_budget, high_line_budget);
	/* Registration replays the callback for every image already loaded, so the markers bracket the
	 * whole first installation pass rather than one replayed callback. */
	cs_diagf("cstrace: install begin\n");
	_dyld_register_func_for_add_image(cs_image_added);
	cs_install();
	cs_diagf("cstrace: install end\n");
	report_pending();
}
