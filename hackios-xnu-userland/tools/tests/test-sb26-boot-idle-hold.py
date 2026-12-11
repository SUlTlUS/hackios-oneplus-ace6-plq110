#!/usr/bin/env python3
"""Host unit test for inject_sb26.c: idle timer resets until FBSystemShell is ready for interaction."""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "userland/src/inject/inject_sb26.c")


def extract_hold_block(text: str) -> str:
    start = text.index("#define BOOT_IDLE_HOLD_SECONDS")
    end = text.index("static void\nwake_screen_for_unlock(void)")
    return text[start:end]


def check_install_order(text: str) -> None:
    body = text[text.index("static void\ninstall_unlock(void)"):]
    body = body[:body.index("\n}\n")]
    hold = body.index("NULL, boot_idle_hold);")
    autounlock = body.index('if (!sb26_boot_arg_present("autounlock=1"))')
    assert hold < autounlock, "the hold must start for both autounlock=1 and the release path"


HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void *id;
typedef const char *Class;
typedef const char *SEL;
typedef int BOOL;
#define nil NULL
#define NSEC_PER_SEC 1000000000ull
#define DISPATCH_TIME_NOW 0

static int g_has_shell_class = 1;
static int g_shell_exists = 0;
static int g_shell_responds = 1;
static unsigned long long g_state = 0;
static int g_resets = 0;
static uint64_t g_last_delay = 0;
static void (*g_pending_fn)(void *);
static void *g_pending_ctx;
static int g_pending = 0;

static Class objc_getClass(const char *name) {
    assert(strcmp(name, "FBSystemShell") == 0);
    return g_has_shell_class ? name : NULL;
}
static SEL sel_registerName(const char *name) { return name; }
static void *class_getClassMethod(Class c, SEL s) {
    (void)c;
    assert(strcmp(s, "sharedInstance") == 0);
    return (void *)1;
}
static Class object_getClass(id o) { return (Class)o; }
static int class_respondsToSelector(Class c, SEL s) {
    (void)c;
    assert(strcmp(s, "_state") == 0);
    return g_shell_responds;
}
static id fake_shared_shell(Class c, SEL s) {
    (void)c; (void)s;
    return g_shell_exists ? (id)"FBSystemShell" : NULL;
}
static unsigned long long fake_state(id shell, SEL s) {
    (void)s;
    assert(shell != NULL);
    return g_state;
}
static void sb26_reset_idle_timer(const char *reason) {
    assert(strcmp(reason, "annibale-boot-overlay") == 0);
    g_resets++;
}
static uint64_t dispatch_time(uint64_t when, int64_t delta) { return when + (uint64_t)delta; }
static void *dispatch_get_main_queue(void) { return (void *)1; }
static void dispatch_after_f(uint64_t when, void *queue, void *ctx, void (*fn)(void *)) {
    assert(queue == (void *)1);
    assert(!g_pending);
    g_last_delay = when;
    g_pending_fn = fn;
    g_pending_ctx = ctx;
    g_pending = 1;
}
static int fire(void) {
    if (!g_pending) return 0;
    g_pending = 0;
    g_pending_fn(g_pending_ctx);
    return 1;
}
static void reset_state(void) {
    g_has_shell_class = 1;
    g_shell_exists = 0;
    g_shell_responds = 1;
    g_state = 0;
    g_resets = 0;
    g_pending = 0;
}
"""

TESTS = r"""
int main(void) {
    /* 1. Before FBSystemShell exists, and in states 0 and 1, reset and keep going every second. */
    reset_state();
    boot_idle_hold(NULL);
    assert(g_resets == 1 && g_pending);
    assert(g_last_delay == NSEC_PER_SEC);
    g_shell_exists = 1;
    fire();
    g_state = 1;
    fire();
    assert(g_resets == 3 && g_pending);

    /* 2. readyForInteraction (state 2): one more reset, then stop. */
    g_state = FB_SYSTEM_SHELL_READY;
    fire();
    assert(g_resets == 4 && !g_pending);

    /* 3. A shell that never gets ready stops at the tick limit. */
    reset_state();
    g_shell_exists = 1;
    g_state = 1;
    boot_idle_hold(NULL);
    while (fire()) {}
    assert(g_resets == BOOT_IDLE_HOLD_TICKS);

    /* 4. A build without FBSystemShell or its _state getter: one reset, no timer. */
    reset_state();
    g_shell_exists = 1;
    g_shell_responds = 0;
    boot_idle_hold(NULL);
    assert(g_resets == 1 && !g_pending);
    reset_state();
    g_has_shell_class = 0;
    boot_idle_hold(NULL);
    assert(g_resets == 1 && !g_pending);

    printf("PASS: inject_sb26 boot overlay idle hold verified\n");
    return 0;
}
"""


def rewrite_msg_sends(code: str) -> str:
    replacements = {
        "((id (*)(Class, SEL))objc_msgSend)(cls, shared)": "fake_shared_shell(cls, shared)",
        "((unsigned long long (*)(id, SEL))objc_msgSend)(shell, state)": "fake_state(shell, state)",
    }
    for old, new in replacements.items():
        assert old in code, f"message send not found: {old}"
        code = code.replace(old, new)
    assert "objc_msgSend" not in code, "unhandled message send in the hold block"
    return code


def main() -> int:
    text = open(SRC, "r", encoding="utf-8").read()
    check_install_order(text)
    block = rewrite_msg_sends(extract_hold_block(text))
    src = HARNESS + "\n" + block + "\n" + TESTS
    with tempfile.TemporaryDirectory() as td:
        cpath = os.path.join(td, "test_sb26_hold.c")
        bpath = os.path.join(td, "test_sb26_hold")
        with open(cpath, "w", encoding="utf-8") as f:
            f.write(src)
        subprocess.check_call([
            "clang", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", cpath, "-o", bpath,
        ])
        subprocess.check_call([bpath])
    return 0


if __name__ == "__main__":
    sys.exit(main())
