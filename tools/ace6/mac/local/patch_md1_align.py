#!/usr/bin/env python3
"""Patch a base iOS helper volume with Ace 6 support and K90 test tools."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "hackios-xnu-userland/tools/apfs"))

import apfs_reader
import ios_volumes as iv
import launchd_volumes as lv

DISABLE_DAEMONS = {
    "com.apple.filesystems.fskitd.plist",
    "com.apple.fskit.fskit_helper.plist",
}

EXTRA_BINS = (
    "sound_test",
    "torch_test",
    "battery_test",
    "camera_avtest",
    "record_test",
    "annsig",
)


def _one(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f"anchor mismatch ({text.count(old)}): {old[:60]!r}")
    return text.replace(old, new, 1)


def build_patched_input26(work: Path) -> bytes:
    """Compile input26-service with eager ALS registration, 0xC000B float lux, and AAB properties."""
    svc_dir = ROOT / "hackios-xnu-userland/userland/src/services"
    src = (svc_dir / "input26_service.c").read_text()
    src = _one(
        src,
        "extern void IOHIDEventSetIntegerValue(IOHIDEventRef event, uint32_t field, CFIndex value);",
        "extern void IOHIDEventSetIntegerValue(IOHIDEventRef event, uint32_t field, CFIndex value);\n"
        "extern void IOHIDEventSetFloatValue(IOHIDEventRef event, uint32_t field, double value);",
    )
    src = _one(
        src,
        "#define FIELD_ALS_ILLUMINANCE           0xc000a",
        "#define FIELD_ALS_ILLUMINANCE           0xc000a\n"
        "#define FIELD_ALS_LUX                   0xc000b",
    )
    src = _one(
        src,
        "\tIOHIDEventSetIntegerValue(event, FIELD_ALS_ILLUMINANCE, ((CFIndex)lux) << 16);",
        "\tIOHIDEventSetIntegerValue(event, FIELD_ALS_ILLUMINANCE, ((CFIndex)lux) << 16);\n"
        "\tIOHIDEventSetFloatValue(event, FIELD_ALS_LUX, (double)lux);",
    )
    src = _one(
        src,
        "        CFDictionarySetValue(properties, CFSTR(\"Placement\"), top);\n"
        "        CFRelease(top);\n"
        "    }\n"
        "    service = IOHIDVirtualServiceClientCreateWithCallbacks(",
        "        CFDictionarySetValue(properties, CFSTR(\"Placement\"), top);\n"
        "        CFRelease(top);\n"
        "    }\n"
        "    service = IOHIDVirtualServiceClientCreateWithCallbacks(",
    )
    src = _one(
        src,
        "\t\t\t\t\tif (last_als_lux == UINT32_MAX) {\n"
        "\t\t\t\t\t\tsay(\"input26: dispatched initial ALS lux=%u\\n\", sample.als_lux);\n"
        "\t\t\t\t\t}",
        "\t\t\t\t\tstatic uint32_t als_disp_logs = 0;\n"
        "\t\t\t\t\tif (als_disp_logs < 16u) {\n"
        "\t\t\t\t\t\tals_disp_logs++;\n"
        "\t\t\t\t\t\tsay(\"input26: dispatched ALS #%u lux=%u\\n\", als_disp_logs, sample.als_lux);\n"
        "\t\t\t\t\t}",
    )
    src = _one(
        src,
        "start_sensors_poller(dispatch_queue_t queue, IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service)\n"
        "{\n"
        "\tdispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);\n"
        "\tif (!timer) {\n"
        "\t\treturn;\n"
        "\t}\n"
        "\tstatic int sensors_fd = -1;\n"
        "\tstatic uint32_t last_als_lux = UINT32_MAX;\n"
        "\tstatic uint32_t last_prox_near = UINT32_MAX;\n"
        "\tstatic int last_prox_mode = 0;\n"
        "\tstatic IOHIDServiceClientRef als_service = NULL;",
        "start_sensors_poller(dispatch_queue_t queue, IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service,\n"
        "    IOHIDServiceClientRef initial_als)\n"
        "{\n"
        "\tdispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);\n"
        "\tif (!timer) {\n"
        "\t\treturn;\n"
        "\t}\n"
        "\tstatic int sensors_fd = -1;\n"
        "\tstatic uint32_t last_als_lux = UINT32_MAX;\n"
        "\tstatic uint32_t last_prox_near = UINT32_MAX;\n"
        "\tstatic int last_prox_mode = 0;\n"
        "\tstatic IOHIDServiceClientRef als_service = NULL;\n"
        "\tif (initial_als) {\n"
        "\t\tals_service = initial_als;\n"
        "\t}",
    )
    src = _one(
        src,
        "    prox_service = make_service_ext(client, \"Annibale proximity sensor\", HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_PROXIMITY, false, false);\n"
        "    start_sensors_poller(queue, client, prox_service);\n"
        "    say(\"input26: services registered (prox=%p, ALS pending a real source); reading %s\\n\", (void *)prox_service, ANNIBALE_TOUCH_DEVICE);",
        "    /* Purge redundant non-Ace6 sensor registry files in two passes so ADSP sensors-ssc boots fast */\n"
        "    {\n"
        "        const char *rdir = \"/private/var/annibale/persist/sensors/registry/registry\";\n"
        "        DIR *dp = opendir(rdir);\n"
        "        if (dp) {\n"
        "            char *names[512];\n"
        "            size_t cnt = 0;\n"
        "            struct dirent *de;\n"
        "            while ((de = readdir(dp)) != NULL && cnt < 512) {\n"
        "                const char *n = de->d_name;\n"
        "                if (strncmp(n, \"qsh_camera_\", 11) == 0 || strncmp(n, \"lsm6dso_\", 8) == 0 ||\n"
        "                    strncmp(n, \"sx932x_\", 7) == 0 || strncmp(n, \"sht4x_\", 6) == 0 ||\n"
        "                    strncmp(n, \"lps22df_\", 8) == 0 || strncmp(n, \"mmc56x3x_\", 9) == 0 ||\n"
        "                    strncmp(n, \"mxg4300_\", 8) == 0 || strncmp(n, \"bu52053\", 7) == 0) {\n"
        "                    names[cnt++] = strdup(n);\n"
        "                }\n"
        "            }\n"
        "            closedir(dp);\n"
        "            size_t removed = 0;\n"
        "            for (size_t i = 0; i < cnt; i++) {\n"
        "                if (!names[i]) continue;\n"
        "                char p[512];\n"
        "                snprintf(p, sizeof(p), \"%s/%s\", rdir, names[i]);\n"
        "                if (unlink(p) == 0) removed++;\n"
        "                free(names[i]);\n"
        "            }\n"
        "            if (removed > 0) say(\"input26: purged %zu redundant sensor registry files\\n\", removed);\n"
        "        }\n"
        "    }\n"
        "    prox_service = make_service_ext(client, \"Annibale proximity sensor\", HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_PROXIMITY, false, false);\n"
        "    IOHIDServiceClientRef als_service = make_service_ext(client, \"Annibale ambient light sensor\", HID_PAGE_APPLE_VENDOR, HID_USAGE_APPLE_ALS, true, false);\n"
        "    start_sensors_poller(queue, client, prox_service, als_service);\n"
        "    say(\"input26: services registered (prox=%p, als=%p); reading %s\\n\", (void *)prox_service, (void *)als_service, ANNIBALE_TOUCH_DEVICE);",
    )
    src = _one(
        src,
        "#include <unistd.h>",
        "#include <dirent.h>\n#include <unistd.h>",
    )
    src_c = work / "input26_service_patched.c"
    out_bin = work / "input26-service"
    src_c.write_text(src)
    subprocess.run([
        "/usr/bin/xcrun", "-sdk", "iphoneos", "clang",
        "-arch", "arm64e", "-miphoneos-version-min=26.0",
        "-I", str(svc_dir), "-I", str(ROOT / "hackios-xnu-userland/userland/src/boot"),
        "-Os", "-Wall", "-Wextra", "-Werror",
        "-framework", "CoreFoundation", "-framework", "IOKit",
        str(src_c), "-o", str(out_bin),
    ], check=True)
    subprocess.run([
        "/usr/bin/codesign", "-f", "-s", "-",
        "--entitlements", str(svc_dir / "input26_service.entitlements"),
        str(out_bin),
    ], check=True)
    return out_bin.read_bytes()


def build_als_inject_dylib(work: Path) -> bytes:
    """Compile libannibale-als.dylib for backboardd & Preferences:
    - backboardd: patch CBABModuleiOS::addHIDServiceClient:+0x148 (cbz -> nop) so virtual HID ALS is accepted.
    - Preferences/SpringBoard: interpose MGGetBoolAnswer/MGCopyAnswer for 'ambient-light-sensor' so
      Settings -> Accessibility -> Display & Text Size shows the Auto-Brightness toggle.
    """
    src_m = work / "inject_als.m"
    out_dylib = work / "libannibale-als.dylib"
    src_m.write_text(
        "#import <Foundation/Foundation.h>\n"
        "#import <dlfcn.h>\n"
        "#import <objc/runtime.h>\n"
        "#import <mach/mach.h>\n"
        "#import <libkern/OSCacheControl.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <unistd.h>\n\n"
        "extern Boolean MGGetBoolAnswer(CFStringRef key);\n"
        "extern CFTypeRef MGCopyAnswer(CFStringRef key);\n\n"
        "static int is_als_mg_key(CFStringRef key) {\n"
        "    if (!key) return 0;\n"
        "    return CFEqual(key, CFSTR(\"ambient-light-sensor\")) ||\n"
        "           CFEqual(key, CFSTR(\"AmbientLightSensor\")) ||\n"
        "           CFEqual(key, CFSTR(\"j8/Omm6s1lsmTDFsXjsBfA\"));\n"
        "}\n\n"
        "static Boolean als_hook_MGGetBoolAnswer(CFStringRef key) {\n"
        "    if (is_als_mg_key(key)) return true;\n"
        "    return MGGetBoolAnswer(key);\n"
        "}\n\n"
        "static CFTypeRef als_hook_MGCopyAnswer(CFStringRef key) {\n"
        "    if (is_als_mg_key(key)) return kCFBooleanTrue;\n"
        "    return MGCopyAnswer(key);\n"
        "}\n\n"
        "__attribute__((used, section(\"__DATA,__interpose\"))) static const struct {\n"
        "    const void *replacement;\n"
        "    const void *original;\n"
        "} als_interposers[] = {\n"
        "    { (const void *)als_hook_MGGetBoolAnswer, (const void *)MGGetBoolAnswer },\n"
        "    { (const void *)als_hook_MGCopyAnswer, (const void *)MGCopyAnswer },\n"
        "};\n\n"
        "static void als_log(const char *msg) {\n"
        "    write(2, msg, strlen(msg));\n"
        "}\n\n"
        "__attribute__((constructor))\n"
        "static void annibale_als_init(void) {\n"
        "    const char *prog = getprogname();\n"
        "    if (!prog || strcmp(prog, \"backboardd\") != 0) {\n"
        "        return;\n"
        "    }\n"
        "    dlopen(\"/System/Library/PrivateFrameworks/CoreBrightness.framework/CoreBrightness\", RTLD_NOW);\n"
        "    Class abm = objc_getClass(\"CBABModuleiOS\");\n"
        "    if (!abm) {\n"
        "        als_log(\"annibale-als: CBABModuleiOS class not found\\n\");\n"
        "        return;\n"
        "    }\n"
        "    Method m = class_getInstanceMethod(abm, sel_registerName(\"addHIDServiceClient:\"));\n"
        "    if (!m) {\n"
        "        als_log(\"annibale-als: addHIDServiceClient: method not found\\n\");\n"
        "        return;\n"
        "    }\n"
        "    uintptr_t p = (uintptr_t)method_getImplementation(m) & 0x0000ffffffffffffULL;\n"
        "    uint32_t *ins = (uint32_t *)(p + 0x148);\n"
        "    if (*ins != 0x34002fe8u) {\n"
        "        char buf[128];\n"
        "        snprintf(buf, sizeof(buf), \"annibale-als: unexpected ins @+0x148: 0x%08x\\n\", *ins);\n"
        "        als_log(buf);\n"
        "        return;\n"
        "    }\n"
        "    uintptr_t page = (uintptr_t)ins & ~(uintptr_t)(vm_page_size - 1);\n"
        "    kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, FALSE,\n"
        "        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);\n"
        "    if (kr != KERN_SUCCESS) {\n"
        "        char buf[128];\n"
        "        snprintf(buf, sizeof(buf), \"annibale-als: vm_protect RW failed: %d\\n\", kr);\n"
        "        als_log(buf);\n"
        "        return;\n"
        "    }\n"
        "    *ins = 0xd503201fu; /* nop */\n"
        "    sys_icache_invalidate(ins, 4);\n"
        "    (void)vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);\n"
        "    als_log(\"annibale-als: patched CBABModuleiOS::addHIDServiceClient:+0x148 (cbz -> nop)\\n\");\n"
        "}\n"
    )
    subprocess.run([
        "/usr/bin/xcrun", "-sdk", "iphoneos", "clang",
        "-arch", "arm64e", "-miphoneos-version-min=26.0",
        "-dynamiclib", "-install_name", "/annibale/lib/libannibale-als.dylib",
        "-fobjc-arc", "-Os", "-Wall", "-Wextra",
        "-framework", "Foundation", "-lMobileGestalt",
        str(src_m), "-o", str(out_dylib),
    ], check=True)
    subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", str(out_dylib)], check=True)
    return out_dylib.read_bytes()


def build_camv57_dylib(work: Path) -> bytes:
    """Compile libannibale-camv57.dylib: map CMCapture model name & NSBundle V54 -> V57 for V57OS rootfs."""
    src_m = work / "inject_camv57.m"
    out_dylib = work / "libannibale-camv57.dylib"
    src_m.write_text(
        "#import <Foundation/Foundation.h>\n"
        "#import <objc/runtime.h>\n"
        "#include <CoreFoundation/CoreFoundation.h>\n"
        "#include <dlfcn.h>\n"
        "#include <errno.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/sysctl.h>\n"
        "#include <unistd.h>\n\n"
        "extern CFTypeRef MGCopyAnswer(CFStringRef key);\n"
        "extern CFStringRef MGGetStringAnswer(CFStringRef key);\n\n"
        "static bool is_cam_target_proc(void) {\n"
        "    const char *prog = getprogname();\n"
        "    if (!prog) return false;\n"
        "    return strcmp(prog, \"cameracaptured\") == 0 ||\n"
        "           strcmp(prog, \"mediaserverd\") == 0 ||\n"
        "           strcmp(prog, \"deferredmediad\") == 0 ||\n"
        "           strcmp(prog, \"Camera\") == 0 ||\n"
        "           strcmp(prog, \"camera_avtest\") == 0 ||\n"
        "           strcmp(prog, \"audiomxd\") == 0;\n"
        "}\n\n"
        "static void camv57_log(const char *msg) {\n"
        "    if (msg) write(2, msg, strlen(msg));\n"
        "}\n\n"
        "static int camv57_hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,\n"
        "                                    void *newp, size_t newlen) {\n"
        "    if (name && strcmp(name, \"hw.model\") == 0 && is_cam_target_proc()) {\n"
        "        static const char kModel[] = \"V57AP\";\n"
        "        const size_t need = sizeof(kModel);\n"
        "        if (!oldp) {\n"
        "            if (oldlenp) *oldlenp = need;\n"
        "            return 0;\n"
        "        }\n"
        "        if (oldlenp && *oldlenp < need) {\n"
        "            *oldlenp = need;\n"
        "            errno = ENOMEM;\n"
        "            return -1;\n"
        "        }\n"
        "        memcpy(oldp, kModel, need);\n"
        "        if (oldlenp) *oldlenp = need;\n"
        "        return 0;\n"
        "    }\n"
        "    return sysctlbyname(name, oldp, oldlenp, newp, newlen);\n"
        "}\n\n"
        "static CFTypeRef camv57_hook_MGCopyAnswer(CFStringRef key) {\n"
        "    if (key && is_cam_target_proc()) {\n"
        "        if (CFEqual(key, CFSTR(\"HWModelStr\"))) return CFRetain(CFSTR(\"V57AP\"));\n"
        "        if (CFEqual(key, CFSTR(\"ProductType\"))) return CFRetain(CFSTR(\"iPhone18,3\"));\n"
        "    }\n"
        "    return MGCopyAnswer(key);\n"
        "}\n\n"
        "static CFStringRef camv57_hook_MGGetStringAnswer(CFStringRef key) {\n"
        "    if (key && is_cam_target_proc()) {\n"
        "        if (CFEqual(key, CFSTR(\"HWModelStr\"))) return CFSTR(\"V57AP\");\n"
        "        if (CFEqual(key, CFSTR(\"ProductType\"))) return CFSTR(\"iPhone18,3\");\n"
        "    }\n"
        "    return MGGetStringAnswer(key);\n"
        "}\n\n"
        "__attribute__((used, section(\"__DATA,__interpose\"))) static const struct {\n"
        "    const void *replacement;\n"
        "    const void *original;\n"
        "} camv57_interposers[] = {\n"
        "    { (const void *)camv57_hook_sysctlbyname,      (const void *)sysctlbyname },\n"
        "    { (const void *)camv57_hook_MGCopyAnswer,      (const void *)MGCopyAnswer },\n"
        "    { (const void *)camv57_hook_MGGetStringAnswer, (const void *)MGGetStringAnswer },\n"
        "};\n\n"
        "static NSString *camv57_rewrite_subpath(NSBundle *bundle, NSString *subpath, const char *api, NSString *res) {\n"
        "    if (!is_cam_target_proc() || !subpath) return subpath;\n"
        "    NSString *rewritten = subpath;\n"
        "    if ([subpath isEqualToString:@\"V54\"]) {\n"
        "        rewritten = @\"V57\";\n"
        "    } else if ([subpath hasPrefix:@\"V54/\"]) {\n"
        "        rewritten = [@\"V57/\" stringByAppendingString:[subpath substringFromIndex:4]];\n"
        "    }\n"
        "    static int log_cnt = 0;\n"
        "    NSString *bpath = bundle.bundlePath;\n"
        "    bool is_cam_bundle = bpath && ([bpath containsString:@\"CMCapture\"] || [bpath containsString:@\"AVFCapture\"]);\n"
        "    if ((rewritten != subpath || is_cam_bundle) && log_cnt < 24) {\n"
        "        log_cnt++;\n"
        "        char buf[256];\n"
        "        snprintf(buf, sizeof(buf), \"annibale-camv57: %s %s res=%s sub=%s -> %s\\n\",\n"
        "                 getprogname() ? getprogname() : \"?\", api,\n"
        "                 res ? res.UTF8String : \"(nil)\",\n"
        "                 subpath.UTF8String, rewritten.UTF8String);\n"
        "        camv57_log(buf);\n"
        "    }\n"
        "    return rewritten;\n"
        "}\n\n"
        "@implementation NSBundle (AnnibaleCamV57)\n"
        "- (NSString *)camv57_pathForResource:(NSString *)name ofType:(NSString *)ext inDirectory:(NSString *)subpath {\n"
        "    NSString *sub = camv57_rewrite_subpath(self, subpath, \"pathForRes\", name);\n"
        "    return [self camv57_pathForResource:name ofType:ext inDirectory:sub];\n"
        "}\n"
        "- (NSURL *)camv57_URLForResource:(NSString *)name withExtension:(NSString *)ext subdirectory:(NSString *)subpath {\n"
        "    NSString *sub = camv57_rewrite_subpath(self, subpath, \"URLForRes\", name);\n"
        "    return [self camv57_URLForResource:name withExtension:ext subdirectory:sub];\n"
        "}\n"
        "- (NSArray<NSString *> *)camv57_pathsForResourcesOfType:(NSString *)ext inDirectory:(NSString *)subpath {\n"
        "    NSString *sub = camv57_rewrite_subpath(self, subpath, \"pathsForRes\", ext);\n"
        "    return [self camv57_pathsForResourcesOfType:ext inDirectory:sub];\n"
        "}\n"
        "- (NSArray<NSURL *> *)camv57_URLsForResourcesWithExtension:(NSString *)ext subdirectory:(NSString *)subpath {\n"
        "    NSString *sub = camv57_rewrite_subpath(self, subpath, \"URLsForRes\", ext);\n"
        "    return [self camv57_URLsForResourcesWithExtension:ext subdirectory:sub];\n"
        "}\n"
        "@end\n\n"
        "static void camv57_swizzle(Class cls, SEL origSel, SEL newSel) {\n"
        "    Method m1 = class_getInstanceMethod(cls, origSel);\n"
        "    Method m2 = class_getInstanceMethod(cls, newSel);\n"
        "    if (m1 && m2) method_exchangeImplementations(m1, m2);\n"
        "}\n\n"
        "static void camv57_patch_cfstr_slot(const char *sym, CFStringRef target, const char *label) {\n"
        "    void *raw = dlsym(RTLD_DEFAULT, sym);\n"
        "    if (!raw) return;\n"
        "    CFStringRef (*fn)(void) = (CFStringRef (*)(void))raw;\n"
        "    CFStringRef cur = fn();\n"
        "    if (cur && CFEqual(cur, target)) return;\n"
        "    uintptr_t pc = ((uintptr_t)raw & 0x0000ffffffffffffULL) + 0x10u;\n"
        "    const uint32_t *insns = (const uint32_t *)pc;\n"
        "    uint32_t i_adrp = insns[0], i_ldr = insns[1], i_ret = insns[2];\n"
        "    if ((i_adrp & 0x9f00001fu) == 0x90000008u &&\n"
        "        (i_ldr & 0xffc003ffu) == 0xf9400100u &&\n"
        "        i_ret == 0xd65f03c0u) {\n"
        "        int64_t imm21 = (int64_t)(((i_adrp >> 5) & 0x7ffffu) << 2 | ((i_adrp >> 29) & 0x3u));\n"
        "        imm21 = (imm21 << 43) >> 43;\n"
        "        uint32_t imm12 = ((i_ldr >> 10) & 0xfffu) << 3;\n"
        "        uintptr_t addr = (pc & ~(uintptr_t)0xfffu) + (uintptr_t)((uint64_t)imm21 << 12) + imm12;\n"
        "        *(CFStringRef *)addr = target;\n"
        "        char msg[128];\n"
        "        int n = snprintf(msg, sizeof(msg), \"annibale-camv57: %s %s -> %s\\n\", getprogname() ? getprogname() : \"?\", sym, label);\n"
        "        if (n > 0) write(2, msg, (size_t)n);\n"
        "    }\n"
        "}\n\n"
        "__attribute__((constructor))\n"
        "static void annibale_camv57_init(void) {\n"
        "    if (is_cam_target_proc()) {\n"
        "        Class nb = [NSBundle class];\n"
        "        camv57_swizzle(nb, @selector(pathForResource:ofType:inDirectory:), @selector(camv57_pathForResource:ofType:inDirectory:));\n"
        "        camv57_swizzle(nb, @selector(URLForResource:withExtension:subdirectory:), @selector(camv57_URLForResource:withExtension:subdirectory:));\n"
        "        camv57_swizzle(nb, @selector(pathsForResourcesOfType:inDirectory:), @selector(camv57_pathsForResourcesOfType:inDirectory:));\n"
        "        camv57_swizzle(nb, @selector(URLsForResourcesWithExtension:subdirectory:), @selector(camv57_URLsForResourcesWithExtension:subdirectory:));\n"
        "    }\n"
        "    (void)dlopen(\"/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture\", RTLD_LAZY | RTLD_GLOBAL);\n"
        "    camv57_patch_cfstr_slot(\"FigCaptureGetModelSpecificName\", CFSTR(\"V57\"), \"V57\");\n"
        "    camv57_patch_cfstr_slot(\"FigCaptureGetHardwareModelSpecificName\", CFSTR(\"iPhone18,3\"), \"iPhone18,3\");\n"
        "}\n"
    )
    subprocess.run([
        "/usr/bin/xcrun", "-sdk", "iphoneos", "clang",
        "-arch", "arm64e", "-miphoneos-version-min=26.0",
        "-dynamiclib", "-install_name", "/annibale/lib/libannibale-camv57.dylib",
        "-fobjc-arc", "-Os", "-Wall", "-Wextra",
        "-framework", "Foundation", "-framework", "CoreFoundation", "-lMobileGestalt",
        str(src_m), "-o", str(out_dylib),
    ], check=True)
    subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", str(out_dylib)], check=True)
    return out_dylib.read_bytes()


def build_patched_media_dylib(work: Path) -> bytes:
    """Compile libannibale-media.dylib with kCFNull PixelBufferHandler crash fix."""
    ul = ROOT / "hackios-xnu-userland/userland"
    out_dylib = work / "libannibale-media.dylib"
    subprocess.run([
        "/usr/bin/xcrun", "-sdk", "iphoneos", "clang",
        "-arch", "arm64e", "-miphoneos-version-min=26.0",
        "-dynamiclib", "-install_name", "/annibale/lib/libannibale-media.dylib",
        "-O2",
        f"-I{ul}/src/boot", f"-I{ul}/src/inject", f"-I{ul}/src/gfx",
        f"-I{ul}/src/services", f"-I{ul}/src/apps", f"-I{ul}/src/tests",
        "-framework", "CoreFoundation", "-framework", "CoreMedia",
        "-framework", "CoreVideo", "-framework", "IOSurface",
        "-lobjc", "-lMobileGestalt",
        str(ul / "src/inject/inject_media.c"),
        str(ul / "src/services/camera_device.c"),
        str(ul / "src/services/camera_isp.c"),
        "-o", str(out_dylib),
    ], check=True)
    subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", str(out_dylib)], check=True)
    return out_dylib.read_bytes()


def resolve_src_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.expanduser().resolve()
    build_dir = ROOT / "out/ace6/mac-build"
    candidates = sorted(
        (
            p for p in build_dir.glob("ios-volumes-*")
            if not p.name.startswith("ios-volumes-align-") and (p / "ace6-ios-md1.apfs").is_file()
        ),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if candidates:
        return candidates[0]
    raise SystemExit(
        "missing base ios-volumes-* directory: run `python3 tools/ace6/mac/local/k90_ios_volumes.py` "
        "first or pass --src-dir DIR"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--src-dir", type=Path, default=None, help="Base ios-volumes-* dir (default: auto-detect)")
    ap.add_argument("--md0", type=Path, default=None, help="Optional override path for ace6-ios-md0.apfs")
    ap.add_argument("--k90-tar", type=Path, default=ROOT / "out/ace6/inputs/hackios-k90-v0.2.8.tar.gz",
                    help="K90 release tarball providing test tools & weights.list")
    args = ap.parse_args()

    src_dir = resolve_src_dir(args.src_dir)
    src_man = json.loads((src_dir / "manifest.json").read_text())
    v = apfs_reader.Container(str(src_dir / "ace6-ios-md1.apfs")).volumes()[0]

    (ROOT / "out/ace6/mac-build").mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="ios-volumes-align-", dir=ROOT / "out/ace6/mac-build"))
    work = Path(tempfile.mkdtemp(prefix="md1-extract-", dir=out))
    root_dst = work / "root"
    root_dst.mkdir(mode=0o755)
    os.chmod(root_dst, 0o755)

    dirs = {"/": v.inode(2).mode & 0o777}
    files = {}
    links = {}
    disabled = []

    def walk(ino_id, rel, dst):
        for entry in v.dir_entries(ino_id):
            name, child_id = (entry[0], entry[1]) if isinstance(entry, tuple) else (entry.name, entry.file_id)
            if name in (".", ".."):
                continue
            crel = f"{rel}/{name}" if rel else f"/{name}"
            cdst = dst / name
            ino = v.inode(child_id)
            mode = ino.mode & 0o7777
            if ino.is_dir:
                cdst.mkdir(mode=mode or 0o755, exist_ok=True)
                walk(child_id, crel, cdst)
                os.chmod(cdst, mode or 0o755)
                dirs[crel] = (mode or 0o755) & 0o777
            elif ino.is_link:
                t = ino.symlink_target_bytes().decode("utf-8")
                os.symlink(t, cdst)
                links[crel] = t
            elif ino.is_reg:
                if rel == "/LaunchDaemons" and name in DISABLE_DAEMONS:
                    disabled.append(crel)
                    continue
                d = ino.contents()
                cdst.write_bytes(d)
                os.chmod(cdst, mode or 0o644)
                files[crel] = (hashlib.sha256(d).hexdigest(), mode)

    walk(2, "", root_dst)
    os.chmod(root_dst, dirs["/"])

    # Also disable fskitd inside /xpc/launchd.plist if present
    xpc_lp = root_dst / "xpc/launchd.plist"
    xpc_removed = []
    if xpc_lp.is_file():
        lp = plistlib.loads(xpc_lp.read_bytes())
        for section in ("LaunchDaemons", "Daemons"):
            if isinstance(lp.get(section), dict):
                for key in list(lp[section].keys()):
                    if "fskitd" in key or "fskit_helper" in key:
                        del lp[section][key]
                        xpc_removed.append(f"{section}:{key}")
        if xpc_removed:
            new_lp = plistlib.dumps(lp, fmt=plistlib.FMT_BINARY)
            xpc_lp.write_bytes(new_lp)
            os.chmod(xpc_lp, 0o644)
            files["/xpc/launchd.plist"] = (hashlib.sha256(new_lp).hexdigest(), 0o644)

    # Add K90 v0.2.8 test tools + weights.list + libannibale.dylib (item 6)
    added = []
    if args.k90_tar.is_file():
        with tarfile.open(args.k90_tar, "r:gz") as tf:
            for bname in EXTRA_BINS:
                raw = tf.extractfile(f"hackios-k90-v0.2.8/root/bin/{bname}").read()
                dst_p = root_dst / "bin" / bname
                dst_p.write_bytes(raw)
                os.chmod(dst_p, 0o755)
                files[f"/bin/{bname}"] = (hashlib.sha256(raw).hexdigest(), 0o755)
                added.append(f"/bin/{bname}")
            for rel_tar, rel_dst, mode in (
                ("hackios-k90-v0.2.8/root/etc/weights.list", "/etc/weights.list", 0o644),
                ("hackios-k90-v0.2.8/root/lib/libannibale.dylib", "/lib/libannibale.dylib", 0o755),
            ):
                raw = tf.extractfile(rel_tar).read()
                dst_p = root_dst / rel_dst.lstrip("/")
                dst_p.write_bytes(raw)
                os.chmod(dst_p, mode)
                files[rel_dst] = (hashlib.sha256(raw).hexdigest(), mode)
                added.append(rel_dst)

    # Read the original V57 resources from the current IPSW extraction.
    ios_root = Path(os.environ.get("ACE6_IOS_OS_ROOT", str(ROOT / "hackios-xnu-userland/ios26/rootfs")))
    cmcap_src = ios_root / "System/Library/PrivateFrameworks/CMCapture.framework/V57"
    if not cmcap_src.is_dir() or not any(cmcap_src.glob("*.plist")):
        raise SystemExit("missing iOS V57 camera resources; extract the IPSW with ios26/fetch.sh")
    if cmcap_src.is_dir() and any(cmcap_src.glob("*.plist")):
        cmcap_dst = root_dst / "lib/CMCaptureResources/V57"
        subprocess.run([
            sys.executable, str(ROOT / "hackios-xnu-userland/userland/mkcameraresources.py"),
            str(cmcap_src), str(cmcap_dst),
        ], check=True)
        # Ace 6: disable Audio Mix / Spatial / Stereo / WindNoise on Microphone so switching to Video
        # does not spin up AudioRemixSessionManager (which deadlocks in SoundAnalysis without 4-mic input).
        avc_p = cmcap_dst / "AVCaptureSession.plist"
        if avc_p.is_file():
            avc = plistlib.loads(avc_p.read_bytes())
            for dev in avc.get("AVCaptureDevices", []):
                if isinstance(dev, dict) and dev.get("mediaType") == "soun":
                    for k in ("cinematicAudioCaptureSupported", "stereoAudioCaptureSupported", "windNoiseRemovalSupported"):
                        if k in dev:
                            dev[k] = False
            avc_p.write_bytes(plistlib.dumps(avc, fmt=plistlib.FMT_BINARY))
        os.chmod(cmcap_dst.parent, 0o755)
        os.chmod(cmcap_dst, 0o755)
        dirs["/lib/CMCaptureResources"] = 0o755
        dirs["/lib/CMCaptureResources/V57"] = 0o755
        for p in sorted(cmcap_dst.iterdir()):
            if p.is_file():
                os.chmod(p, 0o644)
                d = p.read_bytes()
                files[f"/lib/CMCaptureResources/V57/{p.name}"] = (hashlib.sha256(d).hexdigest(), 0o644)
        added.append("/lib/CMCaptureResources/V57")

    cam_dir = ROOT / "out/ace6/inputs/plq110-cam-fw"
    for name in ("camera-imx471-front-mode1.tab", "camera-imx906-back-mode10.tab",
                 "camera-ov08d10-uw-mode2.tab", "camera-imx471.isp", "camera-imx906.isp", "camera-ov08d10.isp"):
        if not (cam_dir / name).is_file():
            raise SystemExit(f"missing camera input {name}; run tools/ace6/mac/local/prepare_firmware.py")

    # Stage the front IMX471 profile without depending on an older camera volume.
    front_tab_src = ROOT / "out/ace6/inputs/plq110-cam-fw/camera-imx471-front-mode1.tab"
    if front_tab_src.is_file():
        front_tab_bytes = front_tab_src.read_bytes()
        front_tab_dst = root_dst / "fw/camera-ov20b-front-mode4.tab"
        front_tab_dst.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(front_tab_dst.parent, 0o755)
        front_tab_dst.write_bytes(front_tab_bytes)
        os.chmod(front_tab_dst, 0o644)
        files["/fw/camera-ov20b-front-mode4.tab"] = (hashlib.sha256(front_tab_bytes).hexdigest(), 0o644)
        added.append("/fw/camera-ov20b-front-mode4.tab(imx471)")

    # Stage Ace 6 rear main IMX906 Mode 10 RWCTAB03 into /fw/camera-ovx8000-wide-mode24.tab
    back_tab_src = ROOT / "out/ace6/inputs/plq110-cam-fw/camera-imx906-back-mode10.tab"
    if back_tab_src.is_file():
        back_tab_bytes = back_tab_src.read_bytes()
        back_tab_dst = root_dst / "fw/camera-ovx8000-wide-mode24.tab"
        back_tab_dst.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(back_tab_dst.parent, 0o755)
        back_tab_dst.write_bytes(back_tab_bytes)
        os.chmod(back_tab_dst, 0o644)
        files["/fw/camera-ovx8000-wide-mode24.tab"] = (hashlib.sha256(back_tab_bytes).hexdigest(), 0o644)
        added.append("/fw/camera-ovx8000-wide-mode24.tab(imx906)")

    # Stage Ace 6 rear ultra-wide OV08D10 Mode 2 RWCTAB03 into /fw/camera-ov08d10-uw-mode2.tab
    uw_tab_src = ROOT / "out/ace6/inputs/plq110-cam-fw/camera-ov08d10-uw-mode2.tab"
    if uw_tab_src.is_file():
        uw_tab_bytes = uw_tab_src.read_bytes()
        uw_tab_dst = root_dst / "fw/camera-ov08d10-uw-mode2.tab"
        uw_tab_dst.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(uw_tab_dst.parent, 0o755)
        uw_tab_dst.write_bytes(uw_tab_bytes)
        os.chmod(uw_tab_dst, 0o644)
        files["/fw/camera-ov08d10-uw-mode2.tab"] = (hashlib.sha256(uw_tab_bytes).hexdigest(), 0o644)
        added.append("/fw/camera-ov08d10-uw-mode2.tab(ov08d10)")

    # Stage Ace 6 RWCISP02 colour tuning (.isp) for rear IMX906, front IMX471 & rear UW OV08D10
    for src_name, dst_rel in (
        ("camera-imx906.isp", "/fw/camera-ovx8000.isp"),
        ("camera-imx471.isp", "/fw/camera-ov20b40.isp"),
        ("camera-ov08d10.isp", "/fw/camera-ov08d10.isp"),
    ):
        isp_src = ROOT / "out/ace6/inputs/plq110-cam-fw" / src_name
        if isp_src.is_file():
            isp_bytes = isp_src.read_bytes()
            isp_dst = root_dst / dst_rel.lstrip("/")
            isp_dst.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(isp_dst.parent, 0o755)
            isp_dst.write_bytes(isp_bytes)
            os.chmod(isp_dst, 0o644)
            files[dst_rel] = (hashlib.sha256(isp_bytes).hexdigest(), 0o644)
            added.append(f"{dst_rel}({src_name})")

    # Stage Ace 6 Iris VPU v3.5 firmware into /fw/vpu35_4v.mbn
    vpu_src = ROOT / "out/ace6/inputs/plq110-vpu-fw/vpu35_4v.mbn"
    if vpu_src.is_file():
        vpu_bytes = vpu_src.read_bytes()
        vpu_dst = root_dst / "fw/vpu35_4v.mbn"
        vpu_dst.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(vpu_dst.parent, 0o755)
        vpu_dst.write_bytes(vpu_bytes)
        os.chmod(vpu_dst, 0o644)
        files["/fw/vpu35_4v.mbn"] = (hashlib.sha256(vpu_bytes).hexdigest(), 0o644)
        added.append("/fw/vpu35_4v.mbn")

    # Replace /lib/libannibale-media.dylib with kCFNull-safe build
    media_bytes = build_patched_media_dylib(work)
    media_dst = root_dst / "lib/libannibale-media.dylib"
    media_dst.write_bytes(media_bytes)
    os.chmod(media_dst, 0o755)
    files["/lib/libannibale-media.dylib"] = (hashlib.sha256(media_bytes).hexdigest(), 0o755)
    added.append("/lib/libannibale-media.dylib(kcfnull-fix)")

    # Add /lib/libannibale-camv57.dylib to map CMCapture V54 -> V57 on V57OS rootfs
    camv57_bytes = build_camv57_dylib(work)
    camv57_dst = root_dst / "lib/libannibale-camv57.dylib"
    camv57_dst.write_bytes(camv57_bytes)
    os.chmod(camv57_dst, 0o755)
    files["/lib/libannibale-camv57.dylib"] = (hashlib.sha256(camv57_bytes).hexdigest(), 0o755)
    added.append("/lib/libannibale-camv57.dylib")

    inj_p = root_dst / "etc/inject.conf"
    inj_txt = inj_p.read_text() if inj_p.is_file() else ""
    camv57_line = "/annibale/lib/libannibale-camv57.dylib cameracaptured mediaserverd deferredmediad Camera camera_avtest audiomxd\n"
    if camv57_line not in inj_txt:
        inj_txt = camv57_line + inj_txt.lstrip("\n")
        inj_bytes = inj_txt.encode()
        inj_p.write_bytes(inj_bytes)
        os.chmod(inj_p, 0o644)
        files["/etc/inject.conf"] = (hashlib.sha256(inj_bytes).hexdigest(), 0o644)
        added.append("/etc/inject.conf(+camv57)")

    md0_src = args.md0.expanduser().resolve() if args.md0 else src_dir / "ace6-ios-md0.apfs"
    shutil.copy2(md0_src, out / "ace6-ios-md0.apfs")
    md1_img = out / "ace6-ios-md1.apfs"
    md1_blocks = max(iv.MD1_BLOCKS, 4608)
    mk_out = lv._run([
        sys.executable, str(iv.APFS_TOOLS / "mkapfs.py"),
        "-z", "--plain", "fw", "--blocks", str(md1_blocks), "--time", str(iv.APFS_TIME),
        "-o", str(md1_img), f"PLQ110iOS={root_dst}",
    ]).decode(errors="replace").strip()

    v2 = apfs_reader.Container(str(md1_img)).volumes()[0]
    for path, (sha, mode) in files.items():
        hit = v2.lookup(path)
        assert hit is not None, f"Missing {path}"
        ino2 = v2.inode(hit[0])
        assert hashlib.sha256(ino2.contents()).hexdigest() == sha, f"SHA mismatch {path}"
    for path in disabled:
        assert v2.lookup(path) is None, f"Still present: {path}"
    iv._verify_metal_job_configs(md1_img)
    root_dst.rename(out / "root")
    shutil.rmtree(work)

    md0_data = (out / "ace6-ios-md0.apfs").read_bytes()
    md1_data = md1_img.read_bytes()
    manifest = dict(src_man)
    manifest.update({
        "directory": str(out),
        "md0_path": str(out / "ace6-ios-md0.apfs"),
        "md0_sha256": lv._sha(md0_data),
        "md0_bytes": len(md0_data),
        "md1_path": str(md1_img),
        "md1_sha256": lv._sha(md1_data),
        "md1_bytes": len(md1_data),
        "md1_blocks": md1_blocks,
        "apfs_time": iv.APFS_TIME,
        "mkapfs_output": mk_out.splitlines()[-1] if mk_out else "",
        "disabled_daemons": disabled,
        "xpc_removed": xpc_removed,
        "added_k90_tools": added,
    })
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({
        "volumes_dir": str(out),
        "mkapfs": manifest["mkapfs_output"],
        "disabled_daemons": disabled,
        "xpc_removed": xpc_removed,
        "added_k90_tools": added,
    }, indent=2))


if __name__ == "__main__":
    main()
