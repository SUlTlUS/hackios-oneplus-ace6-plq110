"""Build the Step-2 PLQ110 EFI + XNUP pair for Mach launchd + RO UFS boot."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import struct
import tempfile
import zlib

import os_aux_loader as dual
import os_large_pair
import os_loader as ol
import os_native_entry
import os_tree
import rooted_loader as pair
from hardware import read_bounded
from layout import require

CMDLINE_STR = 'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=1 bootcpu=0 -v'
CMDLINE_PREFIX = 'debug=0x8 '
FULL_CMDLINE = CMDLINE_PREFIX + CMDLINE_STR
PRIOR_ROOT = pair.BASE / 'mac-build/rooted-cp20-lMF82VCj'


def fnv1a_64(data: bytes) -> int:
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return h


def latest_dir(prefix: str) -> Path:
    hits = sorted((pair.BASE / 'mac-build').glob(prefix + '*'), key=lambda p: p.stat().st_mtime, reverse=True)
    require(bool(hits), f'missing {prefix}* in mac-build')
    return hits[0]


def _step2_geometry(kbytes: bytes, mach, review_geom: dict) -> dict:
    rd_pa = int(review_geom['root'], 16)
    slot_pa = int(review_geom['slot'], 16)
    md1_size = int(review_geom.get('md1_size', 4 << 20))
    g = ol.geometry(kbytes, mach, root_pa=rd_pa, slot_pa=slot_pa)
    x = dict(
        g,
        md1=g['ba'] + 0x4000,
        md1_size=md1_size,
        top=g['ba'] + 0x4000 + md1_size,
    )
    require(
        hex(x['md1']) == review_geom['md1'] and hex(x['top']) == review_geom['top'],
        'kernel review geometry disagrees with linked Mach-O geometry',
    )
    return x


def _carrier(kernel: bytes, md0: bytes, md1: bytes, cmdline_str: str = CMDLINE_STR):
    require(len(md0) == 4 << 20 and len(md1) in (4 << 20, 8 << 20, 15 << 20),
            'md0 must be 4 MiB and md1 must be 4, 8, or 15 MiB APFS containers')
    md1_blocks = len(md1) // 4096
    require(struct.unpack_from('<4sIQ', md0, 32) == (b'NXSB', 4096, 1024), 'bad md0 APFS header')
    require(struct.unpack_from('<4sIQ', md1, 32) == (b'NXSB', 4096, md1_blocks), 'bad md1 APFS header')
    items = [
        ('kernel', kernel),
        ('ramdisk', md0),
        ('ramdisk1', md1),
        ('cmdline', (cmdline_str + '\0').encode('ascii')),
        ('checkpoint', b'1\0'),
    ]
    out = bytearray(b'XNUP' + bytes(4))
    loc = {}
    for name, data in items:
        out.extend(struct.pack('<16sII', name.encode(), len(data), 0))
        loc[name] = len(out)
        out.extend(data)
        out.extend(bytes(-len(data) % 16))
    out.extend(bytes(24))
    struct.pack_into('<I', out, 4, len(out) - 8)
    return bytes(out), loc


def _patch_headers(d: Path, g: dict, carrier_bytes: bytes, kbytes: bytes, m, md0: bytes, cmdline_str: str = CMDLINE_STR):
    digest = pair.sha(carrier_bytes)
    ksha = pair.sha(kbytes)
    md0_sha = pair.sha(md0)
    md0_fnv = fnv1a_64(md0)

    s = (d / 'ram-root-profile.h').read_text()
    s = pair.one(s, 'PLQ110_ROOT_CP 20ULL', f'PLQ110_OS_REQUEST 0x{ol.REQUEST:x}ULL')
    s = s.replace('PLQ110_ROOT_CP', 'PLQ110_OS_REQUEST')
    s = pair.one(s, '24892464ULL', f'{len(carrier_bytes)}ULL')
    s = pair.one(s, '0x9ccd90aeae8d77fcULL', f'0x{md0_fnv:016x}ULL')
    s = s.replace('CP20', 'OS')
    s = s.replace(pair.mag(pair.ROOT_MAGIC), pair.mag(ol.MAGIC))
    s = s.replace(pair.mag(pair.DT_MAGIC), pair.mag(ol.DTMAGIC))

    q = s.index('    { 0x', s.index('plq110_root_profile = {'))
    e = s.index('\n};', q)
    s = s[:q] + '    ' + ',\n    '.join('{' + ol.packed_bytes(bytes.fromhex(x)) + '}'
                                        for x in (digest, ksha, md0_sha)) + s[e:]
    s = pair.one(s, ', 20,', ', PLQ110_OS_REQUEST,')
    s = pair.one(s, '.cp==20', '.cp==PLQ110_OS_REQUEST')

    pas = [pair.bp.symbol(m, x) - ol.VIRT + ol.PHYS for x in ('_DTRootNode', '_DTEnd', '_DTSize', '_DTInitialized')]
    fields = (g['root'], g['dt'], g['ba'], g['dt'] - ol.PHYS + ol.VIRT, *pas)
    for old, new in zip((pair.root_config.MD0, pair.root_config.DT_PA, pair.root_config.BA_PA,
                         pair.root_config.DT_VA, *pair.root_config.PAS), fields):
        s = s.replace(hex(old) + 'ULL', hex(new) + 'ULL')
    (d / 'ram-root-profile.h').write_text(s)

    p = d / 'early-loader-contract.h'
    ec = p.read_text().replace('CP20', 'OS handoff').replace('PLQ110_ROOT_CP', 'PLQ110_OS_REQUEST')
    ec = ec.replace(pair.mag(pair.ROOT_MAGIC), pair.mag(ol.MAGIC))
    ec = pair.one(ec, '0x3448434E554C3641ULL', pair.mag(ol.ABI)).replace('0x3448434e554c3641ULL', pair.mag(ol.ABI))
    ec = pair.one(ec, 'ACE6_LAUNCH_VERSION 4', 'ACE6_LAUNCH_VERSION 5')
    ec = pair.one(ec, 'ACE6_LAUNCH_VERSION == 4', 'ACE6_LAUNCH_VERSION == 5')
    ec = pair.one(ec, '#define ACE6_EARLY_CMDLINE "cpus=1 bootcpu=0 -v"', f'#define ACE6_EARLY_CMDLINE "{cmdline_str}"')
    p.write_text(ec)

    p = d / 'early-loader-entry.h'
    ee = p.read_text()
    ee = pair.one(ee, 'options.checkpoint != 20', 'options.checkpoint != PLQ110_OS_REQUEST')
    ee = ee.replace('24892464ULL', f'{len(carrier_bytes)}ULL').replace('0x28a0985c', hex(zlib.crc32(carrier_bytes)))
    ee = ee[:ee.index('    print("PLQ110 pinned stage0 carrier')]
    ee += '''    print("PLQ110 Step-2 OS loader verified kernel and APFS volumes.\\n");
    (void)run_kernel(1,options.checkpoint);
    return invalid;
}
'''
    p.write_text(ee)

    stamp = struct.pack('<8s8Q', ol.MAGIC, ol.REQUEST, 0xc0000000, 64 << 20, ol.PHYS,
                        6 << 30, 4 << 20, md0_fnv, len(carrier_bytes))
    return stamp + bytes.fromhex(digest + ksha + md0_sha), struct.pack('<8s9Q', ol.DTMAGIC, ol.REQUEST, *fields)


def _patch_aux_stamp(src: Path, d: Path, g: dict, offset: int, md1: bytes):
    md1_size = len(md1)
    md1_blocks = md1_size // 4096
    digest = sha256(md1).hexdigest()
    require(0 < offset and offset + md1_size < 0x03f00000, 'bad md1 XNUP offset')
    aux_stamp = struct.pack('<8s3Q32s', dual.MAGIC, g['md1'], md1_size, offset, bytes.fromhex(digest))
    p = d / 'ram-root-profile.h'
    s = p.read_text()
    decl = '''
struct plq110_aux_stamp {
    uint8_t magic[8]; uint64_t pa, bytes, offset; uint8_t sha[32];
};
_Static_assert(sizeof(struct plq110_aux_stamp)==64,"auxiliary disk contract");
static const volatile struct plq110_aux_stamp plq110_aux={
    {'P','L','Q','1','M','D','1','A'}, %sULL, %dULL, %dULL, {%s}
};
static inline int plq110_aux_valid(const uint8_t *p,uint64_t n) {
    return p && n==%dULL && n==plq110_aux.bytes &&
        plq110_dt_u32(p+32)==0x4253584e && plq110_dt_u32(p+36)==4096 &&
        plq110_dt_u32(p+40)==%d && !plq110_dt_u32(p+44) &&
        plq110_sha256_matches(p,n,plq110_aux.sha);
}
static inline int plq110_aux_copy_equal(const volatile uint8_t *copy,
                                        const volatile uint8_t *original, uint64_t size) {
    if (!copy || !original || size!=plq110_aux.bytes) return 0;
    for (uint64_t i=0; i<size; ++i) if (copy[i]!=original[i]) return 0;
    return 1;
}
''' % (hex(g['md1']), md1_size, offset, ','.join(f'0x{v:02x}' for v in bytes.fromhex(digest)), md1_size, md1_blocks)
    anchor = 'static inline int plq110_dt_string('
    s = pair.one(s, anchor, decl + '\n' + anchor)
    s = pair.one(s, 'unexpected RAMDisk1, truncation', 'unexpected disk descriptors, truncation')
    s = pair.one(s, 'map=0, disks=0;', 'map=0, disks=0, aux=0;')
    s = pair.one(s, 'map==1 && disks==1;', 'map==1 && disks==1 && aux==1;')
    old = '''} else if (kind==3 && plq110_dt_string(key,32,"RAMDisk1")) {
                return 0;
            }'''
    new = '''} else if (kind==3 && plq110_dt_string(key,32,"RAMDisk1")) {
                if (++aux!=1 || len!=16) return 0;
                uint64_t base=(uint64_t)plq110_dt_u32(value+4)<<32 | plq110_dt_u32(value);
                uint64_t bytes=(uint64_t)plq110_dt_u32(value+12)<<32 | plq110_dt_u32(value+8);
                if (base!=plq110_aux.pa || bytes!=plq110_aux.bytes) return 0;
            } else if (kind==3) {
                return 0;
            }'''
    p.write_text(pair.one(s, old, new))

    p = d / 'early-loader-contract.h'
    ec = p.read_text()
    ec = pair.one(ec, 'checkpoints = 0, ramdisks = 0;', 'checkpoints = 0, ramdisks = 0, aux = 0;')
    ec = pair.one(ec, '&& ramdisks == 1 && plq110_sha256_matches',
                  '&& ramdisks == 1 && aux == 1 && plq110_sha256_matches')
    a = '        } else if (ace6_entry_name(e, "cmdline")) {'
    ec = pair.one(ec, a, '''        } else if (ace6_entry_name(e, "ramdisk1")) {
            if (++aux!=1 || at+24!=plq110_aux.offset || !plq110_aux_valid(data,size)) return 0;
''' + a)
    p.write_text(ec)

    p = src / 'loader.c'
    lc = p.read_text()
    lc = pair.one(lc, 'struct payload_info {', 'struct payload_info {\n    const uint8_t *aux_disk;\n    uint32_t aux_size;')
    a = '\t\t} else if (str_eq(e->name, "kernel")) {'
    lc = pair.one(lc, a, '''        } else if (str_eq(e->name, "ramdisk1")) {
            if (pi->aux_disk) return 0;
            pi->aux_disk=p+sizeof(*e); pi->aux_size=e->size;
''' + a)
    a = '        pi.ramdisk_size != ACE6_APFS_ROOT_BYTES ||'
    lc = pair.one(lc, a, '''        (uintptr_t)pi.aux_disk != ACE6_PAYLOAD_BASE + plq110_aux.offset ||
        pi.aux_size != plq110_aux.bytes ||
''' + a)
    a = '\tuint64_t top = ba_pa + PAGE_SIZE_MAX;'
    lc = pair.one(lc, a, '''    uint64_t aux_pa=ba_pa+PAGE_SIZE_MAX;
    if (ba_pa!=OS_ARGS_PA || aux_pa!=plq110_aux.pa || (aux_pa & (PAGE_SIZE_MAX-1)) ||
        aux_pa<win_base || pi.aux_size!=%dU || aux_pa>ACE6_KERNEL_END-pi.aux_size) return 0;
    uint64_t top=aux_pa+pi.aux_size;
    if (top!=OS_TOP_PA) return 0;''' % md1_size)
    a = '    uint64_t tv=dt_pa-slide;'
    lc = pair.one(lc, a, '''    memcpy((void *)(uintptr_t)aux_pa,pi.aux_disk,pi.aux_size);
    if (!plq110_aux_copy_equal((const volatile uint8_t *)(uintptr_t)aux_pa,pi.aux_disk,pi.aux_size) ||
        !plq110_aux_valid((const uint8_t *)(uintptr_t)aux_pa,pi.aux_size)) return 0;
''' + a)
    p.write_text(lc)
    return aux_stamp


def _patch_loader_c(src: Path, g: dict, kbytes: bytes, loc: dict, tree: bytes, run_bytes: bytes, full_cmdline: str = FULL_CMDLINE):
    p = src / 'loader.c'
    s = p.read_text()
    s = pair.one(s, '#include "../devices/ace6/rooted-fw-state.h"',
                 '#include "../devices/ace6/rooted-fw-state.h"\n#include "../devices/ace6/os-handoff.h"\n#include "os-inputs.h"')
    s = pair.one(s, 'static int screen_quiet_before_run;', '')
    s = s.replace('PLQ110_ROOT_CP', 'PLQ110_OS_REQUEST').replace('CP20 target', 'OS request')
    s = pair.one(s, 'pi.kernel_size != 20697976U', f'pi.kernel_size != {len(kbytes)}U')
    s = pair.one(s, 'ACE6_PAYLOAD_BASE + 20698040ULL', f'ACE6_PAYLOAD_BASE + {loc["ramdisk"]}ULL')
    s = pair.one(s, 'static const char root_prefix[] = "debug=0x8 rd=md0 ";',
                 f'static const char root_prefix[] = "{CMDLINE_PREFIX}";')

    start = 'run_kernel(int have_checkpoint, uint64_t checkpoint)\n{\n'
    a = s.index(start)
    lo = s.index('static uint8_t map_buf[65536];', a)
    end = s.index('struct payload_info pi;', lo)
    s = s[:lo] + 'static _Alignas(8) uint8_t map_buf[65536];\n    ' + s[end:]

    s = pair.span(s, '\t/* "bootcpu=N" among the kernel', '    /* --- boot_args', '''
    if (READ_SYSREG(MPIDR_EL1)!=0x80000000ULL) return 0;
    volatile uint64_t *os_slot=(volatile uint64_t *)(uintptr_t)OS_SLOT_PA;
    if (OS_SLOT_PA<kern_lo || OS_SLOT_PA+32>kern_hi || os_slot[0]!=0x545352444c554e58ULL ||
        os_slot[1] || os_slot[2] || os_slot[3] || slide!=0x18fc000000ULL ||
        entry_va+slide!=OS_ENTRY_PA || rd_pa!=OS_ROOT_PA || dt_pa!=OS_TREE_PA ||
        ba_pa!=OS_ARGS_PA || top!=OS_TOP_PA) return 0;
    os_slot[3]=slide;
''')

    s = pair.span(s, '\t/* --- device tree ---------------------------------------------------- */',
                  '\n/* ------------------------------------------------------------------------ */\n/* USB command channel:',
                  f'''
    uint64_t tv=dt_pa-slide;
    if (dt_max<sizeof(os_hardware_tree) || !rooted_cpu_state("OS handoff") ||
        !plq110_root_copy_equal((const volatile uint8_t *)(uintptr_t)rd_pa,pi.ramdisk,rd_size) ||
        !plq110_sha256_matches((const uint8_t *)(uintptr_t)rd_pa,rd_size,plq110_root_profile.root_sha) ||
        ba->revision!=2 || ba->version!=2 || ba->physBase!=ACE6_KERNEL_BASE ||
        ba->virtBase!=0xfffffff004000000ULL || ba->memSize!=0x180000000ULL ||
        ba->memSizeActual!=ba->memSize || ba->topOfKernelData!=top || ba->bootFlags ||
        !str_eq(ba->commandLine,"{full_cmdline}") ||
        ba->video.v_baseAddr!=0xfc800000ULL || ba->video.v_display || ba->video.v_rowBytes!=5088 ||
        ba->video.v_width!=1272 || ba->video.v_height!=2800 || ba->video.v_depth!=32) return 0;
    memcpy((void *)(uintptr_t)dt_pa,os_hardware_tree,sizeof(os_hardware_tree));
    if (memcmp((const void *)(uintptr_t)dt_pa,os_hardware_tree,sizeof(os_hardware_tree)) ||
        !plq110_dt_root_valid((const uint8_t *)(uintptr_t)dt_pa,sizeof(os_hardware_tree),rd_pa,rd_size)) return 0;
    ba->deviceTreeP=tv;ba->deviceTreeLength=sizeof(os_hardware_tree);
    if (PLQ110_ROOT_XNUP_BYTES>0x03f00000ULL || PANIC_LOG_BASE!=0xc3f00000ULL || PANIC_LOG_SIZE!=524288U) return 0;
    memset((void *)PANIC_LOG_BASE,0,PANIC_LOG_SIZE);clean_dcache(PANIC_LOG_BASE,PANIC_LOG_BASE+PANIC_LOG_SIZE);
    if (rooted_psci_features(0x84000009U)!=0 || !rooted_translation((uintptr_t)&plq110_os_enter,0)) return 0;
    print("PLQ110 OS run %s preparing ExitBootServices.\\n",os_public_id);
    flush_dcache(phys_base,top);
    enum plq110_exit_result done=plq110_release_services(BS,IMAGE,map_buf,sizeof(map_buf));
    if (done==PLQ110_STILL_BOOT_SERVICES) {{
        print("PLQ110 OS final memory map rejected.\\n");return 0;
    }}
    if (done==PLQ110_PARTIAL_SHUTDOWN) {{
        plq110_os_reset();
    }}
    plq110_os_enter(OS_ENTRY_PA,OS_ARGS_PA,os_slot);
}}
''')
    p.write_text(s)

    defs = '\n'.join(f'#define OS_{lbl}_PA {hex(g[key])}ULL' for lbl, key in
                     (('ENTRY', 'entry'), ('SLOT', 'slot'), ('ROOT', 'root'),
                      ('TREE', 'dt'), ('ARGS', 'ba'), ('TOP', 'top')))
    (src / 'os-inputs.h').write_text(
        defs + '\nstatic const char os_public_id[]="' + run_bytes.hex() + '";\n'
        + 'static const uint8_t os_hardware_tree[]={\n' + ol.packed_bytes(tree) + '\n};\n'
        + '''static __attribute__((naked,noreturn)) void plq110_os_reset(void) {
    __asm__ volatile("msr daifset,#0xf\\n movz w0,#9\\n movk w0,#0x8400,lsl #16\\n mov x1,xzr\\n mov x2,xzr\\n mov x3,xzr\\n smc #0\\n 1: wfi\\n b 1b\\n");
}
''')


def build(kernel_dir=None, volumes_dir=None, *, cmdline_str: str = CMDLINE_STR, tree_fn=None, prefix: str = 'os-launchd1-', live_decorate=None):
    os.umask(0o077)
    kdir = Path(kernel_dir) if kernel_dir else latest_dir('launchd-kernel-')
    vdir = Path(volumes_dir) if volumes_dir else latest_dir('launchd-volumes-')
    krev = json.loads(read_bounded(kdir / 'review.json', 32768))
    vman = json.loads(read_bounded(vdir / 'manifest.json', 32768))

    kpath = kdir / (krev['name'] + '.bin')
    kbytes = pair.checked(kpath, krev['sha256'], 32 << 20)
    mach = pair.bp.MachO(kpath)
    g = _step2_geometry(kbytes, mach, krev['geometry'])

    md1_size = int(vman['md1_bytes'])
    require(md1_size == g['md1_size'], 'md1 size mismatch between kernel review and volume manifest')
    md0_bytes = pair.checked(Path(vman['md0_path']), vman['md0_sha256'], 4 << 20)
    md1_bytes = pair.checked(Path(vman['md1_path']), vman['md1_sha256'], md1_size)
    run_bytes = read_bounded(Path(krev['run_file']), 8)
    require(sha256(run_bytes).hexdigest() == krev['grant_commitment'], 'run-id commitment mismatch')

    out = Path(tempfile.mkdtemp(prefix=prefix, dir=PRIOR_ROOT))
    pair_dir = out / 'pair'
    pair_dir.mkdir(mode=0o700)
    src_copy = pair_dir / 'source'
    shutil.copytree(PRIOR_ROOT / 'pair-cpUOgXTF/source', src_copy)

    entropy = secrets.token_bytes(64)
    if tree_fn is not None:
        tree = tree_fn(g['root'], g['md1'], run_bytes, entropy, md1_size=md1_size)
    else:
        base_tree = os_tree.make(g['root'], run_bytes, entropy)
        decoded_tree = os_tree.decode(base_tree)
        chosen_nodes = [c for c in decoded_tree[1] if c[0]['name'] == b'chosen\0']
        require(len(chosen_nodes) == 1, 'missing chosen node in DT')
        mm_nodes = [c for c in chosen_nodes[0][1] if c[0]['name'] == b'memory-map\0']
        require(len(mm_nodes) == 1, 'missing memory-map node in DT')
        mm_nodes[0][0]['RAMDisk1'] = struct.pack('<QQ', g['md1'], 4 << 20)
        tree = os_tree.encode(decoded_tree)
        require(len(tree) <= 0x10000 and os_tree.decode(tree) == decoded_tree, 'encoded Step-2 DT invalid')
    c, loc = _carrier(kbytes, md0_bytes, md1_bytes, cmdline_str=cmdline_str)

    full_cmdline = CMDLINE_PREFIX + cmdline_str
    d = src_copy / 'devices/ace6'
    src = src_copy / 'xnuloader'
    shutil.copyfile(pair.ROOT / 'devices/ace6/os-handoff.h', d / 'os-handoff.h')
    stamp, dt_stamp = _patch_headers(d, g, c, kbytes, mach, md0_bytes, cmdline_str=cmdline_str)
    _patch_loader_c(src, g, kbytes, loc, tree, run_bytes, full_cmdline=full_cmdline)
    aux_stamp = _patch_aux_stamp(src, d, g, loc['ramdisk1'], md1_bytes)

    raw = pair.compile_efi(src, pair_dir, 'os-stage0')
    require(raw.count(stamp) == raw.count(dt_stamp) == raw.count(tree) == raw.count(aux_stamp) == 1,
            'compiled EFI stamps do not match inputs')

    (pair_dir / 'os-stage0.xnup').write_bytes(c)
    (pair_dir / 'os-stage0.tree').write_bytes(tree)

    profile = {
        'abi': 5,
        'launch_magic': ol.ABI.decode(),
        'selector': ol.REQUEST,
        'kernel_dir': str(kdir),
        'volumes_dir': str(vdir),
        'kernel_sha256': krev['sha256'],
        'root_sha256': vman['md0_sha256'],
        'root_fnv1a64': f'0x{fnv1a_64(md0_bytes):016x}',
        'aux_sha256': vman['md1_sha256'],
        'md1_size': md1_size,
        'carrier_bytes': len(c),
        'carrier_sha256': pair.sha(c),
        'efi_sha256': pair.sha(raw),
        'tree_sha256': pair.sha(tree),
        'public_run_id': run_bytes.hex(),
        'cmdline': cmdline_str,
        'full_cmdline': full_cmdline,
        'geometry': {k: hex(v) for k, v in g.items()},
        'offsets': loc,
        'headers': {
            'early-loader-contract.h': pair.sha(read_bounded(d / 'early-loader-contract.h', 32768)),
            'ram-root-profile.h': pair.sha(read_bounded(d / 'ram-root-profile.h', 32768)),
        },
        'ebs_executed': False,
        'physical_evidence': False,
    }
    (pair_dir / 'profile.json').write_text(json.dumps(profile, indent=2) + '\n')

    decorated_dir = out / 'decorated'
    decorated_dir.mkdir(mode=0o700)
    decorate = os_native_entry.grant
    if live_decorate is not None:
        require(krev.get('live_usb') is True, 'live USB requires the dedicated kernel topology')
        decorate = live_decorate(kpath, g['root'])
    decorated_prof = os_large_pair.compile_pair(
        pair_dir, decorated_dir, pair.ROOT / 'devices/ace6/os-live-probe.h',
        kernel_pin=krev['sha256'], slot_pa=g['slot'], decorate=decorate,
    )
    fwd = os_native_entry.inspect_child(decorated_dir)
    (out / 'forward-asm.json').write_text(json.dumps(fwd, indent=2) + '\n')
    (out / 'forward-asm.json').chmod(0o600)
    return out, decorated_prof


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kernel-dir', type=Path, default=None)
    ap.add_argument('--volumes-dir', type=Path, default=None)
    ap.add_argument('--cmdline', default=CMDLINE_STR)
    ap.add_argument('--ios-tree', action='store_true')
    ap.add_argument('--prefix', default='os-launchd1-')
    args = ap.parse_args()
    tfn = None
    if args.ios_tree:
        import ios_tree
        tfn = ios_tree.make
    out, prof = build(args.kernel_dir, args.volumes_dir, cmdline_str=args.cmdline, tree_fn=tfn, prefix=args.prefix)
    print(json.dumps(dict(directory=str(out), pair=str(out / 'decorated'),
                          efi_sha256=prof['efi_sha256'], carrier_sha256=prof['carrier_sha256']), indent=2))
