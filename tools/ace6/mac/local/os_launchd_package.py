"""Build and statically verify Step-2 Apple launchd + RO UFS RAM images."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from uuid import UUID
import zlib

import os_stage1 as st
import irq_observe
import os_ffs_review
import os_package as old
import os_progress as progress
import os_round as gate
import os_tree
import os_ufsro7_package as b12_slot3
import rooted_package as cp
from hardware import parse_fdt, read_bounded
from layout import require

DECORATED_SUBDIR = 'decorated'
VREPORT = Path('mac-build/launchd-volumes-v5zztxzs/manifest.json')
VREVIEW = '29a5811156f8f528729e452af4e99b39d43f99768fbdccfe980a353f764eceba'
ROOT_SHA = 'ab7d67d7a91f7506dcae553702f878d3d6f9fbf783bed69d1d2f75d7b3ec653a'
ROOT_FNV1A64 = 0x45ddce855aba3d5e
AUX_SHA = '3a8595a28bdcee5610c570d2b43d3660aee8a64bbbe77c63a43060d9c9acdaa8'
CARRIER_BYTES = 29119512
MD1_PA = 0x905d58000
MD1_OFFSET = 24925040
CMDLINE = b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=1 bootcpu=0 -v\0'
CORE_TAG = 'oscexab'
CORE_SHA = '1a5b03c2ae5f2e06df7fef857572259b3eb6cef271a787e254a83ac8584e8b12'
CORE_EBS_SHA = '49b325b5f1080b40e621b5694aee02473fab7af3d0fa7f5d15a628a62e9ab5d1'
LIVE_PROBE_HEADER_SHA = '964fd9c74c0dc693664aa0c89f289e096814cec30eb84a87e8785cb299bb22a4'
LARGE_GOP_HEADER_SHA = 'ba3dfe5af6e57ad72fa9fa74d9a738c63dcb53d259c8803621eb957a36fa773e'
SELECT = old.SELECT
DRIVER = old.DRIVER
FD_NAME = old.FD
IMAGE_NAME = old.IMAGE


@dataclass(frozen=True)
class LaunchdPackageSpec:
    tag: str
    batch: int
    slot: int
    schema: str
    previous_image_sha256: str
    dir: Path
    profile: str
    head: str
    root_head: str
    efi_sha: str
    fwd_asm_sha: str
    carrier_sha: str
    tree_sha: str
    kernel: str
    kreport: Path
    kreview: str
    public_run_id: str
    image_pin: str = ''
    admission: str = ''
    cmdline: bytes = CMDLINE
    carrier_bytes: int = CARRIER_BYTES
    vreport: Path = VREPORT
    vreview: str = VREVIEW
    root_sha: str = ROOT_SHA
    root_fnv1a64: int = ROOT_FNV1A64
    aux_sha: str = AUX_SHA
    md1_pa: int = MD1_PA
    md1_size: int = 4 << 20
    md1_offset: int = MD1_OFFSET
    previous_kernel: str = b12_slot3.KERNEL
    live_usb: bool = False


SLOT1_SPEC = LaunchdPackageSpec(
    tag='oslaunchd1',
    batch=13,
    slot=1,
    schema='ace6-os-launchd-v1',
    previous_image_sha256=b12_slot3.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-launchd1-qwwgi8oo'),
    profile='9b085470bc14e75a991385df299ea9cdbbf79151c8f5fc6a0fb900ef6996310e',
    head='5b20ed68c4c6acedbe5d27c8d520147f06e242ed607ca5dd73d9ec2bd7519fa8',
    root_head='2450edc2a251b644d8a5acb114be19ed4e5c42b567936c843c304196cb6d1df2',
    efi_sha='80acd5d41da371f1a91d317837753654639c8c9aa5fe5f216c82f828ce113c91',
    fwd_asm_sha='daaeeaa4b6bc8e0dcf06d448841ef221667e1b7eedd199a774278bb64e33ff3b',
    carrier_sha='941ece865e218cc76d3047549069c92857ae8e24518325f7412ef479253bc46d',
    tree_sha='e41b2b13916a5ecf85495b436a30f91e562b4c23f845983489b75d9532178c97',
    kernel='69decbb19767b22dfe97c983cbda3eab0a929adb27f6aa1a8bb28e230e1d5996',
    kreport=Path('mac-build/launchd-kernel-m73dnkjg/review.json'),
    kreview='b1f2c8e7f21f358226b59f0b12b9554b4684071799cd2c253f2499321db05d03',
    public_run_id='261479f247965210',
    image_pin='d2ce6f24a92c33bd89ddbe05f08a9a812cdfd8ce63322005e337f37aafbcdb0c',
    admission='a25bcdf52b6199abbed05179a57cfd83cda76c6d1888c5a63b44a8f53568d22b',
)

TAG = SLOT1_SPEC.tag
KERNEL = SLOT1_SPEC.kernel
IMAGE_PIN = SLOT1_SPEC.image_pin
ADMISSION = SLOT1_SPEC.admission


def _ids(tag: str):
    name = 'osc' + tag
    base = old.D
    return (
        name,
        base / 'mu/Platforms' / ('PLQ110OsCore_' + name) / 'ace6Pkg',
        base / 'mu/Build' / ('PLQ110OsCore_' + name),
        base / ('os-image-' + tag),
    )


def _target_header(spec: LaunchdPackageSpec, child_len: int) -> bytes:
    def arr(n: str, h: str) -> str:
        return f'STATIC CONST UINT8 {n}[32] = {{' + ','.join(f'0x{x:02x}' for x in bytes.fromhex(h)) + '};\n'

    return (
        f'#define PLQ110_OS_CHILD_BYTES {child_len}U\n'
        + arr('OsChildSha', spec.efi_sha)
        + arr('OsCarrierSha', spec.carrier_sha)
        + f'#define PLQ110_OS_RUN_ID "{spec.public_run_id}"\n'
    ).encode('ascii')


def _check_inputs(base: Path, spec: LaunchdPackageSpec):
    pair = base / spec.dir / DECORATED_SUBDIR
    profile = gate.checked_json(pair / 'profile.json', 8192, spec.profile)
    require(
        profile['abi'] == 5
        and profile['launch_magic'] == 'A6OSLD05'
        and profile['selector'] == SELECT
        and profile['kernel_sha256'] == spec.kernel
        and profile['root_sha256'] == spec.root_sha
        and profile['root_fnv1a64'] == f'0x{spec.root_fnv1a64:016x}'
        and profile['aux_sha256'] == spec.aux_sha
        and profile['carrier_bytes'] == spec.carrier_bytes
        and profile['carrier_sha256'] == spec.carrier_sha
        and profile['efi_sha256'] == spec.efi_sha
        and profile['tree_sha256'] == spec.tree_sha
        and profile['public_run_id'] == spec.public_run_id
        and profile['cmdline'] == spec.cmdline[:-1].decode('ascii')
        and profile['offsets']['ramdisk1'] == spec.md1_offset
        and int(profile['geometry']['md1'], 16) == spec.md1_pa,
        f'decorated {spec.tag} profile mismatch',
    )
    krev = gate.checked_json(base / spec.kreport, 32768, spec.kreview)
    vman = gate.checked_json(base / spec.vreport, 32768, spec.vreview)
    kbin = base / spec.kreport.parent / 'mach.plq110.launchd.bin'
    require(
        krev['sha256'] == spec.kernel == gate.sha(kbin)
        and krev['previous_kernel_sha256'] == spec.previous_kernel
        and krev['grant_commitment'] == sha256(bytes.fromhex(spec.public_run_id)).hexdigest()
        and bool(krev.get('live_usb')) == spec.live_usb
        and krev['read_only_ufs_by_construction']
        and krev['zero_write_opcodes']
        and krev['annibale_sparse_absent']
        and krev['bsd_init_dispatch_order_ok']
        and krev['reset_flushes_ramoops']
        and vman['md0_sha256'] == spec.root_sha
        and vman['md1_sha256'] == spec.aux_sha
        and gate.sha(Path(vman['md0_path'])) == spec.root_sha
        and gate.sha(Path(vman['md1_path'])) == spec.aux_sha,
        'Step-2 kernel or volume review mismatch',
    )
    fwd = gate.checked_json(base / spec.dir / 'forward-asm.json', 16384, spec.fwd_asm_sha)
    require(
        fwd['efi_sha256'] == spec.efi_sha and not fwd['target_executed'] and fwd['bridge_code_bytes'] == 100,
        'forward branch disassembly mismatch',
    )
    require(
        gate.sha(pair / 'source/devices/ace6/os-exit-display.h') == LIVE_PROBE_HEADER_SHA
        and gate.sha(st.host.ROOT / 'devices/ace6/os-large-gop.h') == LARGE_GOP_HEADER_SHA,
        'display probe header mismatch',
    )
    child = old.take(pair / 'os-stage0.efi', 256 << 10, spec.efi_sha)
    carrier = old.take(pair / 'os-stage0.xnup', 0x03f00000, spec.carrier_sha)
    require(len(carrier) == spec.carrier_bytes, 'unexpected carrier byte count')
    tree_bytes = old.take(pair / 'os-stage0.tree', 1 << 16, spec.tree_sha)
    heads = {
        'early-loader-contract.h': old.take(pair / 'source/devices/ace6/early-loader-contract.h', 16384, spec.head),
        'ram-root-profile.h': old.take(pair / 'source/devices/ace6/ram-root-profile.h', 16384, spec.root_head),
    }
    decoded = os_tree.decode(tree_bytes)
    chosen = [c for c in decoded[1] if c[0]['name'] == b'chosen\0']
    require(len(chosen) == 1, 'missing chosen node')
    mmap = [c for c in chosen[0][1] if c[0]['name'] == b'memory-map\0']
    require(len(mmap) == 1, 'missing memory-map node')
    g = {k: int(v, 16) for k, v in profile['geometry'].items()}
    require(
        mmap[0][0]['RAMDisk'] == struct.pack('<QQ', g['root'], 4 << 20)
        and mmap[0][0]['RAMDisk1'] == struct.pack('<QQ', g['md1'], spec.md1_size)
        and chosen[0][0]['plq110-run-id'] == bytes.fromhex(spec.public_run_id)
        and len(chosen[0][0]['random-seed']) == 64,
        'invalid Step-2 device tree descriptors',
    )
    core_dir = base / 'mac-build' / ('os-core-' + CORE_TAG)
    core = old.take(core_dir / 'DxeCore.efi', 1 << 20, CORE_SHA)
    ebs = gate.checked_json(core_dir / 'ebs-replay.json', 8192, CORE_EBS_SHA)
    require(ebs['core_sha256'] == CORE_SHA and ebs['actual_linked_ebs'] and ebs['gic_writes'] == 0, 'invalid DXE core')
    return pair, profile, child, carrier, heads, core


def _shim(carrier_bytes: int = CARRIER_BYTES) -> bytes:
    old_shim = cp.verified_shim()
    expected = bytearray(old_shim)
    for at, prior, new in ((16, 288 + cp.package.FD_SIZE + 24892464, 288 + cp.package.FD_SIZE + carrier_bytes),
                           (256, 24892464, carrier_bytes)):
        require(struct.unpack_from('<Q', old_shim, at)[0] == prior, 'unexpected rooted20b shim field')
        struct.pack_into('<Q', expected, at, new)
    actual = cp.package.build_shim(carrier_bytes)
    require(actual == expected, 'BootShim changed outside length fields')
    return actual


def _verify_fd(spec: LaunchdPackageSpec, fd: bytes, child: bytes, core: bytes, driver: bytes) -> str:
    v, parent, oldsec, oldmods = old.dispatch()
    require(
        cp.outer_container(fd) == cp.outer_container(parent)
        and fd[:cp.outer_container(fd)] == parent[:cp.outer_container(parent)]
        and fd[cp.package.MAILBOX:] == parent[cp.package.MAILBOX:],
        'SEC/AC6TAIL1 differs from parent FD',
    )
    sec, m = cp.unpack(v, fd[:cp.package.MAILBOX])
    require(
        sec == oldsec
        and set(m) == set(oldmods)
        and {g for g in m if m[g] != oldmods[g]} == {v.CORE, v.DIAG, v.EARLY_LOADER},
        'unexpected changed firmware modules',
    )
    for g, t, part in ((v.CORE, 16, core), (v.DIAG, 16, driver), (v.EARLY_LOADER, 25, child)):
        require(v.only_section(m[g][1], t) == part, 'different packaged OS module')
    stamp = struct.pack(
        '<8s8Q', b'PLQ1OS01', SELECT, 0xc0000000, 64 << 20, 0x900000000, 6 << 30, 4 << 20, spec.root_fnv1a64, spec.carrier_bytes
    )
    aux_stamp = struct.pack('<8s3Q32s', b'PLQ1MD1A', spec.md1_pa, spec.md1_size, spec.md1_offset, bytes.fromhex(spec.aux_sha))
    for blob in (child, driver):
        require(
            blob.count(stamp + bytes.fromhex(spec.carrier_sha + spec.kernel + spec.root_sha)) == 1
            and blob.count(b'AC6OSDT1') == 1
            and b'PLQ1R20A' not in blob
            and blob.count(aux_stamp) == 1,
            'Step-2 ABI5 or aux stamp mismatch in EFI binary',
        )
    require(
        struct.pack('<3Q', 0x314c534f36514c50, 0x3530444c534f3641, SELECT) in driver
        and bytes.fromhex(spec.efi_sha) in driver
        and all(x not in driver for x in (b'AC6LOG1', b'getvar:ace6-log', b'RESULT PASS', b'STOPPED AT CHECKPOINT', b'PLQ110 CP20 RESULT')),
        'not a clean Step-2 OS launcher',
    )
    return cp.digest(sec)


def _verify_packed_members(spec: LaunchdPackageSpec, image: Path, sha_map: dict):
    with image.open('rb') as f:
        header = f.read(4096)
        require(
            len(header) == 4096
            and header[:8] == b'ANDROID!'
            and struct.unpack_from('<I', header, 40)[0] == 4
            and struct.unpack_from('<I', header, 12)[0] == 0
            and struct.unpack_from('<I', header, 1580)[0] == 0,
            'not an Android v4 RAM container',
        )
        n = struct.unpack_from('<I', header, 8)[0]
        require(0 < n < (24 << 20), 'unbounded compressed kernel')
        compressed = f.read(n)
        require(len(compressed) == n and not any(f.read()), 'truncated or unexpected trailing Android data')
    z = zlib.decompressobj(31)
    binary = z.decompress(compressed, 64 << 20)
    dtb = z.unused_data
    require(
        z.eof
        and not z.unconsumed_tail
        and len(dtb) >= 8
        and struct.unpack_from('>II', dtb) == (0xd00dfeed, len(dtb))
        and sha256(dtb).hexdigest() == sha_map['dtb'],
        'bad compressed ARM64 data or DTB',
    )
    whole = memoryview(binary)
    shim = whole[:288]
    fd = whole[288:288 + (4 << 20)]
    carrier = whole[288 + (4 << 20):]
    require(
        len(carrier) == spec.carrier_bytes
        and tuple(sha256(x).hexdigest() for x in (shim, fd, carrier))
        == (sha_map['shim'], sha_map['fd'], sha_map['carrier'])
        and struct.unpack_from('<Q', shim, 16)[0] == len(whole)
        and struct.unpack_from('<Q', shim, 256)[0] == len(carrier)
        and struct.unpack_from('<4sI', carrier) == (b'XNUP', len(carrier) - 8),
        'bad BootShim, FD, or XNUP carrier',
    )
    pos = 8
    for name in ('kernel', 'ramdisk', 'ramdisk1', 'cmdline', 'checkpoint'):
        require(pos + 24 <= len(carrier), 'truncated XNUP header')
        label, sz, flags = struct.unpack_from('<16sII', carrier, pos)
        start = pos + 24
        end = start + sz
        pos = start + ((sz + 15) & ~15)
        require(
            label == name.encode().ljust(16, b'\x00')
            and sz > 0
            and flags == 0
            and end <= pos <= len(carrier)
            and not any(carrier[end:pos]),
            'bad XNUP member: ' + name,
        )
        data = carrier[start:end]
        if name == 'kernel':
            require(sha256(data).hexdigest() == sha_map['kernel'] == spec.kernel, 'kernel changed')
        elif name == 'ramdisk':
            require(sz == 4 << 20 and sha256(data).hexdigest() == sha_map['apfs'] == spec.root_sha, 'md0 changed')
        elif name == 'ramdisk1':
            require(
                sz == spec.md1_size
                and sha256(data).hexdigest() == sha_map['aux_apfs'] == spec.aux_sha
                and bytes(data[32:36]) == b'NXSB',
                'md1 changed',
            )
        elif name == 'cmdline':
            require(bytes(data) == spec.cmdline, 'cmdline changed')
        else:
            require(bytes(data) == b'1\0', 'checkpoint changed')
    require(carrier[pos:] == bytes(24), 'unexpected XNUP tail')
    return len(whole)


def _child_call_order(pair: Path, *, live_usb=False) -> list:
    syms = read_bounded(pair / 'os-stage0.map', 65536).decode()
    names = ('PlqLargePhase', 'PlxLiveProbe', 'plq110_release_services', 'plq110_os_enter')
    if live_usb:
        names += ('plq110_live_run',)
    names_at = {}
    for name in names:
        hits = re.findall(r'\b' + name + r'\s+([0-9a-fA-F]{16})\s', syms)
        require(len(hits) == 1, 'missing or duplicated child symbol ' + name)
        names_at[int(hits[0], 16)] = name
    src = subprocess.check_output(
        ['/usr/bin/xcrun', 'llvm-objdump', '-d', '--no-show-raw-insn', str(pair / 'os-stage0.efi')], text=True
    )
    order = []
    for m in re.finditer(r'^\s*([a-f0-9]+):\s+(?:bl|b)\s+0x([a-f0-9]+) ', src, re.MULTILINE):
        target = int(m[2], 16)
        if target in names_at:
            order.append([m[1], names_at[target]])
    expected = [names[0], names[0], names[1], names[0], names[2], names[3]]
    if live_usb:
        # The physical bridge is now called from the PSCI entry trampoline.
        expected = [names[3], *expected[:-1], names[4]]
    require(
        [item[1] for item in order] == expected,
        'unexpected linked pre-exit diagnostic sequence',
    )
    return order


def _ffs_audit(out: Path, fd_bytes: bytes, manifest: dict) -> dict:
    v, ref, _, _ = old.dispatch()
    actual = os_ffs_review.raw_ffs(v, fd_bytes)
    phys = os_ffs_review.raw_ffs(v, ref)
    old_osxa = os_ffs_review.raw_ffs(
        v, old.take(old.ids('osxa')[3] / FD_NAME, 4 << 20, '7144334c3e7f5bbfc2027c21bbbf97c794f1eac189791d8fe795a60684149264')
    )
    expect = {v.CORE, v.DIAG, v.EARLY_LOADER}
    require({k for k in actual if actual[k] != phys[k]} == expect, 'unexpected FFS changes versus CP20')
    require({k for k in actual if actual[k] != old_osxa[k]} == expect, 'unexpected FFS changes versus osxa')
    dig = {}
    for k, name in ((v.CORE, 'core'), (v.DIAG, 'launcher'), (v.EARLY_LOADER, 'child')):
        built = bytearray(read_bounded(out / 'assembly' / (name + '.ffs'), 512 << 10))
        stored = actual[k]
        require(built[23] == 7 and stored[23] == 0xf8, 'wrong FFS state polarity')
        built[23] ^= 255
        require(stored == built, 'packaged FFS differs from assembly')
        dig[name] = {
            'guid': str(k),
            'bytes': len(stored),
            'on_image_sha256': cp.digest(stored),
            'module_sha256': manifest['sha256']['driver' if name == 'launcher' else name],
        }
    return {
        'image_sha256': manifest['sha256']['image'],
        'fd_sha256': manifest['sha256']['fd'],
        'on_image_ffs': dig,
        'all_other_full_ffs_identical_to_rooted20b_and_osxa': True,
        'core_changed_since_osxa': True,
        'sec_and_ac6tail1_identical': True,
        'phone_submissions': 0,
    }


def _save_private_json(path: Path, obj: dict) -> str:
    data = (json.dumps(obj, indent=2) + '\n').encode('utf-8')
    path.write_bytes(data)
    path.chmod(0o600)
    return sha256(data).hexdigest()


def build_with_spec(spec: LaunchdPackageSpec) -> dict:
    os.umask(0o077)
    base = old.D
    pair, _, child, carrier, heads, core = _check_inputs(base, spec)
    _, _, build_dir, out = _ids(spec.tag)
    require(not out.exists(), f'output already exists: {out}')
    out.mkdir(mode=0o700)

    driver_src = progress.driver_source(large=True)
    driver_inf = read_bounded(st.TIMER.parent / 'os-stage1-driver.inf', 8192)
    if spec.live_usb:
        from os_live_usb import driver_sources

        driver_src, driver_inf = driver_sources(driver_src, driver_inf)
    src_folder = base / 'mac-build' / ('os-progress-source-' + spec.tag)
    if not src_folder.exists():
        src_folder.mkdir(mode=0o700)
        st.save(src_folder / 'os-stage1-driver.c', driver_src)
        st.save(src_folder / 'os-stage1-driver.inf', driver_inf)
    require(
        read_bounded(src_folder / 'os-stage1-driver.c', 32768) == driver_src
        and read_bounded(src_folder / 'os-stage1-driver.inf', 8192) == driver_inf,
        'driver source mismatch',
    )

    name, board, _, _ = _ids(spec.tag)
    board, _, _, _ = st.stage(name)
    dst = board / 'OsLauncher'
    dst.mkdir(mode=0o700)
    for fname, data in {
        **heads,
        'OsTarget.h': _target_header(spec, len(child)),
        'OsLauncher.c': driver_src,
        'OsLauncher.inf': driver_inf,
    }.items():
        st.save(dst / fname, data)
    if spec.live_usb:
        from os_live_usb import stage_usb

        stage_usb(dst)
    dsc = board / 'ace6.dsc'
    text = read_bounded(dsc, 8192).decode()
    text += '  ' + DRIVER + ' {\n    <LibraryClasses>\n      SerialPortLib|MdePkg/Library/BaseSerialPortLibNull/BaseSerialPortLibNull.inf\n  }\n'
    dsc.write_text(text)
    st.compile_module(board, base / 'mac-build' / ('os-core-' + name), DRIVER)

    driver = read_bounded(build_dir / 'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsLauncher/OsLauncher/OUTPUT/OsLauncher.efi', 1 << 20)
    depex = read_bounded(build_dir / 'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsLauncher/OsLauncher/OUTPUT/OsLauncher.depex', 512)
    v, parent, _, mods = old.dispatch()
    work = out / 'assembly'
    work.mkdir(mode=0o700)

    def tool(n, *args):
        subprocess.run([str(st.host.SOURCE / 'bin' / n), *map(str, args)], cwd=work, check=True, stdout=subprocess.DEVNULL)

    repl = {}
    for guid, label, new, kind, ffs in ((v.CORE, 'core', core, 16, 'DXE_CORE'),
                                        (v.DIAG, 'launcher', driver, 16, 'DRIVER'),
                                        (v.EARLY_LOADER, 'child', child, 25, 'FREEFORM')):
        args = []
        seen = set()
        for i, (t, _, full) in enumerate(v.sections(mods[guid][1])):
            require(t not in seen, 'ambiguous parent module structure')
            seen.add(t)
            rawfile = work / f'{label}-{i}.bin'
            section = work / f'{label}-{i}.sec'
            if t == kind:
                st.save(rawfile, new)
                tool('GenSec', '-s', 'EFI_SECTION_PE32' if kind == 16 else 'EFI_SECTION_RAW', '-o', section, rawfile)
            elif guid == v.DIAG and t == 0x15:
                tool('GenSec', '-s', 'EFI_SECTION_USER_INTERFACE', '-n', 'OsLauncher', '-o', section)
            elif guid == v.DIAG and t == 0x13:
                st.save(rawfile, depex)
                tool('GenSec', '-s', 'EFI_SECTION_DXE_DEPEX', '-o', section, rawfile)
            else:
                st.save(section, full)
            args += ['-i', str(section)]
        require(kind in seen, 'parent module lacks required PE or raw section')
        replacement = work / (label + '.ffs')
        tool('GenFfs', '-t', 'EFI_FV_FILETYPE_' + ffs, '-g', str(guid), '-o', replacement, *args)
        repl[guid] = replacement

    spec_lines = read_bounded(cp.PARENT_FV / 'FVMAIN.inf', 8192).decode().splitlines()
    seen_ffs = set()
    for i, line in enumerate(spec_lines):
        if not line.startswith('EFI_FILE_NAME = '):
            continue
        actual_p = Path(line.partition(' = ')[2])
        rel = actual_p.relative_to(cp.PARENT_FV)
        g = UUID(rel.parts[1][:36])
        require(len(rel.parts) == 3 and rel.parts[0] == 'Ffs' and g not in seen_ffs, 'bad parent layout')
        seen_ffs.add(g)
        if g in repl:
            spec_lines[i] = 'EFI_FILE_NAME = ' + str(repl[g])
    require(seen_ffs == set(mods), 'incomplete FFS set')
    st.save(work / 'inner.inf', ('\n'.join(spec_lines) + '\n').encode())
    tool('GenFv', '-i', 'inner.inf', '-o', 'inner.fv')
    tool('GenSec', '-s', 'EFI_SECTION_FIRMWARE_VOLUME_IMAGE', '-o', 'fv.sec', 'inner.fv')
    tool('GenSec', '--sectionalign', '8', '-o', 'aligned.sec', 'fv.sec')
    tool('LzmaCompress', '-e', '-o', 'inner.lzma', 'aligned.sec')
    tool('GenSec', '-s', 'EFI_SECTION_GUID_DEFINED', '-g', str(v.LZMA), '-r', 'PROCESSING_REQUIRED', '-o', 'compressed.sec', 'inner.lzma')
    tool('GenFfs', '-t', 'EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE', '-g', str(cp.CONTAINER), '-o', 'container.ffs', '-i', 'compressed.sec')
    fd = cp.replace_container(parent, read_bounded(work / 'container.ffs', 2 << 20))
    st.save(out / FD_NAME, fd)

    dtb = old.take(base / 'private/runtime.dtb', 2 << 20, cp.RUNTIME_DTB)
    bootshim = _shim(spec.carrier_bytes)
    img_bytes = cp.package.assemble(bootshim + fd + carrier, dtb)
    st.save(out / IMAGE_NAME, img_bytes)
    cp.package.verify_image(img_bytes, bootshim, fd, carrier, dtb)
    sec_sha = _verify_fd(spec, fd, child, core, driver)

    layout = json.loads(read_bounded(st.PARENT / 'stage1-layout.json', 16384))
    gic = irq_observe.board_inputs(parse_fdt(dtb)[0], layout['regions'])
    require(gic == layout['irq_observe'], 'unexpected PLQ110 GIC layout')

    manifest = {
        'model': 'PLQ110',
        'abi': 5,
        'selector': SELECT,
        'image': IMAGE_NAME,
        'bytes': len(img_bytes),
        'public_run_id': spec.public_run_id,
        'sha256': {
            'image': cp.digest(img_bytes),
            'fd': cp.digest(fd),
            'shim': cp.digest(bootshim),
            'core': CORE_SHA,
            'driver': cp.digest(driver),
            'child': spec.efi_sha,
            'carrier': spec.carrier_sha,
            'kernel': spec.kernel,
            'apfs': spec.root_sha,
            'aux_apfs': spec.aux_sha,
            'dtb': cp.RUNTIME_DTB,
            'sec': sec_sha,
        },
        'headers': {'early-loader-contract.h': spec.head, 'ram-root-profile.h': spec.root_head},
        'tree_sha256': spec.tree_sha,
        'parent_fd_sha256': old.PARENT_SHA,
        'unchanged': ['SEC', 'PCD', 'ArmCpuDxe', 'SimpleFb', 'APRIORI', 'AC6TAIL1'],
        'fallback_checkpoint': 1,
        'checkpoint_mode_enabled': False,
        'only_os_selector': True,
        'correct_ebs_required': True,
        'usb_result_protocol': False,
        **({'usb_live_log': True} if spec.live_usb else {}),
        'gic': gic,
        'geometry': layout['allocation_geometry'],
        'on_any_child_return': 'PSCI SYSTEM_RESET',
        'physical_userland_attested': False,
    }
    man_sha = _save_private_json(out / 'manifest.json', manifest)
    decoded_bytes = _verify_packed_members(spec, out / IMAGE_NAME, manifest['sha256'])

    review_dir = base / spec.dir
    ffs_sha = _save_private_json(review_dir / 'ffs.json', _ffs_audit(out, fd, manifest))
    static_sha = _save_private_json(
        review_dir / 'static.json',
        {
            'image_sha256': manifest['sha256']['image'],
            'bytes': len(img_bytes),
            'child_sha256': spec.efi_sha,
            'kernel_sha256': spec.kernel,
            'root_sha256': spec.root_sha,
            'aux_sha256': spec.aux_sha,
            'linked_calls': _child_call_order(pair, live_usb=spec.live_usb),
            'unchanged_firmware': manifest['unchanged'],
            'execution': 'static disassembly only',
            'device_access': False,
        },
    )
    carrier_sha = _save_private_json(
        review_dir / 'carrier.json',
        {
            'carrier_sha256': spec.carrier_sha,
            'carrier_bytes': spec.carrier_bytes,
            'decoded_image_bytes': decoded_bytes,
            'kernel_sha256': spec.kernel,
            'root': spec.root_sha,
            'aux': spec.aux_sha,
            'aux_bytes': spec.md1_size,
            'aux_pa': hex(spec.md1_pa),
            'top_of_kernel_data': hex(spec.md1_pa + spec.md1_size),
            'complete_real_tree_and_carrier_accepted': True,
            'host_data_parser_only': True,
            'device_access': False,
            'guest_execution': False,
        },
    )

    admission = {
        'schema': spec.schema,
        'batch': spec.batch,
        'slot': spec.slot,
        'profile': spec.tag,
        'image_sha256': manifest['sha256']['image'],
        'previous_image_sha256': spec.previous_image_sha256,
        'kernel_sha256': spec.kernel,
        'root_sha256': spec.root_sha,
        'aux_sha256': spec.aux_sha,
        'manifest_sha256': man_sha,
        'static_only': True,
        'read_only_ufs_by_construction': True,
        'zero_write_opcodes': True,
        'physical_launchd_observed': False,
        'evidence': {
            'kernel': {'path': str(spec.kreport), 'sha256': spec.kreview},
            'volume': {'path': str(spec.vreport), 'sha256': spec.vreview},
            'child': {'path': str(spec.dir / 'forward-asm.json'), 'sha256': spec.fwd_asm_sha},
            'firmware': {'path': str(spec.dir / 'ffs.json'), 'sha256': ffs_sha},
            'static': {'path': str(spec.dir / 'static.json'), 'sha256': static_sha},
            'carrier': {'path': str(spec.dir / 'carrier.json'), 'sha256': carrier_sha},
        },
    }
    adm_sha = _save_private_json(out / 'static-admission.json', admission)
    return {
        'image': str(out / IMAGE_NAME),
        'bytes': len(img_bytes),
        'image_sha256': manifest['sha256']['image'],
        'admission_sha256': adm_sha,
        'manifest_sha256': man_sha,
    }


def verified_with_spec(base: Path, spec: LaunchdPackageSpec):
    require(gate.digest(spec.image_pin) and gate.digest(spec.admission), 'image_pin and admission must be pinned')
    pair, _, child, _, heads, core = _check_inputs(base, spec)
    _, board, build_dir, out = _ids(spec.tag)
    image = out / IMAGE_NAME
    require(
        image.resolve(strict=True) == image
        and image.is_file()
        and 0 < image.stat().st_size <= (24 << 20)
        and gate.sha(image) == spec.image_pin,
        f'missing or modified {spec.tag} image',
    )
    manifest = gate.checked_json(out / 'manifest.json', 16384)
    record = gate.checked_json(out / 'static-admission.json', 16384, spec.admission)
    require(
        record['manifest_sha256'] == gate.sha(out / 'manifest.json')
        and record['image_sha256'] == manifest['sha256']['image'] == spec.image_pin
        and record['schema'] == spec.schema
        and (record['batch'], record['slot'], record['profile']) == (spec.batch, spec.slot, spec.tag)
        and record['previous_image_sha256'] == spec.previous_image_sha256
        and record['kernel_sha256'] == manifest['sha256']['kernel'] == spec.kernel
        and record['root_sha256'] == manifest['sha256']['apfs'] == spec.root_sha
        and record['aux_sha256'] == manifest['sha256']['aux_apfs'] == spec.aux_sha
        and record['static_only']
        and record['read_only_ufs_by_construction']
        and record['zero_write_opcodes']
        and not record['physical_launchd_observed']
        and not manifest['physical_userland_attested']
        and not manifest['usb_result_protocol']
        and bool(manifest.get('usb_live_log')) == spec.live_usb,
        f'wrong {spec.tag} admission or manifest',
    )
    require(set(record['evidence']) == {'kernel', 'volume', 'child', 'firmware', 'static', 'carrier'}, 'incomplete evidence')
    for it in record['evidence'].values():
        rel = Path(it['path'])
        require(not rel.is_absolute() and '..' not in rel.parts and rel.parts[0] == 'mac-build', 'unexpected evidence path')
        gate.checked_json(base / rel, 65536, it['sha256'])

    driver = read_bounded(build_dir / 'DEBUG_CLANGPDB/AARCH64/ace6Pkg/OsLauncher/OsLauncher/OUTPUT/OsLauncher.efi', 1 << 20)
    src_folder = base / 'mac-build' / ('os-progress-source-' + spec.tag)
    require(
        all(read_bounded(board / 'OsLauncher' / k, 16384) == v for k, v in heads.items())
        and read_bounded(board / 'OsLauncher/OsTarget.h', 8192) == _target_header(spec, len(child))
        and read_bounded(board / 'OsLauncher/OsLauncher.c', 32768) == read_bounded(src_folder / 'os-stage1-driver.c', 32768)
        and read_bounded(board / 'OsLauncher/OsLauncher.inf', 8192) == read_bounded(src_folder / 'os-stage1-driver.inf', 8192),
        'driver inputs changed',
    )
    fd = read_bounded(out / FD_NAME, cp.package.FD_SIZE)
    require(_verify_fd(spec, fd, child, core, driver) == manifest['sha256']['sec'], 'FD sec digest changed')
    _verify_packed_members(spec, image, manifest['sha256'])
    _child_call_order(pair, live_usb=spec.live_usb)
    return image, spec.image_pin


def build():
    return build_with_spec(SLOT1_SPEC)


def verified(base: Path):
    return verified_with_spec(base, SLOT1_SPEC)


if __name__ == '__main__':
    os.umask(0o077)
    os.environ['PATH'] = str(old.D / 'mac-tools/bin') + os.pathsep + os.environ['PATH']
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=('build', 'verify'))
    args = ap.parse_args()
    if args.action == 'build':
        print(json.dumps(build(), indent=2))
    else:
        img, dig = verified(old.D)
        print(json.dumps({'image': str(img), 'image_sha256': dig, 'verified': True}, indent=2))
