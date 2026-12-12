"""Build Step-2 md0 (stage0) and md1 (init + step2_probe + xpc cache + var.skel) APFS images."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BUILD = ROOT / 'out/ace6/mac-build'
USERLAND = ROOT / 'hackios-xnu-userland'
APFS_TOOLS = USERLAND / 'tools/apfs'
MINI = USERLAND / 'userland/libmini'
BOOT = USERLAND / 'userland/src/boot'
VAR_SKEL_EXTRA = USERLAND / 'userland/var.skel.extra'

IOS_DIR = Path(os.environ.get('ACE6_IPSW_DIR', str(ROOT / 'out/ace6/inputs/ios26-23G90'))).expanduser()
OS_DMG = IOS_DIR / 'os.dmg'
K90_TAR = ROOT / 'out/ace6/inputs/hackios-k90-v0.2.8.tar.gz'
K90_TAR_SHA256 = '6d2ff0a79496c416f20988cc7bc3f4724e2dfc869ff1c42d6b18ab03a0a26b9f'

SIZE = 4194304
BLOCKS = 1024
APFS_TIME = 1683900000


def _need(ok, msg):
    if not ok:
        raise ValueError('launchd_volumes: ' + msg)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _run(argv):
    res = subprocess.run([str(x) for x in argv], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f'{Path(str(argv[0])).name} failed: {res.stderr.decode("utf8", "replace")[-1200:]}')
    return res.stdout


def _xcrun(tool):
    return _run(['/usr/bin/xcrun', '-f', tool]).decode().strip()


def _extract_stage0():
    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    _need(K90_TAR.is_file() and _sha(K90_TAR.read_bytes()) == K90_TAR_SHA256,
          'missing or incorrect K90 v0.2.8 release archive; see docs/development.md')
    with tempfile.TemporaryDirectory(prefix='ace6-stage0-') as tmp:
        image = Path(tmp) / 'flashboot.apfs'
        with tarfile.open(K90_TAR, 'r:gz') as archive:
            member = archive.getmember('hackios-k90-v0.2.8/payload/flashboot.apfs')
            _need(member.isfile() and member.size == SIZE, 'unexpected K90 flashboot image')
            with archive.extractfile(member) as stream:
                image.write_bytes(stream.read(SIZE + 1))
        v = apfs_reader.Container(str(image)).volumes()[0]
        ino, _ = v.lookup('/sbin/launchd')
        st = v.inode(ino)
        data = st.contents()
    _need(len(data) == 34912 and _sha(data) == 'bb3b04389e487dce789078fa4752a8321fdef99cfef9c3d75d0965e4e2b66c0d',
          'unexpected K90 stage0 executable')
    return data


def _extract_hello_dyn():
    with tarfile.open(K90_TAR) as tf:
        data = tf.extractfile('hackios-k90-v0.2.8/root/bin/hello_dyn').read()
    _need(len(data) == 50096, f'unexpected hello_dyn size {len(data)}')
    return data


def _build_xpc_and_varskel(os_dmg_path):
    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    c = apfs_reader.Container(str(os_dmg_path))
    v = c.volumes()[0]

    xpc_files = {}
    for name in ('launchd.plist', 'extensions.plist', 'extensions.plist.sig', 'foreground_user_endpoints.plist'):
        ino, _ = v.lookup('/System/Library/xpc/' + name)
        st = v.inode(ino)
        xpc_files[name] = st.contents()

    # Walk /private/var on 23G90 os.dmg for var.skel
    ino_var, _ = v.lookup('/private/var')
    dirs = {}
    links = []

    def walk(did, prefix):
        for name, fid, _ in sorted(v.dir_entries(did)):
            p = prefix + '/' + name
            if p.startswith(('/private/var/staged_system_apps', '/private/var/MobileAsset')):
                continue
            ist = v.inode(fid)
            if ist.is_dir:
                dirs[p] = (ist.mode & 0o7777, ist.owner, ist.group)
                walk(fid, p)
            elif ist.is_link:
                tgt = ist.symlink_target_bytes().rstrip(b'\0').decode()
                links.append((tgt, p))

    walk(ino_var, '/private/var')

    extra_dirs = [
        ('/private/var/db/uuidtext', 0o755, 272, 272),
        ('/private/var/db/diagnostics/timesync', 0o755, 272, 272),
        ('/private/var/containers', 0o755, 0, 0),
        ('/private/var/containers/Data', 0o755, 0, 0),
        ('/private/var/containers/Shared', 0o755, 0, 0),
        ('/private/var/containers/Bundle', 0o755, 0, 0),
        ('/private/var/mobile/Containers', 0o755, 501, 501),
        ('/private/var/mobile/Containers/Data', 0o755, 501, 501),
        ('/private/var/mobile/Containers/Shared', 0o755, 501, 501),
        ('/private/var/mobile/Library/Caches', 0o755, 501, 501),
        ('/private/var/mobile/Library/Preferences', 0o755, 501, 501),
        ('/private/var/mobile/Library/Logs', 0o755, 501, 501),
        ('/private/var/root/Library/Caches', 0o700, 0, 0),
        ('/private/var/root/Library/Preferences', 0o700, 0, 0),
        ('/private/var/root/Library/Logs', 0o700, 0, 0),
        ('/private/var/mobile/tmp', 0o700, 501, 501),
        ('/private/var/keybags', 0o700, 0, 0),
        ('/private/var/db/fontconfig', 0o755, 0, 0),
    ]
    for line in VAR_SKEL_EXTRA.read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        parts = line.split('\t')
        if parts[0] == 'd' and len(parts) == 5:
            extra_dirs.append((parts[4], int(parts[1], 8), int(parts[2]), int(parts[3])))

    for path, mode, uid, gid in extra_dirs:
        dirs.setdefault(path, (mode, uid, gid))

    # Ensure every parent directory exists before its children
    for path in list(dirs):
        cur = Path(path).parent
        while str(cur) != '/private/var' and str(cur) != '/':
            dirs.setdefault(str(cur), (0o755, 501 if '/mobile/' in str(cur) else 0, 501 if '/mobile/' in str(cur) else 0))
            cur = cur.parent

    skel_lines = [f'd\t{m:o}\t{u}\t{g}\t{p}' for p, (m, u, g) in sorted(dirs.items())]
    for tgt, p in links:
        if p == '/private/var/db/timezone/localtime':
            tgt = '/var/db/timezone/zoneinfo/UTC'
        skel_lines.append(f'l\t{tgt}\t{p}')
    skel_lines.append('l\t/usr/share/zoneinfo.default\t/private/var/db/timezone/zoneinfo')
    skel_lines.append('f\t600\t0\t0\t/private/var/keybags/persona.kb\t/var/keybags/persona.kb')
    skel_lines.append('f\t644\t501\t501\t/private/var/mobile/Library/Preferences/com.apple.coreanimation.plist\t/var/mobile/Library/Preferences/com.apple.coreanimation.plist')

    skel_text = '\n'.join(skel_lines) + '\n'
    _need(len(skel_text.encode()) < 16000, f'var.skel exceeds init 16 KiB buffer ({len(skel_text)})')
    return xpc_files, skel_text.encode()


def _compile_static_macho(work, name, src_files, extra_cflags, ident):
    cc = _xcrun('clang')
    ld = _xcrun('ld-classic')
    sdk = _run(['/usr/bin/xcrun', '--sdk', 'iphoneos', '--show-sdk-path']).decode().strip()
    ver = _run(['/usr/bin/xcrun', '--sdk', 'iphoneos', '--show-sdk-version']).decode().strip()
    cflags = [
        cc, '-target', 'arm64-apple-ios16.0', '-isysroot', sdk,
        '-Os', '-ffreestanding', '-fno-stack-protector', '-fno-builtin',
        '-fno-common', '-ffunction-sections', '-fdata-sections',
        *extra_cflags, '-I', str(work), '-I', str(MINI), '-I', str(BOOT),
    ]
    objs = []
    for idx, src in enumerate(src_files):
        obj = work / f'{name}_{idx}.o'
        _run([*cflags, '-c', str(src), '-o', str(obj)])
        objs.append(obj)
    exe = work / name
    _run([ld, '-arch', 'arm64', '-static', '-e', '_start', '-no_uuid', '-dead_strip',
          '-pagezero_size', '0x100000000', '-platform_version', 'ios', '16.0', ver, '-o', str(exe), *objs])
    _run(['/usr/bin/codesign', '--force', '--sign', '-', '--identifier', ident, '--timestamp=none', str(exe)])
    _run(['/usr/bin/codesign', '--verify', '--strict', str(exe)])
    return exe.read_bytes()


def _compile_step2_init(work, *, allow_apfs_var=False):
    src_dir = work / 'init_src'
    src_dir.mkdir(mode=0o700)
    shutil.copy2(BOOT / 'init.c', src_dir / 'init.c')
    shutil.copy2(BOOT / 'init_mount.inc', src_dir / 'init_mount.inc')
    shutil.copy2(BOOT / 'init_weights.inc', src_dir / 'init_weights.inc')

    inc = (src_dir / 'init_mount.inc').read_text()
    if not allow_apfs_var:
        # 1) Force var_is_apfs() -> 0 so Step 2 always mounts ramfs on /private/var (RO UFS).
        old_var = 'if (sysctlbyname("kern.annibale.darwin_var_bytes", &var_bytes, &len, NULL, 0) != 0 || var_bytes == 0) {\n\t\treturn boot_arg("root_apfs") != NULL ? -1 : 0;\n\t}'
        _need(inc.count(old_var) == 1, 'unexpected var_is_apfs() anchor in init_mount.inc')
        inc = inc.replace(old_var, 'return 0;', 1)
    else:
        marker = '\t/* the directories of the data volume, as listed in the template that ships with iOS (ios26/full-system.py) */'
        permission = ('\tif (kind > 0 && (chown("/private/var", 0, 0) != 0 || chmod("/private/var", 0755) != 0)) {\n'
                      '\t\tprintf("  cannot set APFS Data root permissions: %s\\n", strerror(errno));\n'
                      '\t\treturn 0;\n\t}\n\n')
        _need(inc.count(marker) == 1, 'unexpected Data root anchor in init_mount.inc')
        inc = inc.replace(marker, permission + marker, 1)
    (src_dir / 'init_mount.inc').write_text(inc)

    # 3) Make CMCapture V57 bindfs optional (skip when /lib/CMCaptureResources/V57 is not in md1).
    main_c = (src_dir / 'init.c').read_text()
    old_cam = 'if (mount("bindfs", "/System/Library/PrivateFrameworks/CMCapture.framework/V57", MNT_RDONLY,\n\t    (void *)in_image("/lib/CMCaptureResources/V57")) != 0) {'
    new_cam = '{\n\t\tstruct stat cam_st;\n\t\tif (stat(in_image("/lib/CMCaptureResources/V57"), &cam_st) == 0 &&\n\t\t    mount("bindfs", "/System/Library/PrivateFrameworks/CMCapture.framework/V57", MNT_RDONLY,\n\t\t        (void *)in_image("/lib/CMCaptureResources/V57")) != 0) {'
    _need(main_c.count(old_cam) == 1, 'unexpected V57 camera mount anchor in init.c')
    main_c = main_c.replace(old_cam, new_cam, 1)
    main_c = main_c.replace(
        '\t\treboot(RB_HALT);\n\t\treturn 1;\n\t}\n\tshow_system();',
        '\t\t\treboot(RB_HALT);\n\t\t\treturn 1;\n\t\t}\n\t}\n'
        '\t{\n'
        '\t\tstruct stat etp_st;\n'
        '\t\tif (stat(in_image("/EventTimingProfiles"), &etp_st) == 0 &&\n'
        '\t\t    mount("bindfs", "/System/Library/EventTimingProfiles", MNT_RDONLY,\n'
        '\t\t        (void *)in_image("/EventTimingProfiles")) != 0) {\n'
        '\t\t\tprintf("init: event timing profiles mount failed: %s\\n", strerror(errno));\n'
        '\t\t\treboot(RB_HALT);\n'
        '\t\t\treturn 1;\n'
        '\t\t}\n'
        '\t}\n\tshow_system();',
        1,
    )
    (src_dir / 'init.c').write_text(main_c)

    return _compile_static_macho(
        work,
        'init',
        [src_dir / 'init.c', MINI / 'mini.c', MINI / 'start.S'],
        ['-I', str(src_dir)],
        'org.ace6.plq110.step2-init',
    )


def _compile_step2_probe(work):
    return _compile_static_macho(
        work,
        'step2_probe',
        [HERE / 'launchd_step2_probe.c', MINI / 'mini.c', MINI / 'start.S'],
        [],
        'org.ace6.plq110.step2-probe',
    )


def _verify_apfs_image(path, expected_paths, *, size=SIZE):
    data = path.read_bytes()
    blocks = size // 4096
    _need(len(data) == size and struct.unpack_from('<4sIQ', data, 32) == (b'NXSB', 4096, blocks),
          f'bad APFS header on {path.name}')
    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    c = apfs_reader.Container(str(path))
    v = c.volumes()[0]
    for p in expected_paths:
        ino, _ = v.lookup(p)
        _need(ino is not None, f'missing {p} in {path.name}')
    return data


def build():
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix='launchd-volumes-', dir=BUILD))
    work = out / 'work'
    work.mkdir(mode=0o700)

    stage0_bytes = _extract_stage0()
    hello_bytes = _extract_hello_dyn()
    init_bytes = _compile_step2_init(work)
    probe_bytes = _compile_step2_probe(work)
    xpc_files, skel_bytes = _build_xpc_and_varskel(OS_DMG)

    # Build md0
    md0_root = work / 'md0_root'
    for d in ('sbin', 'annibale', 'dev', 'flash', 'Cryptexes/OS', 'Cryptexes/App'):
        (md0_root / d).mkdir(parents=True, exist_ok=True)
    (md0_root / 'sbin/launchd').write_bytes(stage0_bytes)
    (md0_root / 'sbin/launchd').chmod(0o555)
    md0_img = out / 'ace6-launchd-md0.apfs'
    _run([sys.executable, str(APFS_TOOLS / 'mkapfs.py'), '--blocks', str(BLOCKS),
          '--time', str(APFS_TIME), '-o', str(md0_img), f'PLQ110Boot={md0_root}'])
    md0_data = _verify_apfs_image(md0_img, ['/sbin/launchd', '/annibale', '/dev', '/flash', '/Cryptexes/OS', '/Cryptexes/App'])

    # Build LaunchDaemons plist & launchd.plist cache
    md1_root = work / 'md1_root'
    for d in ('sbin', 'bin', 'etc', 'xpc', 'empty', 'LaunchDaemons',
              'var/keybags', 'var/mobile/Library/Preferences'):
        (md1_root / d).mkdir(parents=True, exist_ok=True)
    (md1_root / 'sbin/init').write_bytes(init_bytes)
    (md1_root / 'sbin/init').chmod(0o755)
    (md1_root / 'bin/step2_probe').write_bytes(probe_bytes)
    (md1_root / 'bin/step2_probe').chmod(0o755)
    (md1_root / 'bin/hello_dyn').write_bytes(hello_bytes)
    (md1_root / 'bin/hello_dyn').chmod(0o755)
    (md1_root / 'etc/rc').write_bytes(b'exec /sbin/launchd\n')
    (md1_root / 'etc/var.skel').write_bytes(skel_bytes)
    (md1_root / 'var/keybags/persona.kb').write_bytes(
        plistlib.dumps({'UsePersonaManifestVersion': 1, 'UsePersonaGenerationID': 1, 'UserPersonaDictionary': {}},
                       fmt=plistlib.FMT_BINARY)
    )
    (md1_root / 'var/mobile/Library/Preferences/com.apple.coreanimation.plist').write_bytes(
        plistlib.dumps({'CAEnableMedina': False}, fmt=plistlib.FMT_BINARY)
    )

    step2_plist = {
        'Label': 'com.annibale.step2',
        'ProgramArguments': ['/annibale/bin/step2_probe'],
        'RunAtLoad': True,
        'StandardOutPath': '/dev/console',
        'StandardErrorPath': '/dev/console',
    }
    (md1_root / 'LaunchDaemons/com.annibale.step2.plist').write_bytes(
        plistlib.dumps(step2_plist, fmt=plistlib.FMT_XML)
    )

    lcache = plistlib.loads(xpc_files['launchd.plist'])
    lcache['LaunchDaemons'] = {'/System/Library/LaunchDaemons/com.annibale.step2.plist': step2_plist}
    (md1_root / 'xpc/launchd.plist').write_bytes(plistlib.dumps(lcache, fmt=plistlib.FMT_BINARY))
    for name in ('extensions.plist', 'extensions.plist.sig', 'foreground_user_endpoints.plist'):
        (md1_root / 'xpc' / name).write_bytes(xpc_files[name])

    md1_img = out / 'ace6-launchd-md1.apfs'
    _run([sys.executable, str(APFS_TOOLS / 'mkapfs.py'), '--blocks', str(BLOCKS),
          '--time', str(APFS_TIME), '-o', str(md1_img), f'PLQ110Step2={md1_root}'])
    md1_data = _verify_apfs_image(md1_img, [
        '/sbin/init', '/bin/step2_probe', '/bin/hello_dyn',
        '/etc/rc', '/etc/var.skel',
        '/LaunchDaemons/com.annibale.step2.plist', '/xpc/launchd.plist', '/empty',
    ])

    shutil.rmtree(work)
    manifest = {
        'directory': str(out),
        'md0_path': str(md0_img),
        'md0_sha256': _sha(md0_data),
        'md0_bytes': len(md0_data),
        'md1_path': str(md1_img),
        'md1_sha256': _sha(md1_data),
        'md1_bytes': len(md1_data),
        'binaries': {
            'stage0': {'bytes': len(stage0_bytes), 'sha256': _sha(stage0_bytes)},
            'init': {'bytes': len(init_bytes), 'sha256': _sha(init_bytes)},
            'step2_probe': {'bytes': len(probe_bytes), 'sha256': _sha(probe_bytes)},
            'hello_dyn': {'bytes': len(hello_bytes), 'sha256': _sha(hello_bytes)},
        },
        'var_skel_bytes': len(skel_bytes),
    }
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return out, manifest


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args()
    out, man = build()
    print(json.dumps(man, indent=2))
