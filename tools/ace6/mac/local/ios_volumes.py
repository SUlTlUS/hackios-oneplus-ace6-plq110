"""Build full-iOS 26 (23G90) md0 and md1 APFS images for PLQ110 SpringBoard boot."""
import argparse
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

import launchd_volumes as lv

SIZE = lv.SIZE
BLOCKS = lv.BLOCKS
MD1_SIZE = 15 << 20
MD1_BLOCKS = MD1_SIZE // 4096
APFS_TIME = lv.APFS_TIME
USERLAND = lv.USERLAND
APFS_TOOLS = lv.APFS_TOOLS
OS_DMG = lv.OS_DMG
_LOCAL_7ZZ = lv.ROOT / 'out/ace6/mac-tools/bin/7zz'
SEVEN = _LOCAL_7ZZ if _LOCAL_7ZZ.is_file() else Path(shutil.which('7zz') or shutil.which('7z') or '7zz')
K90_TAR = lv.K90_TAR
K90_GPU_MARKERS = {
    'lib/libannibaleair.dylib': b'_rwa_texture_rotate',
    'lib/libannibalemetal.dylib': b'rwa_texture_rotate',
    'lib/AnnibaleMetal.bundle/AnnibaleMetal': b'rwa_texture_rotate',
}

K90_PREFIX = 'hackios-k90-v0.2.8/root/'
POSTER_OSLOG = os.environ.get('POSTER_OSLOG', '0') == '1'
K90_LIBS = (
    'lib/libannibaleair.dylib',
    'lib/libannibalemetal.dylib',
    'lib/libannibale-sbmetal-experiment.dylib',
    'lib/libannibale-sb26.dylib',
    'lib/libannibale-statusbar.dylib',
    'lib/libannibale-app.dylib',
    'lib/libannibale-media.dylib',
    'lib/libannibale-vt.dylib',
    'lib/libannibale-fairplay.dylib',
    'lib/libannibale-store.dylib',
    'lib/libannibale-tweaks.dylib',
    'lib/AnnibaleAudio.driver/AnnibaleAudio',
    'lib/AnnibaleAudio.driver/Info.plist',
    'lib/AnnibaleMetal.bundle/AnnibaleMetal',
    'lib/AnnibaleMetal.bundle/Info.plist',
)
PLQ_GPU_FW_DIR = lv.ROOT / 'out/ace6/inputs/plq110-gpu-fw'
PLQ_GPU_FW = (
    'gen80000_aqe.fw',
    'gen80000_gmu.bin',
    'gen80000_sqe.fw',
    'gen80000_zap.mbn',
)
PLQ_BT_FW_DIR = lv.ROOT / 'out/ace6/inputs/plq110-bt-fw'
PLQ_WIFI_FW_DIR = lv.ROOT / 'out/ace6/inputs/plq110-wifi-fw'
PLQ_WIFI_FW = (
    'amss20.bin',
    'phy_ucode20.elf',
    'bdwlang.elf',
    'regdb.bin',
)
PLQ_VPU_FW = lv.ROOT / 'out/ace6/inputs/plq110-vpu-fw/vpu35_4v.mbn'
K90_BINS = (
    'bin/annsh',
    'bin/framewatch',
    'bin/lsprobe',
    'bin/hello_dyn',
    'bin/input26-service',
    'bin/anntouch',
    'bin/bluetool',
    'bin/net_test',
    'bin/mg_test',
    'bin/trollstorehelper',
)
K90_VAR_PREFS = (
    'var/mobile/Library/Preferences/com.apple.VideoProcessing.plist',
    'var/mobile/Library/Preferences/com.apple.assistant.support.plist',
    'var/mobile/Library/Preferences/com.apple.coreanimation.plist',
    'var/mobile/Library/Preferences/com.apple.coremedia.plist',
    'var/mobile/Library/Preferences/com.apple.frontboard.plist',
    'var/mobile/Library/Preferences/com.apple.keyboard.preferences.plist',
    'var/mobile/Library/Preferences/com.apple.migration.plist',
    'var/mobile/Library/Preferences/com.apple.purplebuddy.plist',
    'var/mobile/Library/Preferences/com.apple.springboard.plist',
)
K90_FILES = (
    *K90_LIBS,
    *K90_BINS,
    *K90_VAR_PREFS,
    'var/keybags/persona.kb',
    'var/run/resolv.conf',
    'etc/com.apple.AppleBasebandManager.plist',
    'LaunchDaemons/com.annibale.demo.plist',
    'LaunchDaemons/com.annibale.input26.plist',
    'LaunchDaemons/com.annibale.trollstore.plist',
    'LaunchDaemons/com.annibale.wifi.plist',
)

INJECT_CONF = (
    '/annibale/lib/libannibale-sbmetal-experiment.dylib SpringBoard backboardd iconservicesagent MercuryPosterExtension\n'
    '/annibale/lib/libannibale-sb26.dylib SpringBoard PosterBoard MercuryPosterExtension WidgetRenderer_Default SharingUIService Preferences lsd wifid\n'
    '/annibale/lib/libannibale-media.dylib cameracaptured mediaserverd deferredmediad\n'
    '/annibale/lib/libannibale-vt.dylib videocodecd mediaserverd com.apple.WebKit.GPU\n'
    '/annibale/lib/libannibale-app.dylib Calculator MobileNotes Reminders MobileCal Preferences MobileSMS systemstatusd Weather weatherd Maps geod MobileSafari com.apple.WebKit.Networking com.apple.WebKit.WebContent nsurlsessiond chronod\n'
    '/annibale/lib/libannibale-statusbar.dylib SpringBoard Preferences MobileSafari Weather MobileSMS MobileNotes MobileMail MobileCal Files\n'
)

IOS_JOBS = (
    'com.apple.notifyd',
    'com.apple.cfprefsd.xpc.daemon',
    'com.apple.cfprefsd.xpc.daemon.system',
    'com.apple.logd',
    'com.apple.syslogd',
    'com.apple.distnoted.xpc.daemon',
    'com.apple.diagnosticd',
    'com.apple.fseventsd',
    'com.apple.containermanagerd',
    'com.apple.containermanagerd.system',
    'com.apple.runningboardd',
    'com.apple.backboardd',
    'com.apple.mobile.usermanagerd',
    'com.apple.mobilegestalt.xpc',
    'com.apple.lsd',
    'com.apple.powerd',
    'com.apple.analyticsd',
    'com.apple.logd_helper',
    'com.apple.iconservices.iconservicesagent',
    'com.apple.pluginkit.pkd',
    'com.apple.SpringBoard',
    'com.apple.systemstatusd',
    'com.apple.fontservicesd',
)

METAL_ENV_JOBS = (
    'com.apple.backboardd',
    'com.apple.iconservices.iconservicesagent',
)

DENY = (
    'watchdog', 'softwareupdate',
    'datamigrator', 'backupd', 'thermalmonitord', 'keybagd', 'nfcd', 'biometrickitd', 'pearld',
    'obliterat', 'storage_mounter', 'com.apple.fud', 'sepd', 'seputil',
    'lockdown', 'jetsamproperties',
    'purplebuddy', 'restore', 'usb', 'accessoryd',
    'mobileassetd', 'bird',
    'homed', 'routined', 'duetexpertd', 'com.apple.PerfPowerServices', 'syncdefaultsd', 'photoanalysisd', 'avconferenced',
    'nearbyd',
    'fairplayd.H2',
)

K90_KEEP_STOCK_JOBS = {
    'com.apple.ReportCrash',
    'com.apple.biomed',
    'com.apple.linkd',
    'com.apple.contextstored',
    'com.apple.dasd',
    'com.apple.appprotectiond',
}

STARTUP_TRIGGERS = (
    'RunAtLoad', 'KeepAlive', 'StartInterval', 'StartCalendarInterval', 'WatchPaths',
    'QueueDirectories', 'StartOnMount', 'LaunchEvents',
)

_OMIT = object()


def _load_feature_flags(v_os):
    flags = {}
    hit = v_os.lookup('/System/Library/FeatureFlags/Domain')
    if hit is None:
        return flags
    ino, _ = hit
    for name, fid, _ in sorted(v_os.dir_entries(ino)):
        if not name.endswith('.plist'):
            continue
        domain = name[:-len('.plist')]
        data = plistlib.loads(v_os.inode(fid).contents())
        if not isinstance(data, dict):
            continue
        for feat, entry in data.items():
            enabled = False
            if isinstance(entry, dict):
                if 'Enabled' in entry:
                    enabled = bool(entry['Enabled'])
                elif entry.get('DevelopmentPhase') == 'FeatureComplete':
                    enabled = True
            elif isinstance(entry, bool):
                enabled = entry
            flags[f'{domain}/{feat}'] = enabled
    return flags


def _resolve_feature_flags(node, flags):
    if isinstance(node, dict):
        if '#IfFeatureFlagEnabled' in node or '#IfFeatureFlagDisabled' in node:
            if '#IfFeatureFlagEnabled' in node:
                cond = flags.get(node['#IfFeatureFlagEnabled'], False)
            else:
                cond = not flags.get(node['#IfFeatureFlagDisabled'], False)
            branch = '#Then' if cond else '#Else'
            if branch not in node:
                return _OMIT
            return _resolve_feature_flags(node[branch], flags)
        out = {}
        for k, v in node.items():
            rv = _resolve_feature_flags(v, flags)
            if rv is not _OMIT:
                out[k] = rv
        return out
    if isinstance(node, list):
        out = []
        for item in node:
            rv = _resolve_feature_flags(item, flags)
            if rv is not _OMIT:
                out.append(rv)
        return out
    return node


def _normalize_job_plist(job, flags):
    job = _resolve_feature_flags(job, flags)
    ms = job.get('MachServices')
    if isinstance(ms, dict):
        job['MachServices'] = {k: v for k, v in ms.items() if v is not False}
    return job


def _dmg_file_paths(dmg_path: Path) -> set[str]:
    out = lv._run([str(SEVEN), 'l', '-slt', str(dmg_path)]).decode(errors='replace')
    paths = set()
    cur_path = None
    is_folder = False
    for raw in out.splitlines():
        if not raw:
            if cur_path and not is_folder:
                paths.add('/' + cur_path.lstrip('/'))
            cur_path = None
            is_folder = False
        elif raw.startswith('Path = '):
            cur_path = raw[7:].strip()
        elif raw.startswith('Folder = '):
            is_folder = raw[9:].strip() == '+'
    if cur_path and not is_folder:
        paths.add('/' + cur_path.lstrip('/'))
    return paths


def _build_full_jobs(v_os, sysos_paths: set[str], appos_paths: set[str], dest_dir: Path):
    flags = _load_feature_flags(v_os)
    cryptexes = (
        ('/System/Cryptexes/OS/', sysos_paths),
        ('/System/Cryptexes/App/', appos_paths),
    )

    present_cache = {}

    def present(program: str) -> bool:
        if not program:
            return False
        if program in present_cache:
            return present_cache[program]
        ok = False
        for prefix, pset in cryptexes:
            if program.startswith(prefix):
                ok = ('/' + program[len(prefix):]) in pset
                break
        else:
            hit = v_os.lookup(program)
            ok = hit is not None and not v_os.inode(hit[0]).is_dir
        present_cache[program] = ok
        return ok

    def list_plists(folder: str):
        hit = v_os.lookup(folder)
        if hit is None:
            return {}
        ino, _ = hit
        return {name: fid for name, fid, _ in sorted(v_os.dir_entries(ino)) if name.endswith('.plist')}

    daemons = list_plists('/System/Library/LaunchDaemons')
    angels = list_plists('/System/Library/LaunchAngels')
    oslog = {'com.apple.backboardd'}
    dest_dir.mkdir(parents=True, exist_ok=True)

    eager_count = 0
    for label in IOS_JOBS:
        pname = label + '.plist'
        is_angel = pname not in daemons
        fid = angels[pname] if is_angel else daemons[pname]
        raw = v_os.inode(fid).contents()
        job = _normalize_job_plist(plistlib.loads(raw), flags)
        if is_angel:
            for key in STARTUP_TRIGGERS:
                job.pop(key, None)
        job['StandardErrorPath'] = '/dev/console'
        job['StandardOutPath'] = '/dev/console'
        if 'fontservices' in label or 'WebContent' in label:
            job.setdefault('EnvironmentVariables', {})['FONT_SERVICES_UNBLOCKED'] = '1'
        job.pop('_LimitLoadToDeviceTree', None)
        if label in oslog:
            job.setdefault('EnvironmentVariables', {})['OS_ACTIVITY_DT_MODE'] = 'YES'
        if label in METAL_ENV_JOBS:
            job.setdefault('EnvironmentVariables', {})['ANNIBALE_SB_METAL'] = '1'
        if label == 'com.apple.timed':
            job['RunAtLoad'] = True
            job['KeepAlive'] = {'SuccessfulExit': False}
        if label == 'com.apple.SpringBoard':
            job.pop('_ForceHardMemoryLimit', None)
            ms = job.get('MachServices')
            if isinstance(ms, dict):
                for sname in ('com.apple.systemstatus',
                              'com.apple.systemstatus.activityattribution',
                              'com.apple.systemstatus.publisher'):
                    ms.pop(sname, None)
        program = job.get('Program') or job['ProgramArguments'][0]
        lv._need(present(program), f'missing program {program} for eager job {label}')
        (dest_dir / pname).write_bytes(plistlib.dumps(job, fmt=plistlib.FMT_BINARY))
        eager_count += 1

    rest_count = 0
    rest_sources = [(v_os, daemons)] + [(v_os, angels)]
    seen = set(IOS_JOBS)
    for vol, entries in rest_sources:
        for name, fid in sorted(entries.items()):
            label = name[:-len('.plist')]
            if label in seen or any(word in label for word in DENY):
                continue
            seen.add(label)
            raw = vol.inode(fid).contents()
            job = _normalize_job_plist(plistlib.loads(raw), flags)
            program = job.get('Program') or (job.get('ProgramArguments') or [''])[0]
            if job.get('Disabled') is True or not job.get('MachServices') or not present(program):
                continue
            events = job.get('LaunchEvents') or {}
            retained = {}
            if label in ('com.apple.chronod', 'com.apple.replicatord', 'com.apple.weatherd'):
                retained = events
            elif label == 'com.apple.cloudphotod':
                bgt = dict(events.get('com.apple.bg.system.task') or {})
                for drop in ('com.apple.cloudphotod.backup', 'com.apple.cloudphotod.configurationrefresh',
                             'com.apple.cloudphotod.maintenance', 'com.apple.cloudphotod.periodic.upload.computestates'):
                    bgt.pop(drop, None)
                if bgt:
                    retained['com.apple.bg.system.task'] = bgt
            elif label == 'com.apple.mediaanalysisd':
                bgt = dict(events.get('com.apple.bg.system.task') or {})
                for drop in ('com.apple.mediaanalysisd.background.scheduler', 'com.apple.mediaanalysisd.preheat'):
                    bgt.pop(drop, None)
                if bgt:
                    retained['com.apple.bg.system.task'] = bgt
            elif events.get('com.apple.xpc.activity'):
                retained['com.apple.xpc.activity'] = events['com.apple.xpc.activity']
            if label in K90_KEEP_STOCK_JOBS:
                (dest_dir / name).write_bytes(plistlib.dumps(job, fmt=plistlib.FMT_BINARY))
                rest_count += 1
                continue
            for key in STARTUP_TRIGGERS:
                job.pop(key, None)
            if retained:
                job['LaunchEvents'] = retained
            if label == 'com.apple.PosterBoard':
                job.pop('_AdditionalProperties', None)
                job['MachServices'] = {'com.apple.posterboardservices.services': True}
                job['RunAtLoad'] = True
                job['KeepAlive'] = False
                job['ThrottleInterval'] = 10
                if POSTER_OSLOG:
                    job.setdefault('EnvironmentVariables', {})['OS_ACTIVITY_DT_MODE'] = 'YES'
            if label == 'com.apple.wifid':
                job.pop('_LimitLoadToDeviceTree', None)
                job['RunAtLoad'] = True
                job['KeepAlive'] = True
            if label == 'com.apple.mobile.installd':
                job.pop('GroupName', None)
                job['UserName'] = 'root'
                job['RunAtLoad'] = True
                job['KeepAlive'] = False
            if label == 'com.apple.replicatord':
                job['RunAtLoad'] = True
                job['KeepAlive'] = False
            if label == 'com.apple.chronod':
                job['RunAtLoad'] = False
                job['KeepAlive'] = False
                job['StartInterval'] = 120
                job.setdefault('EnvironmentVariables', {})['OS_ACTIVITY_DT_MODE'] = 'YES'
            if label == 'com.apple.BlueTool':
                job['ProgramArguments'] = ['/annibale/bin/bluetool']
                job['UserName'] = 'root'
            if label == 'com.apple.bluetoothd':
                bt_env = job.setdefault('EnvironmentVariables', {})
                bt_env['BT_CHIP'] = 'ACI BT'
                bt_env['BT_HCI_TRANSPORT'] = 'H4:POSIX'
                job['KeepAlive'] = True
            if label == 'com.apple.timed':
                job['RunAtLoad'] = True
                job['KeepAlive'] = {'SuccessfulExit': False}
            job['StandardErrorPath'] = '/dev/console'
            job['StandardOutPath'] = '/dev/console'
            if 'fontservices' in label or 'WebContent' in label:
                job.setdefault('EnvironmentVariables', {})['FONT_SERVICES_UNBLOCKED'] = '1'
            if label in oslog:
                job.setdefault('EnvironmentVariables', {})['OS_ACTIVITY_DT_MODE'] = 'YES'
            if label in METAL_ENV_JOBS:
                job.setdefault('EnvironmentVariables', {})['ANNIBALE_SB_METAL'] = '1'
            (dest_dir / name).write_bytes(plistlib.dumps(job, fmt=plistlib.FMT_BINARY))
            rest_count += 1

    return eager_count, rest_count


def _build_varskel_bytes(base_skel: bytes) -> bytes:
    lines = base_skel.decode().splitlines()
    # Keep existing d and l lines, rebuild f lines cleanly without duplicates
    extra_links = (
        ('/var/db/timezone/zoneinfo/Asia/Shanghai', '/private/var/db/timezone/localtime'),
        ('/usr/share/zoneinfo.default', '/private/var/db/timezone/zoneinfo'),
    )
    link_overrides = {dst_path: src_path for src_path, dst_path in extra_links}
    kept = []
    seen_dirs = set()
    seen_links = set()
    for ln in lines:
        if ln.startswith('d\t'):
            seen_dirs.add(ln.split('\t')[4])
            kept.append(ln)
        elif ln.startswith('l\t'):
            dst_path = ln.split('\t')[2]
            seen_links.add(dst_path)
            if dst_path in link_overrides:
                kept.append(f'l\t{link_overrides[dst_path]}\t{dst_path}')
            else:
                kept.append(ln)

    for src_path, dst_path in extra_links:
        if dst_path not in seen_links:
            kept.append(f'l\t{src_path}\t{dst_path}')
            seen_links.add(dst_path)

    extra_dirs = (
        ('755', '0', '0', '/private/var/run'),
        ('700', '501', '501', '/private/var/mobile/tmp'),
        ('755', '501', '501', '/private/var/mobile/Library/MobileInstallation'),
        ('755', '501', '501', '/private/var/mobile/Library/SpringBoard'),
        ('755', '0', '0', '/private/var/empty/Library'),
        ('755', '276', '276', '/private/var/empty/Library/Caches'),
        ('755', '501', '501', '/private/var/mobile/Containers/Data/Application'),
        ('755', '501', '501', '/private/var/mobile/Containers/Shared/AppGroup'),
        ('755', '501', '501', '/private/var/mobile/Library/SafariSafeBrowsing'),
        ('755', '501', '501', '/private/var/mobile/Library/SyncedPreferences'),
        ('755', '205', '205', '/private/var/db/locationd'),
        ('755', '501', '501', '/private/var/mobile/Library/Location'),
        ('777', '0', '0', '/private/var/db/annibale-aircache'),
        ('777', '0', '0', '/private/var/db/annibale-ir3cache'),
        ('777', '0', '0', '/private/var/db/annibale-nircache'),
        ('777', '0', '0', '/private/var/db/annibale-pipeharvest'),
        ('700', '0', '0', '/private/var/keybags'),
        ('755', '0', '0', '/private/var/db/fontconfig'),
        ('755', '0', '0', '/private/var/preferences/SystemConfiguration'),
        ('755', '25', '25', '/private/var/wireless/Library/Preferences'),
        ('755', '25', '25', '/private/var/wireless/Library/Preferences/ByHost'),
    )
    for mode, uid, gid, d in extra_dirs:
        if d not in seen_dirs:
            kept.append(f'd\t{mode}\t{uid}\t{gid}\t{d}')
            seen_dirs.add(d)

    for rel in K90_VAR_PREFS:
        kept.append(f'f\t644\t501\t501\t/private/{rel}\t/{rel}')
    kept.append('f\t600\t0\t0\t/private/var/keybags/persona.kb\t/var/keybags/persona.kb')
    kept.append('f\t644\t0\t0\t/private/var/run/resolv.conf\t/var/run/resolv.conf')
    kept.append('f\t644\t0\t0\t/private/var/preferences/SystemConfiguration/com.apple.InterfaceNamer.control.plist\t/fw/com.apple.InterfaceNamer.control.plist')
    kept.append('f\t600\t25\t25\t/private/var/wireless/Library/Preferences/ByHost/com.apple.AppleBasebandManager..plist\t/etc/com.apple.AppleBasebandManager.plist')

    out = ('\n'.join(kept) + '\n').encode()
    lv._need(len(out) < 16000, f'var.skel exceeds init 16 KiB buffer ({len(out)})')
    return out


def _chmod_tree(root: Path, exec_prefixes=('sbin/', 'bin/', 'lib/')):
    root.chmod(0o755)
    for cur, dirs, files in os.walk(root):
        cur_p = Path(cur)
        for d in dirs:
            (cur_p / d).chmod(0o755)
        for fn in files:
            p = cur_p / fn
            if p.is_symlink():
                continue
            rel = p.relative_to(root).as_posix()
            if rel == 'sbin/launchd':
                p.chmod(0o555)
            elif rel.endswith('.plist'):
                p.chmod(0o644)
            elif rel.startswith(exec_prefixes) or rel in (
                'Applications/TrollStore.app/TrollStore',
                'Applications/TrollStore.app/trollstorehelper',
            ):
                p.chmod(0o755)
            else:
                p.chmod(0o644)


def _verify_apfs_modes(img_path: Path, dirs_755, world_read_files, world_exec_files=()):
    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    v = apfs_reader.Container(str(img_path)).volumes()[0]
    for path in dirs_755:
        hit = v.lookup(path)
        lv._need(hit is not None, f'missing dir {path} in {img_path.name}')
        mode = v.inode(hit[0]).mode & 0o7777
        lv._need(mode == 0o755, f'bad dir mode {oct(mode)} on {path} in {img_path.name}')
    for path in world_read_files:
        hit = v.lookup(path)
        lv._need(hit is not None, f'missing file {path} in {img_path.name}')
        mode = v.inode(hit[0]).mode & 0o7777
        lv._need((mode & 0o004) == 0o004, f'bad file mode {oct(mode)} on {path} in {img_path.name}')
    for path in world_exec_files:
        hit = v.lookup(path)
        lv._need(hit is not None, f'missing exec {path} in {img_path.name}')
        mode = v.inode(hit[0]).mode & 0o7777
        lv._need((mode & 0o005) == 0o005, f'bad exec mode {oct(mode)} on {path} in {img_path.name}')


def _verify_metal_job_configs(img_path: Path):
    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    v = apfs_reader.Container(str(img_path)).volumes()[0]

    def load_plist(path: str):
        hit = v.lookup(path)
        lv._need(hit is not None, f'missing plist {path} in {img_path.name}')
        ino = hit[0]
        return plistlib.loads(v.inode(ino).contents())

    bb = load_plist('/LaunchDaemons/com.apple.backboardd.plist')
    bb_env = bb.get('EnvironmentVariables') or {}
    lv._need(bb_env.get('ANNIBALE_SB_METAL') == '1' and bb_env.get('OS_ACTIVITY_DT_MODE') == 'YES',
              'backboardd plist missing ANNIBALE_SB_METAL=1 or OS_ACTIVITY_DT_MODE=YES')

    icon = load_plist('/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist')
    icon_env = icon.get('EnvironmentVariables') or {}
    lv._need(icon_env.get('ANNIBALE_SB_METAL') == '1',
              'iconservicesagent plist missing ANNIBALE_SB_METAL=1')

    lcache = load_plist('/xpc/launchd.plist').get('LaunchDaemons') or {}
    cbb = lcache.get('/System/Library/LaunchDaemons/com.apple.backboardd.plist') or {}
    cbb_env = cbb.get('EnvironmentVariables') or {}
    lv._need(cbb_env.get('ANNIBALE_SB_METAL') == '1' and cbb_env.get('OS_ACTIVITY_DT_MODE') == 'YES',
              'xpc/launchd.plist backboardd missing ANNIBALE_SB_METAL=1 or OS_ACTIVITY_DT_MODE=YES')

    cicon = lcache.get('/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist') or {}
    cicon_env = cicon.get('EnvironmentVariables') or {}
    lv._need(cicon_env.get('ANNIBALE_SB_METAL') == '1',
              'xpc/launchd.plist iconservicesagent missing ANNIBALE_SB_METAL=1')

    pb = lcache.get('/System/Library/LaunchDaemons/com.apple.PosterBoard.plist') or {}
    lv._need('/System/Library/LaunchAngels/com.apple.PosterBoard.plist' not in lcache
              and pb.get('RunAtLoad') is True
              and pb.get('MachServices') == {'com.apple.posterboardservices.services': True},
              'xpc/launchd.plist PosterBoard daemon override missing')

    bt_tool = load_plist('/LaunchDaemons/com.apple.BlueTool.plist')
    lv._need(bt_tool.get('ProgramArguments') == ['/annibale/bin/bluetool'] and bt_tool.get('UserName') == 'root',
              'BlueTool plist missing /annibale/bin/bluetool or root UserName')
    c_bt_tool = lcache.get('/System/Library/LaunchDaemons/com.apple.BlueTool.plist') or {}
    lv._need(c_bt_tool.get('ProgramArguments') == ['/annibale/bin/bluetool'] and c_bt_tool.get('UserName') == 'root',
              'xpc/launchd.plist BlueTool override missing')

    btd = load_plist('/LaunchDaemons/com.apple.bluetoothd.plist')
    btd_env = btd.get('EnvironmentVariables') or {}
    lv._need(btd_env.get('BT_CHIP') == 'ACI BT' and btd_env.get('BT_HCI_TRANSPORT') == 'H4:POSIX' and
              btd.get('KeepAlive') is True,
              'bluetoothd plist missing BT_CHIP/BT_HCI_TRANSPORT/KeepAlive')
    c_btd = lcache.get('/System/Library/LaunchDaemons/com.apple.bluetoothd.plist') or {}
    c_btd_env = c_btd.get('EnvironmentVariables') or {}
    lv._need(c_btd_env.get('BT_CHIP') == 'ACI BT' and c_btd_env.get('BT_HCI_TRANSPORT') == 'H4:POSIX' and
              c_btd.get('KeepAlive') is True,
              'xpc/launchd.plist bluetoothd override missing')

    awifi = load_plist('/LaunchDaemons/com.annibale.wifi.plist')
    lv._need(awifi.get('ProgramArguments') == ['/annibale/bin/net_test', 'wifi'] and awifi.get('RunAtLoad') is True,
              'com.annibale.wifi plist missing net_test wifi or RunAtLoad')
    c_awifi = lcache.get('/System/Library/LaunchDaemons/com.annibale.wifi.plist') or {}
    lv._need(c_awifi.get('ProgramArguments') == ['/annibale/bin/net_test', 'wifi'] and c_awifi.get('RunAtLoad') is True,
              'xpc/launchd.plist com.annibale.wifi missing')
    wifid_j = load_plist('/LaunchDaemons/com.apple.wifid.plist')
    lv._need(wifid_j.get('RunAtLoad') is True and wifid_j.get('KeepAlive') is True and
             '_LimitLoadToDeviceTree' not in wifid_j,
             'wifid plist missing RunAtLoad/KeepAlive or still gated by device tree')
    lv._need('/System/Library/LaunchDaemons/com.apple.wifid.plist' in lcache,
              'xpc/launchd.plist com.apple.wifid missing')

    inst = load_plist('/LaunchDaemons/com.apple.mobile.installd.plist')
    lv._need(inst.get('UserName') == 'root' and inst.get('RunAtLoad') is True,
             'installd plist missing root UserName or RunAtLoad')
    c_inst = lcache.get('/System/Library/LaunchDaemons/com.apple.mobile.installd.plist') or {}
    lv._need(c_inst.get('UserName') == 'root' and c_inst.get('RunAtLoad') is True,
             'xpc/launchd.plist installd override missing')

    chr_j = load_plist('/LaunchDaemons/com.apple.chronod.plist')
    lv._need(chr_j.get('StartInterval') == 120 and chr_j.get('RunAtLoad') is False and
             'LaunchEvents' in chr_j,
             'chronod plist missing StartInterval=120/RunAtLoad=False/LaunchEvents')
    rep_j = load_plist('/LaunchDaemons/com.apple.replicatord.plist')
    lv._need(rep_j.get('RunAtLoad') is True, 'replicatord plist missing RunAtLoad=True')
    lv._need('/System/Library/LaunchDaemons/com.apple.dmd.plist' in lcache or
             '/System/Library/LaunchAngels/com.apple.dmd.plist' in lcache,
             'xpc/launchd.plist com.apple.dmd missing')
    lv._need('/System/Library/LaunchDaemons/com.apple.PerfPowerServices.plist' not in lcache and
             '/System/Library/LaunchAngels/com.apple.PerfPowerServices.plist' not in lcache,
             'xpc/launchd.plist unexpectedly contains PerfPowerServices')
    lv._need('/System/Library/LaunchDaemons/com.apple.audiomxd.plist' in lcache,
             'xpc/launchd.plist com.apple.audiomxd missing')
    lv._need('/System/Library/LaunchDaemons/com.annibale.trollstore.plist' in lcache,
             'xpc/launchd.plist com.annibale.trollstore missing')


def build():
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix='ios-volumes-', dir=lv.BUILD))
    work = out / 'work'
    work.mkdir(mode=0o700)

    stage0_bytes = lv._extract_stage0()
    init_bytes = lv._compile_step2_init(work, allow_apfs_var=True)

    # md0: identical Stage-0 RAMDisk
    md0_root = work / 'md0_root'
    for d in ('sbin', 'annibale', 'dev', 'flash', 'Cryptexes/OS', 'Cryptexes/App'):
        (md0_root / d).mkdir(parents=True, exist_ok=True)
    (md0_root / 'sbin/launchd').write_bytes(stage0_bytes)
    _chmod_tree(md0_root)
    md0_img = out / 'ace6-ios-md0.apfs'
    lv._run([
        sys.executable, str(APFS_TOOLS / 'mkapfs.py'),
        '--blocks', str(BLOCKS), '--time', str(APFS_TIME),
        '-o', str(md0_img), f'PLQ110Boot={md0_root}',
    ])
    md0_data = lv._verify_apfs_image(md0_img, ['/sbin/launchd', '/annibale', '/dev', '/flash', '/Cryptexes/OS', '/Cryptexes/App'])
    _verify_apfs_modes(
        md0_img,
        ('/', '/Cryptexes', '/Cryptexes/OS', '/Cryptexes/App', '/annibale', '/sbin', '/dev', '/flash'),
        (),
        ('/sbin/launchd',),
    )

    # md1: full iOS 26 userland
    md1_root = work / 'md1_root'
    for d in ('sbin', 'bin', 'lib', 'lib/AnnibaleMetal.bundle', 'hal', 'Applications', 'fw', 'etc', 'xpc', 'empty', 'LaunchDaemons', 'EventTimingProfiles', 'var/keybags', 'var/run', 'var/mobile/Library/Preferences'):
        (md1_root / d).mkdir(parents=True, exist_ok=True)

    (md1_root / 'sbin/init').write_bytes(init_bytes)
    (md1_root / 'sbin/init').chmod(0o755)

    for fw_name in PLQ_GPU_FW:
        fw_src = PLQ_GPU_FW_DIR / fw_name
        lv._need(fw_src.is_file() and fw_src.stat().st_size > 0, f'missing GPU firmware {fw_src}')
        fw_dst = md1_root / 'fw' / fw_name
        fw_dst.write_bytes(fw_src.read_bytes())
        fw_dst.chmod(0o644)

    bt_fw_files = sorted(p for p in PLQ_BT_FW_DIR.glob('hmt*') if p.is_file() and p.stat().st_size > 0)
    lv._need(any(p.name == 'hmtbtfw20.tlv' for p in bt_fw_files), f'missing hmtbtfw20.tlv in {PLQ_BT_FW_DIR}')
    for fw_src in bt_fw_files:
        fw_dst = md1_root / 'fw' / fw_src.name
        fw_dst.write_bytes(fw_src.read_bytes())
        fw_dst.chmod(0o644)

    for fw_name in PLQ_WIFI_FW:
        fw_src = PLQ_WIFI_FW_DIR / fw_name
        lv._need(fw_src.is_file() and fw_src.stat().st_size > 0, f'missing Wi-Fi firmware {fw_src}')
        fw_dst = md1_root / 'fw' / fw_name
        fw_dst.write_bytes(fw_src.read_bytes())
        fw_dst.chmod(0o644)

    ifnamer_dst = md1_root / 'fw/com.apple.InterfaceNamer.control.plist'
    ifnamer_dst.write_bytes(plistlib.dumps({'ConfigureNewInterfaces': True}, fmt=plistlib.FMT_BINARY))
    ifnamer_dst.chmod(0o644)

    gpu_bin_hashes = {}
    with tarfile.open(K90_TAR, 'r:gz') as tf:
        for rel in K90_FILES:
            data = tf.extractfile(K90_PREFIX + rel).read()
            dst = md1_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            dst.chmod(0o755 if rel.startswith(('bin/', 'lib/')) else 0o644)
            if rel in K90_GPU_MARKERS:
                marker = K90_GPU_MARKERS[rel]
                archs = lv._run(['/usr/bin/lipo', '-archs', str(dst)]).decode().split()
                lv._need('arm64e' in archs, f'{dst} lacks arm64e slice ({archs})')
                sig = subprocess.run(['/usr/bin/codesign', '-dv', str(dst)],
                                     capture_output=True, text=True, check=True)
                lv._need('Signature=adhoc' in sig.stderr, f'{dst} is not adhoc signed')
                lv._need(marker in data, f'{dst} missing expected K90 symbol/string {marker!r}')
                gpu_bin_hashes[rel] = lv._sha(data)
        trollstore_prefix = K90_PREFIX + 'Applications/TrollStore.app/'
        for member in tf.getmembers():
            if member.isfile() and member.name.startswith(trollstore_prefix):
                rel = member.name[len(K90_PREFIX):]
                dst = md1_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(tf.extractfile(member).read())

    (md1_root / 'hal/AnnibaleAudio.driver').symlink_to('/annibale/lib/AnnibaleAudio.driver')

    has_vpu_fw = PLQ_VPU_FW.is_file() and PLQ_VPU_FW.stat().st_size > 0
    if has_vpu_fw:
        vpu_dst = md1_root / 'fw/vpu35_4v.mbn'
        vpu_dst.write_bytes(PLQ_VPU_FW.read_bytes())
        vpu_dst.chmod(0o644)

    (md1_root / 'etc/rc').write_bytes(b'exec /sbin/launchd\n')
    (md1_root / 'etc/inject.conf').write_bytes(INJECT_CONF.encode())
    (md1_root / 'etc/rc.jobs').write_bytes(b'/annibale/bin/annsh &\n/annibale/bin/trollstorehelper watch &\n/annibale/bin/framewatch &\n')
    if POSTER_OSLOG:
        env_dir = md1_root / 'etc/env'
        env_dir.mkdir(parents=True, exist_ok=True)
        (env_dir / 'MercuryPosterExtension').write_bytes(b'OS_ACTIVITY_DT_MODE=YES\n')

    xpc_files, base_skel = lv._build_xpc_and_varskel(OS_DMG)
    skel_bytes = _build_varskel_bytes(base_skel)
    (md1_root / 'etc/var.skel').write_bytes(skel_bytes)

    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    v_os = apfs_reader.Container(str(OS_DMG)).volumes()[0]
    for kind in ('Default.plist', 'Touch.plist'):
        src_path = f'/System/Library/EventTimingProfiles/V57.{kind}'
        hit = v_os.lookup(src_path)
        lv._need(hit is not None, f'missing {src_path} in OS_DMG')
        raw_etp = v_os.inode(hit[0]).contents()
        for prefix in ('V57', 'D84', 'V54'):
            dst_etp = md1_root / 'EventTimingProfiles' / f'{prefix}.{kind}'
            dst_etp.write_bytes(raw_etp)
            dst_etp.chmod(0o644)
    sysos_paths = _dmg_file_paths(lv.ROOT / 'out/ace6/inputs/ios26-23G90/systemos.dmg')
    appos_paths = _dmg_file_paths(lv.ROOT / 'out/ace6/inputs/ios26-23G90/appos.dmg')

    eager_count, rest_count = _build_full_jobs(v_os, sysos_paths, appos_paths, md1_root / 'LaunchDaemons')

    lcache = plistlib.loads(xpc_files['launchd.plist'])
    angel_prefix = '/System/Library/LaunchAngels/'
    daemon_prefix = '/System/Library/LaunchDaemons/'
    stock_angels = {k[len(angel_prefix):] for k in lcache.get('LaunchDaemons', {}) if k.startswith(angel_prefix)}
    lcache['LaunchDaemons'] = {}
    for name in sorted(os.listdir(md1_root / 'LaunchDaemons')):
        if name.endswith('.plist'):
            p = md1_root / 'LaunchDaemons' / name
            prefix = angel_prefix if (name in stock_angels and name != 'com.apple.PosterBoard.plist') else daemon_prefix
            lcache['LaunchDaemons'][prefix + name] = plistlib.loads(p.read_bytes())
    (md1_root / 'xpc/launchd.plist').write_bytes(plistlib.dumps(lcache, fmt=plistlib.FMT_BINARY))
    for name in ('extensions.plist', 'extensions.plist.sig', 'foreground_user_endpoints.plist'):
        (md1_root / 'xpc' / name).write_bytes(xpc_files[name])
    _chmod_tree(md1_root)

    md1_img = out / 'ace6-ios-md1.apfs'
    mk_out = lv._run([
        sys.executable, str(APFS_TOOLS / 'mkapfs.py'),
        '-z', '--plain', 'fw', '--blocks', str(MD1_BLOCKS), '--time', str(APFS_TIME),
        '-o', str(md1_img), f'PLQ110iOS={md1_root}',
    ]).decode(errors='replace').strip()
    md1_expected = [
        '/sbin/init',
        '/lib/libannibaleair.dylib',
        '/lib/libannibalemetal.dylib',
        '/lib/libannibale-sbmetal-experiment.dylib',
        '/lib/libannibale-sb26.dylib',
        '/lib/libannibale-statusbar.dylib',
        '/lib/libannibale-app.dylib',
        '/lib/libannibale-media.dylib',
        '/lib/libannibale-vt.dylib',
        '/lib/libannibale-fairplay.dylib',
        '/lib/libannibale-store.dylib',
        '/lib/libannibale-tweaks.dylib',
        '/lib/AnnibaleAudio.driver/AnnibaleAudio',
        '/lib/AnnibaleAudio.driver/Info.plist',
        '/hal/AnnibaleAudio.driver',
        '/lib/AnnibaleMetal.bundle/AnnibaleMetal',
        '/lib/AnnibaleMetal.bundle/Info.plist',
        '/fw/gen80000_aqe.fw',
        '/fw/gen80000_gmu.bin',
        '/fw/gen80000_sqe.fw',
        '/fw/gen80000_zap.mbn',
        '/fw/hmtbtfw20.tlv',
        '/fw/hmtbtfw20.ver',
        '/fw/hmtnv20.bin',
        '/fw/amss20.bin',
        '/fw/phy_ucode20.elf',
        '/fw/bdwlang.elf',
        '/fw/regdb.bin',
        '/fw/com.apple.InterfaceNamer.control.plist',
        '/bin/framewatch',
        '/bin/annsh',
        '/bin/lsprobe',
        '/bin/bluetool',
        '/bin/net_test',
        '/bin/mg_test',
        '/bin/trollstorehelper',
        '/Applications/TrollStore.app/TrollStore',
        '/Applications/TrollStore.app/trollstorehelper',
        '/Applications/TrollStore.app/Info.plist',
        '/EventTimingProfiles/V57.Default.plist',
        '/EventTimingProfiles/V57.Touch.plist',
        '/EventTimingProfiles/D84.Default.plist',
        '/EventTimingProfiles/D84.Touch.plist',
        '/EventTimingProfiles/V54.Default.plist',
        '/EventTimingProfiles/V54.Touch.plist',
        '/etc/rc',
        '/etc/inject.conf',
        '/etc/rc.jobs',
        '/etc/var.skel',
        '/LaunchDaemons/com.apple.SpringBoard.plist',
        '/LaunchDaemons/com.apple.backboardd.plist',
        '/LaunchDaemons/com.apple.bluetoothd.plist',
        '/LaunchDaemons/com.apple.BlueTool.plist',
        '/LaunchDaemons/com.apple.wifid.plist',
        '/LaunchDaemons/com.apple.audiomxd.plist',
        '/LaunchDaemons/com.annibale.demo.plist',
        '/LaunchDaemons/com.annibale.input26.plist',
        '/LaunchDaemons/com.annibale.trollstore.plist',
        '/LaunchDaemons/com.annibale.wifi.plist',
        '/bin/input26-service',
        '/bin/anntouch',
        '/xpc/launchd.plist',
        '/empty',
    ]
    if has_vpu_fw:
        md1_expected.append('/fw/vpu35_4v.mbn')
    md1_data = lv._verify_apfs_image(md1_img, md1_expected, size=MD1_SIZE)
    sys.path.insert(0, str(APFS_TOOLS))
    import apfs_reader
    md1_volume = apfs_reader.Container(str(md1_img)).volumes()[0]
    for name in ('extensions.plist', 'extensions.plist.sig', 'foreground_user_endpoints.plist'):
        hit = md1_volume.lookup('/xpc/' + name)
        lv._need(hit is not None and md1_volume.inode(hit[0]).contents() == xpc_files[name],
                 f'bad xpc/{name} in generated md1')
    _verify_apfs_modes(
        md1_img,
        ('/', '/sbin', '/bin', '/lib', '/lib/AnnibaleMetal.bundle', '/lib/AnnibaleAudio.driver', '/hal', '/Applications', '/Applications/TrollStore.app', '/fw', '/etc', '/xpc', '/empty', '/LaunchDaemons', '/EventTimingProfiles'),
        ('/etc/inject.conf', '/xpc/launchd.plist', '/EventTimingProfiles/V57.Default.plist', '/EventTimingProfiles/V57.Touch.plist', '/EventTimingProfiles/D84.Default.plist', '/EventTimingProfiles/D84.Touch.plist', '/EventTimingProfiles/V54.Default.plist', '/EventTimingProfiles/V54.Touch.plist', '/LaunchDaemons/com.apple.SpringBoard.plist', '/LaunchDaemons/com.apple.bluetoothd.plist', '/LaunchDaemons/com.apple.BlueTool.plist', '/LaunchDaemons/com.apple.wifid.plist', '/LaunchDaemons/com.apple.audiomxd.plist', '/LaunchDaemons/com.annibale.wifi.plist', '/LaunchDaemons/com.annibale.input26.plist', '/LaunchDaemons/com.annibale.trollstore.plist', '/lib/AnnibaleAudio.driver/Info.plist', '/Applications/TrollStore.app/Info.plist', '/lib/AnnibaleMetal.bundle/Info.plist', '/fw/gen80000_gmu.bin', '/fw/gen80000_zap.mbn', '/fw/hmtbtfw20.tlv', '/fw/hmtnv20.bin', '/fw/amss20.bin', '/fw/phy_ucode20.elf', '/fw/bdwlang.elf', '/fw/regdb.bin', '/fw/com.apple.InterfaceNamer.control.plist'),
        ('/sbin/init', '/bin/annsh', '/bin/framewatch', '/bin/input26-service', '/bin/anntouch', '/bin/bluetool', '/bin/net_test', '/bin/mg_test', '/bin/trollstorehelper', '/Applications/TrollStore.app/TrollStore', '/Applications/TrollStore.app/trollstorehelper', '/lib/AnnibaleAudio.driver/AnnibaleAudio', '/lib/libannibaleair.dylib', '/lib/libannibalemetal.dylib', '/lib/libannibale-sbmetal-experiment.dylib', '/lib/libannibale-sb26.dylib', '/lib/libannibale-fairplay.dylib', '/lib/libannibale-store.dylib', '/lib/libannibale-tweaks.dylib', '/lib/AnnibaleMetal.bundle/AnnibaleMetal'),
    )
    _verify_metal_job_configs(md1_img)

    shutil.rmtree(work)
    manifest = {
        'directory': str(out),
        'md0_path': str(md0_img),
        'md0_sha256': lv._sha(md0_data),
        'md0_bytes': len(md0_data),
        'md1_path': str(md1_img),
        'md1_sha256': lv._sha(md1_data),
        'md1_bytes': len(md1_data),
        'eager_jobs': eager_count,
        'ondemand_jobs': rest_count,
        'total_launchd_cache_jobs': len(lcache['LaunchDaemons']),
        'var_skel_bytes': len(skel_bytes),
        'mkapfs_output': mk_out.splitlines()[-1] if mk_out else '',
        'binaries': {
            'stage0': {'bytes': len(stage0_bytes), 'sha256': lv._sha(stage0_bytes)},
            'init': {'bytes': len(init_bytes), 'sha256': lv._sha(init_bytes)},
            'k90_gpu_bins': gpu_bin_hashes,
        },
    }
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return out, manifest


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.parse_args()
    out, man = build()
    print(json.dumps(man, indent=2))
