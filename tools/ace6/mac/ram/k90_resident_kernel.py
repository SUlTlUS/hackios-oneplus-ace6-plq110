"""Link a PLQ110 kernel candidate with the existing K90 UFS implementation.

This host-only intermediate retains the old PLQ110 boot contract. It is not
packaged for a device; the board and loader handoff must be adapted separately.
"""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

import entry_kernel as entry
import launchd_kernel as launchd
import ufs_ro_kernel as ufs_ro
import userspace_evidence as e
import userspace_evidence_witness as witness
from verify import MachO

BASE = e.BUILD / 'launchd-kernel-tf71qzdc'
BASE_SHA = '4da0689406a81c9e02f1e5e044da7cc38e61f278ca9aa5774a57f232018be675'
REL = ufs_ro.REL
ALIAS = (
    'annibale_ufs_dev', 'annibale_ufs_report', 'annibale_var_save_on_return',
    'annibale_ufs_var_info', 'annibale_ufs_var_io', 'annibale_ufs_part_read',
    'annibale_ufs_fat16_path_read', 'annibale_ufs_fat16_fw_read', 'annibale_klog_write',
    'annibale_nvram_bytes', 'annibale_nvram_io', 'annibale_nvram_flush', 'annibale_ufs_init',
    'ufs_darwin_bytes', 'ufs_darwin_var_bytes',
)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def one(text, old, new):
    e.require(text.count(old) == 1, 'kernel candidate source anchor changed')
    return text.replace(old, new, 1)


def build():
    os.umask(0o077)
    e.require(digest(BASE / 'mach.plq110.launchd.bin') == BASE_SHA, 'unexpected PLQ110 kernel baseline')
    original = e.read(witness.SOURCE / REL, 64 << 10)
    e.require(e.sha(original) == ufs_ro.OLD_SRC, 'unexpected K90 UFS source')
    out = Path(tempfile.mkdtemp(prefix='k90-resident-kernel-', dir=e.BUILD))
    (out / 'tmp').mkdir()
    print(out, flush=True)
    env = dict(os.environ, ZERO_AR_DATE='1', TMPDIR=str(out / 'tmp'))
    with entry.ram.source_lock(witness.SOURCE):
        recipes = entry.ck.named_recipes(witness.DB.parent)
        db = json.loads(recipes['compile_commands.json'])
        cc = subprocess.check_output(['/usr/bin/xcrun', '--find', 'clang'], text=True).strip()
        orig, cwd, args = launchd._recipe(db, cc, REL, witness.DB.parent / 'bsd/DEVELOPMENT')
        srcdir = out / 'src/bsd/dev/annibale'
        srcdir.mkdir(parents=True)
        source = one(original.decode(), '\tAnnibaleNVRAMStart();',
                     '\tAnnibaleNVRAMStart();\n\textern void plq110_k90_services_init(void);\n\tplq110_k90_services_init();')
        (srcdir / 'k90_ufs.c').write_text(source)
        plq = e.read(entry.BOARD / 'plq110-ufs-launchd.inc', 64 << 10)
        (srcdir / 'plq110-ufs-launchd.inc').write_bytes(plq)
        services = e.read(entry.BOARD / 'plq110-k90-services.inc', 8 << 10)
        (srcdir / 'plq110-k90-services.inc').write_bytes(services)
        index = original.index(ufs_ro.SLICE_MARKER)
        (srcdir / 'plq_board.c').write_bytes(original[:index] + b'#include "plq110-ufs-launchd.inc"\n'
                                             b'#include "plq110-k90-services.inc"\n')

        for src, target, aliases in (('k90_ufs.c', 'k90_ufs.o', ()), ('plq_board.c', 'plq_board.o', ALIAS)):
            command = list(args)
            command[command.index(orig)] = str(srcdir / src)
            command[command.index('-o') + 1] = str(out / target)
            command += ['-Oz', '-iquote', str(srcdir), '-iquote', str((witness.SOURCE / REL).parent),
                        '-fdebug-prefix-map=' + str(out / 'src') + '=/PLQ110-K90']
            command += [f'-D{name}=plq_legacy_{name}' for name in aliases]
            entry.ck.run_logged(command, cwd, env, out / (target + '.compile.log'))

        input_rel = Path('bsd/dev/annibale/annibale_input.c')
        input_original = (witness.SOURCE / input_rel).read_text()
        input_src = one(input_original, '\tannibale_ufs_init();',
                        '\t/* UFS already initialized before PLQ110 services. */')
        (srcdir / 'k90_input.c').write_text(input_src)
        input_orig, input_cwd, input_args = launchd._recipe(db, cc, input_rel, witness.DB.parent / 'bsd/DEVELOPMENT')
        input_command = list(input_args)
        input_command[input_command.index(input_orig)] = str(srcdir / 'k90_input.c')
        input_command[input_command.index('-o') + 1] = str(out / 'k90_input.o')
        input_command += ['-Oz', '-iquote', str((witness.SOURCE / input_rel).parent)]
        entry.ck.run_logged(input_command, input_cwd, env, out / 'k90_input.compile.log')

        return_rel = Path('osfmk/arm64/loader_return.c')
        return_base = e.BUILD / 'clock-kernel-z9aeb6yj/patched/osfmk/arm64/loader_return.c'
        return_source = one(return_base.read_text(), 'enum { plq110_single_cpu_ram_boot = 1 };',
                            'enum { plq110_single_cpu_ram_boot = 0 };')
        return_dir = out / 'src/osfmk/arm64'
        return_dir.mkdir(parents=True)
        (return_dir / 'loader_return.c').write_text(return_source)
        return_orig, return_cwd, return_args = launchd._recipe(db, cc, return_rel, witness.DB.parent / 'osfmk/DEVELOPMENT')
        return_command = list(return_args)
        return_command[return_command.index(return_orig)] = str(return_dir / 'loader_return.c')
        return_command[return_command.index('-o') + 1] = str(out / 'loader_return.o')
        entry.ck.run_logged(return_command, return_cwd, env, out / 'loader_return.compile.log')

        lines = e.read(BASE / 'os.filelist', 256 << 10).decode().splitlines()
        previous = str(BASE / 'annibale_ufs.o')
        e.require(lines.count(previous) == 1 and len(lines) == len(set(lines)), 'unexpected baseline object list')
        lines[lines.index(previous)] = str(out / 'k90_ufs.o')
        old_return = str(e.BUILD / 'clock-kernel-z9aeb6yj/loader_return.o')
        e.require(lines.count(old_return) == 1, 'unexpected loader return object list')
        lines[lines.index(old_return)] = str(out / 'loader_return.o')
        old_input = str(witness.DB.parent / 'bsd/DEVELOPMENT/annibale_input.o')
        e.require(lines.count(old_input) == 1, 'unexpected input object list')
        lines[lines.index(old_input)] = str(out / 'k90_input.o')
        lines.append(str(out / 'plq_board.o'))
        filelist = out / 'os.filelist'
        filelist.write_text('\n'.join(lines) + '\n')
        flags = shlex.split(recipes['.LDFLAGS'].decode().strip('\0\n'))
        libs = shlex.split(recipes[entry.ck.ARCHIVES].decode())
        e.require(flags[0].endswith('/clang++') and flags[-1] == '-lcc_kext' and libs and '-o' not in flags,
                  'unexpected linker recipe')
        command = flags[:-1] + ['-Wl,-reproducible', '-Wl,-oso_prefix,.', '-filelist', str(filelist)]
        command += [str(witness.DB.parent / n) for n in
                    ('lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o', 'version.o')]
        entry.ck.run_logged(command + ['-o', 'mach.k90-plq110.unstripped'] + flags[-1:] + libs,
                            out, env, out / 'link.log')
        entry.ck.run_logged(['/usr/bin/xcrun', 'strip', '-S', 'mach.k90-plq110.unstripped',
                             '-o', 'mach.k90-plq110.bin'], out, env, out / 'strip.log')
    kernel = out / 'mach.k90-plq110.bin'
    mach = MachO(kernel)
    report = {'baseline_sha256': BASE_SHA, 'kernel_sha256': digest(kernel),
              'geometry': entry.geometry(mach), 'device_tested': False,
              'status': 'intermediate: old PLQ110 loader contract still requires adaptation',
              'inputs': {'k90_ufs_sha256': e.sha(original), 'plq_board_sha256': e.sha(plq),
                         'services_sha256': e.sha(services)}}
    (out / 'review.json').write_text(json.dumps(report, indent=2) + '\n')
    return out


if __name__ == '__main__':
    build()
