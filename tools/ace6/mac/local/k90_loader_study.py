"""Compile a non-deployable Ace 6 study copy of the existing K90 xnuloader.

This produces an EFI application only, not a boot image. BlockIo write calls
and the Boot LUN setter are stubbed during static study; other hardware access
is not audited. It has not been adapted for the PLQ110 kernel handoff and must
not be run on a device.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[4]
SOURCE = ROOT / 'hackios-xnu-kernel/xnuloader'
BUILD = ROOT / 'out/ace6/mac-build'
BIN = ROOT / 'out/ace6/mac-tools/llvm-mingw-20261202-ucrt-macos-universal/bin'


def find_llvm_tools():
    """Locate clang and lld-link (prefers local llvm-mingw, falls back to Homebrew/PATH)."""
    if (BIN / 'clang').is_file() and (BIN / 'lld-link').is_file():
        return BIN / 'clang', BIN / 'lld-link'
    search_dirs = []
    if shutil.which('brew'):
        for formula in ('llvm', 'lld'):
            p = subprocess.run(['brew', '--prefix', formula], capture_output=True, text=True, check=False)
            if p.returncode == 0 and (Path(p.stdout.strip()) / 'bin').is_dir():
                search_dirs.append(str(Path(p.stdout.strip()) / 'bin'))
    path_str = os.pathsep.join([*search_dirs, os.environ.get('PATH', '')])
    clang = shutil.which('clang', path=path_str)
    linker = shutil.which('lld-link', path=path_str)
    if not clang or not linker:
        raise FileNotFoundError('missing clang or lld-link (install Homebrew llvm & lld or llvm-mingw)')
    return Path(clang), Path(linker)

STUB = '''\n/* Study build only: do not let a BlockIo write reach firmware. */
static efi_status plq_study_write_block(efi_block_io *bio, uint32_t media_id,
    uint64_t lba, uint64_t size, void *buf)
{
    (void)bio; (void)media_id; (void)lba; (void)size; (void)buf;
    return EFI_ERROR_BIT | 8ULL;
}
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stage(destination):
    sources = sorted(p for p in SOURCE.iterdir() if p.suffix in ('.c', '.h', '.inc'))
    if not sources:
        raise ValueError('missing K90 xnuloader sources')
    hashes = {}
    count = 0
    for source in sources:
        data = source.read_bytes()
        if len(data) > 256 * 1024:
            raise ValueError('unexpectedly large source: ' + source.name)
        hashes[source.name] = sha(data)
        code = data.decode('utf-8')
        if source.suffix in ('.c', '.inc'):
            old = 'bio->write_blocks(bio,'
            count += code.count(old)
            code = code.replace(old, 'plq_study_write_block(bio,')
            if '->write_blocks' in code or '->write_blocks_ex' in code:
                raise ValueError('unrecognized BlockIo write use in ' + source.name)
        if source.name == 'loader.c':
            anchor = '#include "efi.h"'
            if code.count(anchor) != 1:
                raise ValueError('loader include changed')
            code = code.replace(anchor, anchor + STUB)
        if source.name == 'loader_06b_android_slot.inc':
            anchor = 'ufs->set(ufs, target)'
            if code.count(anchor) != 1:
                raise ValueError('Boot LUN setter changed')
            code = code.replace(anchor, '(EFI_ERROR_BIT | 8ULL)')
            if 'ufs->set(' in code:
                raise ValueError('unrecognized Boot LUN setter use')
        if source.name == 'loader_03_ufs_block_watch.inc':
            anchor = 'static void\nblock_start(void)'
            if code.count(anchor) != 1:
                raise ValueError('K90 block_start changed')
            code = code.replace(anchor, '#include "ace6/loader-k90-ufs-uefi.h"\n\n' + anchor)
        (destination / source.name).write_text(code)
    if count != 11:
        raise ValueError(f'unexpected BlockIo write call count: {count}')
    for name in ('loader-k90-ufs-uefi.h', 'loader-k90-ufs-read.h', 'loader-k90-ufs-bridge.h', 'loader-k90-ufs-hc-ro.h',
                 'loader-k90-ufs-hc-write.h', 'loader-k90-ufs-write.h', 'loader-k90-ufs-slot.h',
                 'xnu26/plq110-ufs-gpt.h', 'xnu26/plq110-ufs-capacity.h', 'xnu26/plq110-ufs-write-guard.h',
                 'xnu26/plq110-ufs-write-command.h'):
        data = (ROOT / 'devices/ace6' / name).read_bytes()
        hashes['ace6/' + name] = sha(data)
        target = destination / 'ace6' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return hashes


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix='ace6-k90-loader-study-', dir=BUILD))
    hashes = stage(destination)
    clang, linker = find_llvm_tools()
    env = dict(os.environ, ZERO_AR_DATE='1')
    compile_cmd = [str(clang), '--target=aarch64-unknown-windows', '-ffreestanding', '-fno-builtin',
                   '-fno-stack-protector', '-fshort-wchar', '-mgeneral-regs-only', '-O1', '-Wall',
                   '-Wextra', '-Wno-unused-parameter', '-DDIRECT_PHONE_PLAT',
                   '-DLOADER_VERSION="ace6-study"', '-c', 'loader.c', '-o', 'loader.obj']
    link_cmd = [str(linker), '/subsystem:efi_application', '/entry:efi_main', '/nodefaultlib',
                '/base:0xA1000000', '/out:loader-study.efi', 'loader.obj']
    with (destination / 'build.log').open('w') as log:
        for command in (compile_cmd, link_cmd):
            subprocess.run(command, cwd=destination, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    artifact = destination / 'loader-study.efi'
    report = {'purpose': 'host-only study; not deployable', 'device_tested': False,
              'write_calls_stubbed': 11, 'boot_lun_set_stubbed': True,
              'source_sha256': hashes, 'efi_sha256': sha(artifact.read_bytes())}
    (destination / 'study.json').write_text(json.dumps(report, indent=2) + '\n')
    print(destination)
    print('Compiled K90 loader study; no boot image produced and no device access.')


if __name__ == '__main__':
    main()
