"""Build and statically verify the batch 16 slot 3 full iOS 26 (cpufreq=1 + fb_filter=2 + battery=1 GPIO66/67 + BT bt=4 WCN7850) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios8_package as prev
import os_launchd_package as pkg

TAG = 'osios9'
KERNEL = 'fcd82cdf60b828a97271662fd59e46715630feee00e5e28c1af15f92f681626e'
IMAGE_PIN = '8494e812339171d044c43ef907e2cd860ddd3fc2b0ac03d06b2d5566264894f1'
ADMISSION = '3c9f14ffd6d550d189bbb7b79e272f252ca70c8529391f4ca083aeedb8ffd591'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=16,
    slot=3,
    schema='ace6-os-ios-v9',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios9-57rm6v_g'),
    profile='3936b970320e0bc4509460232a237e822e3bb63f599ad2d5cb3591ba0457320b',
    head='93480055ec3d2e4a03d7597824105207297cedb85aa91bc006a507757ec94006',
    root_head='9e60629b471603e73c82faa1186b7911e2b3ff33e7bb1c3ccddf4b5966e3de11',
    efi_sha='b5a73d188c5715e9bfc8d560f597770d5063eb791a68a83a597910e731d9f7c7',
    fwd_asm_sha='703cc209d6e988704794a51a1b799df8517cb4f834985afbbdaac2dd2203aee3',
    carrier_sha='9a07eb74276f6f28f2992a26264a6d5e9eb19258f1bc3dc258dbacc9b6e2a31a',
    carrier_bytes=33317656,
    tree_sha='017d8019d89a7860d4ebe638af627a079da33493c55933fb5dcf0b6de068467b',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-ms1hfvrh/review.json'),
    kreview='ff8d9d119ae8cffabb259e3aaeb0ce28635ec25bde1ed11f3fa57760f8f5fca8',
    vreport=Path('mac-build/ios-volumes-ijkyl26w/manifest.json'),
    vreview='fc48296e255a87bad764fcd0b3ee19c1242f5e8a05c2848920b73eec12fd5170',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='3680748ebc8a6c97330d09d95c7fdca78a91f2cc8a221561039a79c32f7fa04d',
    md1_pa=0x905d58000,
    md1_size=8 << 20,
    md1_offset=24928432,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_filter=2 fb_threads=3 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1206 fbheight=2622 fbpitch=460 touchscreen=1 ace6_buttons=1 pcie=3 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 bt=4 -v\0',
    public_run_id='c99693a0d6ed790c',
    image_pin=IMAGE_PIN,
    admission=ADMISSION,
)


def build():
    return pkg.build_with_spec(SPEC)


def verified(base: Path):
    return pkg.verified_with_spec(base, SPEC)


if __name__ == '__main__':
    os.umask(0o077)
    os.environ['PATH'] = str(pkg.old.D / 'mac-tools/bin') + os.pathsep + os.environ['PATH']
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=('build', 'verify'))
    args = ap.parse_args()
    if args.action == 'build':
        print(json.dumps(build(), indent=2))
    else:
        img, dig = verified(pkg.old.D)
        print(json.dumps({'image': str(img), 'image_sha256': dig, 'verified': True}, indent=2))
