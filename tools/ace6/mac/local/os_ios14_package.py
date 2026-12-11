"""Build and statically verify the batch 18 slot 2 full iOS 26 (10s diag screen + RESET2 probe + K90 GPU/Wi-Fi flags + InterfaceNamer plist) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios13_package as prev
import os_launchd_package as pkg

TAG = 'osios14'
KERNEL = 'a82c4b02da5b2712b39a462003d64bf338aa0cbf33e72a9936a7acc5140759bd'
IMAGE_PIN = '90e5ca8e7b71dea859318a6e1c5e1d04e35a3eb3c1183092ce4d22e5da77b674'
ADMISSION = 'd1aa672271701215288bb4e637bee10d91c553adb7599eb6f578af55a5a245b8'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=18,
    slot=2,
    schema='ace6-os-ios-v14',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios14-sauffzyl'),
    profile='5fbed337b5007a5948bf21d1f8880efb8df29112e5b64ccaa26fd49812c5c9da',
    head='15ac2e7ad7b7ee2b08d69fe1487d56ee0476831c2bae001cef0172b2abc3d9c3',
    root_head='50bcb31d73da45b857d735305ddb79ff7c9a8709415559b99413c0e630345706',
    efi_sha='efb20ba7bc62942d6c7da6830ce118303d80f4592e6d66267410eda4951b1cd5',
    fwd_asm_sha='ad69caa3ccd5e15359fcc9111f3d64f108295ab7f1c0df2c1e62a5e7091c6c91',
    carrier_sha='1fe2cd5bc4cc4e9aa08d14ac515c7d0bfa6e89b6a652846ca237a7411557984e',
    carrier_bytes=41242648,
    tree_sha='a3c702275884b4fc13cfec7d7391d4d040ed6db4da3f5b61d18bec110bf320d7',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-bdg2fzii/review.json'),
    kreview='0b5d97682b55a5eed63d0e65b0e4d2a7bda31500812937e556fd89ddc1cf8e33',
    vreport=Path('mac-build/ios-volumes-er8bbecc/manifest.json'),
    vreview='1864adaf5e11ac9d487a42dd01d34d77aaaf6463fee9649f0e4b9c4b68cbe0e0',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='e981c8f5a8b8b9fc7cd3cab0d06080b33b990aaee5e016699b0efafe1e226189',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25513248,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_threads=2 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1272 fbheight=2800 fbpitch=455 touchscreen=1 touch_lat=0 ace6_buttons=1 lowdma=0xa8000000 lowdma_mb=128 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi_mlo=1 wifi_station=1 wifi_hostcap=1 wifi_mac=02:41:4e:4e:00:01 bt=4 -v\0',
    public_run_id='6928c7197291d05f',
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
