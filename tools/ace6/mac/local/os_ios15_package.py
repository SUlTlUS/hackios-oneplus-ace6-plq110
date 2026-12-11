"""Build and statically verify the batch 18 slot 3 full iOS 26 (PMK8550 PON_HLOS WARM_RESET + 120s watchdog) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios14_package as prev
import os_launchd_package as pkg

TAG = 'osios15'
KERNEL = '4280f7fd179eb6c3ac465f7a7de02e9bf5a9f26f729ead38c49e2856c3da5a0f'
IMAGE_PIN = '56128c602b637efbaa8574607544e34f71150a649ca43421dded9c102e1f9c73'
ADMISSION = 'b4e3a0d3b92f65586ef377e2c04f9a5a9f1819d8aa6f2dafba1138f61ee977cd'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=18,
    slot=3,
    schema='ace6-os-ios-v15',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios15-e34uhoem'),
    profile='f026b89fccefebd323aab94d507fad65ba7f749b9c7ee80548da9ec72f2b5ac1',
    head='15ac2e7ad7b7ee2b08d69fe1487d56ee0476831c2bae001cef0172b2abc3d9c3',
    root_head='7a5fb0eaa91e6b20d33dc43fc1e43651462c0efb7c03c9f1b03e958ffdb2f0eb',
    efi_sha='bc873dce784f030b523b3a9471c15d422a18bf658f5c742d2f4e84b86b521e25',
    fwd_asm_sha='222d146de8987dc39b7667c2f884d3c23e6c115f878cfc27e864d2e66bd44881',
    carrier_sha='cd3ee5c52aec419d76fcd104c4ab6b71e316f6b94229188787a26ae756c2a651',
    carrier_bytes=41242744,
    tree_sha='38b4c920578227a4b3e5fd6d54e44227ff3be5d5858e79e59896873ec4e6ae6a',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-0bt6pl91/review.json'),
    kreview='b46e57c1c194685533025f0d1650abbe649e15d9080daf1875e01261a786e173',
    vreport=Path('mac-build/ios-volumes-er8bbecc/manifest.json'),
    vreview='1864adaf5e11ac9d487a42dd01d34d77aaaf6463fee9649f0e4b9c4b68cbe0e0',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='e981c8f5a8b8b9fc7cd3cab0d06080b33b990aaee5e016699b0efafe1e226189',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25513344,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_threads=2 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1272 fbheight=2800 fbpitch=455 touchscreen=1 touch_lat=0 ace6_buttons=1 lowdma=0xa8000000 lowdma_mb=128 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi_mlo=1 wifi_station=1 wifi_hostcap=1 wifi_mac=02:41:4e:4e:00:01 bt=4 -v\0',
    public_run_id='7d0cb0f48e214ca1',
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
