"""Build and statically verify the batch 17 slot 2 full iOS 26 (synced args[]: fb_pri=92 fb_threads=6 no fb_filter=2 + 2S SN28Z729 battery + ath12k WCN7850 Wi-Fi 7 + BT bt=4) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios10_package as prev
import os_launchd_package as pkg

TAG = 'osios11'
KERNEL = 'c7ff778c2bf7b422fa4900837c27762f63e01f6e79db516684924864f55f1630'
IMAGE_PIN = 'f6074cadc9c130f2d7c5e5ed0250ee18ef8fa70d51ccfcec6eedd4c3f184bc26'
ADMISSION = 'f415615e5dd5defad8aa43f76c3cacfeff550028538d8db205bebc244f1db34a'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=17,
    slot=2,
    schema='ace6-os-ios-v11',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios11-60l7bmpe'),
    profile='e8fc519fe1c37d1625cb66237a7a6d8ed1283b04f437473ee9b7dcec63bcea66',
    head='10ee02ecf05fcb5296b5970cffd13944f0a0a5d57e6c61b860b49d272b5a1396',
    root_head='05aa5223d11651741e3a4ce7a785f93baf451dc2504e8f9e3a766970bc02dfa7',
    efi_sha='28a457b83526613027dcdbd44a42f3821a2ec6f74c25614c4bdc1fb78b2b6748',
    fwd_asm_sha='af4106902da47c97071cffc85e572e0cd4bad2132d7a0bd0a4e8a8c0d442ec08',
    carrier_sha='7a06eda1d6e86c847ec095dabeadf009598eebc8f24f811b6398563e86570fc9',
    carrier_bytes=41242104,
    tree_sha='3fbb00d50a1c4df7fc64804b223429401ab8a3daec5ea1a1372477db2494b733',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-e2l9pue3/review.json'),
    kreview='de85449f8499893fc8a9926f2414c85fe7a6f0b0ba62be17de39fb1c9b3d8cc6',
    vreport=Path('mac-build/ios-volumes-xk3a4ikb/manifest.json'),
    vreview='25f2a8dc10d7ab926d97efd30b12d3d4d25eeebc0031eeae4a0eae459ec86550',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='5178cf409a1a70f7687bef3ce0b694e9d4313e02f738fd1e164e5feca5f9e7ab',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25512784,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_pri=92 fb_threads=6 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1206 fbheight=2622 fbpitch=460 touchscreen=1 ace6_buttons=1 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi=1 wifi_mlo=1 wifi_station=1 bt=4 -v\0',
    public_run_id='17af5daa7afc34db',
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
