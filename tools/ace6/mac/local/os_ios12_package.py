"""Build and statically verify the batch 17 slot 3 full iOS 26 (1:1 1272x2800 + adreno8_floor=4 + PMIH010X CHGR_STATUS_1 + lowdma + wifi_mac + annibale_lx_net_early) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios11_package as prev
import os_launchd_package as pkg

TAG = 'osios12'
KERNEL = '18af8fa32830c6eb69a3a7a4a238dd2f5265beb8a83ecdb9735be0ba99897930'
IMAGE_PIN = '78fc1bdaca9ef7b8fbd4853395a891a85c9dc38c638ad126b0e935380ff27c25'
ADMISSION = 'e9a1e455177eb21dc2764f43921a85ae1439585d2162503a897fcbc7a48a2346'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=17,
    slot=3,
    schema='ace6-os-ios-v12',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios12-ert8l0zv'),
    profile='22b6a4ea98c3c1c4d57510b6c273ff0a004260163188e352f09841024f0d9d64',
    head='66715685e2a69c5a14ae46e24b43d13854fa86f64ae2dc6f317fd3763e355115',
    root_head='483ec44cca8021d0de578b1177b019c96097a9e8bf86905cbf91dd8b88809862',
    efi_sha='d1f59a477f749615d81e0affa79f5094b9fcbcbccf4877b9568aa8d5dc75fb37',
    fwd_asm_sha='70e6f0092e4a110e55cec8abc3eec6fa14507ffd6a8051e0758a4636ea9ba9d2',
    carrier_sha='840652f901731f4ecfaf809e2ed974f0c2f661e7784232362b5c8f303e521f67',
    carrier_bytes=41242200,
    tree_sha='62f62ad15a7b91d021831c4b70b53ccfdaa57ab0d312352d63700de7d832b982',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-zoie1q04/review.json'),
    kreview='742dd2b9af0108adf77efd67863a12d7d75f3cdfac21b782b38b776fb31cd070',
    vreport=Path('mac-build/ios-volumes-xk3a4ikb/manifest.json'),
    vreview='25f2a8dc10d7ab926d97efd30b12d3d4d25eeebc0031eeae4a0eae459ec86550',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='5178cf409a1a70f7687bef3ce0b694e9d4313e02f738fd1e164e5feca5f9e7ab',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25512784,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_floor=4 adreno8_secure_preflight=4 gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_pri=92 fb_threads=6 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1272 fbheight=2800 fbpitch=455 touchscreen=1 touch_lat=0 ace6_buttons=1 lowdma=0xa8000000 lowdma_mb=128 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi=1 wifi_mlo=1 wifi_station=1 wifi_mac=02:41:4e:4e:00:01 bt=4 -v\0',
    public_run_id='abd4d3fc386eff11',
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
