"""Build and statically verify the batch 17 slot 1 full iOS 26 (fb_pri=92 fb_threads=6 no fb_filter=2 + 2S SN28Z729 battery + ath12k WCN7850 Wi-Fi 7 + BT bt=4) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios9_package as prev
import os_launchd_package as pkg

TAG = 'osios10'
KERNEL = 'e81278dc8a6e8e450f5b17735f88267409007095f8c2a40276d51c2e6c3357c3'
IMAGE_PIN = '0f689be2fbd1a9d05c21300fc6ff3bbeaf4dcf2d36147d1db494c1c94e300a09'
ADMISSION = '34932b0b54cb64e06ca3ef880625e035e743a4e04f0568694aea662c1c4c96d2'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=17,
    slot=1,
    schema='ace6-os-ios-v10',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios10-p9c2duuz'),
    profile='dc863e4ece26eb522872b87fa1b29cdc365b274ca0dc01d3ab5bedc80b985e9e',
    head='10ee02ecf05fcb5296b5970cffd13944f0a0a5d57e6c61b860b49d272b5a1396',
    root_head='4f1cb33f433cce3eb5910b846a55ae00a519c99de165b35ab285b9ab7929ff65',
    efi_sha='12604dc81eda6d2a50c22c0c9251c77d346bf7f384c58c99c7f400d8dc822f8c',
    fwd_asm_sha='0d91a6f34d821543dbfce6c7020bcaecb6b1c89ec7a7eb84163af3a8efee12fd',
    carrier_sha='2f09799d18ab4fbdad07f740177b066fe1c5f5691b4df9f2e6ddb9d2bddcfa8b',
    carrier_bytes=41242104,
    tree_sha='e6382083aa0f58e8d03f140f9238f184914e1f0a6a6516f3d132fe8bacf54091',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-dsprahbs/review.json'),
    kreview='210ee437b7cd7df1d8488e05449937e8a879de0c444c55eccae7cfbb1042c3eb',
    vreport=Path('mac-build/ios-volumes-xk3a4ikb/manifest.json'),
    vreview='25f2a8dc10d7ab926d97efd30b12d3d4d25eeebc0031eeae4a0eae459ec86550',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='5178cf409a1a70f7687bef3ce0b694e9d4313e02f738fd1e164e5feca5f9e7ab',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25512784,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_secure_preflight=4 gpu_coherent=1 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_pri=92 fb_threads=6 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1206 fbheight=2622 fbpitch=460 touchscreen=1 ace6_buttons=1 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi=1 wifi_mlo=1 wifi_station=1 bt=4 -v\0',
    public_run_id='070d95057cb6884b',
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
