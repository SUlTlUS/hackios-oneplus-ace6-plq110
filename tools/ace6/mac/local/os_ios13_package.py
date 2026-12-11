"""Build and statically verify the batch 18 slot 1 full iOS 26 (ramoops fix + 128 KiB RO UFS + PLQ1LOG5 diag head/tail + fb_threads=2 + wifi_hostcap=1) RAM image."""
import argparse
import json
import os
from pathlib import Path

import os_ios12_package as prev
import os_launchd_package as pkg

TAG = 'osios13'
KERNEL = '1d8b62f62108c01ab3b1f9798d08e4893211cee3f8b154025d1ad2c26f0c9b57'
IMAGE_PIN = '21e499cf759f5db0266ccb20ec6b78a1953e53724002a8710be5378b658ad441'
ADMISSION = 'c624f5e1be4f2c1988c9d2f094fa63eb6e5d524938ae9998e1b75615d755c90b'

SPEC = pkg.LaunchdPackageSpec(
    tag=TAG,
    batch=18,
    slot=1,
    schema='ace6-os-ios-v13',
    previous_image_sha256=prev.IMAGE_PIN,
    dir=Path('mac-build/rooted-cp20-lMF82VCj/os-ios13-eq9r2g60'),
    profile='eb43cc412c5178ecf4107a7a184c3646902bb74ff5e9fbfe5a15c7d2f83ac125',
    head='8f571e59eb7245a5f834fd047afb64c43bf63f368d5ca090c5e0fc7180c8a926',
    root_head='7b02c61fd8110db3519ff1fec7cc2e0997784c75441f024cbe1050bd23954f76',
    efi_sha='c9dfcdb6134299116fab8709f82b05470f4b6757599a16b626568b5fb6a7bb79',
    fwd_asm_sha='0ada24c731ac9e531a9d5ce474a2857c02034acaef9a5048d8160f15e871173b',
    carrier_sha='e3f95777762e176111a4572a53c26d13572bd171026e2e7488215b66d1550362',
    carrier_bytes=41242584,
    tree_sha='a5c3749d21ccbc72b961f42d8676d269c3c0d08b05f8a89e2ed758fcc7728d41',
    kernel=KERNEL,
    kreport=Path('mac-build/launchd-kernel-lfus3g0v/review.json'),
    kreview='29f5cef2cf9b3abd25f2d59c8a9a5ce5aa33cba91a2d805434e2e6d57b2a6ea0',
    vreport=Path('mac-build/ios-volumes-xk3a4ikb/manifest.json'),
    vreview='25f2a8dc10d7ab926d97efd30b12d3d4d25eeebc0031eeae4a0eae459ec86550',
    root_sha='2e90b56dee55d2341a383324f33a9c76a8ebf21a5646d59e8dcf4d2a0133c555',
    root_fnv1a64=0x46e9f4e5242c4fde,
    aux_sha='5178cf409a1a70f7687bef3ce0b694e9d4313e02f738fd1e164e5feca5f9e7ab',
    md1_pa=0x905e00000,
    md1_size=15 << 20,
    md1_offset=25513168,
    cmdline=b'rootdev=md0 root_apfs=ufs_darwin launchd_unsecure_cache=1 cpus=8 bootcpu=0 small_cores_after=0 adreno8=23 adreno8_pause=0 adreno8_fine=0 adreno8_watch=0 adreno8_keep=1 adreno8_return=0 adreno8_speed=14 adreno8_floor=4 adreno8_secure_preflight=4 gpu_coherent=1 gpu_log=0 metal=1 cpufreq=1 battery=1 fb_dcs=0 fb_flip=2 fb_beat=0 fb_threads=2 fb_hz=120 fb_ca_hz=120 dl_max=1 fbwidth=1272 fbheight=2800 fbpitch=455 touchscreen=1 touch_lat=0 ace6_buttons=1 lowdma=0xa8000000 lowdma_mb=128 pcie=10 pcie_power=1 pcie_sleep_clock=board pcie_smps_hpm=1 pcie_bt_en=1 pcie_aop_pdc=1 pcie_rddm=1 pcie_bdf=bdwlang.elf wifi=1 wifi_mlo=1 wifi_station=1 wifi_hostcap=1 wifi_mac=02:41:4e:4e:00:01 bt=4 -v\0',
    public_run_id='40098aac416fbd3c',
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
