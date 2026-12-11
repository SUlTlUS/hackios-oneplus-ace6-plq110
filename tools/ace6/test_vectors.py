"""Check the CP2 execution boundary without connecting to a phone."""

import json
import os
import struct
import unittest

from board import ROOT
from checkpoint import VECTOR_KERNEL, bundle_target, check_entry


def sample():
    # All addresses are within one page. The PC-relative operands still have
    # to decode to the specified addresses and the exception table must align.
    blob = bytearray(4096)
    def put(at, *ops):
        struct.pack_into(f"<{len(ops)}I", blob, at, *ops)
    def addr(reg, off):
        return 0x90000000 | reg, 0x91000000 | off<<10 | reg<<5 | reg
    def cp(n):
        return (*addr(9, 0xff0), 0xf940092a, 0xf100015f | n<<10, 0x54000161,
                0xd2800000, 0xd2800001, 0xd2800042, 0xd2800003 | n<<5,
                0xd538100b, 0x927ff96b, 0xd518100b, 0xd5033fdf, 0xf9400529, 0xd61f0120)
    put(0, 0x14000000 | 0x100//4)
    put(0x100, 0xd5034fdf,0xaa0003f4,0xd2800015, *cp(1), *addr(0,0x800), 0xd518c000,0xd510109f, *cp(2))
    for start in range(0x800,0x1000,128):
        put(start, 0x14000000 | (0xf88-start)//4)
    put(0xf88, 0xaa1e03e6,0x910003e7,0xd5385203,0xd5384024,0xd5386005)
    put(0xfdc, 0xd5033fdf,0x10000089,0xf9400529,0xb4000009,0xd61f0120)
    blob.extend(bytes(32))
    return blob, {"entry_virtual":"0x1000","segments":[{"vm":"0x1000","protection":5,
                  "file_offset":0,"file_bytes":len(blob)}]}, 0xff0


class VectorTests(unittest.TestCase):
    def test_entry_and_vectors_share_the_slot(self):
        blob, record, slot = sample()
        for n in (1,2):
            check_entry(blob,record,slot,n)
        for addr in (0x148,0x14c,0x150,0x154,0x158,0x15c,0x164,0x178,
                     0x800,0xb00,0xf80,0xf88,0xfe0,0xfe4,0xfec):
            bad = bytearray(blob)
            bad[addr] ^= 1
            with self.subTest(offset=addr), self.assertRaises(ValueError):
                check_entry(bad,record,slot,2)

    def test_malformed_bundles_and_unsupported_targets(self):
        m = dict(launch_checkpoint=2, checkpoints=[999,2], kernel=dict(kernel_sha256=VECTOR_KERNEL))
        self.assertEqual(bundle_target(m),2)
        self.assertEqual(bundle_target(dict(checkpoints=[999,1])),1)
        for changes in (dict(checkpoints=[999,1]),dict(kernel=dict(kernel_sha256="0"*64)),
                        dict(launch_checkpoint=0),dict(launch_checkpoint=3),dict(launch_checkpoint=True)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                bundle_target(dict(m,**changes))

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE"),"optional release kernel unavailable")
    def test_actual_release_vector_block(self):
        from loader import inspect_kernel
        base=ROOT/"out/ace6"
        f=base/"inputs/xnu26-release.bin"
        layout=json.loads((base/"xnu26/manifest.json").read_text())["inputs"]["layout"]
        self.assertEqual(inspect_kernel(f,layout,2)["kernel_sha256"],VECTOR_KERNEL)

    @unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE"),"optional private USB images unavailable")
    def test_private_usb_images_and_checkpoint_binding(self):
        from package import FD_SIZE, verify_fd, verify_image, build_shim
        from hardware import read_bounded
        from watch_log import image_profile
        base=ROOT/"out/ace6"
        dtb=read_bounded(base/"private/runtime.dtb",16<<20)
        for label,n,other in (("vector",2,1),("mmu",5,2)):
            img=base/f"usb-log-{label}"
            if not img.exists():
                self.skipTest("build the additional private images to test both")
            token,_,_,actual=image_profile(img)
            self.assertEqual(actual,n)
            fd=read_bounded(base/f"mu/Build/ace6UsbLog_{label}/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd",FD_SIZE)
            efi=read_bounded(base/f"xnu26-{label}/ace6-xnu26.efi",2<<20)
            payload=read_bounded(base/f"xnu26-{label}/ace6-xnu26.xnup",49_000_000)
            verify_fd(fd,efi,True,usb_id=token,checkpoint=n)
            with self.assertRaisesRegex(ValueError,"checkpoint"):
                verify_fd(fd,efi,True,usb_id=token,checkpoint=other)
            verify_image(read_bounded(img/f"ace6-xnu26-checkpoint{n}.img",64<<20),
                         build_shim(len(payload)),fd,payload,dtb)
