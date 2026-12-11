"""Run with python -m unittest discover -s tools/ace6 -p 'test_*.py'."""

from pathlib import Path
import os
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from board import ROOT, REFERENCE, native_layout
from capture import capture, select
from checkpoint import check_entry
from hardware import AFFINITY, BOARD_ID, HIGH_WINDOW, PAYLOAD, check_dtb, check_iomem, covered, inspect_memory, parse_fdt
from package import FD_BASE, FD_SIZE, assemble, verify_fd, verify_image


def u32(*n):
    return struct.pack(">"+len(n)*"I", *n)


def fdt(board=BOARD_ID, cores=AFFINITY, reserved=()):
    names = bytearray()
    data = bytearray()
    def node(name, props, children=()):
        data.extend(u32(1)+name.encode()+b"\0")
        data.extend(bytes(-len(data)%4))
        for k,v in props.items():
            at = len(names)
            names.extend(k.encode()+b"\0")
            data.extend(u32(3,len(v),at)+v)
            data.extend(bytes(-len(data)%4))
        for child in children:
            node(*child)
        data.extend(u32(2))
    cpu = [(f"cpu@{n:x}", {"device_type":b"cpu\0","reg":u32(n)}) for n in cores]
    regs = b"".join(struct.pack(">QQ", *p) for p in [PAYLOAD,HIGH_WINDOW])
    node("", {"compatible":b"qcom,sun\0","#address-cells":u32(2),"#size-cells":u32(2),
              "qcom,board-id":u32(*board)}, [
         ("cpus", {"#address-cells":u32(1),"#size-cells":u32(0)}, cpu),
         ("memory@c0000000", {"device_type":b"memory\0","reg":regs})])
    data.extend(u32(9))
    table = b"".join(struct.pack(">QQ", *r) for r in (*reserved,(0,0)))
    tree = 40+len(table)
    strings = tree+len(data)
    return u32(0xd00dfeed,strings+len(names),tree,strings,40,17,16,0,len(names),len(data))+table+data+names


IOMEM = b"c0000000-c3ffffff : System RAM\n900000000-93fffffff : System RAM\n"


class BoardTests(unittest.TestCase):
    def test_measured_windows(self):
        self.assertEqual(inspect_memory(fdt(), IOMEM)["kernel"]["bytes"], "0x40000000")

    def test_board_not_just_soc(self):
        with self.assertRaisesRegex(ValueError, "board ID"):
            check_dtb(fdt(board=(0x50009,0)))

    def test_eight_distinct_cores(self):
        with self.assertRaisesRegex(ValueError, "topology"):
            check_dtb(fdt(cores=AFFINITY[:-1]))

    def test_reserved_page(self):
        with self.assertRaisesRegex(ValueError, "reservation"):
            inspect_memory(fdt(reserved=[(HIGH_WINDOW[0]+4096,4096)]), IOMEM)

    def test_redacted_or_short_iomem(self):
        with self.assertRaisesRegex(ValueError, "visible"):
            check_iomem(b"00000000-00000000 : System RAM\n")
        with self.assertRaisesRegex(ValueError, "coverage"):
            inspect_memory(fdt(), IOMEM.replace(b"93fffffff",b"93ffffff0"))

    def test_truncated_and_overlapping_fdt(self):
        raw = fdt()
        invalid = bytearray(raw)
        struct.pack_into(">I", invalid, 16, struct.unpack_from(">I",raw,8)[0])
        for bad in (raw[:-1], invalid):
            with self.subTest():
                with self.assertRaises(ValueError):
                    parse_fdt(bad)

    def test_adjacent_not_disjoint(self):
        self.assertTrue(covered([(3,4),(7,6)],3,10))
        self.assertFalse(covered([(3,4),(8,6)],3,10))

    def test_an_unrelated_elf_has_no_native_memory_table(self):
        header = bytearray(128)
        header[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q",header,32,64)
        struct.pack_into("<HH",header,54,56,1)
        struct.pack_into("<II6Q",header,64,1,0,0,0,0xa7000000,8,8,8)
        with self.assertRaisesRegex(ValueError, "XBL FDT"):
            native_layout(bytes(header))


class CaptureTests(unittest.TestCase):
    def test_empty_serial_unauthorized_and_multiple(self):
        for rows in (b"\tdevice\n",b"fixture\tunauthorized\n",b"a\tdevice\nb\tdevice\n"):
            with self.subTest(rows=rows), patch("capture.command", return_value=subprocess.CompletedProcess([],0,rows)):
                with self.assertRaises(ValueError):
                    select("adb", None)

    def test_wrong_model_never_reads_a_file(self):
        calls = []
        def mock(args, **kw):
            calls.append(args)
            return subprocess.CompletedProcess(args,0,b"test\tdevice\n" if args[-1]=="devices" else b"OTHER\n")
        with tempfile.TemporaryDirectory() as tmp, patch("capture.command",side_effect=mock):
            with self.assertRaisesRegex(ValueError, "not PLQ110"):
                capture("adb",None,Path(tmp)/"capture",True)
        self.assertEqual(len(calls),2)
        self.assertEqual(calls[-1][1:4],["-s","test","exec-out"])

    def test_failed_second_file_does_not_publish_first(self):
        def mock(args, stdout):
            cmd = args[-1]
            if cmd == "devices":
                result = b"fixture\tdevice\n"
            elif cmd == "getprop ro.product.model":
                result = b"PLQ110\n"
            elif cmd == "su -c 'id -u'":
                result = b"0\n"
            else:
                self.assertEqual(args[1:4],["-s","fixture","exec-out"])
                self.assertTrue(cmd.startswith("su -c 'head -c "))
                stdout.write(fdt() if "/sys/firmware/fdt" in cmd else b"0-0 : System RAM\n")
                result = None
            return subprocess.CompletedProcess(args,0,result)
        with tempfile.TemporaryDirectory() as tmp, patch("capture.command",side_effect=mock):
            target = Path(tmp)/"private"
            with self.assertRaises(ValueError):
                capture("adb",None,target,False)
            self.assertEqual(list(target.iterdir()),[])


class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.x = b"XNUP"+struct.pack("<I",16)+bytes(16)
        cls.fd = bytes(FD_SIZE)
        shim = bytearray(64)
        shim[56:60] = b"ARM\x64"
        struct.pack_into("<QQ",shim,8,FD_BASE,64+FD_SIZE+len(cls.x))
        cls.shim, cls.dtb = bytes(shim), fdt()
        cls.img = assemble(cls.shim+cls.fd+cls.x, cls.dtb)

    def test_round_trip(self):
        verify_image(self.img,self.shim,self.fd,self.x,self.dtb)

    def test_other_unit_dtb(self):
        with self.assertRaisesRegex(ValueError, "appended DTB"):
            verify_image(self.img,self.shim,self.fd,self.x,fdt(board=(0,0)))

    def test_cmdline_ramdisk_or_padding_rejected(self):
        for index in (12,44,1580,len(self.img)-1):
            with self.subTest(index=index), self.assertRaises(ValueError):
                bad = bytearray(self.img)
                bad[index] = 1
                verify_image(bad,self.shim,self.fd,self.x,self.dtb)

    def test_same_length_payload_mixup(self):
        x = self.x[:-1]+b"!"
        with self.assertRaisesRegex(ValueError, "matched components"):
            verify_image(self.img,self.shim,self.fd,x,self.dtb)

    def test_missing_mailbox(self):
        with self.assertRaisesRegex(ValueError, "mailbox"):
            verify_fd(self.fd,b"")

    def test_unknown_kernel_entry_never_runs(self):
        with self.assertRaisesRegex(ValueError, "entry branch"):
            check_entry(bytes(128), {"entry_virtual":"0x1000","segments":[{
                        "vm":"0x1000","protection":5,"file_bytes":128,"file_offset":0}]},32)


@unittest.skipUnless(os.environ.get("ACE6_TEST_PRIVATE"), "optional real-unit capture/build not requested")
class PrivateArtifactTests(unittest.TestCase):
    def test_real_kernel_code_and_changed_checkpoint(self):
        import json
        from loader import inspect_kernel
        base = ROOT / "out/ace6"
        f = base / "inputs/xnu26-release.bin"
        facts = json.loads((base/"xnu26/manifest.json").read_text())["inputs"]["layout"]
        result = inspect_kernel(f, facts)
        blob = bytearray(f.read_bytes())
        slot = blob.index(b"XNULDRST")
        instruction = bytes.fromhex("5f0500f161010054000080d2")
        self.assertEqual(blob.count(instruction), 1)
        at = blob.index(instruction)
        blob[at] ^= 1
        with self.assertRaisesRegex(ValueError, "checkpoint 1"):
            check_entry(blob,result,slot)

    def test_read_back_both_complete_images_and_reject_wrong_efi(self):
        from hardware import read_bounded
        from package import build_shim
        base = ROOT/"out/ace6"
        efi = (base/"xnu26/ace6-xnu26.efi").read_bytes()
        xnup = read_bounded(base/"xnu26/ace6-xnu26.xnup",49_000_000)
        shim = build_shim(len(xnup))
        dtb = read_bounded(base/"private/runtime.dtb",16 << 20)
        for directory,build,screen,timer in [("images","ace6Checkpoint",False,False),("screen","ace6Screen",True,False),
                                            ("entry-timer","ace6EntryTimer",False,True),
                                            ("screen-timer","ace6ScreenTimer",True,True)]:
            if directory != "screen-timer" and not (base/directory).is_dir():
                continue  # Archived rounds and the short-display build are optional.
            firmware = base/f"mu/Build/{build}/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd"
            if not timer and not firmware.exists():
                round_name = "checkpoint1-screen" if screen else "checkpoint1-first"
                firmware = base/"observations"/round_name/"firmware.fd"
            fd = read_bounded(firmware,FD_SIZE)
            verify_fd(fd,efi,screen,timer)
            if not timer:
                with self.assertRaisesRegex(ValueError, "Arm timer hold"):
                    verify_fd(fd,efi,screen)
            verify_image(read_bounded(base/directory/"ace6-xnu26-checkpoint1.img",48_000_000),shim,fd,xnup,dtb)
            with self.assertRaisesRegex(ValueError, "paired loader"):
                verify_fd(fd,efi[:-1]+bytes([efi[-1]^1]),screen,timer)


if __name__ == "__main__":
    unittest.main()
