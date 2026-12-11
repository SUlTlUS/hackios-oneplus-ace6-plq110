"""Exercise the CP20 decoder and complete operator using a synthetic Android/fastboot device."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zlib

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS / "mac/local"))
import rooted_round as gate
from watch_log import CAP


TOKEN = "0123456789ABCDE0"
PHYSICAL = "TESTPLQ110"
SYNTHETIC = "AC6L" + TOKEN
BEFORE = "11111111-1111-1111-1111-111111111111"
AFTER = "22222222-2222-2222-2222-222222222222"
IMAGE = b"synthetic CP20 test fixture"
WITNESSES = (
    ("firmware", gate.FIRMWARE_ENTRY),
    ("source", "fixture carrier verified"),
    ("cpu", "fixture CPU 0 verified"),
    ("checkpoint", gate.KERNEL_STOP),
    ("page", "fixture page readback verified"),
    ("kernel_return", gate.KERNEL_RETURN),
    ("efi_return", gate.EFI_RETURN),
)
CANDIDATE = gate.Candidate("fixed/diagnostic.img", hashlib.sha256(IMAGE).hexdigest(), TOKEN, WITNESSES)


def pass_text():
    def survey(phase):
        return [f"PLQ110 GIC {phase} D ctl=0 typer=1 rd=0 waker=6",
                f"PLQ110 GIC {phase} PPI27 group=1 mod=0 enable=0 pending=0 active=0 prio=0",
                f"PLQ110 GIC {phase} CPU sre=7 ctl=0 pmr=F8 bpr=3 en=0 ap1r0=0 vctl=5 daif=2C0"]
    return [gate.BANNER, *survey("BEFORE"), *(line for _, line in WITNESSES), *survey("AFTER"),
            "PLQ110 framebuffer check MATCH fills=63 ink=Success background=Success", gate.TERMINAL + "PASS"]


def packet(blob, result="PASS", token=TOKEN, omitted=0):
    header = f"AC6LOG1 {token} {len(blob):04x} {zlib.crc32(blob):08x} {omitted:08x} {result}"
    frames = [f"L{i:04x} {blob[i:i+24].hex()}" for i in range(0, len(blob), 24)]
    return [header, *frames, "AC6END"]


def text_bytes(lines):
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


class FakePhone:
    def __init__(self, wire, slot="a", ack=True):
        self.raw = text_bytes(["(bootloader) " + line for line in wire])
        self.mode = "original Android"
        self.slot = slot
        self.ack = ack
        self.calls = []
        self.image_boots = 0

    def run(self, args, timeout):
        self.calls.append(args)
        if args == ["adb", "devices"]:
            record = PHYSICAL + "\tdevice\n" if self.mode.endswith("Android") else ""
            return 0, ("List of devices attached\n" + record).encode()
        if args[:4] == ["adb", "-s", PHYSICAL, "shell"] and self.mode.endswith("Android"):
            names = {"ro.product.model": "PLQ110", "ro.board.platform": "sun",
                     "ro.boot.slot_suffix": "_" + self.slot, "sys.boot_completed": "1",
                     "ro.boot.flash.locked": "0", "ro.serialno": PHYSICAL}
            if args[4] == "getprop":
                return 0, names[args[5]].encode() + b"\n"
            if args[4:] == ["cat", "/proc/sys/kernel/random/boot_id"]:
                return 0, (BEFORE if self.mode == "original Android" else AFTER).encode() + b"\n"
        if args == ["adb", "-s", PHYSICAL, "reboot", "bootloader"] and self.mode == "original Android":
            self.mode = "factory"
            return 0, b""
        if args == ["fastboot", "devices"]:
            serial = {"factory": PHYSICAL, "transport": SYNTHETIC}.get(self.mode)
            return 0, (serial + " fastboot\n").encode() if serial else b""
        if self.mode == "factory" and args[:4] == ["fastboot", "-s", PHYSICAL, "getvar"]:
            values = {"product": "sun", "current-slot": self.slot, "is-userspace": "no", "unlocked": "yes"}
            return 0, f"{args[4]}: {values[args[4]]}\n".encode()
        if self.mode == "factory" and args[:4] == ["fastboot", "-s", PHYSICAL, "boot"]:
            self.image_boots += 1
            self.mode = "transport"
            return (0, b"Sending OKAY\nBooting OKAY\n") if self.ack else (1, b"ack unavailable\n")
        if self.mode == "transport" and args == ["fastboot", "-s", SYNTHETIC, "getvar", "ace6-log"]:
            self.mode = "restored Android"
            return 0, self.raw
        raise AssertionError("Unexpected fake command or state: " + str(args))


def immediate(check, seconds):
    value = check()
    if not value:
        raise AssertionError("Unexpected fake-device wait")
    return value


class DecoderTest(unittest.TestCase):
    def test_positive_requires_all_ordered_firmware_and_kernel_witnesses(self):
        good = pass_text()
        blob = text_bytes(good)
        decoded, proof = gate.decode(packet(blob), CANDIDATE)
        self.assertEqual(decoded, blob)
        self.assertTrue(proof["cp20_verified"] and proof["kernel_return_verified"] and proof["efi_return_verified"])
        bad_sequences = [good[:i] + good[i+1:] for i in range(len(good))]
        bad_sequences += [good[:2] + [good[3], good[2]] + good[4:], good[:5] + [good[3]] + good[5:],
                          [line.replace("fixture CPU 0 verified", "fixture CPU 1 verified") for line in good],
                          good[:2] + [gate.FIRMWARE_ENTRY.replace("20", "16")] + good[2:],
                          good[:-1] + ["STOPPED AT CHECKPOINT 31", good[-1]]]
        for bad in bad_sequences:
            with self.subTest(lines=bad), self.assertRaises(ValueError):
                gate.decode(packet(text_bytes(bad)), CANDIDATE)

    def test_mismatched_frame_identity_crc_and_incomplete_pass(self):
        blob = text_bytes(pass_text())
        distinct = packet(blob, token="0123456789ABCDE1")
        broken = packet(blob)
        broken[1] = broken[1][:-2] + "ff"
        for rows in (distinct, broken, packet(b"X" * CAP, omitted=4)):
            with self.subTest(header=rows[0]), self.assertRaises(ValueError):
                gate.decode(rows, CANDIDATE)

    def test_transport_bound_early_stop_is_preserved(self):
        blob = text_bytes(["early diagnostic stopped"])
        data, proof = gate.decode(packet(blob, result="STOP"), CANDIDATE)
        self.assertEqual(data, blob)
        self.assertEqual(proof["result"], "STOP")
        self.assertFalse(proof["cp20_verified"] or proof["target_stop_text"])


class OperatorTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.obs = self.base / "observations"
        self.obs.mkdir(mode=0o700)
        folder = self.base / "fixed"
        folder.mkdir()
        (folder / "diagnostic.img").write_bytes(IMAGE)
        bindings = self.base / "mac-transfer"
        bindings.mkdir()
        digest = hashlib.sha256(PHYSICAL.encode()).hexdigest()
        (bindings / "macos-device-binding.json").write_text(json.dumps({"serial_sha256": digest}))
        for name, value in (("BASE", self.base), ("REVIEWED_CANDIDATE", CANDIDATE)):
            patcher = patch.object(gate, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def output(self, name):
        folder = self.obs / name
        folder.mkdir(mode=0o700)
        return folder / "round"

    def test_absent_incomplete_or_mismatched_pins_never_contact_a_phone(self):
        no_device = Mock(side_effect=AssertionError("device access before correct pins"))
        candidates = [None, replace(CANDIDATE, image_sha256="0" * 64),
                      replace(CANDIDATE, token="not-a-token"), replace(CANDIDATE, image="../other.img"),
                      replace(CANDIDATE, witnesses=tuple(w for w in WITNESSES if w[0] != "page"))]
        for n, candidate in enumerate(candidates):
            with patch.object(gate, "REVIEWED_CANDIDATE", candidate), self.assertRaises(ValueError):
                gate.run_round(self.output(str(n)), run=no_device, wait=immediate)
        no_device.assert_not_called()
        self.assertFalse(any(p.name.endswith(".claimed") for p in self.obs.iterdir()))

    def test_pass_records_one_submission_raw_log_and_distinct_private_ids(self):
        dest = self.output("pass")
        phone = FakePhone(packet(text_bytes(pass_text())))
        gate.run_round(dest, phone.run, immediate)
        self.assertEqual(phone.image_boots, 1)
        self.assertEqual((dest / "usb/getvar-001.raw.log").read_bytes(), phone.raw)
        events = [json.loads(line) for line in (dest / "events.jsonl").read_text().splitlines()]
        self.assertEqual(sum(e["event"] == "one RAM boot submitted" for e in events), 1)
        self.assertEqual(events[-1]["event"], "Android boot completed")
        self.assertTrue(events[-1]["original_device"] and events[-1]["new_boot"])
        self.assertEqual(events[-1]["original_slot"], "a")
        for role, boot_id in (("before", BEFORE), ("after", AFTER)):
            path = dest.parent / f"boot-id-{role}.json"
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertNotIn(boot_id, path.read_text())
            self.assertEqual(json.loads(path.read_bytes())["sha256"], hashlib.sha256(boot_id.encode()).hexdigest())
        self.assertTrue(json.loads((dest / "usb/result.json").read_bytes())["cp20_verified"])
        self.assertTrue((self.obs / (".rooted-cp20-" + CANDIDATE.image_sha256 + ".claimed")).is_file())
        denied = Mock(side_effect=AssertionError("duplicate launch"))
        with self.assertRaises(FileExistsError):
            gate.run_round(self.output("another"), denied, immediate)
        denied.assert_not_called()

    def test_stop_and_uncertain_boot_ack_each_recover_with_no_second_submission(self):
        # Test each complete round against an independent one-time pin.
        for label, verdict, ack in (("stopped", "STOP", True), ("no-ack", "PASS", False)):
            with self.subTest(case=label):
                (self.base / "fixed/diagnostic.img").write_bytes(IMAGE + label.encode())
                digest = hashlib.sha256(IMAGE + label.encode()).hexdigest()
                dest = self.output(label)
                rows = pass_text() if verdict == "PASS" else [gate.BANNER, gate.TERMINAL + "STOP"]
                blob = text_bytes(rows)
                phone = FakePhone(packet(blob, verdict), ack=ack)
                with patch.object(gate, "REVIEWED_CANDIDATE", replace(CANDIDATE, image_sha256=digest)), \
                        self.assertRaisesRegex(ValueError, "not confirmed"):
                    gate.run_round(dest, phone.run, immediate)
                self.assertEqual(phone.image_boots, 1)
                self.assertEqual((dest / "usb/firmware.log").read_bytes(), blob)
                self.assertEqual((dest / "usb/getvar-001.raw.log").read_bytes(), phone.raw)
                self.assertEqual(json.loads((dest / "usb/result.json").read_bytes())["result"], verdict)
                self.assertTrue(json.loads((dest / "events.jsonl").read_text().splitlines()[-1])["new_boot"])

    def test_wrong_android_slot_cannot_reboot_or_submit(self):
        dest = self.output("wrong-slot")
        phone = FakePhone([], slot="b")
        with self.assertRaisesRegex(ValueError, "slot_suffix"):
            gate.run_round(dest, phone.run, immediate)
        self.assertEqual(phone.image_boots, 0)
        self.assertFalse(any("reboot" in command for command in phone.calls))


if __name__ == "__main__":
    unittest.main()
