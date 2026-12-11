#!/usr/bin/env python3
"""Host ASan+UBSan test for annsh "untar" (userland/src/apps/annsh_untar.inc) against archives
written by Python's tarfile in the ustar format, the way tools/k90auto/devpush.py writes them."""
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/apps"

HARNESS = r"""
#include <stdarg.h>
#include <stdio.h>

static void out(const char *format, ...)
{
    va_list ap;
    va_start(ap, format);
    vprintf(format, ap);
    va_end(ap);
    putchar('\n');
}

#include "annsh_untar.inc"

int main(int argc, char **argv)
{
    return argc == 3 ? do_untar(argv[1], argv[2]) : 2;
}
"""

SUMMARY = re.compile(r"^untar: (\d+) files, (\d+) directories, (\d+) bytes from a (\d+)-byte archive, "
                     r"crc32 ([0-9a-f]{8}), into (\S+)$", re.M)


def entry(name, data=None, kind=tarfile.REGTYPE, mode=None, mtime=1_700_000_000, owner=None):
    info = tarfile.TarInfo(name)
    info.type, info.mtime = kind, mtime
    info.mode = mode if mode is not None else 0o755 if kind == tarfile.DIRTYPE else 0o644
    info.uid, info.gid = owner if owner is not None else (os.getuid(), os.getgid())
    info.uname = info.gname = ""
    if kind == tarfile.REGTYPE:
        info.size = len(data or b"")
    return info, io.BytesIO(data or b"") if kind == tarfile.REGTYPE else None


def archive(*entries, fmt=tarfile.USTAR_FORMAT):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=fmt) as tar:
        for info, data in entries:
            tar.addfile(info, data)
    return buffer.getvalue()


@unittest.skipUnless(sys.platform == "darwin", "builds with the macOS SDK like the other annsh host tests")
class UntarTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="annsh-untar-")
        cls.addClassCleanup(cls.temp.cleanup)
        build = Path(cls.temp.name)
        (build / "harness.c").write_text(HARNESS)
        cls.binary = build / "untar"
        subprocess.run(["xcrun", "--sdk", "macosx", "clang", "-O1", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-I", str(SOURCE),
                        str(build / "harness.c"), "-o", str(cls.binary)], check=True, timeout=120)

    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="annsh-untar-run-")
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.target = self.work / "phone/private/var/x"

    def untar(self, data):
        tar = self.work / "tree.tar"
        tar.write_bytes(data)
        result = subprocess.run([str(self.binary), str(tar), str(self.target)],
                                capture_output=True, text=True, timeout=30)
        self.assertNotIn("Sanitizer", result.stderr)
        self.assertFalse(tar.exists(), "the archive is removed whatever the outcome")
        leftovers = [p for p in self.work.rglob(".annsh-untar.part")]
        self.assertEqual(leftovers, [])
        return result

    def refused(self, data, wording):
        result = self.untar(data)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(wording, result.stdout)
        self.assertIsNone(SUMMARY.search(result.stdout))
        return result

    def test_tree_with_empty_file_modes_mtimes_and_summary(self):
        data = archive(entry("sub", kind=tarfile.DIRTYPE, mode=0o750, mtime=1_600_000_000),
                       entry("sub/deeper", kind=tarfile.DIRTYPE, mtime=1_600_000_100),
                       entry("sub/deeper/tool", b"#!/bin/sh\n", mode=0o755, mtime=1_500_000_000),
                       entry("empty-dir", kind=tarfile.DIRTYPE),
                       entry("empty.txt", b""),
                       entry("big.bin", bytes(range(256)) * 700),
                       entry("name with blanks", b"ok"))
        result = self.untar(data)
        self.assertEqual(result.returncode, 0, result.stdout)
        summary = SUMMARY.search(result.stdout).groups()
        self.assertEqual(summary, ("4", "3", str(10 + 256 * 700 + 2), str(len(data)),
                                   f"{zlib.crc32(data):08x}", str(self.target)))
        self.assertEqual((self.target / "sub/deeper/tool").read_bytes(), b"#!/bin/sh\n")
        self.assertEqual((self.target / "empty.txt").stat().st_size, 0)
        self.assertEqual((self.target / "big.bin").read_bytes(), bytes(range(256)) * 700)
        self.assertTrue((self.target / "empty-dir").is_dir())
        self.assertEqual((self.target / "sub/deeper/tool").stat().st_mode & 0o7777, 0o755)
        self.assertEqual((self.target / "empty.txt").stat().st_mode & 0o7777, 0o644)
        self.assertEqual((self.target / "sub").stat().st_mode & 0o7777, 0o750)
        self.assertEqual(int((self.target / "sub/deeper/tool").stat().st_mtime), 1_500_000_000)
        self.assertEqual(int((self.target / "sub").stat().st_mtime), 1_600_000_000)
        self.assertEqual(int((self.target / "sub/deeper").stat().st_mtime), 1_600_000_100)

    def test_existing_file_is_replaced_and_existing_directory_kept(self):
        (self.target / "keep").mkdir(parents=True)
        (self.target / "keep/old").write_bytes(b"x" * 100)
        (self.target / "keep/other").write_bytes(b"untouched")
        result = self.untar(archive(entry("keep", kind=tarfile.DIRTYPE), entry("keep/old", b"new")))
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.target / "keep/old").read_bytes(), b"new")
        self.assertEqual((self.target / "keep/other").read_bytes(), b"untouched")

    def test_unsafe_names_are_refused(self):
        for name in ("/etc/passwd", "../escape", "a/../../escape", "a//b", "./a"):
            with self.subTest(name=name):
                self.refused(archive(entry(name, b"x")), "refused name")
        self.assertFalse((self.work / "escape").exists())
        self.assertFalse((self.work / "phone/private/var/escape").exists())

    def test_links_and_extension_headers_are_refused(self):
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc"
        self.refused(archive((link, None)), "entry type '2' is neither a file nor a directory")
        hard = tarfile.TarInfo("hard")
        hard.type, hard.linkname = tarfile.LNKTYPE, "other"
        self.refused(archive((hard, None)), "entry type '1'")
        self.refused(archive(entry("x" * 120, b"long"), fmt=tarfile.PAX_FORMAT), "entry type 'x'")
        self.assertEqual(list(self.target.iterdir()), [])

    def test_symbolic_link_in_place_of_a_directory_is_not_followed(self):
        outside = self.work / "outside"
        outside.mkdir()
        self.target.mkdir(parents=True)
        (self.target / "sub").symlink_to(outside)
        self.refused(archive(entry("sub", kind=tarfile.DIRTYPE), entry("sub/f", b"x")), "not a directory")
        self.assertEqual(list(outside.iterdir()), [])

    def test_file_over_a_directory_and_directory_over_a_file_are_refused(self):
        (self.target / "d").mkdir(parents=True)
        (self.target / "f").write_bytes(b"file")
        self.refused(archive(entry("d", b"x")), "untar: d: ")
        self.refused(archive(entry("f", kind=tarfile.DIRTYPE)), "f: exists and is not a directory")
        self.assertEqual((self.target / "f").read_bytes(), b"file")

    def test_damaged_and_short_archives_are_refused(self):
        data = bytearray(archive(entry("a", b"first"), entry("b", b"y" * 3000)))
        bad = bytearray(data)
        bad[512 + 600] ^= 0xff   # inside the name field of b's header
        self.refused(bytes(bad), "no valid ustar header at byte 1024")
        self.refused(bytes(data[:1024 + 512 + 1000]), "b: the archive ends inside this file")
        self.assertFalse((self.target / "b").exists())
        self.refused(bytes(data[:1024 + 512 + 3072]), "no end-of-archive block")
        self.refused(b"not a tar file at all".ljust(512, b"\0") + bytes(1024), "no valid ustar header at byte 0")

    def test_owner_from_the_archive_is_applied(self):
        if os.getuid() == 0:
            self.skipTest("root can give any owner")
        self.refused(archive(entry("f", b"x", owner=(0, 0))), "f: chown: Operation not permitted")
        self.assertFalse((self.target / "f").exists())

    def test_missing_archive_is_reported(self):
        result = subprocess.run([str(self.binary), str(self.work / "absent.tar"), str(self.target)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn("absent.tar: No such file or directory", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
