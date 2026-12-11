import importlib.util
from pathlib import Path
import struct
import unittest
import uuid
import zlib

MODULE = Path(__file__).parent / "mac/local/gpt_inspect.py"
spec = importlib.util.spec_from_file_location("gpt_inspect", MODULE)
gpt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gpt)


def fixture():
    data = bytearray(3 * gpt.BLOCK)
    h = memoryview(data)[gpt.BLOCK:2 * gpt.BLOCK]
    h[:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ", h, 8, 0x10000, 92, 0, 0, 1, 999, 3, 997)
    struct.pack_into("<QIII", h, 72, 2, 8, 128, 0)
    for i, name in enumerate(gpt.REQUIRED):
        start = 2 * gpt.BLOCK + i * 128
        data[start:start + 16] = uuid.UUID(int=123).bytes_le
        data[start + 16:start + 32] = uuid.UUID(int=i + 1).bytes_le
        struct.pack_into("<QQQ", data, start + 32, 10 + 20 * i, 19 + 20 * i, 0)
        encoded = name.encode("utf-16le")
        data[start + 56:start + 56 + len(encoded)] = encoded
    update_crc(data)
    return data


def update_crc(data):
    struct.pack_into("<I", data, gpt.BLOCK + 88,
                     zlib.crc32(data[2 * gpt.BLOCK:2 * gpt.BLOCK + 8 * 128]))
    struct.pack_into("<I", data, gpt.BLOCK + 16, 0)
    struct.pack_into("<I", data, gpt.BLOCK + 16,
                     zlib.crc32(data[gpt.BLOCK:gpt.BLOCK + 92]))


class TestGptInspect(unittest.TestCase):
    def test_valid_geometry(self):
        result = gpt.inspect(fixture())
        self.assertEqual(result["partitions"]["darwin_var"],
                         {"start_lba": 30, "end_lba": 39, "bytes": 40960})

    def test_rejects_corruption_and_truncation(self):
        data = fixture()
        data[gpt.BLOCK + 40] ^= 1
        with self.assertRaisesRegex(ValueError, "header CRC"):
            gpt.inspect(data)
        data = fixture()
        data[2 * gpt.BLOCK + 33] ^= 1
        with self.assertRaisesRegex(ValueError, "array CRC"):
            gpt.inspect(data)
        with self.assertRaisesRegex(ValueError, "truncated"):
            gpt.inspect(fixture()[:2 * gpt.BLOCK])

    def test_rejects_overlap_and_out_of_bounds(self):
        data = fixture()
        struct.pack_into("<Q", data, 2 * gpt.BLOCK + 128 + 32, 19)
        update_crc(data)
        with self.assertRaisesRegex(ValueError, "overlapping"):
            gpt.inspect(data)
        data = fixture()
        struct.pack_into("<Q", data, 2 * gpt.BLOCK + 128 + 40, 999)
        update_crc(data)
        with self.assertRaisesRegex(ValueError, "bounds"):
            gpt.inspect(data)

    def test_rejects_duplicate_or_missing_partition(self):
        data = fixture()
        name_pos = 2 * gpt.BLOCK + 2 * 128 + 56
        data[name_pos:name_pos + 72] = bytes(72)
        encoded = "darwin_var".encode("utf-16le")
        data[name_pos:name_pos + len(encoded)] = encoded
        update_crc(data)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            gpt.inspect(data)
        data = fixture()
        data[2 * gpt.BLOCK + 2 * 128:2 * gpt.BLOCK + 2 * 128 + 16] = bytes(16)
        update_crc(data)
        with self.assertRaisesRegex(ValueError, "missing required"):
            gpt.inspect(data)

    def test_backup_must_match_primary(self):
        head = fixture()
        tail = bytearray(2 * gpt.BLOCK)
        tail[:1024] = head[2 * gpt.BLOCK:2 * gpt.BLOCK + 1024]
        tail[gpt.BLOCK:] = head[gpt.BLOCK:2 * gpt.BLOCK]
        struct.pack_into("<QQ", tail, gpt.BLOCK + 24, 999, 1)
        struct.pack_into("<Q", tail, gpt.BLOCK + 72, 998)
        struct.pack_into("<I", tail, gpt.BLOCK + 16, 0)
        struct.pack_into("<I", tail, gpt.BLOCK + 16, zlib.crc32(tail[gpt.BLOCK:gpt.BLOCK + 92]))
        self.assertIn("match", gpt.inspect(head, tail)["scope"])
        tail[32] ^= 1
        with self.assertRaisesRegex(ValueError, "entries differ"):
            gpt.inspect(head, tail)
        tail[32] ^= 1
        tail[-gpt.BLOCK + 40] ^= 1
        with self.assertRaisesRegex(ValueError, "backup GPT header CRC"):
            gpt.inspect(head, tail)


if __name__ == "__main__":
    unittest.main()
