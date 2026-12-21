import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.fingerprint import (
    FULL_HASH_THRESHOLD,
    SAMPLE_PART_BYTES,
    compute_file_fingerprint,
    compute_group_fingerprint,
)


class TestFingerprint(unittest.TestCase):
    def test_constants_are_fixed(self):
        self.assertEqual(FULL_HASH_THRESHOLD, 8 * 1024 * 1024)
        self.assertEqual(SAMPLE_PART_BYTES, 64 * 1024)

    def test_full_hash_same_content_same_fingerprint_regardless_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a.bin"
            b = root / "renamed.bin"
            payload = b"same-content-" * 1000
            a.write_bytes(payload)
            b.write_bytes(payload)
            fp_a = compute_file_fingerprint(a)
            fp_b = compute_file_fingerprint(b)
            self.assertEqual(fp_a, fp_b)
            self.assertTrue(fp_a.startswith("sha256-full-v1:"))
            c = root / "c.bin"
            c.write_bytes(payload + b"x")
            self.assertNotEqual(fp_a, compute_file_fingerprint(c))

    def test_large_file_sampled_hash_uses_head_mid_tail_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "large.bin"
            data = bytearray(b"a" * 4096)
            path.write_bytes(data)
            fp1 = compute_file_fingerprint(
                path, full_threshold=1024, sample_part_bytes=256
            )
            self.assertTrue(fp1.startswith("sha256-sample-v1:"))
            # 修改不在头/中/尾采样窗口内的字节：采样指纹不变，证明没有整包读
            with path.open("r+b") as handle:
                handle.seek(1000)
                handle.write(b"Z")
            fp2 = compute_file_fingerprint(
                path, full_threshold=1024, sample_part_bytes=256
            )
            self.assertEqual(fp1, fp2)
            # 修改头部采样窗口内字节：指纹变化
            with path.open("r+b") as handle:
                handle.seek(0)
                handle.write(b"B")
            fp3 = compute_file_fingerprint(
                path, full_threshold=1024, sample_part_bytes=256
            )
            self.assertNotEqual(fp1, fp3)

    def test_group_fingerprint_order_and_content_sensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "v.001"
            p2 = root / "v.002"
            p1.write_bytes(b"volume-one")
            p2.write_bytes(b"volume-two")
            fp1 = compute_group_fingerprint([p1, p2])
            self.assertTrue(fp1.startswith("group-v1:"))
            self.assertEqual(fp1, compute_group_fingerprint([p1, p2]))
            self.assertNotEqual(fp1, compute_group_fingerprint([p2, p1]))
            p2.write_bytes(b"volume-two-changed")
            self.assertNotEqual(fp1, compute_group_fingerprint([p1, p2]))


if __name__ == "__main__":
    unittest.main()
