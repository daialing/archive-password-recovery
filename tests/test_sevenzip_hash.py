import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SAMPLES = ROOT / "fixtures" / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.sevenzip_hash import SevenZipHashError, extract_7z_hash


class TestSevenZipHash(unittest.TestCase):
    def test_store_encrypted_7z_hash_format(self):
        hash_text = extract_7z_hash(SAMPLES / "enc_7z_store.7z")
        self.assertTrue(hash_text.startswith("$7z$0$19$"))
        parts = hash_text.split("$")
        self.assertEqual(parts[1], "7z")
        self.assertEqual(parts[2], "0")  # uncompressed data type
        self.assertEqual(parts[3], "19")  # cycles power
        self.assertEqual(parts[4], "0")  # salt length
        self.assertEqual(parts[6], "16")  # iv length
        self.assertEqual(len(parts[7]), 32)  # 16-byte IV hex
        encrypted_len = int(parts[9])
        self.assertGreaterEqual(encrypted_len, 16)
        self.assertEqual(encrypted_len % 16, 0)
        self.assertEqual(len(parts[11]), encrypted_len * 2)

    def test_lzma2_encrypted_7z_hash_has_coder_tail(self):
        hash_text = extract_7z_hash(SAMPLES / "enc_7z_aes.7z")
        self.assertTrue(hash_text.startswith("$7z$2$19$"))
        parts = hash_text.split("$")
        # $7z$2$19$0$$16$<iv>$<crc>$<dlen>$<ulen>$<data>$<crc_len>$<attrs>
        self.assertEqual(len(parts), 14)
        self.assertEqual(parts[12], "2100")  # payload length
        self.assertTrue(parts[13])

    def test_encrypted_header_aes_only_hash_format(self):
        hash_text = extract_7z_hash(SAMPLES / "enc_7z_mhe.7z")
        self.assertTrue(hash_text.startswith("$7z$0$19$0$$16$"))
        parts = hash_text.split("$")
        # $7z$0$19$0$$16$<iv>$<crc>$<dlen>$<ulen>$<data>
        self.assertEqual(len(parts), 12)
        self.assertEqual(parts[2], "0")
        self.assertEqual(parts[6], "16")
        self.assertEqual(len(parts[7]), 32)
        data_len = int(parts[9])
        unpack_len = int(parts[10])
        self.assertEqual(data_len % 16, 0)
        self.assertGreaterEqual(data_len, unpack_len)
        self.assertEqual(len(parts[11]), data_len * 2)

    def test_encrypted_header_compressed_hash_has_coder_tail(self):
        hash_text = extract_7z_hash(SAMPLES / "enc_7z_mhe_multi.7z")
        self.assertTrue(hash_text.startswith("$7z$1$19$"))
        parts = hash_text.split("$")
        # 压缩型加密头：AES + LZMA1，带 crc_len 与 coder 属性尾部
        self.assertEqual(len(parts), 14)
        data_len = int(parts[9])
        unpack_len = int(parts[10])
        self.assertEqual(data_len % 16, 0)
        self.assertGreater(data_len, unpack_len)
        self.assertEqual(len(parts[11]), data_len * 2)
        self.assertGreater(int(parts[12]), unpack_len)
        self.assertEqual(len(parts[13]), 10)

    def test_non_7z_file_rejected(self):
        with self.assertRaises(SevenZipHashError):
            extract_7z_hash(SAMPLES / "enc_zipcrypto.zip")


if __name__ == "__main__":
    unittest.main()
