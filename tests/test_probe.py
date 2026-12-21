import lzma
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.domain import ArchiveFormat, EncryptionKind, QuarantineReason
from archrecover.probe import (
    RAR4_MAGIC,
    RAR5_MAGIC,
    SEVEN_ZIP_MAGIC,
    detect_magic_format,
    probe_archive_paths,
)


def make_raw_zip(
    *,
    name="secret.txt",
    data=b"payload",
    flags=0,
    method=0,
    aes_strength=None,
    strong_encryption=False,
):
    name_bytes = name.encode("utf-8")
    extra = b""
    if aes_strength is not None:
        method = 99
        flags |= 0x0001
        extra = struct.pack("<HHH2sBH", 0x9901, 7, 1, b"AE", aes_strength, 0)
    if strong_encryption:
        flags |= 0x0040
    crc = zlib.crc32(data) & 0xFFFFFFFF
    local = (
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            flags,
            method,
            0,
            0,
            crc,
            len(data),
            len(data),
            len(name_bytes),
            len(extra),
        )
        + name_bytes
        + extra
        + data
    )
    central = (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            flags,
            method,
            0,
            0,
            crc,
            len(data),
            len(data),
            len(name_bytes),
            len(extra),
            0,
            0,
            0,
            0,
            0,
        )
        + name_bytes
        + extra
    )
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        1,
        1,
        len(central),
        len(local),
        0,
    )
    return local + central + eocd


def make_7z_file(header_bytes, prefix_data=b""):
    next_offset = len(prefix_data)
    next_size = len(header_bytes)
    next_crc = zlib.crc32(header_bytes) & 0xFFFFFFFF
    tail = struct.pack("<QQL", next_offset, next_size, next_crc)
    start_crc = zlib.crc32(tail) & 0xFFFFFFFF
    return (
        SEVEN_ZIP_MAGIC
        + b"\x00\x04"
        + struct.pack("<I", start_crc)
        + tail
        + prefix_data
        + header_bytes
    )


def encode_7z_num(value):
    if value < 0x80:
        return bytes([value])
    for n in range(1, 9):
        capacity_bits = 7 * n + 7
        if value < (1 << capacity_bits):
            prefix = (0xFF << (8 - n)) & 0xFF
            high = value >> (8 * n)
            low = (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
            return bytes([prefix | high]) + low
    raise ValueError(value)


def make_7z_folder(codec_id, props=b"", unpack_size=100, has_props=False):
    out = bytearray()
    out += encode_7z_num(1)  # num coders
    flags = len(codec_id) | (0x20 if has_props else 0)
    out.append(flags)
    out += codec_id
    if has_props:
        out += encode_7z_num(len(props))
        out += props
    return bytes(out) + encode_7z_num(unpack_size)


def make_7z_main_header(codec_id, *, unpack_size=100, file_count=2, props=b"", has_props=False):
    folder = make_7z_folder(codec_id, props=props, unpack_size=unpack_size, has_props=has_props)
    out = bytearray()
    out.append(0x01)  # kHeader
    out.append(0x04)  # kMainStreamsInfo
    # StreamsInfo: PackInfo
    out.append(0x06)
    out += encode_7z_num(0)  # packPos
    out += encode_7z_num(1)  # numPackStreams
    out.append(0x09)
    out += encode_7z_num(0)  # pack size
    out.append(0x00)
    # UnpackInfo
    out.append(0x07)
    out.append(0x0B)
    out += encode_7z_num(1)  # folders
    out.append(0x00)  # external
    out += encode_7z_num(1)  # coders
    out.append(len(codec_id) | (0x20 if has_props else 0))
    out += codec_id
    if has_props:
        out += encode_7z_num(len(props))
        out += props
    out.append(0x0C)
    out += encode_7z_num(unpack_size)
    out.append(0x00)
    out.append(0x00)  # end StreamsInfo
    out.append(0x05)  # FilesInfo
    out += encode_7z_num(file_count)
    out.append(0x00)
    return bytes(out)


class TestMagicAndZip(unittest.TestCase):
    def test_magic_detection(self):
        self.assertEqual(detect_magic_format(b"PK\x03\x04xxxx"), ArchiveFormat.ZIP)
        self.assertEqual(detect_magic_format(b"PK\x05\x06xxxx"), ArchiveFormat.ZIP)
        self.assertEqual(detect_magic_format(RAR4_MAGIC + b"x"), ArchiveFormat.RAR3)
        self.assertEqual(detect_magic_format(RAR5_MAGIC + b"x"), ArchiveFormat.RAR5)
        self.assertEqual(detect_magic_format(SEVEN_ZIP_MAGIC + b"x"), ArchiveFormat.SEVEN_ZIP)
        self.assertIsNone(detect_magic_format(b"not-an-archive"))

    def test_zip_unencrypted_and_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("a.txt", "hello")
                archive.writestr("b.txt", "world!")
            info = probe_archive_paths([path])
            self.assertEqual(info.format, ArchiveFormat.ZIP)
            self.assertEqual(info.encryption, EncryptionKind.NONE)
            self.assertEqual(info.file_count, 2)
            self.assertEqual(info.unpacked_size, len("hello") + len("world!"))
            self.assertIn("deflate", info.codec_ids)
            self.assertIsNone(info.quarantine_reason)
            self.assertEqual(info.paths, (path,))

    def test_zip_zipcrypto_and_aes_strengths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = [
                ("crypto.zip", dict(flags=0x0001), EncryptionKind.ZIPCRYPTO),
                ("aes128.zip", dict(aes_strength=1), EncryptionKind.WINZIP_AES_128),
                ("aes192.zip", dict(aes_strength=2), EncryptionKind.WINZIP_AES_192),
                ("aes256.zip", dict(aes_strength=3), EncryptionKind.WINZIP_AES_256),
                (
                    "strong.zip",
                    dict(flags=0x0001, strong_encryption=True),
                    EncryptionKind.UNSUPPORTED,
                ),
            ]
            for filename, kwargs, expected in cases:
                with self.subTest(filename=filename):
                    path = root / filename
                    path.write_bytes(make_raw_zip(**kwargs))
                    info = probe_archive_paths([path])
                    self.assertEqual(info.format, ArchiveFormat.ZIP)
                    self.assertEqual(info.encryption, expected)
                    if expected == EncryptionKind.UNSUPPORTED:
                        self.assertEqual(
                            info.quarantine_reason,
                            QuarantineReason.UNSUPPORTED_ENCRYPTION,
                        )

    def test_zip_corrupt_and_empty_and_unsupported_magic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty.zip"
            empty.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            info_empty = probe_archive_paths([empty])
            self.assertEqual(info_empty.file_count, 0)
            self.assertIsNone(info_empty.quarantine_reason)

            corrupt = root / "corrupt.zip"
            corrupt.write_bytes(make_raw_zip()[:12])
            info_corrupt = probe_archive_paths([corrupt])
            self.assertEqual(info_corrupt.format, ArchiveFormat.ZIP)
            self.assertEqual(info_corrupt.quarantine_reason, QuarantineReason.CORRUPTED)

            unsupported = root / "unknown.bin"
            unsupported.write_bytes(b"GIF89a not an archive")
            info_unknown = probe_archive_paths([unsupported])
            self.assertEqual(info_unknown.quarantine_reason, QuarantineReason.UNSUPPORTED_FORMAT)

    def test_zip_split_complete_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source.zip"
            with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("a.txt", "split content " * 100)
            raw = source.read_bytes()
            mid = len(raw) // 2
            v1 = root / "split.zip.001"
            v2 = root / "split.zip.002"
            v1.write_bytes(raw[:mid])
            v2.write_bytes(raw[mid:])
            info = probe_archive_paths([v1, v2], format_hint=ArchiveFormat.ZIP)
            self.assertEqual(info.format, ArchiveFormat.ZIP)
            self.assertEqual(info.file_count, 1)
            self.assertIsNone(info.quarantine_reason)

            m1 = root / "missing.zip.001"
            m3 = root / "missing.zip.003"
            m1.write_bytes(raw[:mid])
            m3.write_bytes(raw[mid:])
            missing = probe_archive_paths(
                [m1, m3],
                format_hint=ArchiveFormat.ZIP,
                missing_indices=(2,),
            )
            self.assertEqual(missing.quarantine_reason, QuarantineReason.MISSING_VOLUME)


class TestRarProbe(unittest.TestCase):
    def make_rar4_file(self, *, main_flags=0, file_flags=0x8000 | 0x0004, unp_size=123):
        main = struct.pack("<HBHH", 0, 0x73, main_flags, 7)
        name = b"file.txt"
        body = (
            struct.pack("<I", unp_size)
            + b"\x02"
            + struct.pack("<I", 0)
            + struct.pack("<I", 0)
            + b"\x1d"
            + b"\x31"
            + struct.pack("<H", len(name))
            + struct.pack("<I", 0)
            + name
        )
        # LONG_BLOCK: 7 base + 4 add_size + 21 body + name
        head_size = 7 + 4 + len(body)
        file_header = (
            struct.pack("<HBHH", 0, 0x74, file_flags, head_size)
            + struct.pack("<I", 0)
            + body
        )
        end = struct.pack("<HBHH", 0, 0x7B, 0, 7)
        return RAR4_MAGIC + main + file_header + end

    def test_rar4_encrypted_and_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            enc = root / "enc.rar"
            enc.write_bytes(self.make_rar4_file())
            info = probe_archive_paths([enc])
            self.assertEqual(info.format, ArchiveFormat.RAR3)
            self.assertEqual(info.encryption, EncryptionKind.RAR3)
            self.assertEqual(info.file_count, 1)
            self.assertEqual(info.unpacked_size, 123)
            self.assertFalse(info.header_encrypted)

            plain = root / "plain.rar"
            plain.write_bytes(self.make_rar4_file(file_flags=0x8000, unp_size=55))
            info_plain = probe_archive_paths([plain])
            self.assertEqual(info_plain.encryption, EncryptionKind.NONE)
            self.assertEqual(info_plain.unpacked_size, 55)

            hdr = root / "hdr.rar"
            hdr.write_bytes(self.make_rar4_file(main_flags=0x0080))
            info_hdr = probe_archive_paths([hdr])
            self.assertTrue(info_hdr.header_encrypted)
            self.assertEqual(info_hdr.encryption, EncryptionKind.RAR3)

    def test_rar4_truncated_is_corrupted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.rar"
            path.write_bytes(self.make_rar4_file()[:20])
            info = probe_archive_paths([path])
            self.assertEqual(info.format, ArchiveFormat.RAR3)
            self.assertEqual(info.quarantine_reason, QuarantineReason.CORRUPTED)


def encode_vint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def make_rar5_block(header_type, flags, payload=b"", data=b""):
    header = bytearray()
    header += encode_vint(header_type)
    header += encode_vint(flags)
    if flags & 0x0001:
        # caller supplied extra_size + payload in payload
        pass
    if flags & 0x0002:
        header += encode_vint(len(data))
    header += payload
    return struct.pack("<I", zlib.crc32(bytes(header)) & 0xFFFFFFFF) + encode_vint(len(header)) + bytes(header) + data


class TestRar5Probe(unittest.TestCase):
    def make_rar5_file(self, *, encrypted=False, header_encrypted=False, unpacked=456):
        name = b"a.txt"
        if header_encrypted:
            crypt_block = make_rar5_block(4, 0, b"")
            return RAR5_MAGIC + crypt_block
        if encrypted:
            extra = encode_vint(2) + encode_vint(1) + b"\x00"
            flags = 0x0001
            payload = (
                encode_vint(extra_size := len(extra))
                + encode_vint(0)  # file flags
                + encode_vint(unpacked)
                + encode_vint(0)  # attrs
                + encode_vint(0)  # comp info store
                + encode_vint(1)  # host os
                + encode_vint(len(name))
                + name
                + extra
            )
            # 上面 payload 需要包含 extra_size 字段；构造顺序修正
            payload = (
                encode_vint(len(extra))
                + encode_vint(0)
                + encode_vint(unpacked)
                + encode_vint(0)
                + encode_vint(0)
                + encode_vint(1)
                + encode_vint(len(name))
                + name
                + extra
            )
            block = make_rar5_block(2, flags, payload)
        else:
            payload = (
                encode_vint(0)
                + encode_vint(unpacked)
                + encode_vint(0)
                + encode_vint(0)
                + encode_vint(1)
                + encode_vint(len(name))
                + name
            )
            block = make_rar5_block(2, 0, payload)
        end = make_rar5_block(5, 0, b"")
        return RAR5_MAGIC + block + end

    def test_rar5_plain_encrypted_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plain = root / "plain.rar"
            plain.write_bytes(self.make_rar5_file())
            info = probe_archive_paths([plain])
            self.assertEqual(info.format, ArchiveFormat.RAR5)
            self.assertEqual(info.encryption, EncryptionKind.NONE)
            self.assertEqual(info.file_count, 1)
            self.assertEqual(info.unpacked_size, 456)

            enc = root / "enc.rar"
            enc.write_bytes(self.make_rar5_file(encrypted=True))
            info_enc = probe_archive_paths([enc])
            self.assertEqual(info_enc.encryption, EncryptionKind.RAR5)
            self.assertFalse(info_enc.header_encrypted)

            hdr = root / "hdr.rar"
            hdr.write_bytes(self.make_rar5_file(header_encrypted=True))
            info_hdr = probe_archive_paths([hdr])
            self.assertEqual(info_hdr.encryption, EncryptionKind.RAR5)
            self.assertTrue(info_hdr.header_encrypted)


class Test7zProbe(unittest.TestCase):
    def test_7z_plain_and_aes_and_zstd(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plain = root / "plain.7z"
            plain.write_bytes(make_7z_file(make_7z_main_header(b"\x21")))
            info = probe_archive_paths([plain])
            self.assertEqual(info.format, ArchiveFormat.SEVEN_ZIP)
            self.assertEqual(info.encryption, EncryptionKind.NONE)
            self.assertEqual(info.file_count, 2)
            self.assertEqual(info.unpacked_size, 100)
            self.assertEqual(info.codec_ids, ("lzma2",))
            self.assertIsNone(info.quarantine_reason)

            aes = root / "aes.7z"
            aes.write_bytes(make_7z_file(make_7z_main_header(b"\x06\xf1\x07\x01")))
            info_aes = probe_archive_paths([aes])
            self.assertEqual(info_aes.encryption, EncryptionKind.SEVEN_ZIP_AES)
            self.assertFalse(info_aes.header_encrypted)
            self.assertIn("aes", info_aes.codec_ids)

            zstd = root / "zstd.7z"
            zstd.write_bytes(make_7z_file(make_7z_main_header(b"\x04\xf7\x11\x01")))
            info_zstd = probe_archive_paths([zstd])
            self.assertEqual(info_zstd.quarantine_reason, QuarantineReason.UNSUPPORTED_CODEC)
            self.assertIn("zstd", info_zstd.codec_ids)

    def test_7z_third_party_codecs_and_xchacha20_direct_only_support(self):
        cases = [
            ("zstd", b"\x04\xf7\x11\x01", "zstd", QuarantineReason.UNSUPPORTED_CODEC),
            ("brotli", b"\x04\xf7\x11\x02", "brotli", QuarantineReason.UNSUPPORTED_CODEC),
            ("lz4", b"\x04\xf7\x11\x04", "lz4", QuarantineReason.UNSUPPORTED_CODEC),
            ("lz5", b"\x04\xf7\x11\x05", "lz5", QuarantineReason.UNSUPPORTED_CODEC),
            ("lizard", b"\x04\xf7\x11\x06", "lizard", QuarantineReason.UNSUPPORTED_CODEC),
            ("xc", b"\x06\xf1\x07\x02", "xchacha20", QuarantineReason.UNSUPPORTED_ENCRYPTION),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, codec_id, expected_name, reason in cases:
                with self.subTest(name=name):
                    path = root / f"{name}.7z"
                    path.write_bytes(make_7z_file(make_7z_main_header(codec_id)))
                    unsupported = probe_archive_paths([path])
                    self.assertEqual(unsupported.quarantine_reason, reason)
                    self.assertIn(expected_name, unsupported.codec_ids)
                    supported = probe_archive_paths(
                        [path], supported_codecs={expected_name}
                    )
                    self.assertIsNone(supported.quarantine_reason)
                    self.assertIn(expected_name, supported.codec_ids)
                    if expected_name == "xchacha20":
                        self.assertEqual(supported.encryption, EncryptionKind.SEVEN_ZIP_AES)

    def test_7z_header_encrypted_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hdr.7z"
            aes_id = b"\x06\xf1\x07\x01"
            folder = encode_7z_num(1) + bytes([len(aes_id)]) + aes_id
            streams = (
                bytes([0x17])
                + bytes([0x06])
                + encode_7z_num(0)
                + encode_7z_num(1)
                + bytes([0x09])
                + encode_7z_num(0)
                + bytes([0x00])
                + bytes([0x07, 0x0B])
                + encode_7z_num(1)
                + bytes([0x00])
                + folder
                + bytes([0x0C])
                + encode_7z_num(10)
                + bytes([0x00, 0x00])
            )
            path.write_bytes(make_7z_file(streams))
            info = probe_archive_paths([path])
            self.assertEqual(info.encryption, EncryptionKind.SEVEN_ZIP_AES)
            self.assertTrue(info.header_encrypted)

    def test_7z_header_encrypted_with_compression_coder_not_quarantined(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hdr_multi.7z"
            aes_id = b"\x06\xf1\x07\x01"
            lzma_id = b"\x03\x01\x01"
            folder = bytearray()
            folder += encode_7z_num(2)  # 两个 coder：AES + LZMA1
            folder.append(len(aes_id))
            folder += aes_id
            folder.append(len(lzma_id))
            folder += lzma_id
            folder += encode_7z_num(1) + encode_7z_num(0)  # bind: coder1 输入来自 coder0 输出
            streams = bytearray()
            streams.append(0x17)
            streams += bytes([0x06]) + encode_7z_num(0) + encode_7z_num(1)
            streams += bytes([0x09]) + encode_7z_num(64) + bytes([0x00])
            streams += bytes([0x07, 0x0B]) + encode_7z_num(1) + bytes([0x00])
            streams += folder
            streams += bytes([0x0C]) + encode_7z_num(100) + encode_7z_num(200)
            # UnpackInfo 的 CRC 向量按 folder 计数（1 个），不是按 coder 输出流计数（2 个）
            streams += bytes([0x0A, 0x01]) + b"\x11\x22\x33\x44"
            streams += bytes([0x00, 0x00])
            path.write_bytes(make_7z_file(bytes(streams), prefix_data=b"\x00" * 64))
            info = probe_archive_paths([path])
            self.assertEqual(info.format, ArchiveFormat.SEVEN_ZIP)
            self.assertEqual(info.encryption, EncryptionKind.SEVEN_ZIP_AES)
            self.assertTrue(info.header_encrypted)
            self.assertEqual(info.codec_ids, ("aes", "lzma"))
            self.assertIsNone(info.quarantine_reason)

    def test_7z_encoded_lzma2_header_is_decoded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "encoded.7z"
            plain_header = make_7z_main_header(b"\x21", unpack_size=77, file_count=3)
            filters = [{"id": lzma.FILTER_LZMA2, "dict_size": 4096}]
            compressed = lzma.compress(plain_header, format=lzma.FORMAT_RAW, filters=filters)
            streams = bytearray()
            streams.append(0x17)
            # PackInfo
            streams.append(0x06)
            streams += encode_7z_num(0)
            streams += encode_7z_num(1)
            streams.append(0x09)
            streams += encode_7z_num(len(compressed))
            streams.append(0x00)
            # UnpackInfo: folder with LZMA2 codec + 1 byte props
            streams.append(0x07)
            streams.append(0x0B)
            streams += encode_7z_num(1)
            streams.append(0x00)
            streams += encode_7z_num(1)  # one coder
            streams.append(0x21)  # id size 1 + has attrs
            streams.append(0x21)  # LZMA2 id
            streams += encode_7z_num(1)
            streams.append(0x00)  # prop: dict 4096
            streams.append(0x0C)
            streams += encode_7z_num(len(plain_header))
            streams.append(0x00)
            streams.append(0x00)
            path.write_bytes(make_7z_file(bytes(streams), prefix_data=compressed))
            info = probe_archive_paths([path])
            self.assertEqual(info.format, ArchiveFormat.SEVEN_ZIP)
            self.assertEqual(info.encryption, EncryptionKind.NONE)
            self.assertEqual(info.file_count, 3)
            self.assertEqual(info.unpacked_size, 77)
            self.assertIsNone(info.quarantine_reason)

    def test_7z_bad_crc_is_corrupted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.7z"
            raw = bytearray(make_7z_file(make_7z_main_header(b"\x21")))
            raw[12] ^= 0xFF
            path.write_bytes(bytes(raw))
            info = probe_archive_paths([path])
            self.assertEqual(info.format, ArchiveFormat.SEVEN_ZIP)
            self.assertEqual(info.quarantine_reason, QuarantineReason.CORRUPTED)


if __name__ == "__main__":
    unittest.main()
