import gzip
import io
import lzma
import sys
import tarfile
import tempfile
import tracemalloc
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import SevenZipAdapter, run_process
from archrecover.inbox import (
    InboxParser,
    detect_source_kind,
    iter_source_candidates,
)
from archrecover.tool_manifest import SEVEN_ZIP_EXE


def make_zstd_file(path, data):
    from compression import zstd

    with zstd.open(path, "wb") as handle:
        handle.write(data)


class TestInboxParsing(unittest.TestCase):
    def test_txt_raw_bytes_preserved_bom_crlf_spaces_and_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = (
                b"\xef\xbb\xbf"
                + "  中文密码  \r\n".encode("utf-8")
                + b"bad\xff\xfe\x80bytes\n"
                + b"\x00tail-bytes\r\n"
                + b"\n"
            )
            path = root / "dict.txt"
            path.write_bytes(raw)
            self.assertEqual(detect_source_kind(path), "txt")
            candidates = list(iter_source_candidates(path))
            self.assertEqual(
                candidates,
                [
                    "  中文密码  ".encode("utf-8"),
                    b"bad\xff\xfe\x80bytes",
                    b"\x00tail-bytes",
                ],
            )

    def test_magic_detection_gz_xz_zst_zip_tar(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"one\ntwo\n" + b"\xff\xfe\n"
            gz = root / "d.gz"
            with gzip.open(gz, "wb") as handle:
                handle.write(payload)
            xz = root / "d.xz"
            with lzma.open(xz, "wb") as handle:
                handle.write(payload)
            zst = root / "d.zst"
            make_zstd_file(zst, payload)
            zip_path = root / "d.zip"
            with zipfile.ZipFile(zip_path, "w") as archive:
                archive.writestr("a.txt", b"zip-one\n")
                archive.writestr("b.txt", b"zip-two")
            tar_path = root / "d.tar"
            with tarfile.open(tar_path, "w") as archive:
                info = tarfile.TarInfo("t.txt")
                info.size = len(b"tar-one\ntar-two")
                archive.addfile(info, io.BytesIO(b"tar-one\ntar-two"))
            for path, expected_kind, expected in (
                (gz, "gz", [b"one", b"two", b"\xff\xfe"]),
                (xz, "xz", [b"one", b"two", b"\xff\xfe"]),
                (zst, "zst", [b"one", b"two", b"\xff\xfe"]),
                (zip_path, "zip", [b"zip-one", b"zip-two"]),
                (tar_path, "tar", [b"tar-one", b"tar-two"]),
            ):
                with self.subTest(kind=expected_kind):
                    self.assertEqual(detect_source_kind(path), expected_kind)
                    self.assertEqual(list(iter_source_candidates(path)), expected)

    def test_7z_dict_streamed_through_adapter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "inside.txt"
            source.write_bytes(b"seven-one\nseven-\xff-two\n")
            archive = root / "dict.7z"
            result = run_process(
                [SEVEN_ZIP_EXE, "a", "-t7z", str(archive), str(source)],
                cwd=root,
                timeout=60,
                tool_name="7z-create",
            )
            self.assertEqual(result.exit_code, 0, result.stderr_text)
            self.assertEqual(detect_source_kind(archive), "7z")
            candidates = list(
                iter_source_candidates(archive, sevenzip=SevenZipAdapter())
            )
            self.assertEqual(candidates, [b"seven-one", b"seven-\xff-two"])

    def test_inbox_parser_discovers_and_counts_and_streams_large_gzip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inbox = root / "inbox"
            inbox.mkdir()
            (inbox / "a.txt").write_bytes(b"one\ntwo\n")
            gz = inbox / "big.gz"
            with gzip.open(gz, "wb") as handle:
                for index in range(100000):
                    handle.write(b"candidate-%08d-padding-padding\n" % index)
            parser = InboxParser(inbox)
            sources = parser.discover()
            self.assertEqual({source.kind for source in sources}, {"txt", "gz"})
            self.assertEqual(len(sources), 2)
            tracemalloc.start()
            try:
                count = 0
                for _candidate in parser.iter_file(gz):
                    count += 1
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(count, 100000)
            self.assertLess(peak, 8 * 1024 * 1024)
            scan = parser.scan()
            self.assertEqual(scan.candidate_count, 100002)


if __name__ == "__main__":
    unittest.main()
