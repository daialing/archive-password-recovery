import ctypes
import json
import os
import sys
import tempfile
import time
import tracemalloc
import unittest
import zipfile
import zlib
import struct
from pathlib import Path

from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.domain import ArchiveFormat, ArchiveInfo, ArchiveStatus, CandidateLayer, EncryptionKind, HashRecord
from archrecover.probe import SEVEN_ZIP_MAGIC, detect_magic_format, read_head_bytes
from archrecover.scanner import (
    group_volume_files,
    parse_volume_name,
    scan_directory,
    write_scan_report,
)
from archrecover.store import StateStore


def make_zip(path, content=b"zip-content"):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("data.txt", content)


def encode_7z_num(value):
    if value < 0x80:
        return bytes([value])
    for n in range(1, 9):
        if value < (1 << (7 * n + 7)):
            prefix = (0xFF << (8 - n)) & 0xFF
            high = value >> (8 * n)
            low = (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
            return bytes([prefix | high]) + low
    raise ValueError(value)


def make_sparse_7z(path, total_size):
    """创建逻辑大小约 total_size 的稀疏 7z：明文头只含 FilesInfo，不占实体空间。"""
    header = bytes([0x01, 0x05, 0x01, 0x00])
    next_offset = total_size - 32 - len(header)
    next_crc = zlib.crc32(header) & 0xFFFFFFFF
    tail = struct.pack("<QQL", next_offset, len(header), next_crc)
    start_crc = zlib.crc32(tail) & 0xFFFFFFFF
    signature = (
        SEVEN_ZIP_MAGIC
        + b"\x00\x04"
        + struct.pack("<I", start_crc)
        + tail
    )
    if sys.platform == "win32":
        GENERIC_WRITE = 0x40000000
        CREATE_ALWAYS = 2
        FILE_ATTRIBUTE_NORMAL = 0x80
        FSCTL_SET_SPARSE = 0x000900C4
        FILE_BEGIN = 0
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        handle = kernel32.CreateFileW(
            str(path), GENERIC_WRITE, 0, None, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, None
        )
        if handle in (None, ctypes.c_void_p(-1).value):
            raise OSError("CreateFileW failed")
        try:
            returned = ctypes.c_ulong(0)
            ok = kernel32.DeviceIoControl(
                ctypes.c_void_p(handle),
                FSCTL_SET_SPARSE,
                None,
                0,
                None,
                0,
                ctypes.byref(returned),
                None,
            )
            if not ok:
                raise OSError("FSCTL_SET_SPARSE failed")
            kernel32.SetFilePointerEx.argtypes = [
                ctypes.c_void_p,
                ctypes.c_longlong,
                ctypes.c_void_p,
                ctypes.c_uint32,
            ]
            if not kernel32.SetFilePointerEx(
                ctypes.c_void_p(handle), total_size, None, FILE_BEGIN
            ):
                raise OSError("SetFilePointerEx failed")
            if not kernel32.SetEndOfFile(ctypes.c_void_p(handle)):
                raise OSError("SetEndOfFile failed")
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    else:
        with path.open("wb") as handle:
            handle.seek(total_size - 1)
            handle.write(b"\x00")
    with path.open("r+b") as handle:
        handle.write(signature)
        handle.seek(total_size - len(header))
        handle.write(header)


class TestVolumeGrouping(unittest.TestCase):
    def test_movie_and_movie2_do_not_cross_group(self):
        paths = [
            Path("D:/x/movie.001"),
            Path("D:/x/movie.002"),
            Path("D:/x/movie2.001"),
            Path("D:/x/movie2.002"),
        ]
        groups, singles = group_volume_files(paths)
        self.assertEqual(singles, [])
        by_key = {group.key: group for group in groups}
        self.assertEqual(set(by_key), {"movie", "movie2"})
        self.assertEqual([p.name for p in by_key["movie"].paths], ["movie.001", "movie.002"])
        self.assertEqual([p.name for p in by_key["movie2"].paths], ["movie2.001", "movie2.002"])
        self.assertTrue(by_key["movie"].is_complete)
        self.assertTrue(by_key["movie2"].is_complete)

    def test_all_supported_volume_naming_patterns(self):
        cases = [
            ("name.001", "name", 1, 1),
            ("name.002", "name", 2, 1),
            ("name.7z.001", "name.7z", 1, 1),
            ("name.zip.001", "name.zip", 1, 1),
            ("name.rar.001", "name.rar", 1, 1),
            ("name.part1.rar", "name.rar", 1, 1),
            ("name.part02.rar", "name.rar", 2, 1),
            ("name.r00", "name.rar", 1, 0),
            ("name.r01", "name.rar", 2, 0),
            ("name.z01", "name.zip", 1, 0),
            ("name.z02", "name.zip", 2, 0),
        ]
        for filename, key, index, expected_start in cases:
            with self.subTest(filename=filename):
                info = parse_volume_name(Path(filename))
                self.assertIsNotNone(info)
                self.assertEqual(info.group_key, key)
                self.assertEqual(info.index, index)
                self.assertEqual(info.expected_start, expected_start)

    def test_missing_and_duplicate_volume_numbers(self):
        groups, _ = group_volume_files(
            [Path("m.zip.001"), Path("m.zip.003"), Path("m.zip.003")]
        )
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].missing_indices, (2,))
        self.assertEqual(groups[0].duplicate_indices, (3,))
        self.assertFalse(groups[0].is_complete)

    def test_old_style_companion_main_volume(self):
        paths = [
            Path("D:/x/old.rar"),
            Path("D:/x/old.r00"),
            Path("D:/x/old.r01"),
        ]
        groups, singles = group_volume_files(paths)
        self.assertEqual(singles, [])
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual([p.name for p in group.paths], ["old.rar", "old.r00", "old.r01"])
        self.assertTrue(group.is_complete)


class TestScannerBehavior(unittest.TestCase):
    def test_magic_recognition_ignores_extension_and_handles_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_zip(root / "noext", b"no-extension")
            make_zip(root / "weird.xyz", b"weird-suffix")
            make_zip(root / "fake.rar", b"rar-name-but-zip")
            (root / "notes.txt").write_text("not archive", encoding="utf-8")
            result = scan_directory(root, project_root=root)
            by_name = {item.primary_path.name: item for item in result.findings}
            self.assertEqual(set(by_name), {"noext", "weird.xyz", "fake.rar"})
            self.assertTrue(by_name["noext"].no_suffix)
            self.assertFalse(by_name["noext"].info.extension_mismatch)
            self.assertTrue(by_name["weird.xyz"].info.extension_mismatch)
            self.assertTrue(by_name["fake.rar"].info.extension_mismatch)
            self.assertEqual(by_name["fake.rar"].info.format, ArchiveFormat.ZIP)
            self.assertEqual(result.total_files_seen, 4)
            summary = result.summary()
            self.assertEqual(summary["archive_count"], 3)
            self.assertEqual(summary["no_suffix_count"], 1)
            self.assertEqual(summary["extension_mismatch_count"], 2)

    def test_skip_script_own_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            project_root = Path(tmp)
            for folder in ("data", "tools", "logs", "pass", "inbox"):
                directory = project_root / folder
                directory.mkdir()
                make_zip(directory / f"inside_{folder}.zip", folder.encode())
            target_dir = project_root / "target"
            target_dir.mkdir()
            make_zip(target_dir / "real.zip", b"real")
            result = scan_directory(project_root, project_root=project_root)
            self.assertEqual(
                [item.primary_path.name for item in result.findings],
                ["real.zip"],
            )
            self.assertEqual(len(result.skipped_directories), 5)

    def test_corrupt_truncated_and_volume_missing_reasons(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_zip = root / "bad.zip"
            bad_zip.write_bytes(make_zip_bytes_for_corrupt())
            missing_1 = root / "missing.zip.001"
            missing_3 = root / "missing.zip.003"
            missing_1.write_bytes(make_zip_bytes_for_corrupt()[:5])
            missing_3.write_bytes(b"xx")
            result = scan_directory(root, project_root=root)
            by_name = {item.primary_path.name: item for item in result.findings}
            self.assertEqual(
                by_name["bad.zip"].info.quarantine_reason.value, "CORRUPTED"
            )
            self.assertEqual(
                by_name["missing.zip.001"].info.quarantine_reason.value,
                "MISSING_VOLUME",
            )
            self.assertIn("缺卷", by_name["missing.zip.001"].detail)
            summary = result.summary()
            self.assertEqual(summary["quarantine_reasons"]["CORRUPTED"], 1)
            self.assertEqual(summary["quarantine_reasons"]["MISSING_VOLUME"], 1)

    def test_same_name_different_content_not_merged_and_duplicate_merged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a").mkdir()
            (root / "b").mkdir()
            make_zip(root / "a" / "same.zip", b"content-a")
            make_zip(root / "b" / "same.zip", b"content-b")
            make_zip(root / "dup1.zip", b"duplicate")
            make_zip(root / "dup2.zip", b"duplicate")
            result = scan_directory(root, project_root=root)
            self.assertEqual(len(result.findings), 4)
            self.assertEqual(len(result.duplicate_groups), 1)
            dup_group = set(result.duplicate_groups[0])
            self.assertEqual(dup_group, {"dup1.zip", "dup2.zip"})
            same_a = next(item for item in result.findings if item.relative_path == "a/same.zip")
            same_b = next(item for item in result.findings if item.relative_path == "b/same.zip")
            self.assertNotEqual(same_a.info.fingerprint, same_b.info.fingerprint)
            dup1 = next(item for item in result.findings if item.primary_path.name == "dup1.zip")
            dup2 = next(item for item in result.findings if item.primary_path.name == "dup2.zip")
            self.assertEqual(dup1.info.fingerprint, dup2.info.fingerprint)

    def test_scan_registers_into_state_store_and_report_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            make_zip(target / "plain.zip", b"plain-register")
            make_zip(target / "dup1.zip", b"dup-register")
            make_zip(target / "dup2.zip", b"dup-register")
            corrupt = target / "corrupt.zip"
            corrupt.write_bytes(b"PK\x03\x04" + b"\x00" * 4)
            db_path = root / "state.db"
            with StateStore(db_path) as store:
                result = scan_directory(
                    target,
                    project_root=root,
                    store=store,
                    run_id="scan-run",
                )
                statuses = {}
                for item in result.findings:
                    row = store.get_archive(item.info.archive_id)
                    self.assertIsNotNone(row)
                    statuses[item.primary_path.name] = row["status"]
                self.assertEqual(statuses["plain.zip"], "READY")
                self.assertEqual(statuses["corrupt.zip"], "QUARANTINED")
                self.assertEqual(statuses["dup1.zip"], "READY")
                self.assertEqual(statuses["dup2.zip"], "DUPLICATE")
                dup2_row = next(
                    store.get_archive(item.info.archive_id)
                    for item in result.findings
                    if item.primary_path.name == "dup2.zip"
                )
                self.assertEqual(dup2_row["status"], "DUPLICATE")
                paths_original = store.list_archive_paths(
                    next(
                        item.info.archive_id
                        for item in result.findings
                        if item.primary_path.name == "dup1.zip"
                    )
                )
                self.assertTrue(any(p["is_duplicate"] == 1 for p in paths_original))

                report_path = root / "reports" / "scan.json"
                write_scan_report(result, report_path)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["archive_count"], 4)
                self.assertEqual(report["quarantined_count"], 1)
                self.assertEqual(report["duplicate_count"], 1)
                self.assertIn("entries", report)

    def test_symlink_not_followed_when_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            make_zip(outside / "hidden.zip", b"outside")
            try:
                os.symlink(outside, root / "link", target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"当前环境无法创建符号链接：{exc}")
            result = scan_directory(root, project_root=root)
            self.assertEqual(result.findings, ())

    def test_parallel_scan_matches_single_thread_and_never_full_hashes_plain_files(self):
        import shutil

        import archrecover.scanner as scanner_module

        samples = ROOT / "fixtures" / "samples"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(6):
                sub = root / f"dir{index % 3}" / f"sub{index}"
                sub.mkdir(parents=True, exist_ok=True)
                for number in range(120):
                    (sub / f"note_{number}.txt").write_text(
                        f"ordinary file {index}-{number}", encoding="utf-8"
                    )
            (root / "fake.zip").write_bytes(b"not an archive at all" * 20)
            (root / "bad.zip").write_bytes(make_zip_bytes_for_corrupt())
            shutil.copyfile(samples / "enc_zipcrypto.zip", root / "known1.zip")
            shutil.copyfile(samples / "enc_aes256.zip", root / "dir1" / "known2.zip")
            single = scan_directory(root, project_root=root, worker_count=1)
            calls = []
            original = scanner_module.compute_file_fingerprint

            def spy(path, *args, **kwargs):
                calls.append(Path(path).name)
                return original(path, *args, **kwargs)

            with mock.patch.object(scanner_module, "compute_file_fingerprint", spy):
                parallel = scan_directory(root, project_root=root, worker_count=6)

            def fingerprint_summary(result):
                return [
                    (
                        item.relative_path,
                        item.info.format.value,
                        item.info.encryption.value,
                        item.info.codec_ids,
                        item.info.fingerprint,
                        item.info.quarantine_reason.value if item.info.quarantine_reason else None,
                        item.no_suffix,
                        item.detail,
                    )
                    for item in result.findings
                ]

            single_summary = single.summary()
            parallel_summary = parallel.summary()
            single_summary.pop("entries", None)
            parallel_summary.pop("entries", None)
            self.assertEqual(single_summary, parallel_summary)
            self.assertEqual(fingerprint_summary(single), fingerprint_summary(parallel))
            self.assertEqual(single.total_files_seen, parallel.total_files_seen)
            self.assertEqual(len(single.findings), len(parallel.findings))
            self.assertGreaterEqual(single.total_files_seen, 724)
            self.assertNotIn("note_0.txt", calls)
            self.assertNotIn("fake.zip", calls)
            self.assertIn("known1.zip", calls)
            self.assertIn("known2.zip", calls)
            fake = next(item for item in parallel.findings if item.primary_path.name == "fake.zip")
            self.assertEqual(fake.info.fingerprint[:8], "head-v1:")

    def test_large_sparse_archive_scan_memory_is_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            big = root / "huge.7z"
            total_size = 12 * 1024 * 1024 * 1024 + 4096
            try:
                make_sparse_7z(big, total_size)
            except OSError as exc:
                self.skipTest(f"当前文件系统不支持稀疏文件：{exc}")
            self.assertEqual(big.stat().st_size, total_size)
            tracemalloc.start()
            start = time.monotonic()
            try:
                result = scan_directory(root, project_root=root)
                elapsed = time.monotonic() - start
                _current, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(len(result.findings), 1)
            info = result.findings[0].info
            self.assertEqual(info.format, ArchiveFormat.SEVEN_ZIP)
            self.assertEqual(info.total_size, total_size)
            self.assertEqual(info.file_count, 1)
            self.assertTrue(info.fingerprint.startswith("sha256-sample-v1:"))
            self.assertLess(peak, 32 * 1024 * 1024)
            self.assertLess(elapsed, 15.0)


def make_zip_bytes_for_corrupt():
    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("x.txt", "corrupt me")
    return buffer.getvalue()[:12]


if __name__ == "__main__":
    unittest.main()
