import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SAMPLES = ROOT / "fixtures" / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.domain import ArchiveStatus
from archrecover.postprocess import FULL_PATH_BUDGET, Postprocessor
from archrecover.probe import probe_archive_paths
from archrecover.runlog import RunLog
from archrecover.scanner import scan_directory
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore


def make_config(root, policy="strip_same_root", extract_name="extract"):
    target = root / "target"
    extract = root / extract_name
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(nested_policy=policy),
    )


def make_simple_zip(path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)


def make_gbk_zip(path):
    name = "中文文件.txt".encode("gbk")
    data = b"gbk-content"
    crc = zlib.crc32(data) & 0xFFFFFFFF
    local = struct.pack(
        "<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, crc, len(data), len(data), len(name), 0
    ) + name + data
    central = struct.pack(
        "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, crc,
        len(data), len(data), len(name), 0, 0, 0, 0, 0, 0
    ) + name
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
    path.write_bytes(local + central + eocd)


def make_crc_bad_zip(path):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("data.txt", "ABCDEFGHIJ")
    raw = bytearray(path.read_bytes())
    name_len = int.from_bytes(raw[26:28], "little")
    extra_len = int.from_bytes(raw[28:30], "little")
    data_offset = 30 + name_len + extra_len
    raw[data_offset] ^= 0xFF
    path.write_bytes(bytes(raw))


def archive_id_of(store, filename):
    for row in store.list_archives():
        for item in store.list_archive_paths(row["id"]):
            if Path(item["path"]).name == filename and int(item.get("is_duplicate", 0)) == 0:
                return str(row["id"])
    raise AssertionError("未找到归档 " + filename)


class TestPostprocessorIntegration(unittest.TestCase):
    def test_end_to_end_delete_modes_policy_and_duplicate_copy_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = root / "target"
            for filename in ("enc_zipcrypto.zip", "plain.zip", "corrupt.zip"):
                shutil.copyfile(SAMPLES / filename, target / filename)
            # 同一加密包的重复副本（原包删除后重复副本仍保留）
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "dup_enc_b.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="e2e-post",
                        enable_postprocess=True,
                        delete_ask_handler=lambda pending: "permanent",
                    ).run()
                    self.assertEqual(summary.errors, ())
                    self.assertIsNotNone(summary.postprocess)
                    self.assertEqual(summary.postprocess["done"], 1)
                    # 无加密包默认不批量解压，保持 READY 且原包不动
                    self.assertEqual(store.get_archive(archive_id_of(store, "plain.zip"))["status"], "READY")
                    self.assertTrue((target / "plain.zip").exists())
                    self.assertEqual(store.get_archive(archive_id_of(store, "corrupt.zip"))["status"], "QUARANTINED")
                    # 加密包原包已删、重复副本保留（按文件名排序 dup_enc_b.zip 先登记为原包、enc_zipcrypto.zip 为重复副本）
                    exists_pair = [
                        (target / "dup_enc_b.zip").exists(),
                        (target / "enc_zipcrypto.zip").exists(),
                    ]
                    self.assertEqual(exists_pair.count(True), 1)
                    self.assertEqual(exists_pair.count(False), 1)
                    self.assertTrue((target / "corrupt.zip").exists())
                    extract = Path(summary.output_dir)
                    self.assertRegex(
                        extract.name, r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$"
                    )
                    self.assertEqual(len(list(extract.rglob("known_payload.txt"))), 1)
                    self.assertEqual(len(list(extract.rglob("hello.txt"))), 0)
                    hits_text = (runlog.run_dir / "hits.log").read_text(encoding="utf-8")
                    self.assertIn("ArchiveDeleted", hits_text)
                    log_text = ""
                    for path in runlog.run_dir.rglob("*"):
                        if path.is_file():
                            log_text += path.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("TestPass123", log_text)

    def test_policy_keep_and_flatten_via_postprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for policy in ("keep", "flatten"):
                with self.subTest(policy=policy):
                    config = make_config(root, policy=policy, extract_name="extract_" + policy)
                    archive_path = root / "target" / ("pol_" + policy + ".zip")
                    make_simple_zip(archive_path, [("outer/root/a.txt", b"a")])
                    with StateStore(root / ("state_" + policy + ".db")) as store:
                        with RunLog(root / ("logs_" + policy), config=config) as runlog:
                            scan_directory(
                                config.paths.target_dir,
                                project_root=root,
                                store=store,
                                runlog=runlog,
                                run_id="p",
                            )
                            post = Postprocessor(config, store, project_root=root, runlog=runlog).process_all("p")
                            self.assertEqual(post.done, 1)
                            final_root = Path(post.results[0].extracted_to)
                            if policy == "keep":
                                self.assertTrue((final_root / "outer" / "root" / "a.txt").is_file())
                            else:
                                self.assertTrue((final_root / "a.txt").is_file())
                    if archive_path.exists():
                        archive_path.unlink()

    def test_space_insufficient_suspends_and_keeps_archive_and_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            archive_path = root / "target" / "enc_zipcrypto.zip"
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", archive_path)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan = scan_directory(
                        config.paths.target_dir, project_root=root, store=store, runlog=runlog, run_id="space"
                    )
                    aid = scan.findings[0].info.archive_id
                    store.transition_archive(aid, ArchiveStatus.CRACKING, reason="test")
                    hash_id = store.add_hash(aid, 17200, b"space-test-hash", "test")
                    store.record_verified_hit(aid, hash_id, b"TestPass123", __import__("archrecover.domain", fromlist=["CandidateLayer"]).CandidateLayer.USER_BOOK, "pass", run_id="space")
                    post = Postprocessor(
                        config, store, project_root=root, runlog=runlog, space_margin_bytes=10**18
                    ).process_all("space")
                    self.assertEqual(post.suspended, 1)
                    self.assertEqual(post.done, 0)
                    self.assertTrue(archive_path.is_file())
                    self.assertEqual(store.get_archive(aid)["status"], "SUSPENDED_SPACE")
                    self.assertIsNotNone(store.get_verified_solution(aid))
                    self.assertEqual(len(list((root / "extract").rglob("enc_zipcrypto"))), 0)

    def test_path_traversal_blocked_and_archive_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            archive_path = root / "target" / "evil.zip"
            make_simple_zip(archive_path, [("../evil.txt", b"evil")])
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store, runlog=runlog, run_id="traversal"
                    )
                    post = Postprocessor(config, store, project_root=root, runlog=runlog).process_all("traversal")
                    self.assertEqual(post.failed, 1)
                    self.assertTrue(archive_path.is_file())
                    self.assertFalse((root / "evil.txt").exists())
                    self.assertEqual(
                        len(list(Path(config.paths.extract_dir).rglob("evil.txt"))), 0
                    )
                    self.assertEqual(store.get_archive(archive_id_of(store, "evil.zip"))["status"], "FAILED")

    def test_illegal_names_case_conflict_long_name_and_gbk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            names_zip = root / "target" / "names.zip"
            long_name = "a" * 240 + ".txt"
            make_simple_zip(
                names_zip,
                [
                    ("bad<name>.txt", b"bad"),
                    ("CON.txt", b"con"),
                    ("trail. ", b"trail"),
                    ("Case.txt", b"case1"),
                    ("case.txt", b"case2"),
                    ("中文.txt", b"cn"),
                    (long_name, b"long"),
                ],
            )
            gbk_zip = root / "target" / "gbk.zip"
            make_gbk_zip(gbk_zip)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store, runlog=runlog, run_id="names"
                    )
                    post = Postprocessor(config, store, project_root=root, runlog=runlog).process_all("names")
                    self.assertEqual(post.done, 2, post.to_dict())
                    self.assertEqual(post.failed, 0)
                    names_result = next(
                        item for item in post.results
                        if item.extracted_to and Path(item.extracted_to).name == "names"
                    )
                    names_out = Path(names_result.extracted_to)
                    self.assertRegex(
                        names_out.parent.name, r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$"
                    )
                    self.assertTrue((names_out / "bad_name_.txt").is_file())
                    self.assertTrue((names_out / "_CON.txt").is_file())
                    self.assertTrue((names_out / "trail").is_file())
                    self.assertTrue((names_out / "Case.txt").is_file())
                    self.assertTrue((names_out / "case~2.txt").is_file())
                    self.assertTrue((names_out / "中文.txt").is_file())
                    long_files = [p for p in names_out.iterdir() if p.name.startswith("aaaa")]
                    self.assertEqual(len(long_files), 1)
                    self.assertLessEqual(len(str(long_files[0])), FULL_PATH_BUDGET)
                    self.assertTrue(any("long_path" in r.reason for r in names_result.renames))
                    gbk_result = next(
                        item for item in post.results
                        if item.extracted_to and Path(item.extracted_to).name == "gbk"
                    )
                    gbk_out = Path(gbk_result.extracted_to)
                    self.assertTrue((gbk_out / "中文文件.txt").is_file())
                    renames = store.list_rename_map(archive_id_of(store, "names.zip"))
                    self.assertTrue(any("reserved_name" in item["reason"] for item in renames))
                    self.assertTrue(any("conflict" in item["reason"] for item in renames))

    def test_crc_extract_failure_keeps_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            archive_path = root / "target" / "badcrc.zip"
            make_crc_bad_zip(archive_path)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store, runlog=runlog, run_id="crc"
                    )
                    post = Postprocessor(config, store, project_root=root, runlog=runlog).process_all("crc")
                    self.assertEqual(post.done, 0)
                    self.assertEqual(post.failed, 1)
                    self.assertTrue(archive_path.is_file())
                    self.assertEqual(store.get_archive(archive_id_of(store, "badcrc.zip"))["status"], "FAILED")

    def test_stale_staging_recovered_and_reprocessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            archive_path = root / "target" / "plain.zip"
            make_simple_zip(archive_path, [("a.txt", b"a")])
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store, runlog=runlog, run_id="stale"
                    )
                    aid = archive_id_of(store, "plain.zip")
                    store.transition_archive(aid, ArchiveStatus.EXTRACTING, reason="crash")
                    staging = root / "extract" / ".archrecover_staging" / aid
                    staging.mkdir(parents=True)
                    (staging / "junk.tmp").write_bytes(b"junk")
                    post = Postprocessor(config, store, project_root=root, runlog=runlog).process_all("stale")
                    self.assertEqual(post.recovered_staging, 1)
                    self.assertEqual(post.done, 1)
                    self.assertFalse(staging.exists())
                    self.assertEqual(store.get_archive(aid)["status"], "DONE")
                    extracted_root = Path(post.results[0].extracted_to)
                    self.assertTrue((extracted_root / "a.txt").is_file())
                    self.assertTrue(archive_path.exists())

    def test_nested_unencrypted_recursive_and_depth_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            inner_path = root / "inner_src.zip"
            make_simple_zip(inner_path, [("inside.txt", b"inside")])
            outer_path = root / "target" / "outer.zip"
            with zipfile.ZipFile(outer_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(inner_path, "inner.zip")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store, runlog=runlog, run_id="nested"
                    )
                    post = Postprocessor(
                        config, store, project_root=root, runlog=runlog, max_nesting_depth=5
                    ).process_all("nested")
                    self.assertEqual(post.done, 2, post.to_dict())
                    self.assertEqual(post.nested_registered, 1)
                    outer_result = next(
                        item for item in post.results
                        if item.extracted_to and Path(item.extracted_to).name == "outer"
                    )
                    inner_result = next(
                        item for item in post.results
                        if item.extracted_to and Path(item.extracted_to).name == "inner"
                    )
                    outer_dir = Path(outer_result.extracted_to)
                    inner_dir = Path(inner_result.extracted_to)
                    self.assertEqual(outer_dir.parent, inner_dir.parent)
                    self.assertRegex(
                        outer_dir.parent.name, r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$"
                    )
                    self.assertTrue((outer_dir / "inner.zip").is_file())
                    self.assertTrue((inner_dir / "inside.txt").is_file())
                    inner_aid = archive_id_of(store, "inner.zip")
                    self.assertEqual(store.get_archive(inner_aid)["status"], "DONE")
                    self.assertEqual(store.get_archive_nesting(inner_aid)["depth"], 1)

            root2 = Path(tmp) / "limit"
            root2.mkdir()
            config2 = make_config(root2)
            outer2 = root2 / "target" / "outer.zip"
            with zipfile.ZipFile(outer2, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(inner_path, "inner.zip")
            with StateStore(root2 / "state.db") as store2:
                with RunLog(root2 / "logs", config=config2) as runlog2:
                    scan_directory(
                        config2.paths.target_dir, project_root=root2, store=store2, runlog=runlog2, run_id="limit"
                    )
                    post2 = Postprocessor(
                        config2, store2, project_root=root2, runlog=runlog2, max_nesting_depth=0
                    ).process_all("limit")
                    self.assertEqual(post2.done, 1)
                    inner_aid = archive_id_of(store2, "inner.zip")
                    self.assertEqual(store2.get_archive(inner_aid)["status"], "QUARANTINED")
                    outer2_dir = Path(post2.results[0].extracted_to)
                    self.assertTrue((outer2_dir / "inner.zip").is_file())

    def test_nested_encrypted_cracked_and_postprocessed_by_scheduler(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            outer_path = root / "target" / "outer_enc.zip"
            with zipfile.ZipFile(outer_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(SAMPLES / "enc_zipcrypto.zip", "inner_enc.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            calls = []

            def handler(pending):
                calls.append(pending)
                return "permanent"

            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="nested-enc",
                        enable_postprocess=True,
                        include_unencrypted_postprocess=True,
                        delete_ask_handler=handler,
                    ).run()
                    self.assertEqual(summary.errors, ())
                    statuses = {
                        Path(store.list_archive_paths(row["id"])[0]["path"]).name: row["status"]
                        for row in store.list_archives()
                    }
                    self.assertEqual(statuses["outer_enc.zip"], "DONE")
                    self.assertEqual(statuses["inner_enc.zip"], "DONE")
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(len(calls[0]), 2)
                    out = Path(summary.output_dir)
                    self.assertRegex(out.name, r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$")
                    self.assertTrue((out / "inner_enc" / "known_payload.txt").is_file())
                    self.assertFalse((out / "outer_enc" / "inner_enc.zip").exists())
                    self.assertFalse(outer_path.exists())


if __name__ == "__main__":
    unittest.main()
