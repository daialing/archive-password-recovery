import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SAMPLES = ROOT / "fixtures" / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import AppConfig, PathsConfig
from archrecover.domain import ArchiveStatus, CandidateLayer, EncryptionKind
from archrecover.events import EventBus
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore


def make_config(root: Path) -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract))
    )


def archive_status_by_name(store: StateStore) -> dict[str, str]:
    result = {}
    for row in store.list_archives():
        paths = store.list_archive_paths(row["id"])
        for item in paths:
            if int(item.get("is_duplicate", 0)) == 0:
                result[Path(item["path"]).name] = row["status"]
                break
    return result


class TestSchedulerDefaultPass(unittest.TestCase):
    def test_end_to_end_mixed_fixture_only_pass_then_resume_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = root / "target"
            for filename in (
                "enc_zipcrypto.zip",
                "enc_zipcrypto_dbonly.zip",
                "plain.zip",
                "corrupt.zip",
                "dup_a.zip",
                "dup_b.zip",
            ):
                shutil.copyfile(SAMPLES / filename, target / filename)
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_bytes(
                b"\xef\xbb\xbf"
                + b"wrongPass123\r\n"
                + b"TestPass123\r\n"
                + b"bad\xffline\r\n"
            )
            # 密码库与 inbox 中预置正确密码，默认配置绝不能被读取或使用
            password_db = root / "data" / "password_db"
            password_db.mkdir(parents=True)
            (password_db / "top.txt").write_text("DbOnlyPass456\n", encoding="utf-8")
            (root / "inbox").mkdir()
            (root / "inbox" / "dict.txt").write_text("DbOnlyPass456\n", encoding="utf-8")

            events = []
            bus = EventBus()
            bus.subscribe(lambda event: events.append(event))
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scheduler = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        event_bus=bus,
                        run_id="run-e2e",
                    )
                    summary = scheduler.run()
                    self.assertFalse(summary.pass_empty)
                    self.assertEqual(summary.pass_candidates, 2)
                    self.assertEqual(summary.pass_invalid_lines, 1)
                    self.assertTrue(any("非法 UTF-8" in item for item in summary.warnings))
                    self.assertEqual(summary.groups_processed, 1)
                    self.assertEqual(summary.pass_hits, 1)
                    self.assertEqual(summary.solved, 1)
                    self.assertEqual(summary.unsolved, 1)
                    self.assertEqual(summary.quarantined, 1)
                    self.assertEqual(summary.duplicates, 1)
                    self.assertEqual(summary.unencrypted, 2)
                    self.assertFalse(summary.deep_enabled)
                    self.assertEqual(summary.layers_used, ("USER_BOOK",))
                    self.assertIsNone(summary.stopped_reason)
                    self.assertEqual(summary.errors, ())

                    statuses = archive_status_by_name(store)
                    self.assertEqual(statuses["enc_zipcrypto.zip"], "SOLVED")
                    self.assertEqual(statuses["enc_zipcrypto_dbonly.zip"], "CRACKING")
                    self.assertEqual(statuses["plain.zip"], "READY")
                    self.assertEqual(statuses["corrupt.zip"], "QUARANTINED")
                    self.assertEqual(statuses["dup_a.zip"], "READY")
                    self.assertEqual(statuses["dup_b.zip"], "DUPLICATE")

                    # 正确密码来自 pass；密码库中仅存在的密码未使用
                    solved_archive = next(
                        row
                        for row in store.list_archives()
                        if row["status"] == "SOLVED"
                    )
                    solutions = store.lookup_known_solution(
                        store.list_hashes(solved_archive["id"])[0]["normalized_hash"]
                    )
                    self.assertIsNotNone(solutions)
                    self.assertEqual(solutions["password"], b"TestPass123")
                    self.assertEqual(solutions["layer"], "USER_BOOK")
                    dbonly_archive = next(
                        row
                        for row in store.list_archives()
                        if row["status"] == "CRACKING"
                    )
                    dbonly_hashes = store.list_hashes(dbonly_archive["id"])
                    if dbonly_hashes:
                        self.assertIsNone(
                            store.lookup_known_password(
                                dbonly_hashes[0]["normalized_hash"]
                            )
                        )

                    # 本批不得解压/删包
                    for filename in (
                        "enc_zipcrypto.zip",
                        "enc_zipcrypto_dbonly.zip",
                        "plain.zip",
                        "corrupt.zip",
                    ):
                        self.assertTrue((target / filename).is_file())
                    self.assertFalse((root / "extract").exists() and any((root / "extract").iterdir()))

                    # 日志不得含完整密码
                    log_text = ""
                    for path in runlog.run_dir.rglob("*"):
                        if path.is_file():
                            log_text += path.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("TestPass123", log_text)
                    self.assertNotIn("DbOnlyPass456", log_text)
                    self.assertNotIn("wrongPass123", log_text)

                    event_names = [type(event).__name__ for event in events]
                    self.assertIn("RunStarted", event_names)
                    self.assertIn("StageStarted", event_names)
                    self.assertIn("StageFinished", event_names)
                    self.assertIn("HitFound", event_names)
                    self.assertIn("VerifyFinished", event_names)
                    self.assertIn("RunFinished", event_names)

                    # 断点恢复：第二次运行不重跑已完成组，不再调用 hashcat
                    with RunLog(root / "logs", config=config) as runlog2:
                        scheduler2 = Scheduler(
                            config,
                            project_root=root,
                            pass_dir=pass_dir,
                            store=store,
                            runlog=runlog2,
                            run_id="run-resume",
                        )
                        summary2 = scheduler2.run()
                    self.assertEqual(summary2.groups_processed, 0)
                    self.assertEqual(summary2.pass_hits, 0)
                    self.assertGreaterEqual(summary2.groups_skipped_resumed, 1)

    def test_pass_empty_warns_and_stops_without_deep_layer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            shutil.copyfile(
                SAMPLES / "enc_zipcrypto.zip", root / "target" / "enc_zipcrypto.zip"
            )
            pass_dir = root / "pass"
            pass_dir.mkdir()
            # 密码库里有正确密码也不能在 pass 为空时被偷跑
            (root / "data").mkdir()
            (root / "data" / "merged.bin").write_bytes(b"TestPass123\n")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scheduler = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="run-pass-empty",
                    )
                    summary = scheduler.run()
                    self.assertTrue(summary.pass_empty)
                    self.assertEqual(summary.stopped_reason, "pass_empty")
                    self.assertEqual(summary.groups_processed, 0)
                    self.assertEqual(summary.pass_hits, 0)
                    self.assertEqual(summary.solved, 0)
                    self.assertEqual(summary.layers_used, ())
                    self.assertFalse(summary.deep_enabled)
                    self.assertTrue(any("pass/" in item and "为空" in item for item in summary.warnings))
                    rows = store.list_archives()
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["status"], "READY")

    def test_encrypted_header_7z_enters_cracking_queue_and_solves(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = root / "target"
            for filename in ("enc_7z_mhe.7z", "enc_7z_mhe_multi.7z"):
                shutil.copyfile(SAMPLES / filename, target / filename)
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_bytes(b"wrongPass123\nTestPass123\n")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scheduler = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="run-mhe",
                    )
                    summary = scheduler.run()
                    self.assertEqual(summary.total_archives, 2)
                    self.assertEqual(summary.quarantined, 0)
                    self.assertEqual(summary.failed, 0)
                    self.assertEqual(summary.solved, 2)
                    self.assertEqual(summary.pass_hits, 2)
                    self.assertEqual(summary.errors, ())
                    statuses = archive_status_by_name(store)
                    self.assertEqual(statuses["enc_7z_mhe.7z"], "SOLVED")
                    self.assertEqual(statuses["enc_7z_mhe_multi.7z"], "SOLVED")
                    for row in store.list_archives():
                        self.assertIsNone(row["quarantine_reason"])
                        self.assertEqual(int(row["header_encrypted"]), 1)

    def test_original_tool_verification_failure_never_marks_solved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            archive_path = root / "target" / "enc_zipcrypto.zip"
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", archive_path)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    events = []
                    bus = EventBus()
                    bus.subscribe(lambda event: events.append(event))
                    scheduler = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=root / "pass",
                        store=store,
                        runlog=runlog,
                        event_bus=bus,
                    )
                    from archrecover.adapters import JohnAdapter, SevenZipAdapter
                    from archrecover.domain import ArchiveInfo, ArchiveFormat, HashRecord

                    info = ArchiveInfo(
                        archive_id="wrong-verify-1",
                        paths=(archive_path,),
                        format=ArchiveFormat.ZIP,
                        encryption=EncryptionKind.ZIPCRYPTO,
                        header_encrypted=False,
                        codec_ids=("deflate",),
                        total_size=archive_path.stat().st_size,
                        unpacked_size=None,
                        file_count=1,
                        fingerprint="verify-test-fp",
                        extension_mismatch=False,
                        quarantine_reason=None,
                    )
                    store.register_archive(info)
                    store.transition_archive(
                        "wrong-verify-1", ArchiveStatus.READY, reason="test"
                    )
                    store.transition_archive(
                        "wrong-verify-1", ArchiveStatus.CRACKING, reason="test"
                    )
                    hash_text = JohnAdapter().extract_hash(archive_path)
                    hash_id = store.add_hash(
                        "wrong-verify-1",
                        17200,
                        hash_text.encode("utf-8"),
                        "john",
                    )
                    verified = scheduler._verify_and_record(
                        store=store,
                        sevenzip=SevenZipAdapter(runlog=runlog),
                        runlog=runlog,
                        bus=bus,
                        archive_id="wrong-verify-1",
                        hash_id=hash_id,
                        paths=(archive_path,),
                        password=b"DefinitelyWrongPassword",
                        layer=CandidateLayer.USER_BOOK,
                        source_name="pass",
                        run_id="verify-test",
                        cancel_event=None,
                    )
                    self.assertFalse(verified)
                    self.assertEqual(
                        store.get_archive("wrong-verify-1")["status"], "CRACKING"
                    )
                    self.assertIsNone(
                        store.lookup_known_password(hash_text.encode("utf-8"))
                    )
                    event_names = [type(event).__name__ for event in events]
                    self.assertNotIn("HitFound", event_names)
                    verify_events = [
                        event
                        for event in events
                        if type(event).__name__ == "VerifyFinished"
                    ]
                    self.assertEqual(len(verify_events), 1)
                    self.assertFalse(verify_events[0].verified)
                    self.assertTrue(archive_path.is_file())


if __name__ == "__main__":
    unittest.main()
