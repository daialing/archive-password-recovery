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

from archrecover.config import AppConfig, LimitsConfig, PathsConfig, RunConfig
from archrecover.deep import SpeedCalibrator
from archrecover.password_db import LibrarySourceSpec, PasswordLibrary
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore


def make_config(root, deep_enabled=True, budget_seconds=0):
    target = root / "target"
    extract = root / "extract"
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(deep_enabled=deep_enabled, budget_seconds=budget_seconds, engine="hashcat"),
        limits=LimitsConfig(password_db_hot_cap=1000000),
    )


class TestSchedulerDeep(unittest.TestCase):
    def test_pass_empty_with_deep_enabled_does_not_enter_deep(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root, True)
            shutil.copyfile(SAMPLES / "enc_zipcrypto_dbonly.zip", root / "target" / "enc_zipcrypto_dbonly.zip")
            (root / "inbox").mkdir()
            (root / "inbox" / "dict.txt").write_text("DbOnlyPass456\n", encoding="utf-8")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(config, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog, run_id="deep-pass-empty").run()
                    self.assertTrue(summary.pass_empty)
                    self.assertEqual(summary.stopped_reason, "pass_empty")
                    self.assertIsNone(summary.password_library)
                    self.assertEqual(summary.layers_used, ())
                    self.assertEqual(store.list_sources("inbox"), [])

    def test_deep_enabled_reads_inbox_and_solves_in_password_db_layer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root, True)
            shutil.copyfile(SAMPLES / "enc_zipcrypto_dbonly.zip", root / "target" / "enc_zipcrypto_dbonly.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("WrongPass999\n", encoding="utf-8")
            inbox = root / "inbox"
            inbox.mkdir()
            (inbox / "dict.txt").write_text("DbOnlyPass456\nOtherWord\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(config, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog, run_id="deep-solve").run()
                    self.assertEqual(summary.errors, ())
                    self.assertTrue(summary.deep_enabled)
                    self.assertIsNone(summary.stopped_reason)
                    self.assertIn("PASSWORD_DB", summary.layers_used)
                    self.assertEqual(summary.solved, 1)
                    self.assertEqual(summary.pass_hits, 0)
                    # segments 只包含 pass 来源（1 条），不含 inbox 字典候选
                    self.assertEqual(summary.password_library["hot_count"], 1)
                    rows = store.list_archives()
                    self.assertEqual(rows[0]["status"], "SOLVED")
                    solution = store.get_verified_solution(rows[0]["id"])
                    self.assertEqual(solution["password"], b"DbOnlyPass456")
                    self.assertEqual(solution["layer"], "PASSWORD_DB")
                    inbox_sources = store.list_sources("inbox")
                    self.assertTrue(inbox_sources[0]["checksum"])
    def test_deep_budget_truncation_and_resume_without_rerun_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root, True, 1)
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", root / "target" / "enc_zipcrypto.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("WrongPass999\n", encoding="utf-8")
            inbox = root / "inbox"
            inbox.mkdir()
            (inbox / "dict.txt").write_text("TestPass123\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(config, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog, run_id="deep-budget-1").run()
                    self.assertEqual(summary.stopped_reason, "budget_exhausted")
                    self.assertTrue(summary.resume_from.startswith("password_db:top1000:"), summary.resume_from)
                    self.assertEqual(summary.solved, 0)
                    self.assertTrue(any("预算" in item for item in summary.warnings))
                    aid = store.list_archives()[0]["id"]
                    self.assertEqual(store.get_archive(aid)["status"], "CRACKING")
                    progress = [row for row in store.get_stage_progress(aid) if row["layer"] == "PASSWORD_DB"]
                    self.assertFalse(any(row["status"] == "completed" for row in progress))
                    self.assertIsNotNone(summary.password_library)

                    config2 = make_config(root, True, 0)
                    calibrator = SpeedCalibrator(root / "data" / "calibration.json")
                    with RunLog(root / "logs", config=config2) as runlog2:
                        summary2 = Scheduler(config2, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog2, run_id="deep-budget-2", speed_calibrator=calibrator).run()
                    self.assertIsNone(summary2.stopped_reason)
                    self.assertIsNone(summary2.resume_from)
                    self.assertGreaterEqual(summary2.groups_skipped_resumed, 1)
                    self.assertEqual(summary2.solved, 1)
                    progress2 = store.get_stage_progress(aid)
                    self.assertTrue(
                        any(
                            row["layer"] == "PASSWORD_DB"
                            and row["source_ref"].startswith("password_db:top1000:")
                            and row["status"] == "completed"
                            for row in progress2
                        )
                    )
                    self.assertTrue(any(item["layer"] == "PASSWORD_DB" for item in store.layer_results()))

    def test_deep_spec_order_and_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root, True)
            library = PasswordLibrary(root / "data", hot_cap=100)
            values = [b"one", b"two", b"three"]
            library.build([LibrarySourceSpec(key="d", kind="pass", entries=tuple(values), factory=lambda: iter(tuple(values)))])
            scheduler = Scheduler(config, project_root=root, pass_dir=root / "pass", clues=[b"alice"])
            specs = scheduler._build_deep_specs(library, known_passwords=(b"known1",), base_words=[b"password"])
            refs = [spec.source_ref for spec in specs]
            # 深挖可变来源的 source_ref 均带内容版本后缀（pass/已知/inbox/规则/线索/PRINCE）
            self.assertTrue(refs[0].startswith("deep:known:"), refs[0])
            self.assertTrue(refs[1].startswith("password_db:top1000:"), refs[1])
            self.assertTrue(any(ref.startswith("rules:") for ref in refs))
            self.assertTrue(any(ref.startswith("clues:") for ref in refs))
            self.assertIn("chinese_weak", refs)
            self.assertTrue(any(ref.startswith("mask:") for ref in refs))
            self.assertTrue(any(ref.startswith("prince:") for ref in refs))

            def _index_of(prefix: str) -> int:
                return next(i for i, ref in enumerate(refs) if ref.startswith(prefix))

            self.assertLess(_index_of("rules:"), _index_of("clues:"))
            self.assertLess(_index_of("clues:"), refs.index("chinese_weak"))
            self.assertLess(refs.index("chinese_weak"), _index_of("prince:"))
            self.assertEqual([spec.layer.value for spec in specs][:2], ["KNOWN", "PASSWORD_DB"])


if __name__ == "__main__":
    unittest.main()

