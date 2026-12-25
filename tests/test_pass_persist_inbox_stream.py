"""pass 永久入库 + inbox 流式直喂不入库验收测试（%TEMP% 自建样本，走生产路径）。"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import AppConfig, LimitsConfig, PathsConfig, RunConfig
from archrecover.menu import run_export_flow
from archrecover.password_db import (
    LibrarySourceSpec,
    PasswordLibrary,
    export_candidate_library,
)
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore


def _find_7z() -> Path | None:
    for candidate in (
        Path(r"C:\Program Files\7-Zip-Zstandard\7z.exe"),
        Path(r"C:\Program Files\7-Zip\7z.exe"),
    ):
        if candidate.is_file():
            return candidate
    return None


def _make_zip(exe: Path, archive_path: Path, payload_dir: Path, password: str) -> None:
    payload_file = payload_dir / "payload.txt"
    payload_file.write_text(f"ok-{archive_path.name}\n", encoding="utf-8")
    proc = subprocess.run(
        [str(exe), "a", "-tzip", "-mem=ZipCrypto", f"-p{password}", str(archive_path), str(payload_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"7z failed: {proc.stderr or proc.stdout}")


def _make_config(root: Path, *, deep: bool = False, engine: str = "direct") -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(parents=True, exist_ok=True)
    extract.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(deep_enabled=deep, engine=engine, self_check=False),
        limits=LimitsConfig(password_db_hot_cap=1_000_000),
    )


class TestPassPersistAndInboxStream(unittest.TestCase):
    def test_01_pass_dedup_persists_after_file_deleted(self):
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload_dir = root / "payload"
            payload_dir.mkdir()
            pass_dir = root / "pass"
            pass_dir.mkdir()
            pass_file = pass_dir / "p1.txt"
            # 3 条（含 1 重复）
            pass_file.write_text("alpha123\nbeta456\nalpha123\n", encoding="utf-8")

            cfg = _make_config(root, deep=False, engine="direct")
            _make_zip(exe, root / "target" / "a.zip", payload_dir, "beta456")

            db_path = root / "data" / "state.db"
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg) as runlog:
                    s1 = Scheduler(
                        cfg,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="r1",
                    ).run()
                self.assertEqual(s1.solved, 1)
                self.assertEqual(store.count_pass_candidates(), 2)
                self.assertEqual(set(store.iter_pass_candidates()), {b"alpha123", b"beta456"})

                # 导出整个候选库应包含 pass 来源
                exp = export_candidate_library(
                    PasswordLibrary(root / "data", store=store),
                    root / "exports",
                )
                self.assertFalse(exp.empty)
                self.assertEqual(set(exp.path.read_bytes().splitlines()), {b"alpha123", b"beta456"})

            # 删除 pass 文件并新建同密码压缩包，重跑仍能用库内历史 2 条命中
            pass_file.unlink()
            root2_target = root / "target2"
            root2_target.mkdir()
            _make_zip(exe, root2_target / "b.zip", payload_dir, "alpha123")
            cfg2 = AppConfig(
                paths=PathsConfig(target_dir=str(root2_target), extract_dir=str(root / "extract2")),
                run=RunConfig(deep_enabled=False, engine="direct", self_check=False),
            )
            (root / "extract2").mkdir()
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg2) as runlog2:
                    s2 = Scheduler(
                        cfg2,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog2,
                        run_id="r2",
                    ).run()
                self.assertFalse(s2.pass_empty)
                self.assertEqual(s2.pass_hits, 1)
                self.assertEqual(s2.solved, 2)
                self.assertEqual(store.count_pass_candidates(), 2)
                self.assertTrue(any("库内历史 pass" in w for w in s2.warnings))

    def test_02_newly_added_pass_entry_ranks_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "data" / "state.db"
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "old.txt").write_text("old1\nold2\n", encoding="utf-8")
            cfg = _make_config(root, deep=False, engine="direct")

            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg) as runlog:
                    Scheduler(
                        cfg, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog, run_id="ord-1"
                    ).run()
                order1 = store.iter_pass_candidates()
                self.assertEqual(order1, [b"old1", b"old2"])

                # 新增一个新文件（或追加新密码）
                (pass_dir / "new.txt").write_text("brand_new_1\n", encoding="utf-8")
                with RunLog(root / "logs", config=cfg) as runlog2:
                    Scheduler(
                        cfg, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog2, run_id="ord-2"
                    ).run()
                order2 = store.iter_pass_candidates()
                self.assertEqual(order2[0], b"brand_new_1")
                self.assertEqual(order2[1:], [b"old1", b"old2"])

    def test_03_inbox_excluded_when_deep_off_and_streamed_never_stored_when_deep_on(self):
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload_dir = root / "payload"
            payload_dir.mkdir()
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "p.txt").write_text("only_pass_word\n", encoding="utf-8")
            inbox_dir = root / "inbox"
            inbox_dir.mkdir()
            (inbox_dir / "d.txt").write_text("inbox_secret_1\ninbox_secret_2\ninbox_secret_3\n", encoding="utf-8")
            _make_zip(exe, root / "target" / "inbox_target.zip", payload_dir, "inbox_secret_2")

            db_path = root / "data" / "state.db"
            # 深挖关：inbox 候选绝不参与
            cfg_off = _make_config(root, deep=False, engine="direct")
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg_off) as runlog_off:
                    s_off = Scheduler(
                        cfg_off, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog_off, run_id="off"
                    ).run()
                self.assertEqual(s_off.solved, 0)
                self.assertEqual(store.count_pass_candidates(), 1)
                self.assertEqual(store.list_sources("inbox"), [])

            # 深挖开：inbox 流式命中，且 segments 不含任何 inbox 候选
            cfg_on = _make_config(root, deep=True, engine="direct")
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg_on) as runlog_on:
                    s_on = Scheduler(
                        cfg_on, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog_on, run_id="on"
                    ).run()
                self.assertEqual(s_on.solved, 1)
                self.assertEqual(store.count_pass_candidates(), 1)
                self.assertNotIn(b"inbox_secret_2", store.iter_pass_candidates())
                lib = PasswordLibrary(root / "data", store=store)
                seg_values = list(lib.iter_layer("full"))
                for forbidden in (b"inbox_secret_1", b"inbox_secret_2", b"inbox_secret_3"):
                    self.assertNotIn(forbidden, seg_values)
                self.assertEqual(s_on.password_library["hot_count"], 1)
                self.assertEqual(s_on.password_library["inbox_streamed"], 1)

    def test_04_clear_candidate_library_then_rerun_reimports_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "p.txt").write_text("reimport_a\nreimport_b\n", encoding="utf-8")
            cfg = _make_config(root, deep=False, engine="direct")
            db_path = root / "data" / "state.db"

            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg) as runlog:
                    Scheduler(
                        cfg, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog, run_id="c1"
                    ).run()
                self.assertEqual(store.count_pass_candidates(), 2)

            # [8] -> [3] 清空候选库
            ans = iter(["3", "y"])
            msg = run_export_flow(project_root=root, input_fn=lambda _p: next(ans), print_fn=lambda _s: None)
            self.assertIn("已清空候选密码库", msg)
            with StateStore(db_path, readonly=True) as ro:
                self.assertEqual(ro.count_pass_candidates(), 0)

            # 重跑自动从 pass/ 重新导入
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=cfg) as runlog2:
                    Scheduler(
                        cfg, project_root=root, pass_dir=pass_dir, store=store, runlog=runlog2, run_id="c2"
                    ).run()
                self.assertEqual(store.count_pass_candidates(), 2)
                self.assertEqual(set(store.iter_pass_candidates()), {b"reimport_a", b"reimport_b"})

    def test_05_legacy_inbox_segments_migrated_and_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            seg_dir = data_dir / "segments"
            seg_dir.mkdir(parents=True)
            (seg_dir / "seg-0000.zst").write_bytes(b"\x28\xb5\x2f\xfdlegacy")
            (data_dir / "library_index.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "sources": [{"key": "inbox:old", "kind": "inbox", "path": "old.txt"}],
                        "segments": [{"rank_start": 1, "rank_end": 1, "entry_count": 1, "file_name": "segments/seg-0000.zst"}],
                    }
                ),
                encoding="utf-8",
            )
            with StateStore(data_dir / "state.db") as store:
                store.replace_segments(
                    [{"rank_start": 1, "rank_end": 1, "entry_count": 1, "file_name": "segments/seg-0000.zst"}]
                )
                lib = PasswordLibrary(data_dir, store=store)
                with RunLog(root / "logs") as runlog:
                    cleared = lib.migrate_legacy_inbox_segments(runlog=runlog)
                self.assertGreaterEqual(cleared, 1)
                self.assertEqual(store.list_segments(), [])
                self.assertFalse((data_dir / "library_index.json").exists())
                self.assertFalse((seg_dir / "seg-0000.zst").exists())


if __name__ == "__main__":
    unittest.main()
