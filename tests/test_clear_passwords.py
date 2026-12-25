"""选项 [8] 清空数据库内密码验收测试（走生产调用路径，零 mock）。"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import AppConfig
from archrecover.domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
    HitEvent,
)
from archrecover.menu import _top_star_label, render_main_screen, run_export_flow
from archrecover.password_db import (
    LibrarySourceSpec,
    PasswordLibrary,
    clear_candidate_library,
    export_candidate_library,
    inspect_candidate_library,
)
from archrecover.runlog import RunLog
from archrecover.store import StateStore
from archrecover.terminal import display_width


def _seed_solved_archives(store: StateStore, root: Path) -> None:
    store.start_run(run_id="r-seed")
    for idx, (pwd, mark_done) in enumerate(
        [(b"star_secret", True), (b"star_secret", False), (b"other_pwd", True)]
    ):
        aid = f"arch-{idx}"
        store.register_archive(
            ArchiveInfo(
                archive_id=aid,
                paths=(root / f"{aid}.zip",),
                format=ArchiveFormat.ZIP,
                encryption=EncryptionKind.ZIPCRYPTO,
                total_size=100,
                unpacked_size=200,
                file_count=1,
                fingerprint=f"fp-{idx}",
            ),
            run_id="r-seed",
        )
        store.transition_archive(aid, ArchiveStatus.READY, run_id="r-seed")
        store.transition_archive(aid, ArchiveStatus.CRACKING, run_id="r-seed")
        hid = store.add_hash(
            aid,
            17200,
            f"$zip2$*hash-{idx}*".encode(),
            "zip2john",
            raw_output_ref=f"ref-{idx}",
        )
        store.record_hit(
            hid,
            HitEvent(
                archive_id=aid,
                hash_id=hid,
                password=pwd,
                layer=CandidateLayer.USER_BOOK,
                source_name="pass.txt",
            ),
            verified=True,
            run_id="r-seed",
        )
        if mark_done:
            store.transition_archive(aid, ArchiveStatus.EXTRACTING, run_id="r-seed")
            store.transition_archive(aid, ArchiveStatus.DONE, run_id="r-seed")


def _seed_candidate_library(data_dir: Path, store: StateStore | None = None) -> PasswordLibrary:
    lib = PasswordLibrary(
        data_dir=data_dir,
        store=store,
        hot_cap=3,
        segment_bounds=(2,),
    )
    lib.build(
        [
            LibrarySourceSpec(
                key="seed",
                kind="pass",
                factory=lambda: iter([b"p1", b"p2", b"p3", b"p4", b"p5"]),
            )
        ]
    )
    return lib


class TestStoreClearPasswords(unittest.TestCase):
    def test_clear_solutions_empty_does_not_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.db"
            with StateStore(db_path) as store:
                self.assertEqual(store.count_solutions(), {"rows": 0, "distinct_passwords": 0})
                res = store.clear_solutions(backup=True)
            self.assertEqual(res["deleted_rows"], 0)
            self.assertIsNone(res["backup_path"])
            self.assertEqual(list(Path(tmp).glob("state.db.bak-*")), [])

    def test_clear_solutions_deletes_rows_creates_backup_and_resets_unextracted_to_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "state.db"
            with StateStore(db_path) as store:
                _seed_solved_archives(store, root)
                # 额外制造一个 EXTRACTING 状态的加密归档，并写入 stage_progress 模拟已完成 pass 层
                store.register_archive(
                    ArchiveInfo(
                        archive_id="arch-ext",
                        paths=(root / "arch-ext.zip",),
                        format=ArchiveFormat.ZIP,
                        encryption=EncryptionKind.ZIPCRYPTO,
                        total_size=100,
                        unpacked_size=200,
                        file_count=1,
                        fingerprint="fp-ext",
                    ),
                    run_id="r-seed",
                )
                store.transition_archive("arch-ext", ArchiveStatus.READY, run_id="r-seed")
                store.transition_archive("arch-ext", ArchiveStatus.CRACKING, run_id="r-seed")
                hid_ext = store.add_hash(
                    "arch-ext", 17200, b"$zip2$*hash-ext*", "zip2john", raw_output_ref="ref-ext"
                )
                store.record_hit(
                    hid_ext,
                    HitEvent(
                        archive_id="arch-ext",
                        hash_id=hid_ext,
                        password=b"ext_pwd",
                        layer=CandidateLayer.USER_BOOK,
                        source_name="pass.txt",
                    ),
                    verified=True,
                    run_id="r-seed",
                )
                store.transition_archive("arch-ext", ArchiveStatus.EXTRACTING, run_id="r-seed")
                store.set_stage_progress("arch-1", CandidateLayer.USER_BOOK, "pass.txt", "completed")
                store.set_stage_progress("arch-ext", CandidateLayer.USER_BOOK, "pass.txt", "completed")

                self.assertEqual(store.count_solutions(), {"rows": 4, "distinct_passwords": 3})
                self.assertEqual(store.lookup_known_password(b"$zip2$*hash-0*"), b"star_secret")

                res = store.clear_solutions(backup=True)

                self.assertEqual(res["deleted_rows"], 4)
                self.assertEqual(res["deleted_distinct_passwords"], 3)
                self.assertEqual(res["reset_to_ready"], 2)
                self.assertIsNotNone(res["backup_path"])
                self.assertEqual(store.count_solutions(), {"rows": 0, "distinct_passwords": 0})
                self.assertEqual(store.export_known_passwords(), [])
                self.assertEqual(store.star_passwords(), [])
                self.assertIsNone(store.lookup_known_password(b"$zip2$*hash-0*"))
                # DONE 归档保持 DONE；未解压的 SOLVED/EXTRACTING 加密归档退回 READY（绝不转 ABANDONED）
                self.assertEqual(store.get_archive("arch-0")["status"], ArchiveStatus.DONE.value)
                self.assertEqual(store.get_archive("arch-1")["status"], ArchiveStatus.READY.value)
                self.assertEqual(store.get_archive("arch-2")["status"], ArchiveStatus.DONE.value)
                self.assertEqual(store.get_archive("arch-ext")["status"], ArchiveStatus.READY.value)
                # 阶段进度已清空，下次扫描可重新破解
                self.assertEqual(store.get_stage_progress("arch-1"), [])
                self.assertEqual(store.get_stage_progress("arch-ext"), [])

            # 验证备份文件真实可读且包含原记录
            bak_path = Path(res["backup_path"])
            self.assertTrue(bak_path.is_file())
            conn = sqlite3.connect(str(bak_path))
            try:
                bak_count = conn.execute("SELECT COUNT(*) FROM solutions").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(bak_count, 4)


class TestPasswordLibraryClear(unittest.TestCase):
    def test_clear_candidate_library_removes_segments_index_and_db_rows_without_touching_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            pass_dir = root / "pass"
            pass_dir.mkdir()
            pass_file = pass_dir / "user.txt"
            pass_file.write_text("keep_me\n", encoding="utf-8")

            with StateStore(data_dir / "state.db") as store:
                lib = _seed_candidate_library(data_dir, store=store)
                stats = inspect_candidate_library(lib)
                self.assertEqual(stats["entries"], 5)
                self.assertGreaterEqual(stats["files"], 3)
                self.assertGreater(stats["db_segments"], 0)

                with RunLog(root / "logs") as runlog:
                    res = clear_candidate_library(lib, backup_store=True, runlog=runlog)
                    log_text = (runlog.run_dir / "main.log").read_text(encoding="utf-8", errors="ignore")

                self.assertFalse(res.empty)
                self.assertIsNone(res.error)
                self.assertEqual(res.removed_entries, 5)
                self.assertGreaterEqual(res.removed_files, 3)
                self.assertGreater(res.removed_db_rows, 0)
                self.assertIsNotNone(res.backup_path)
                self.assertTrue(res.backup_path.is_file())
                self.assertEqual(store.list_segments(), [])
                self.assertFalse((data_dir / "library_index.json").exists())
                self.assertEqual(list((data_dir / "segments").glob("*.zst")) if (data_dir / "segments").exists() else [], [])

                # 清空后导出应为空且不写文件
                exp = export_candidate_library(lib, root / "exports")
                self.assertTrue(exp.empty)
                # pass/ 原文件完好
                self.assertEqual(pass_file.read_text(encoding="utf-8"), "keep_me\n")
                # 日志无密码明文
                self.assertIn("候选密码库已清空", log_text)
                self.assertNotIn("p1", log_text)


class TestMenuOptionEightClear(unittest.TestCase):
    def test_main_screen_label_fits_standard_and_narrow_widths(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = AppConfig()
            for width in (50, 80):
                plain = render_main_screen(
                    cfg,
                    pass_dir=Path(tmp) / "pass",
                    tool_status={"hashcat": True, "7zip": True, "john": True},
                    ansi=False,
                    width=width,
                )
                self.assertIn("[8] 导出密码库 / 清空库内密码", plain)
                for line in plain.splitlines():
                    self.assertEqual(display_width(line), width, line)

    def test_menu_clear_candidates_cancel_and_confirm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            with StateStore(data_dir / "state.db") as store:
                _seed_candidate_library(data_dir, store=store)
                _seed_solved_archives(store, root)

            # 取消不删任何文件
            answers_cancel = iter(["3", "n"])
            out_cancel: list[str] = []
            msg_cancel = run_export_flow(
                project_root=root,
                input_fn=lambda _p: next(answers_cancel),
                print_fn=out_cancel.append,
            )
            self.assertIn("取消", msg_cancel)
            self.assertTrue((data_dir / "library_index.json").is_file())

            # 确认后仅清候选库，保留已破解密码
            answers_ok = iter(["3", "y"])
            out_ok: list[str] = []
            msg_ok = run_export_flow(
                project_root=root,
                input_fn=lambda _p: next(answers_ok),
                print_fn=out_ok.append,
            )
            self.assertIn("已清空候选密码库", msg_ok)
            self.assertFalse((data_dir / "library_index.json").exists())
            with StateStore(data_dir / "state.db", readonly=True) as store:
                self.assertEqual(store.list_segments(), [])
                self.assertEqual(store.count_solutions()["rows"], 3)

    def test_menu_clear_solved_cancel_confirm_and_empty_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            db_path = data_dir / "state.db"
            with StateStore(db_path) as store:
                _seed_solved_archives(store, root)

            self.assertNotEqual(_top_star_label(db_path), "无")

            # 取消保持原样
            answers_cancel = iter(["4", ""])
            msg_cancel = run_export_flow(
                project_root=root,
                input_fn=lambda _p: next(answers_cancel),
                print_fn=lambda _s: None,
            )
            self.assertIn("取消", msg_cancel)
            with StateStore(db_path, readonly=True) as store:
                self.assertEqual(store.count_solutions()["rows"], 3)

            # 确认清空
            answers_ok = iter(["4", "yes"])
            msg_ok = run_export_flow(
                project_root=root,
                input_fn=lambda _p: next(answers_ok),
                print_fn=lambda _s: None,
            )
            self.assertIn("已清空已破解密码", msg_ok)
            self.assertIn("备份：", msg_ok)
            self.assertEqual(_top_star_label(db_path), "无")
            with StateStore(db_path, readonly=True) as store:
                self.assertEqual(store.count_solutions()["rows"], 0)

            # 再次选择 [4] 直接提示为空，不再弹确认
            prompts: list[str] = []

            def input_empty(prompt: str) -> str:
                prompts.append(prompt)
                return "4"

            msg_empty = run_export_flow(
                project_root=root,
                input_fn=input_empty,
                print_fn=lambda _s: None,
            )
            self.assertIn("为空", msg_empty)
            self.assertEqual(len(prompts), 1)

    def test_menu_clear_all_single_backup_and_preserves_pass_and_inbox(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            db_path = data_dir / "state.db"
            pass_dir = root / "pass"
            inbox_dir = root / "inbox"
            pass_dir.mkdir()
            inbox_dir.mkdir()
            pass_file = pass_dir / "mine.txt"
            inbox_file = inbox_dir / "dict.txt"
            pass_file.write_text("user_pwd_123\n", encoding="utf-8")
            inbox_file.write_text("inbox_word_456\n", encoding="utf-8")
            pass_sha_before = hashlib.sha256(pass_file.read_bytes()).hexdigest()
            inbox_sha_before = hashlib.sha256(inbox_file.read_bytes()).hexdigest()

            with StateStore(db_path) as store:
                _seed_candidate_library(data_dir, store=store)
                _seed_solved_archives(store, root)

            answers = iter(["5", "y"])
            out: list[str] = []
            msg = run_export_flow(
                project_root=root,
                input_fn=lambda _p: next(answers),
                print_fn=out.append,
            )
            self.assertIn("已清空全部库内密码", msg)
            self.assertIn("备份：", msg)
            # 仅生成 1 份备份文件
            backups = list(data_dir.glob("state.db.bak-*"))
            self.assertEqual(len(backups), 1)
            with StateStore(db_path, readonly=True) as store:
                self.assertEqual(store.count_solutions()["rows"], 0)
                self.assertEqual(store.list_segments(), [])
            self.assertFalse((data_dir / "library_index.json").exists())
            self.assertEqual(hashlib.sha256(pass_file.read_bytes()).hexdigest(), pass_sha_before)
            self.assertEqual(hashlib.sha256(inbox_file.read_bytes()).hexdigest(), inbox_sha_before)

            # 全部已空后再次选 [5] 直接返回空提示，且备份数量仍为 1
            prompts: list[str] = []
            msg_again = run_export_flow(
                project_root=root,
                input_fn=lambda p: (prompts.append(p), "5")[1],
                print_fn=lambda _s: None,
            )
            self.assertIn("均为空", msg_again)
            self.assertEqual(len(prompts), 1)
            self.assertEqual(len(list(data_dir.glob("state.db.bak-*"))), 1)

    def test_menu_export_options_1_and_2_work_with_readonly_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            db_path = data_dir / "state.db"
            with StateStore(db_path) as store:
                _seed_candidate_library(data_dir, store=store)
                _seed_solved_archives(store, root)

            msg1 = run_export_flow(
                project_root=root,
                input_fn=lambda _p: "1",
                print_fn=lambda _s: None,
            )
            self.assertIn("导出完成", msg1)

            msg2 = run_export_flow(
                project_root=root,
                input_fn=lambda _p: "2",
                print_fn=lambda _s: None,
            )
            self.assertIn("导出完成（已破解）", msg2)

            with StateStore(db_path, readonly=True) as ro:
                from archrecover.errors import StoreError

                with self.assertRaises(StoreError):
                    ro.clear_solutions(backup=False)
                with self.assertRaises(StoreError):
                    ro.clear_segments(backup=False)


if __name__ == "__main__":
    unittest.main()
