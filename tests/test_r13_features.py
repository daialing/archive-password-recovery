"""本轮八项改造验收测试（全部走生产调用路径，零 mock 被测函数）。"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import SevenZipAdapter
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
    HashRecord,
    HitEvent,
    QuarantineReason,
)
from archrecover.events import EventBus, ExtractProgress
from archrecover.hardware import HardwareSample, ProcessMemoryBreakdown
from archrecover.menu import (
    _highlight,
    render_main_screen,
    run_export_flow,
    run_menu,
)
from archrecover.password_db import (
    LibrarySourceSpec,
    PasswordLibrary,
    export_candidate_library,
    export_solved_passwords,
)
from archrecover.postprocess import Postprocessor, is_7z_folder_entry
from archrecover.runlog import RunLog
from archrecover.scanner import scan_directory
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore
from archrecover.terminal import (
    DiffRenderer,
    TerminalDashboard,
    TerminalState,
    format_run_summary,
)


def _make_config(target: Path, extract: Path, *, deep: bool = False) -> AppConfig:
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(deep_enabled=deep, self_check=False),
    )


def _find_7z() -> Path | None:
    for p in (
        Path(r"C:\Program Files\7-Zip-Zstandard\7z.exe"),
        Path(r"C:\Program Files\7-Zip\7z.exe"),
    ):
        if p.is_file():
            return p
    return None


class TestPasswordExport(unittest.TestCase):
    def test_candidate_library_streaming_export_preserves_raw_bytes_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            exports_dir = root / "exports"
            raw_pwds = [b"alpha123", b"\x80\xffgbk\xa1\xa2", "中文密码".encode("gbk")]
            lib = PasswordLibrary(data_dir=data_dir)
            lib.build(
                [
                    LibrarySourceSpec(
                        key="test_src",
                        kind="user_book",
                        factory=lambda: iter(raw_pwds),
                    )
                ]
            )
            with RunLog(root / "logs") as runlog:
                res1 = export_candidate_library(lib, exports_dir, runlog=runlog)
                res2 = export_candidate_library(lib, exports_dir, runlog=runlog)
                log_text = (runlog.run_dir / "main.log").read_text(encoding="utf-8", errors="ignore")
            self.assertFalse(res1.empty)
            self.assertIsNone(res1.error)
            self.assertEqual(res1.count, 3)
            self.assertIsNotNone(res1.path)
            self.assertIsNotNone(res2.path)
            self.assertNotEqual(res1.path, res2.path)
            exported_lines = res1.path.read_bytes().splitlines()
            self.assertEqual(set(exported_lines), set(raw_pwds))
            # 日志绝不含密码明文
            self.assertNotIn("alpha123", log_text)
            self.assertIn("密码库导出完成", log_text)

    def test_empty_library_and_empty_solved_do_not_write_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exports_dir = root / "exports"
            lib = PasswordLibrary(data_dir=root / "empty_data")
            res = export_candidate_library(lib, exports_dir)
            self.assertTrue(res.empty)
            self.assertIsNone(res.path)
            self.assertFalse(exports_dir.exists())

            with StateStore(root / "state.db") as store:
                sres = export_solved_passwords(store, exports_dir)
            self.assertTrue(sres.empty)
            self.assertIsNone(sres.path)

    def test_solved_export_dedup_and_star_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exports_dir = root / "exports"
            with StateStore(root / "state.db") as store:
                store.start_run(run_id="r1")
                for idx in range(3):
                    aid = f"a{idx}"
                    store.register_archive(
                        ArchiveInfo(
                            archive_id=aid,
                            paths=(root / f"{aid}.zip",),
                            format=ArchiveFormat.ZIP,
                            encryption=EncryptionKind.ZIPCRYPTO,
                            total_size=10,
                            unpacked_size=10,
                            file_count=1,
                            fingerprint=f"fp{idx}",
                        ),
                        run_id="r1",
                    )
                    store.transition_archive(aid, ArchiveStatus.READY, run_id="r1")
                    store.transition_archive(aid, ArchiveStatus.CRACKING, run_id="r1")
                    hid = store.add_hash(
                        aid,
                        17200,
                        f"h{idx}".encode(),
                        "zip2john",
                        raw_output_ref=f"ref-{idx}",
                    )
                    pwd = b"star_pwd" if idx < 2 else b"single_pwd"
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
                        run_id="r1",
                    )
                res = export_solved_passwords(store, exports_dir)
            self.assertFalse(res.empty)
            self.assertEqual(res.count, 2)
            lines = res.path.read_bytes().splitlines()
            self.assertEqual(lines, [b"star_pwd", b"single_pwd"])

    def test_menu_export_flow_cancel(self):
        out: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            msg = run_export_flow(
                project_root=Path(tmp),
                input_fn=lambda _p: "0",
                print_fn=out.append,
            )
            self.assertIn("取消", msg)


class TestBacklogGovernance(unittest.TestCase):
    def test_backlog_listed_skipped_and_abandoned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old_dir = root / "old_scan"
            new_dir = root / "new_scan"
            old_dir.mkdir()
            new_dir.mkdir()
            db_path = root / "state.db"
            with StateStore(db_path) as store:
                store.start_run(run_id="r-old")
                store.register_archive(
                    ArchiveInfo(
                        archive_id="old1",
                        paths=(old_dir / "old_game.7z",),
                        format=ArchiveFormat.SEVEN_ZIP,
                        encryption=EncryptionKind.SEVEN_ZIP_AES,
                        total_size=1234,
                        unpacked_size=5000,
                        file_count=2,
                        fingerprint="fp-old1",
                    ),
                    run_id="r-old",
                )
                store.transition_archive("old1", ArchiveStatus.READY, run_id="r-old")
                store.transition_archive("old1", ArchiveStatus.CRACKING, run_id="r-old")
                store.transition_archive("old1", ArchiveStatus.SOLVED, run_id="r-old")

                backlog = store.list_backlog_archives(new_dir, current_archive_ids=set())
                self.assertEqual(len(backlog), 1)
                self.assertEqual(backlog[0]["id"], "old1")
                self.assertIn(str(old_dir / "old_game.7z"), backlog[0]["primary_paths"])

                abandoned = store.abandon_archives(["old1"], reason="user abandoned", run_id="r-old")
                self.assertEqual(abandoned, 1)
                self.assertEqual(store.get_archive("old1")["status"], ArchiveStatus.ABANDONED.value)
                self.assertEqual(store.list_backlog_archives(new_dir, current_archive_ids=set()), [])


class TestVerifyFoldersExcluded(unittest.TestCase):
    def test_is_7z_folder_entry_variants(self):
        self.assertTrue(is_7z_folder_entry({"Path": "a/b", "Folder": "+"}))
        self.assertTrue(is_7z_folder_entry({"Path": "a/b", "Folder": "-", "Attributes": "D...."}))
        self.assertTrue(is_7z_folder_entry({"Path": "a/b", "Attributes": "drwxr-xr-x"}))
        self.assertTrue(is_7z_folder_entry({"Path": "a/b", "Type": "Dir"}))
        self.assertTrue(is_7z_folder_entry({"Path": "a/b/"}))
        self.assertFalse(is_7z_folder_entry({"Path": "a/b/file.txt", "Folder": "-", "Attributes": "....A"}))

    def test_multilevel_dir_archive_extracts_and_verifies(self):
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            (src / "lvl1" / "lvl2" / "lvl3").mkdir(parents=True)
            (src / "lvl1" / "a.txt").write_bytes(b"hello world")
            (src / "lvl1" / "lvl2" / "b.bin").write_bytes(b"0123456789" * 10)
            (src / "lvl1" / "lvl2" / "lvl3" / "c.txt").write_bytes(b"deep file")
            scan_dir = root / "scan"
            extract_dir = root / "extract"
            scan_dir.mkdir()
            extract_dir.mkdir()
            archive = scan_dir / "nested_dirs.7z"
            proc = subprocess.run(
                [str(exe), "a", "-t7z", "-psecret123", str(archive), str(src / "lvl1")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            config = _make_config(scan_dir, extract_dir)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs") as runlog:
                    store.start_run(run_id="r-verify")
                    scan_res = scan_directory(
                        scan_dir, project_root=root, store=store, runlog=runlog, run_id="r-verify"
                    )
                    aid = scan_res.findings[0].info.archive_id
                    hid = store.add_hash(
                        aid,
                        11600,
                        b"h-nested",
                        "7z2john",
                        raw_output_ref="ref-nested",
                    )
                    store.transition_archive(aid, ArchiveStatus.CRACKING, run_id="r-verify")
                    store.record_hit(
                        hid,
                        HitEvent(
                            archive_id=aid,
                            hash_id=hid,
                            password=b"secret123",
                            layer=CandidateLayer.USER_BOOK,
                            source_name="pass.txt",
                        ),
                        verified=True,
                        run_id="r-verify",
                    )
                    bus = EventBus()
                    progress_events: list[ExtractProgress] = []
                    bus.subscribe(
                        lambda ev: progress_events.append(ev)
                        if isinstance(ev, ExtractProgress)
                        else None
                    )
                    pp = Postprocessor(
                        config,
                        store,
                        project_root=root,
                        runlog=runlog,
                        sevenzip=SevenZipAdapter(exe_path=exe, runlog=runlog),
                        event_bus=bus,
                    )
                    summary = pp.process_all("r-verify")
                    self.assertEqual(summary.done, 1, summary.to_dict())
                    self.assertEqual(summary.failed, 0)
                    self.assertEqual(summary.results[0].file_count, 3)
                    self.assertGreaterEqual(len(progress_events), 1)


class TestPreflightAndUIAndDiffRenderer(unittest.TestCase):
    def test_preflight_blocks_empty_pass_when_deep_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan = root / "scan"
            ext = root / "ext"
            pass_dir = root / "pass"
            scan.mkdir()
            ext.mkdir()
            pass_dir.mkdir()
            cfg_path = root / "config.toml"
            cfg = _make_config(scan, ext, deep=False)
            from archrecover.config import save_config
            save_config(cfg, cfg_path)
            called = []
            answers = iter(["1", "0"])
            out: list[str] = []
            run_menu(
                config_path=cfg_path,
                pass_dir=pass_dir,
                run_callback=lambda c, e: called.append(True),
                input_fn=lambda _p: next(answers),
                print_fn=out.append,
                ansi=False,
            )
            self.assertEqual(called, [])
            self.assertTrue(any("pass 密码本为空" in line for line in out))

    def test_preflight_missing_extract_dir_asks_create(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan = root / "scan"
            ext = root / "missing_ext"
            pass_dir = root / "pass"
            scan.mkdir()
            pass_dir.mkdir()
            (pass_dir / "p.txt").write_text("123456\n", encoding="utf-8")
            cfg_path = root / "config.toml"
            from archrecover.config import save_config
            save_config(_make_config(scan, ext, deep=False), cfg_path)
            called = []
            # 拒绝创建 -> 不启动
            answers = iter(["1", "n", "0"])
            out: list[str] = []
            run_menu(
                config_path=cfg_path,
                pass_dir=pass_dir,
                run_callback=lambda c, e: called.append(True),
                input_fn=lambda _p: next(answers),
                print_fn=out.append,
                ansi=False,
            )
            self.assertEqual(called, [])
            self.assertFalse(ext.exists())

    def test_ui_green_highlight_and_title_with_star(self):
        self.assertEqual(_highlight("均衡", True), "\x1b[1;32m均衡\x1b[0m")
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(Path(tmp), Path(tmp))
            screen = render_main_screen(
                cfg,
                pass_dir=Path(tmp),
                tool_status={"hashcat": True, "7zip": True, "john": True},
                ansi=False,
                width=120,
                star_text="12***(len=9) 解包=3",
            )
            first_content = screen.splitlines()[1]
            self.assertIn(
                "神经病暴力穷举密码-支持显卡加速  档位:均衡 引擎:自动 深挖:关 - 明星密码：12***(len=9) 解包=3",
                first_content,
            )

    def test_station_order_fixed_and_small_sample_eta_none(self):
        state = TerminalState()
        state.update_station("postprocess", "1", status="running", current_file="c.zip")
        state.update_station("scan", "1", status="done", tested=10)
        state.update_station("direct", "1", status="running", current_file="b.zip")
        dash = TerminalDashboard(state=state)
        active, _idle = dash._collect_worker_entries(now_mono=1.0, ansi=False, width=100)
        order = [item["station"] for item in active]
        self.assertEqual(order, ["scan", "direct", "postprocess"])
        # 小样本 1/276 不硬外推 ETA
        self.assertIsNone(dash._overall_eta(1, 276, 5.0))
        self.assertIsNotNone(dash._overall_eta(20, 100, 10.0))

    def test_diff_renderer_two_frames_bytes(self):
        renderer = DiffRenderer(use_alt_screen=True, use_sync_output=True)
        enter_seq = renderer.enter()
        self.assertIn("\x1b[?1049h", enter_seq)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(Path(tmp), Path(tmp))
            s1 = render_main_screen(
                cfg,
                pass_dir=Path(tmp),
                tool_status={"hashcat": True, "7zip": True, "john": True},
                ansi=True,
                width=100,
                hardware_sample=HardwareSample(
                    timestamp=0.0,
                    cpu_total_percent=12.0,
                    cpu_per_core=(12.0,),
                    cpu_available=True,
                    cpu_reason="ok",
                    memory_total_bytes=16 * 1024 * 1024 * 1024,
                    memory_used_bytes=4 * 1024 * 1024 * 1024,
                    memory_available_bytes=12 * 1024 * 1024 * 1024,
                    memory_available=True,
                    memory_reason="ok",
                    process_memory=ProcessMemoryBreakdown(main_bytes=100 * 1024 * 1024),
                    gpu=None,
                ),
                star_text="无",
            )
            f1 = renderer.render_diff(s1, width=100, height=30)
            f2_same = renderer.render_diff(s1, width=100, height=30)
            self.assertGreater(len(f1.encode("utf-8")), 0)
            self.assertEqual(len(f2_same.encode("utf-8")), 0)
            self.assertNotIn("\x1b[2J", f1)
            self.assertIn("\x1b[?2026h", f1)
            self.assertIn("\x1b[?2026l", f1)
            # 仅硬件行变化
            s2 = render_main_screen(
                cfg,
                pass_dir=Path(tmp),
                tool_status={"hashcat": True, "7zip": True, "john": True},
                ansi=True,
                width=100,
                hardware_sample=HardwareSample(
                    timestamp=1.0,
                    cpu_total_percent=12.0,
                    cpu_per_core=(12.0,),
                    cpu_available=True,
                    cpu_reason="ok",
                    memory_total_bytes=16 * 1024 * 1024 * 1024,
                    memory_used_bytes=4 * 1024 * 1024 * 1024,
                    memory_available_bytes=12 * 1024 * 1024 * 1024,
                    memory_available=True,
                    memory_reason="ok",
                    process_memory=ProcessMemoryBreakdown(main_bytes=200 * 1024 * 1024),
                    gpu=None,
                ),
                star_text="无",
            )
            f2_hw = renderer.render_diff(s2, width=100, height=30)
            self.assertLess(len(f2_hw.encode("utf-8")), len(f1.encode("utf-8")) // 3)
            self.assertNotIn("\x1b[2J", f2_hw)
        exit_seq = renderer.exit()
        self.assertIn("\x1b[?1049l", exit_seq)

    def test_summary_separates_round_and_cumulative(self):
        summary = SimpleNamespace(
            total_archives=10,
            solved=6,
            unsolved=2,
            quarantined=1,
            duplicates=1,
            suspended=0,
            unencrypted=0,
            failed=0,
            round_total=3,
            round_solved=2,
            round_unsolved=1,
            round_quarantined=0,
            round_duplicates=0,
            backlog_found=2,
            backlog_decision="skip",
            stopped_reason="cancelled",
            deep_enabled=False,
            elapsed_seconds=5.0,
            run_dir="logs/r1",
            known_hits=1,
            pass_hits=1,
            verified_failures=0,
            output_dir="",
            engine="auto",
        )
        text = format_run_summary(summary)
        self.assertIn("cancelled", text)
        self.assertIn("本轮: 总=3 成功=2", text)
        self.assertIn("登记表累计: 总=10 成功=6", text)
        self.assertIn("旧积压: 发现 2 个（本轮跳过）", text)


if __name__ == "__main__":
    unittest.main()
