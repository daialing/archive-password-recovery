import shutil
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import run_pipeline_live
from archrecover.config import AppConfig, PathsConfig, RunConfig, default_config
from archrecover.domain import ArchiveFormat, CandidateLayer
from archrecover.events import (
    EventBus,
    RunStarted,
    ScanProgress,
    StageStarted,
    StationUpdated,
)
from archrecover.hardware import GpuSample, HardwareSample, ProcessMemoryBreakdown
from archrecover.menu import (
    _console_choice_loop,
    _render_selfcheck_screen,
    render_main_screen,
    run_selfcheck_screen,
)
from archrecover.runlog import RunLog
from archrecover.scanner import scan_directory
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore
from archrecover.terminal import (
    TerminalDashboard,
    TerminalState,
    display_width,
    middle_truncate_filename,
    render_hardware_line,
)

SAMPLES = ROOT / "fixtures" / "samples"


def make_config(root: Path, **run_kwargs) -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    run_kwargs.setdefault("self_check", False)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(**run_kwargs),
    )


def sample_hardware() -> HardwareSample:
    return HardwareSample(
        timestamp="t",
        cpu_total_percent=37.5,
        cpu_per_core=(10.0, 60.0, 20.0, 40.0),
        cpu_available=True,
        cpu_reason="",
        memory_total_bytes=8 * 1024**3,
        memory_used_bytes=4 * 1024**3,
        memory_available_bytes=4 * 1024**3,
        memory_available=True,
        memory_reason="",
        process_memory=ProcessMemoryBreakdown(total_bytes=128 * 1024**2),
        gpu=GpuSample(
            available=True,
            name="RTX 5060 Ti",
            utilization_percent=55.0,
            temperature_celsius=61.0,
            memory_used_bytes=2 * 1024**3,
            memory_total_bytes=16 * 1024**3,
        ),
    )


class TestStationElapsedFreeze(unittest.TestCase):
    def test_completed_station_elapsed_freezes_at_finish_time(self):
        state = TerminalState()
        dashboard = TerminalDashboard(state=state)
        state.update_station(
            "direct",
            "1",
            status="running",
            current_file="a.7z",
            tested=1,
            total=10,
            now_mono=100.0,
        )
        state.update_station(
            "direct",
            "1",
            status="done",
            tested=10,
            total=10,
            now_mono=105.0,
        )
        text = dashboard.render(width=150, ansi=False, now_monotonic=200.0)
        done_row = next(line for line in text.splitlines() if "[直试-1]" in line)
        self.assertIn("已用 5s", done_row)
        self.assertNotIn("已用 100s", done_row)
        later = dashboard.render(width=150, ansi=False, now_monotonic=260.0)
        later_row = next(line for line in later.splitlines() if "[直试-1]" in line)
        self.assertIn("已用 5s", later_row)
        # 运行中的工位仍随总时长增长
        state.update_station(
            "gpu",
            "1",
            status="running",
            current_file="b.7z",
            tested=1,
            total=10,
            now_mono=100.0,
        )
        running_text = dashboard.render(width=150, ansi=False, now_monotonic=200.0)
        gpu_row = next(line for line in running_text.splitlines() if "[GPU]" in line)
        self.assertIn("已用 100s", gpu_row)


class TestScanWorkerCounts(unittest.TestCase):
    def test_scan_worker_counts_are_per_worker_and_sum_to_global(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for dir_index in range(4):
                sub = root / f"d{dir_index}"
                sub.mkdir()
                for file_index in range(30):
                    (sub / f"f{file_index}.txt").write_text("x", encoding="utf-8")
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", root / "d0" / "a.zip")
            shutil.copyfile(SAMPLES / "enc_aes256.zip", root / "d1" / "b.zip")
            state = TerminalState()
            dashboard = TerminalDashboard(state=state)
            bus = EventBus()
            bus.subscribe(dashboard.handle_event)
            result = scan_directory(
                root,
                project_root=root,
                event_bus=bus,
                worker_count=4,
            )
            dashboard.drain_events()
            totals = state.scan_worker_totals()
            self.assertEqual(totals[0], result.total_files_seen)
            self.assertEqual(totals[1], len(result.findings))
            self.assertEqual(totals[1], 2)
            self.assertGreaterEqual(len(state.station_slots.get("scan", {})), 1)
            for slot in state.station_slots["scan"].values():
                self.assertLessEqual(int(slot.tested or 0), result.total_files_seen)
                self.assertLessEqual(int(slot.discovered or 0), len(result.findings))
            # 全局总数只出现在进度区
            state_plain = TerminalState()
            dash_plain = TerminalDashboard(state=state_plain)
            dash_plain.apply_event(
                ScanProgress(
                    root=Path("D:/t"),
                    scanned=10,
                    discovered=2,
                    worker_id="1",
                    worker_scanned=4,
                    worker_discovered=1,
                )
            )
            dash_plain.apply_event(
                ScanProgress(
                    root=Path("D:/t"),
                    scanned=10,
                    discovered=2,
                    worker_id="2",
                    worker_scanned=6,
                    worker_discovered=1,
                )
            )
            text = dash_plain.render(width=140, ansi=False)
            scan_rows = [
                line for line in text.splitlines() if "[扫描-" in line
            ]
            self.assertEqual(len(scan_rows), 2)
            row1 = next(line for line in scan_rows if "[扫描-1]" in line)
            row2 = next(line for line in scan_rows if "[扫描-2]" in line)
            self.assertIn("扫4 发现1包", row1)
            self.assertIn("扫6 发现1包", row2)
            self.assertEqual(text.count("已扫 10 发现 2 包"), 1)
            self.assertEqual(
                sum(
                    slot.tested or 0
                    for slot in state_plain.station_slots["scan"].values()
                ),
                10,
            )
            self.assertEqual(
                sum(
                    slot.discovered or 0
                    for slot in state_plain.station_slots["scan"].values()
                ),
                2,
            )


class TestScanCancellation(unittest.TestCase):
    def test_scan_directory_cancel_discards_queue_and_inflight_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for dir_index in range(20):
                sub = root / f"d{dir_index:02d}"
                sub.mkdir()
                for file_index in range(60):
                    (sub / f"f{file_index:03d}.txt").write_text("x", encoding="utf-8")
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", root / "d00" / "a.zip")
            cancel = threading.Event()
            bus = EventBus()

            def on_event(event):
                if isinstance(event, ScanProgress) and event.scanned >= 1:
                    cancel.set()

            bus.subscribe(on_event)
            started = time.perf_counter()
            result = scan_directory(
                root,
                project_root=root,
                event_bus=bus,
                worker_count=4,
                cancel_event=cancel,
            )
            elapsed = time.perf_counter() - started
            self.assertTrue(result.cancelled)
            self.assertEqual(result.findings, ())
            self.assertLess(elapsed, 1.0)

    def test_scan_directory_cancel_during_probe_discards_inflight_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", root / "000.zip")
            for index in range(20):
                (root / f"ordinary_{index:02d}.txt").write_text("x", encoding="utf-8")
            cancel = threading.Event()
            bus = EventBus()

            def on_event(event):
                if isinstance(event, ScanProgress) and event.discovered >= 1:
                    cancel.set()

            bus.subscribe(on_event)
            started = time.perf_counter()
            result = scan_directory(
                root,
                project_root=root,
                event_bus=bus,
                worker_count=2,
                cancel_event=cancel,
            )
            elapsed = time.perf_counter() - started
            self.assertTrue(result.cancelled)
            self.assertEqual(result.findings, ())
            self.assertLess(elapsed, 1.0)

    def test_scheduler_cancelled_scan_does_not_enter_later_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = Path(config.paths.target_dir)
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            cancel = threading.Event()
            bus = EventBus()

            def on_event(event):
                if isinstance(event, ScanProgress) and event.scanned >= 1:
                    cancel.set()

            bus.subscribe(on_event)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        event_bus=bus,
                        run_id="cancel-scan",
                        enable_postprocess=True,
                        delete_ask_handler=lambda pending: "keep",
                    ).run(cancel_event=cancel)
                    rows = store.list_archives()
            self.assertEqual(summary.stopped_reason, "cancelled")
            self.assertEqual(summary.solved, 0)
            self.assertEqual(summary.pass_hits, 0)
            self.assertEqual(summary.stages, ())
            self.assertIsNone(summary.postprocess)
            self.assertEqual(rows, [])
            self.assertTrue(
                any("扫描被用户取消" in warning for warning in summary.warnings)
            )
            extract_dir = Path(config.paths.extract_dir)
            self.assertEqual(list(extract_dir.iterdir()), [])
            self.assertTrue((target / "enc_zipcrypto.zip").is_file())

    def test_pipeline_ctrl_c_during_scan_prints_summary_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = Path(config.paths.target_dir)
            for index in range(120):
                (target / f"f{index:03d}.txt").write_bytes(b"x")
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            output = []
            state = {"raised": None}

            def on_frame():
                if state["raised"] is None:
                    state["raised"] = time.perf_counter()
                    raise KeyboardInterrupt

            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                on_frame=on_frame,
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
            )
            finished = time.perf_counter()
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, "cancelled")
            self.assertLess(finished - state["raised"], 1.0)
            text = "\n".join(output)
            self.assertEqual(text.count("运行总结"), 1)
            self.assertIn("已取消", text)
            self.assertNotIn("Traceback", text)
            self.assertNotIn("阶段开始", text)
            self.assertEqual(list(Path(config.paths.extract_dir).iterdir()), [])


class TestWorkerColumns(unittest.TestCase):
    def _build_state(self) -> TerminalState:
        state = TerminalState()
        state.stage_engine = "direct"
        state.update_station(
            "scan",
            "1",
            status="running",
            current_file="扫描文件.zip",
            tested=3,
            discovered=1,
            now_mono=100.0,
        )
        state.update_station(
            "direct",
            "1",
            status="running",
            current_file="a.7z",
            tested=7,
            total=100,
            speed=12.5,
            eta_seconds=8.0,
            now_mono=95.0,
        )
        state.update_station(
            "direct",
            "12",
            status="running",
            current_file="very_long_archive_name_测试文件.zip",
            tested=70,
            total=200,
            speed=1.5,
            eta_seconds=80.0,
            now_mono=100.0,
        )
        state.update_station(
            "gpu",
            "1",
            status="running",
            current_file="g.7z",
            tested=1,
            total=1,
            speed=999.0,
            now_mono=100.0,
        )
        state.update_station(
            "postprocess",
            "1",
            status="done",
            current_file="p.zip",
            tested=1024,
            total=2048,
            now_mono=100.0,
        )
        state.update_station(
            "hash_extract",
            "1",
            status="running",
            current_file="h.rar",
            tested=1,
            total=3,
            now_mono=100.0,
        )
        return state

    def test_all_station_rows_share_fixed_columns_and_numbers_right_aligned(self):
        state = self._build_state()
        text = TerminalDashboard(state=state).render(
            width=160, ansi=False, now_monotonic=105.0, height=40
        )
        # 分阶段画面：当前有直试与 GPU 运行中，仅校验当前破解阶段的列对齐
        markers = {
            "[直试-1]": "爆破 7%",
            "[直试-12]": "爆破 35%",
            "[GPU]": "爆破 —",
        }
        rows = {}
        for tag, marker in markers.items():
            row = next(line for line in text.splitlines() if tag in line)
            rows[tag] = row
            self.assertIn(marker, row)
        status_starts = {
            tag: display_width(row[: row.index(marker)])
            for tag, (row, marker) in (
                (tag, (rows[tag], markers[tag])) for tag in markers
            )
        }
        self.assertEqual(len(set(status_starts.values())), 1, status_starts)

        filenames = {
            "[直试-1]": "a.7z",
            "[直试-12]": "very_long_archive_name_测试文件.zip",
            "[GPU]": "g.7z",
        }
        file_starts = {}
        for tag, name in filenames.items():
            row = rows[tag]
            if name in row:
                file_starts[tag] = display_width(row[: row.index(name)])
            else:
                self.assertIn("...", row)
                self.assertTrue(row.split()[2].endswith(".zip") or ".zip" in row)
        self.assertEqual(len(set(file_starts.values())), 1, file_starts)

        # 数字列右对齐：速度/已用文本的右边界在所有行同一显示列（未知速度不占位）
        speed_ends = []
        elapsed_ends = []
        for tag, row in rows.items():
            if "/s" in row:
                pos = row.index("/s") + 2
                speed_ends.append(display_width(row[:pos]))
            if "已用" in row:
                elapsed_token = row[row.index("已用") :]
                after = elapsed_token.split("心跳")[0].split("—")[0].rstrip()
                if after.startswith("已用"):
                    end = row.index("已用") + len(after)
                    elapsed_ends.append(display_width(row[:end]))
        self.assertGreaterEqual(len(speed_ends), 2)
        self.assertEqual(len(set(speed_ends)), 1, speed_ends)
        self.assertEqual(len(set(elapsed_ends)), 1, elapsed_ends)
        # 文件名只出现一次，不重复
        for tag, name in filenames.items():
            if name in rows[tag]:
                self.assertEqual(rows[tag].count(name), 1)
        for line in text.splitlines():
            self.assertLessEqual(display_width(line), 160)

    def test_filename_middle_truncation_keeps_head_tail_extension_and_width(self):
        name = "这是一个非常长的压缩包名称测试.zip"
        truncated = middle_truncate_filename(name, 16)
        self.assertIn("...", truncated)
        self.assertTrue(truncated.endswith(".zip"))
        self.assertTrue(truncated.startswith("这是"))
        self.assertLessEqual(display_width(truncated), 16)
        ascii_name = "abcdefghijklmnopqrstuvwxyz.zip"
        short = middle_truncate_filename(ascii_name, 14)
        self.assertTrue(short.startswith("abc"))
        self.assertTrue(short.endswith(".zip"))
        self.assertIn("...", short)
        self.assertLessEqual(display_width(short), 14)


class TestDashboardLayoutAndAdaptiveWidth(unittest.TestCase):
    def test_hardware_line_moved_to_top_and_bottom_only_dynamic(self):
        state = TerminalState()
        state.target_dir = "D:/target"
        state.extract_dir = "D:/out"
        state.update_hardware_sample(sample_hardware())
        dashboard = TerminalDashboard(state=state)
        text = dashboard.render(width=130, ansi=False, height=30)
        lines = [line.rstrip() for line in text.splitlines()]
        title_index = next(
            i
            for i, line in enumerate(lines)
            if line.startswith("神经病暴力穷举密码-支持显卡加速")
        )
        hardware_indices = [i for i, line in enumerate(lines) if line.startswith("🖥")]
        self.assertEqual(len(hardware_indices), 1)
        hardware_index = hardware_indices[0]
        self.assertEqual(hardware_index, title_index + 1)
        progress_index = next(
            i
            for i, line in enumerate(lines)
            if ("进度 [" in line or "--.-%" in line)
        )
        self.assertLess(hardware_index, progress_index)
        self.assertTrue(lines[-1].startswith("[动态]"))
        self.assertFalse(any(line.startswith("🖥") for line in lines[progress_index:]))
        hw_line = lines[hardware_index]
        self.assertLess(hw_line.index("CPU"), hw_line.index("内存"))
        self.assertLess(hw_line.index("内存"), hw_line.index("显卡"))
        self.assertIn("37.5%", hw_line)
        self.assertIn("4.0GB/8.0GB", hw_line)
        self.assertIn("55%", hw_line)
        self.assertNotIn("CPU 0.0%", hw_line)
        self.assertNotIn("内存 0.0%", hw_line)
        self.assertNotIn("显卡 0%", hw_line)

    def test_hardware_unavailable_shows_dash_not_fake_zero(self):
        sample = HardwareSample(
            timestamp="t",
            cpu_total_percent=None,
            cpu_per_core=(),
            cpu_available=False,
            cpu_reason="无采样",
            memory_total_bytes=0,
            memory_used_bytes=0,
            memory_available_bytes=0,
            memory_available=False,
            memory_reason="无采样",
            process_memory=None,
            gpu=GpuSample(available=False, reason="无显卡"),
        )
        line = render_hardware_line(sample, 130, False)
        self.assertIn("CPU —", line)
        self.assertIn("内存 —", line)
        self.assertIn("显卡 —", line)
        self.assertNotIn("0.0%", line)

    def test_dashboard_adaptive_width_title_degrades_whole_tokens(self):
        state = TerminalState(performance_mode="balanced")
        state.engine = "auto"
        state.deep_enabled = True
        state.target_dir = "D:/target"
        state.stage_total = 100
        state.stage_tested = 10
        state.update_station(
            "gpu",
            "1",
            status="running",
            current_file="很长的压缩包名称测试文件.zip",
            tested=10,
            total=100,
            speed=12.5,
        )
        dashboard = TerminalDashboard(state=state)
        for width in (120, 90, 70, 55, 46, 30):
            text = dashboard.render(width=width, ansi=False, height=30)
            for line in text.splitlines():
                self.assertLessEqual(display_width(line), width, (width, line))
            title = next(
                line for line in text.splitlines() if "神经病暴力穷举密码" in line
            ).rstrip()
            if "深挖:" in title:
                self.assertIn("深挖:开", title)
            if "引擎:" in title:
                self.assertIn("引擎:自动", title)
            if "档位:" in title:
                self.assertIn("档位:均衡", title)
            self.assertNotIn("档位:均…", title)
            sep = next(line for line in text.splitlines() if "═" in line)
            self.assertEqual(display_width(sep.rstrip()), min(100, width))
        narrow = dashboard.render(width=34, ansi=False)
        narrow_title = next(
            line for line in narrow.splitlines() if "神经病暴力穷举密码" in line
        )
        self.assertNotIn("深挖:", narrow_title)
        self.assertIn("神经病暴力穷举密码", narrow_title)


class TestMainScreenRound12(unittest.TestCase):
    def _pass_dir(self, root: Path, lines: list[str]) -> Path:
        pass_dir = root / "pass"
        pass_dir.mkdir(exist_ok=True)
        (pass_dir / "book.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return pass_dir

    def test_title_renamed_status_two_lines_hardware_below_title(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pass_dir = self._pass_dir(root, ["one"])
            config = AppConfig(
                paths=PathsConfig(target_dir=r"F:\游戏", extract_dir=r"F:\111"),
                run=RunConfig(performance_tier="balanced", engine="auto", deep_enabled=False),
            )
            status = {
                "hashcat": True,
                "7zip": True,
                "john": True,
                "sevenzip_label": "7-Zip ZS 26.05",
            }
            text = render_main_screen(
                config,
                pass_dir=pass_dir,
                tool_status=status,
                ansi=False,
                width=110,
                hardware_sample=sample_hardware(),
            )
            lines = text.splitlines()
            title = next(line for line in lines if "神经病暴力穷举密码-支持显卡加速" in line)
            self.assertIn("档位:均衡 引擎:自动 深挖:关", title)
            self.assertNotIn("archrecover 主界面", text)
            title_index = lines.index(title)
            self.assertIn("🖥", lines[title_index + 1])
            hw_line = lines[title_index + 1]
            self.assertLess(hw_line.index("CPU"), hw_line.index("内存"))
            self.assertLess(hw_line.index("内存"), hw_line.index("显卡"))
            self.assertTrue(any("扫描: F:\\游戏 → 解压: F:\\111" in line for line in lines))
            engine_line = next(line for line in lines if "引擎状态:" in line)
            # 界面 pass 候选数以库内 pass 来源计数为准（本测试未导入 state.db，故为 0）
            self.assertIn(
                "引擎状态: hashcat 就绪  7-Zip ZS 26.05✓  John 就绪    pass密码本条数: 0",
                engine_line,
            )
            self.assertEqual(text.count("pass密码本条数"), 1)
            self.assertEqual(text.count("引擎状态:"), 1)
            self.assertNotIn("扫描目录: ", text)
            self.assertNotIn("解压目录: ", text)
            # 状态区只有两行：目录行 + 引擎/pass 行
            status_lines = [line for line in lines if ("扫描:" in line or "引擎状态:" in line)]
            self.assertEqual(len(status_lines), 2)
            for line in lines:
                self.assertEqual(display_width(line), 110, line)

    def test_unset_dirs_red_once_and_long_paths_middle_truncated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pass_dir = self._pass_dir(root, [])
            status = {
                "hashcat": True,
                "7zip": True,
                "john": True,
                "sevenzip_label": "7-Zip ZS 26.05",
            }
            text = render_main_screen(
                default_config(),
                pass_dir=pass_dir,
                tool_status=status,
                ansi=True,
                width=80,
                validation_errors=("目标目录 未设置", "解压目录 未设置"),
            )
            self.assertEqual(text.count("未设置"), 2)
            stripped = text.replace("\x1b[31m", "").replace("\x1b[0m", "")
            self.assertIn("扫描: 未设置 → 解压: 未设置", stripped)
            self.assertGreaterEqual(text.count("\x1b[31m未设置"), 2)
            self.assertEqual(text.count("目标目录 未设置"), 0)

            long_scan = "F:\\" + "很长的目录\\" * 12 + "游戏"
            long_extract = "F:\\" + "输出目录\\" * 12 + "111"
            config = AppConfig(
                paths=PathsConfig(target_dir=long_scan, extract_dir=long_extract),
                run=RunConfig(),
            )
            narrow = render_main_screen(
                config,
                pass_dir=pass_dir,
                tool_status=status,
                ansi=False,
                width=60,
            )
            dir_line = next(line for line in narrow.splitlines() if "扫描:" in line)
            self.assertIn("...", dir_line)
            self.assertIn("→ 解压:", dir_line)
            for line in narrow.splitlines():
                self.assertEqual(display_width(line), 60, line)

    def test_main_screen_wide_and_narrow_adaptive_frames(self):
        config = AppConfig(
            paths=PathsConfig(target_dir=r"F:\游戏", extract_dir=r"F:\111"),
            run=RunConfig(performance_tier="max", engine="direct", deep_enabled=True),
        )
        status = {
            "hashcat": True,
            "7zip": True,
            "john": True,
            "sevenzip_label": "7-Zip ZS 26.05",
        }
        for width in (120, 100, 70, 48, 36):
            text = render_main_screen(
                config,
                pass_dir=Path(tempfile.gettempdir()) / "no_such_pass_r12",
                tool_status=status,
                ansi=False,
                width=width,
            )
            lines = text.splitlines()
            for line in lines:
                self.assertEqual(display_width(line), width, (width, line))
            title = next(
                line for line in lines if "神经病暴力穷举密码-支持显卡加速" in line
            )
            if "深挖:" in title:
                self.assertIn("深挖:开", title)
            if "引擎:" in title:
                self.assertIn("引擎:直接试", title)
            if "档位:" in title:
                self.assertIn("档位:榨干", title)
            self.assertNotIn("深挖:…", title)
            self.assertNotIn("引擎:…", title)
            title_index = lines.index(title)
            self.assertIn("🖥", lines[title_index + 1])
        wide = render_main_screen(
            config,
            pass_dir=Path(tempfile.gettempdir()) / "no_such_pass_r12",
            tool_status=status,
            ansi=False,
            width=120,
        )
        self.assertIn("档位:榨干 引擎:直接试 深挖:开", wide)
        narrow = render_main_screen(
            config,
            pass_dir=Path(tempfile.gettempdir()) / "no_such_pass_r12",
            tool_status=status,
            ansi=False,
            width=48,
        )
        title_narrow = next(
            line for line in narrow.splitlines() if "神经病暴力穷举密码" in line
        )
        self.assertIn("档位:榨干", title_narrow)
        self.assertNotIn("引擎:", title_narrow)
        self.assertNotIn("深挖:", title_narrow)

    def test_console_choice_loop_redraws_by_timer_and_answers_without_delay(self):
        state = {"t": 0.0, "frames": []}

        def sleep_fn(dt):
            state["t"] += dt

        def monotonic_fn():
            return state["t"]

        keys = iter([None] * 55 + ["3"])

        def poll_fn():
            return next(keys)

        result = _console_choice_loop(
            lambda: state["frames"].append(state["t"]),
            poll_fn=poll_fn,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
            redraw_interval=1.0,
        )
        self.assertEqual(result, "3")
        self.assertGreaterEqual(len(state["frames"]), 2)
        self.assertGreaterEqual(state["t"], 1.0)

        state2 = {"t": 10.0, "frames": []}
        keys2 = iter([None, None, "7"])

        def sleep_fn2(dt):
            state2["t"] += dt

        def mono2():
            return state2["t"]

        result2 = _console_choice_loop(
            lambda: state2["frames"].append(state2["t"]),
            poll_fn=lambda: next(keys2),
            sleep_fn=sleep_fn2,
            monotonic_fn=mono2,
            redraw_interval=1.0,
        )
        self.assertEqual(result2, "7")
        self.assertEqual(len(state2["frames"]), 1)
        self.assertLess(state2["t"] - 10.0, 0.2)


class TestSelfCheckScreen(unittest.TestCase):
    def test_render_selfcheck_states_spinner_dots_and_failure_red(self):
        items = [
            {"name": "hashcat", "status": "ok", "detail": "v7.1.2  C:\\tools\\hashcat.exe"},
            {"name": "7-Zip", "status": "running", "detail": ""},
            {"name": "John", "status": "pending", "detail": ""},
            {"name": "fixture 自检", "status": "fail", "detail": "失败：enc_zipcrypto.zip:probe"},
        ]
        frame = _render_selfcheck_screen(
            items,
            width=90,
            ansi=True,
            spinner_index=4,
            footer="按任意键返回主界面",
        )
        stripped = frame.replace("\x1b[0m", "")
        self.assertIn("正在检查.....", stripped)
        self.assertIn("✓ hashcat", stripped)
        self.assertIn("v7.1.2  C:\\tools\\hashcat.exe", stripped)
        self.assertIn("✗ fixture 自检", stripped)
        self.assertIn("失败：enc_zipcrypto.zip:probe", stripped)
        self.assertIn("\x1b[31m", frame)
        fail_line = next(line for line in frame.splitlines() if "✗ fixture 自检" in line)
        self.assertIn("\x1b[31m", fail_line)
        self.assertIn("按任意键返回主界面", stripped)
        for line in frame.splitlines():
            self.assertEqual(display_width(line), 90)

    def test_run_selfcheck_screen_production_items_animation_and_wait_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_root = ROOT / "logs"
            created_logs_root = not logs_root.exists()
            created_run_dir = None
            from archrecover.menu import _find_latest_run_dir

            if _find_latest_run_dir(logs_root) is None:
                logs_root.mkdir(parents=True, exist_ok=True)
                created_run_dir = logs_root / "2026-01-01_000000"
                created_run_dir.mkdir(parents=True, exist_ok=True)
                (created_run_dir / "main.log").write_text(
                    '{"level":"INFO","component":"test","message":"selfcheck fixture"}\n',
                    encoding="utf-8",
                )
            try:
                config = default_config()
                frames = []
                waited = {"count": 0}

                def wait_key():
                    waited["count"] += 1

                result = run_selfcheck_screen(
                    config,
                    project_root=ROOT,
                    output_dir=Path(tmp),
                    print_fn=lambda text: None,
                    wait_key_fn=wait_key,
                    ansi=True,
                    width_fn=lambda: 110,
                    on_frame=frames.append,
                    min_animation_seconds=0.02,
                )
            finally:
                if created_run_dir is not None and created_run_dir.exists():
                    shutil.rmtree(created_run_dir, ignore_errors=True)
                if created_logs_root and logs_root.exists():
                    try:
                        logs_root.rmdir()
                    except OSError:
                        pass
            self.assertEqual(waited["count"], 1)
            names = [item["name"] for item in result["items"]]
            self.assertEqual(
                names,
                ["hashcat", "7-Zip", "John", "fixture 自检", "诊断包"],
            )
            self.assertTrue(result["ok"], result["items"])
            self.assertTrue(any("正在检查" in frame for frame in frames))
            self.assertTrue(
                any("正在检查....." in frame or "正在检查...." in frame or "正在检查..." in frame for frame in frames)
            )
            final = frames[-1]
            self.assertIn("按任意键返回主界面", final)
            for name in names:
                self.assertIn(f"✓ {name}", final)
            self.assertIn("7-Zip ZS", final)
            self.assertIn("archrecover-diagnose-", final)
            self.assertIn("fixture 自检", final)
            self.assertTrue(
                all(
                    display_width(line) == 110 or line.strip() == ""
                    for line in final.splitlines()
                )
            )


if __name__ == "__main__":
    unittest.main()
