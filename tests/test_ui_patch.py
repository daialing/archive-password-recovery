import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import main, run_pipeline_live
from archrecover.config import (
    AppConfig,
    PathsConfig,
    RunConfig,
    load_config,
)
from archrecover.domain import ArchiveFormat, CandidateLayer
from archrecover.events import (
    RunStarted,
    StageProgress,
    StationUpdated,
)
from archrecover.terminal import TerminalDashboard, TerminalState


class InputSequence:
    def __init__(self, answers):
        self.answers = list(answers)
        self.prompts = []

    def __call__(self, prompt):
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError
        value = self.answers.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value


def make_config(root: Path, *, self_check: bool = False) -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(self_check=self_check),
    )


class TestMainMenuRegression(unittest.TestCase):
    def test_no_config_start_shows_main_screen_and_no_directory_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            answers = InputSequence(["0"])
            output = []
            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertTrue(text.startswith("╭"))
            self.assertIn("神经病暴力穷举密码-支持显卡加速", text)
            self.assertIn("扫描: 未设置 → 解压: 未设置", text)
            self.assertIn("pass密码本条数:", text)
            self.assertIn("引擎状态:", text)
            self.assertIn("性能档位", text)
            self.assertIn("深挖", text)
            self.assertNotIn("未设置 （未设置）", text)
            self.assertNotIn("解压布局", text)
            self.assertNotIn("删包策略", text)
            self.assertIn("档位:均衡 引擎:自动 深挖:关", text)
            self.assertIn("[7] 工具自检与诊断包", text)
            self.assertIn("[8] 导出密码库", text)
            self.assertNotIn("[9]", text)
            self.assertIn("[1] 开始运行", text)
            self.assertFalse(config_path.exists())
            self.assertEqual(answers.prompts, ["请选择 [0-8]: "])

    def test_unset_directories_block_run_and_stay_in_menu(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            called = []
            answers = InputSequence(["1", "0"])
            output = []

            def run_callback(config, cancel_event):
                called.append(config)
                return None

            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
                run_callback=run_callback,
            )
            self.assertEqual(code, 0)
            self.assertEqual(called, [])
            text = "\n".join(output)
            self.assertIn("请先选择 [2] 修改目录", text)
            self.assertGreaterEqual(text.count("神经病暴力穷举密码-支持显卡加速"), 2)

    def test_menu_edits_directories_persist_and_run_returns_to_menu(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "scan in"
            extract = root / "out dir"
            target.mkdir()
            extract.mkdir()
            config_path = root / "config.toml"
            captured = []

            def run_callback(config, cancel_event):
                captured.append(config)
                return None

            answers = InputSequence(["2", str(target), "3", str(extract), "1", "0"])
            output = []
            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
                run_callback=run_callback,
            )
            self.assertEqual(code, 0)
            self.assertTrue(config_path.exists())
            loaded = load_config(config_path)
            self.assertEqual(loaded.paths.target_dir, str(target))
            self.assertEqual(loaded.paths.extract_dir, str(extract))
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0].paths.target_dir, str(target))
            self.assertEqual(captured[0].paths.extract_dir, str(extract))
            text = "\n".join(output)
            self.assertIn("目录设置已保存", text)
            self.assertIn("本轮结束，返回主界面", text)
            self.assertIn(f"扫描: {target}", text)

    def test_same_target_and_extract_warns_but_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            same = root / "same"
            same.mkdir()
            config_path = root / "config.toml"
            answers = InputSequence(["2", str(same), "3", str(same), "y", "0"])
            output = []
            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
                run_callback=lambda config, cancel: None,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertIn("警告：扫描目录与解压目录相同（存在重复扫描风险）", text)
            loaded = load_config(config_path)
            self.assertEqual(loaded.paths.target_dir, str(same))
            self.assertEqual(loaded.paths.extract_dir, str(same))

    def test_deep_and_tier_menu_settings_persist_and_refresh_screen(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            answers = InputSequence(["6", "4", "4", "0"])
            output = []
            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
                run_callback=lambda config, cancel: None,
            )
            self.assertEqual(code, 0)
            loaded = load_config(config_path)
            self.assertTrue(loaded.run.deep_enabled)
            self.assertEqual(loaded.run.performance_tier, "max")
            text = "\n".join(output)
            self.assertIn("深挖设置已保存：已开启", text)
            self.assertIn("性能档位已保存：榨干档", text)
            self.assertIn("【已开启】", text)
            self.assertIn("【榨干】", text)
            self.assertIn("档位:榨干 引擎:自动 深挖:开", text)

    def test_menu_keyboard_interrupt_exits_cleanly_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = []
            code = main(
                [],
                config_path=Path(tmp) / "config.toml",
                input_fn=lambda prompt: (_ for _ in ()).throw(KeyboardInterrupt()),
                print_fn=output.append,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertIn("已退出", text)
            self.assertNotIn("Traceback", text)

    def test_run_keyboard_interrupt_returns_to_main_menu_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            config_path = root / "config.toml"
            from archrecover.config import save_config

            save_config(config, config_path)
            answers = InputSequence(["1", "0"])
            output = []

            def interrupted_run(config, cancel_event):
                cancel_event.set()
                raise KeyboardInterrupt

            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
                run_callback=interrupted_run,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertIn("已中断本轮运行，返回主界面", text)
            self.assertNotIn("Traceback", text)
            self.assertGreaterEqual(text.count("神经病暴力穷举密码-支持显卡加速"), 2)

    def test_args_start_skips_menu(self):
        import contextlib
        import io

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(io.StringIO()):
            code = main(["--help"])
        self.assertEqual(code, 0)
        text = buffer.getvalue()
        self.assertIn("--help", text)
        self.assertNotIn("神经病暴力穷举密码-支持显卡加速", text)
        self.assertNotIn("请选择 [0-7]", text)


class TestRunDashboardPatch(unittest.TestCase):
    def test_running_output_present_and_summary_printed_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            output = []
            published = {}

            class SlowScheduler:
                def __init__(self, event_bus):
                    self.event_bus = event_bus

                def run(self, *, cancel_event=None):
                    self.event_bus.publish(
                        StationUpdated(
                            station="gpu",
                            worker_id="1",
                            status="running",
                            target="RAR5/13000",
                            current_file="120.7z",
                            tested=7,
                            total=100,
                            speed=50.0,
                            eta_seconds=2.0,
                        )
                    )
                    self.event_bus.publish(
                        StageProgress(
                            stage_id="s1",
                            tested=7,
                            total=100,
                            speed_per_second=50.0,
                            current_file="120.7z",
                            format_group="RAR5/13000",
                        )
                    )
                    time.sleep(0.45)
                    published["finished"] = True
                    return SimpleNamespace(
                        run_id="run-test",
                        run_dir=str(root / "logs"),
                        total_archives=3,
                        solved=1,
                        unsolved=2,
                        quarantined=0,
                        duplicates=0,
                        suspended=0,
                        unencrypted=0,
                        failed=0,
                        stopped_reason=None,
                        deep_enabled=False,
                        elapsed_seconds=0.45,
                        known_hits=0,
                        pass_hits=1,
                        verified_failures=0,
                    )

            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                scheduler_factory=lambda **kwargs: SlowScheduler(kwargs["event_bus"]),
            )
            self.assertIsNotNone(summary)
            text = "\n".join(output)
            self.assertIn("运行中", text)
            self.assertEqual(text.count("运行总结"), 1)
            self.assertIn("成功=1", text)
            self.assertIn("未解=2", text)
            self.assertIn("日志目录:", text)

    def test_dashboard_workstation_rows_have_current_file_and_candidate_progress(self):
        state = TerminalState(performance_mode="balanced")
        state.target_dir = "D:/target"
        state.extract_dir = "D:/out"
        dashboard = TerminalDashboard(state=state)
        dashboard.apply_event(
            RunStarted(run_id="r1", root=Path("D:/target"), profile_mode="BALANCED")
        )
        dashboard.apply_event(
            StationUpdated(
                station="scan",
                worker_id="1",
                status="running",
                current_file="a.7z",
                tested=3,
                detail="已扫描 3 文件 发现 1 包",
            )
        )
        dashboard.apply_event(
            StationUpdated(
                station="hash_extract",
                worker_id="1",
                status="running",
                current_file="a.7z",
                tested=1,
                total=3,
                detail="提取哈希",
            )
        )
        dashboard.apply_event(
            StationUpdated(
                station="direct",
                worker_id="1",
                status="running",
                target="RAR5/13000",
                current_file="120.7z",
                tested=7,
                total=100,
                speed=12.5,
                eta_seconds=8.0,
                detail="pass用户密码本",
            )
        )
        dashboard.apply_event(
            StationUpdated(
                station="direct",
                worker_id="2",
                status="running",
                target="ZIP/17200",
                current_file="b.zip",
                tested=3,
                total=50,
                speed=4.0,
                eta_seconds=12.0,
                detail="pass用户密码本",
            )
        )
        dashboard.apply_event(
            StationUpdated(
                station="gpu",
                worker_id="1",
                status="running",
                current_file="g.7z",
                tested=1,
                total=1,
                speed=999.0,
                eta_seconds=1.0,
            )
        )
        # 分阶段显示：当前有直试与 GPU 运行中，仅展开当前破解阶段，扫描/哈希提取不混入展开行
        text = dashboard.render(width=140, ansi=False)
        direct1_rows = [line for line in text.splitlines() if "[直试-1]" in line]
        self.assertEqual(len(direct1_rows), 1)
        self.assertIn("爆破 7%", direct1_rows[0])
        self.assertIn("120.7z", direct1_rows[0])
        self.assertIn("候选 7/100", direct1_rows[0])
        self.assertIn("12.5/s", direct1_rows[0])
        self.assertIn("ETA 00:00:08", direct1_rows[0])
        direct2_rows = [line for line in text.splitlines() if "[直试-2]" in line]
        self.assertEqual(len(direct2_rows), 1)
        self.assertIn("爆破 6%", direct2_rows[0])
        self.assertIn("b.zip", direct2_rows[0])
        self.assertIn("候选 3/50", direct2_rows[0])
        self.assertIn("爆破 —", text)
        self.assertTrue(any("[GPU]" in line for line in text.splitlines()))
        self.assertIn("g.7z", text)
        self.assertIn("候选 1/1", text)
        gpu_rows = [line for line in text.splitlines() if "[GPU]" in line]
        self.assertEqual(len(gpu_rows), 1, gpu_rows)
        self.assertNotIn("速度 —", gpu_rows[0])
        self.assertNotIn("ETA --:--:--", gpu_rows[0])
        self.assertNotIn("GPU(hashcat)", text)
        self.assertFalse(any("[扫描-1]" in line for line in text.splitlines()))
        self.assertFalse(any("[哈希提取]" in line for line in text.splitlines()))
        self.assertFalse(any("[后处理]" in line for line in text.splitlines()))

    def test_log_timestamp_is_local_time(self):
        state = TerminalState()
        moment = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        state.add_log("ERROR", "示例失败：密码错误", occurred_at=moment)
        expected = moment.astimezone().strftime("%H:%M:%S")
        self.assertIn(f"[{expected}]", state.latest_event)
        text = TerminalDashboard(state=state).render(width=120, ansi=False)
        self.assertIn(f"[{expected}]", text)
        self.assertIn("示例失败：密码错误", text)
        if expected != "03:04:05":
            self.assertNotIn("[03:04:05]", state.latest_event)

    def test_progress_bar_unicode_and_colored_counts(self):
        state = TerminalState()
        state.stage_total = 100
        state.stage_tested = 50
        state.stage_speed = 25.0
        state.total_archives = 4
        state.solved_archives = {"a"}
        state.unsolved_archives = {"b", "c"}
        state.quarantined_archives = set()
        state.suspended_archives = set()
        text = TerminalDashboard(state=state).render(width=120, ansi=False)
        self.assertIn("1/4", text)
        self.assertIn("50/100", text)
        self.assertIn("成功 1", text)
        self.assertIn("未解 2", text)
        self.assertIn("剩余", text)
        self.assertIn("积压", text)
        colored = TerminalDashboard(state=state).render(width=120, ansi=True)
        self.assertIn("\x1b[32m成功 1\x1b[0m", colored)
        self.assertIn("\x1b[31m未解 2\x1b[0m", colored)
        self.assertIn("\x1b[36m剩余", colored)

    def test_run_loop_keyboard_interrupt_sets_cancel_and_no_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            cancel = threading.Event()
            output = []
            frames = {"count": 0}

            class WaitingScheduler:
                def run(self, *, cancel_event=None):
                    while not cancel_event.is_set():
                        time.sleep(0.02)
                    return SimpleNamespace(
                        run_id="run-cancel",
                        run_dir=str(root / "logs"),
                        total_archives=0,
                        solved=0,
                        unsolved=0,
                        quarantined=0,
                        duplicates=0,
                        suspended=0,
                        unencrypted=0,
                        failed=0,
                        stopped_reason="cancelled",
                        deep_enabled=False,
                        elapsed_seconds=0.1,
                        known_hits=0,
                        pass_hits=0,
                        verified_failures=0,
                    )

            def on_frame():
                frames["count"] += 1
                if frames["count"] == 1:
                    raise KeyboardInterrupt

            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                cancel_event=cancel,
                interactive=False,
                print_fn=output.append,
                scheduler_factory=lambda **kwargs: WaitingScheduler(),
                on_frame=on_frame,
            )
            self.assertIsNotNone(summary)
            self.assertTrue(cancel.is_set())
            text = "\n".join(output)
            self.assertIn("正在停止本轮", text)
            self.assertIn("已取消", text)
            self.assertEqual(text.count("运行总结"), 1)
            self.assertNotIn("Traceback", text)

    def test_hardware_unavailable_uses_dash_and_no_fake_zero_percent(self):
        from archrecover.hardware import GpuSample, HardwareSample

        state = TerminalState()
        state.update_hardware_sample(
            HardwareSample(
                timestamp="t",
                cpu_total_percent=None,
                cpu_per_core=(),
                cpu_available=False,
                cpu_reason="CPU 采样失败",
                memory_total_bytes=0,
                memory_used_bytes=0,
                memory_available_bytes=0,
                memory_available=False,
                memory_reason="内存采样失败",
                process_memory=None,
                gpu=GpuSample(available=False, reason="显卡不可用"),
            )
        )
        text = TerminalDashboard(state=state).render(width=140, ansi=False, height=30)
        self.assertIn("CPU —（CPU 采样失败）", text)
        self.assertIn("内存 —（内存采样失败）", text)
        self.assertIn("显卡 —（显卡不可用）", text)
        hardware_lines = [line for line in text.splitlines() if line.startswith("🖥")]
        self.assertEqual(len(hardware_lines), 1)
        self.assertNotIn("0.0%", hardware_lines[0])


if __name__ == "__main__":
    unittest.main()
