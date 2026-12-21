import contextlib
import ctypes
import io
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SAMPLES = ROOT / "fixtures" / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import (
    RENDER_INTERVAL_SECONDS,
    _prepare_run_config,
    _temporary_fields_from_args,
    build_parser,
    main,
    run_pipeline_live,
)
from archrecover.config import (
    AppConfig,
    PathsConfig,
    RunConfig,
    default_config,
    load_config,
    save_config,
    serialize_config,
)
from archrecover.domain import ArchiveFormat, CandidateLayer
from archrecover.events import (
    RunStarted,
    ScanProgress,
    StageStarted,
    StationUpdated,
)
from archrecover.hardware import (
    GpuSample,
    HardwareSample,
    ProcessMemoryBreakdown,
)
from archrecover.menu import render_main_screen, run_menu, validate_directory_input
from archrecover.postprocess import (
    Postprocessor,
    cleanup_empty_output_directory,
    delete_original_paths,
    resolve_output_directory,
)
from archrecover.runlog import RunLog
from archrecover.scanner import scan_directory
from archrecover.scheduler import (
    Scheduler,
    _tier_worker_count,
    plan_engine,
)
from archrecover.store import StateStore
from archrecover.terminal import (
    KeyboardController,
    TerminalDashboard,
    TerminalState,
    display_width,
    format_duration,
    format_speed,
    truncate_filename,
)


def make_config(root: Path, **run_kwargs) -> AppConfig:
    target = root / "target"
    extract = root / "output"
    target.mkdir(parents=True, exist_ok=True)
    extract.mkdir(parents=True, exist_ok=True)
    defaults = {"self_check": False}
    defaults.update(run_kwargs)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(**defaults),
    )


def make_zip(path: Path, entries, password: str | None = None) -> None:
    # 未加密样本用标准库生成；指定密码时用 7z 现场生成真实加密 ZIP
    if not password:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                archive.writestr(name, data)
        return
    exe = None
    for candidate in (
        Path(r"C:\Program Files\7-Zip-Zstandard\7z.exe"),
        Path(r"C:\Program Files\7-Zip\7z.exe"),
    ):
        if candidate.is_file():
            exe = candidate
            break
    if exe is None:
        raise RuntimeError("7-Zip unavailable for creating encrypted zip test sample")
    with tempfile.TemporaryDirectory() as stage:
        stage_root = Path(stage)
        for name, data in entries:
            item = stage_root / name
            item.parent.mkdir(parents=True, exist_ok=True)
            item.write_bytes(data)
        proc = subprocess.run(
            [str(exe), "a", "-tzip", "-mem=AES256", f"-p{password}", str(path), "."],
            cwd=str(stage_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"7z failed: {proc.stderr or proc.stdout}")


def sample_hardware(process_memory: ProcessMemoryBreakdown | None = None) -> HardwareSample:
    return HardwareSample(
        timestamp="2026-01-01T00:00:00+00:00",
        cpu_total_percent=12.5,
        cpu_per_core=(10.0, 20.0),
        cpu_available=True,
        cpu_reason="",
        memory_total_bytes=8 * 1024**3,
        memory_used_bytes=4 * 1024**3,
        memory_available_bytes=4 * 1024**3,
        memory_available=True,
        memory_reason="",
        process_memory=process_memory,
        gpu=GpuSample(available=True, name="Test GPU", utilization_percent=30.0, temperature_celsius=50.0),
    )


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


class TestAntiFreezeRendering(unittest.TestCase):
    def test_heartbeat_yellow_waiting_and_red_unresponsive(self):
        state = TerminalState()
        dashboard = TerminalDashboard(state=state)
        state.update_station(
            "gpu",
            "1",
            status="running",
            current_file="a.7z",
            tested=1,
            total=10,
            now_mono=100.0,
        )
        yellow = dashboard.render(width=150, ansi=True, now_monotonic=115.0)
        self.assertIn("等待15s", yellow)
        self.assertIn("\x1b[33m", yellow)
        red = dashboard.render(width=150, ansi=True, now_monotonic=170.0)
        self.assertIn("⚠70s无响应", red)
        self.assertIn("\x1b[31m", red)

    def test_spinner_changes_each_frame_and_indeterminate_has_elapsed(self):
        state = TerminalState()
        state.started_at = datetime.now(timezone.utc)
        dashboard = TerminalDashboard(state=state)
        text1 = dashboard.render(width=120, ansi=False)
        text2 = dashboard.render(width=120, ansi=False)
        line1 = next(line for line in text1.splitlines() if "--.-%" in line)
        line2 = next(line for line in text2.splitlines() if "--.-%" in line)
        self.assertIn("已用", line1)
        self.assertNotEqual(line1.split()[0], line2.split()[0])

    def test_long_hashcat_initialization_continuously_refreshes_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            output = []
            finished = threading.Event()

            class SlowInitScheduler:
                def __init__(self, event_bus):
                    self.event_bus = event_bus

                def run(self, *, cancel_event=None):
                    self.event_bus.publish(
                        StationUpdated(
                            station="gpu",
                            worker_id="1",
                            status="running",
                            target="ZIP/17200",
                            current_file="a.zip",
                            tested=0,
                            total=10,
                            detail="hashcat 初始化中…",
                            phase="hashcat 初始化中…",
                            phase_elapsed_seconds=0.0,
                        )
                    )
                    time.sleep(0.75)
                    finished.set()
                    return SimpleNamespace(
                        run_id="r-init",
                        run_dir=str(root / "logs"),
                        total_archives=1,
                        solved=0,
                        unsolved=1,
                        quarantined=0,
                        duplicates=0,
                        suspended=0,
                        unencrypted=0,
                        failed=0,
                        stopped_reason=None,
                        deep_enabled=False,
                        elapsed_seconds=0.75,
                        known_hits=0,
                        pass_hits=0,
                        verified_failures=0,
                        output_dir=str(root / "output"),
                        engine="hashcat",
                    )

            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=True,
                print_fn=output.append,
                scheduler_factory=lambda **kwargs: SlowInitScheduler(kwargs["event_bus"]),
            )
            self.assertIsNotNone(summary)
            self.assertTrue(finished.is_set())
            self.assertEqual(RENDER_INTERVAL_SECONDS, 0.1)
            frames = [item for item in output if "\x1b[" in item and "1H" in item]
            self.assertGreaterEqual(len(frames), 4)
            self.assertTrue(any("hashcat 初始化中" in item for item in output))
            self.assertTrue(any("\x1b[?1049h" in item for item in output))
            self.assertEqual("\n".join(output).count("运行总结"), 1)

    def test_progress_denominator_unknowns_dedup_and_memory_reconcile(self):
        state = TerminalState()
        state.total_archives = 3
        state.unsolved_archives = {"a", "b", "c"}
        state.stage_total = 1
        state.stage_tested = 0
        state.stage_speed = None
        state.update_hardware_sample(
            sample_hardware(
                ProcessMemoryBreakdown(
                    main_bytes=10,
                    worker_bytes=20,
                    hashcat_bytes=30,
                    sevenzip_bytes=15,
                    other_bytes=0,
                    total_bytes=100,
                )
            )
        )
        dashboard = TerminalDashboard(state=state)
        text = dashboard.render(width=160, ansi=False, height=30)
        self.assertIn("0/3", text)
        self.assertIn("0/1", text)
        self.assertNotIn("速度 —", text)
        self.assertEqual(text.count("ETA --:--:--"), 1)
        self.assertNotIn("0.0/s", text)
        self.assertNotIn("ETA 00:00:00", text)
        self.assertIn("任务 100B", text)

        scan_state = TerminalState()
        scan_dashboard = TerminalDashboard(state=scan_state)
        scan_dashboard.apply_event(
            ScanProgress(root=Path("D:/t"), scanned=3, discovered=2)
        )
        scan_text = scan_dashboard.render(width=120, ansi=False, height=30)
        self.assertIn("已扫 3", scan_text)
        self.assertNotIn("3/—", scan_text)

        dup_state = TerminalState()
        dup_dashboard = TerminalDashboard(state=dup_state)
        for _ in range(2):
            dup_dashboard.apply_event(
                StageStarted(
                    stage_id="same-stage",
                    layer=CandidateLayer.USER_BOOK,
                    format_group=(ArchiveFormat.ZIP,),
                    candidate_count=10,
                    salt_count=1,
                )
            )
        self.assertEqual(sum(1 for item in dup_state.log_lines if "阶段开始" in item), 1)

    def test_east_asian_width_filename_truncation_and_clear_line_frame(self):
        self.assertEqual(display_width("中文a"), 5)
        truncated = truncate_filename("这是一个非常长的压缩包名称测试.zip", 14)
        self.assertTrue(truncated.endswith(".zip"))
        self.assertLessEqual(display_width(truncated), 14)
        state = TerminalState()
        state.target_dir = "D:/中文目录/测试"
        state.extract_dir = "D:/输出目录"
        state.stage_total = 100
        state.stage_tested = 5
        state.update_station(
            "gpu",
            "1",
            status="running",
            current_file="这是一个非常长的压缩包名称测试.zip",
            tested=5,
            total=100,
        )
        dashboard = TerminalDashboard(state=state)
        frame = dashboard.render_frame(width=70, ansi=True)
        self.assertIn("\x1b[H", frame)
        self.assertIn("\x1b[?25l", frame)
        self.assertIn("\x1b[K", frame)
        for line in frame.splitlines():
            self.assertLessEqual(display_width(line), 70, line)

    def test_idle_workers_over_four_collapsed(self):
        state = TerminalState()
        state.engine = "direct"
        state.current_layer = "user_book"
        state.stage_status = "running"
        dashboard = TerminalDashboard(state=state)
        for index in range(1, 7):
            state.update_station("direct", str(index), status="idle")
        text = dashboard.render(width=120, ansi=False)
        self.assertIn("其余 6 个空闲", text)

    def test_tier_switch_locked_during_run(self):
        controller = KeyboardController()
        action = controller.handle_key("2")
        self.assertEqual(action.action, "tier_locked")
        self.assertIsNone(controller.requested_mode)
        self.assertEqual(format_speed(None), "—")
        self.assertEqual(format_speed(0.0), "—")
        self.assertEqual(format_duration(None), "--:--:--")


class TestDirectoryMenuAndConfig(unittest.TestCase):
    def test_single_screen_panel_ansi_and_plain_frames(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_pass = Path(tmp) / "pass"
            empty_pass.mkdir()
            status = {"hashcat": True, "7zip": True, "john": True}
            plain = render_main_screen(
                default_config(),
                pass_dir=empty_pass,
                tool_status=status,
                config_path=Path(tmp) / "config.toml",
                ansi=False,
                width=80,
            )
            ansi = render_main_screen(
                default_config(),
                pass_dir=empty_pass,
                tool_status=status,
                config_path=Path(tmp) / "config.toml",
                ansi=True,
                width=80,
            )
            self.assertIn("╭", plain)
            self.assertIn("╰", plain)
            self.assertIn("\x1b[", ansi)
            self.assertNotIn("\x1b[", plain)
            self.assertNotIn("未设置 （未设置）", plain)
            self.assertEqual(plain.count("未设置"), 2)
            self.assertIn("pass密码本条数: 0", plain)
            self.assertIn("引擎状态:", plain)
            self.assertIn("hashcat 就绪", plain)
            self.assertNotIn("配置文件:", plain)
            self.assertNotIn("档位代价", plain)
            self.assertIn("[1] 开始运行", plain)
            self.assertIn("\x1b[1m[1] 开始运行", ansi)
            self.assertIn("【均衡】", plain)
            self.assertIn("（榨干 / 【均衡】 / 节能）", plain)
            self.assertIn("档位:均衡 引擎:自动 深挖:关", plain)
            self.assertIn("[2] 扫描目录", plain)
            self.assertIn("[3] 解压目录", plain)
            self.assertIn("[7] 工具自检与诊断包", plain)
            self.assertIn("[8] 导出密码库", plain)
            self.assertNotIn("[9]", plain)
            self.assertNotIn("解压布局", plain)
            self.assertNotIn("删包策略", plain)
            self.assertIn("[0] 退出", plain)
            for line in plain.splitlines():
                self.assertEqual(display_width(line), 80, line)

    def test_enum_rotation_cycles_all_values_and_wraps(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            output = []
            answers = InputSequence(
                [
                    "4", "4", "4",
                    "5", "5", "5",
                    "6", "6",
                    "0",
                ]
            )
            code = main(
                [],
                config_path=config_path,
                input_fn=answers,
                print_fn=output.append,
            )
            self.assertEqual(code, 0)
            loaded = load_config(config_path)
            self.assertEqual(loaded.run.performance_tier, "balanced")
            self.assertEqual(loaded.run.engine, "auto")
            self.assertFalse(loaded.run.deep_enabled)
            self.assertFalse(hasattr(loaded.run, "extract_layout"))
            self.assertFalse(hasattr(loaded.run, "delete_mode"))
            text = "\n".join(output)
            for marker in ("【榨干】", "【节能】", "【直接试】", "【hashcat】", "【已开启】"):
                self.assertIn(marker, text)
            self.assertNotIn("【日期子文件夹】", text)
            self.assertNotIn("【解压目录根】", text)

    def test_config_roundtrip_new_fields_and_recent_history(self):
        config = AppConfig(
            paths=PathsConfig(
                target_dir="D:/in",
                extract_dir="D:/out",
                recent_target_dirs=("D:/in", "D:/old"),
                recent_extract_dirs=("D:/out",),
            ),
            run=RunConfig(engine="direct"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            save_config(config, path)
            loaded = load_config(path)
            self.assertEqual(loaded, config)
            text = serialize_config(config)
            self.assertIn("engine = \"direct\"", text)
            self.assertIn("recent_target_dirs", text)
            self.assertNotIn("extract_layout", text)
            self.assertNotIn("delete_mode", text)
        self.assertEqual(default_config().run.engine, "auto")

    def test_directory_submenu_independent_quotes_spaces_create_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "scan dir"
            extract = root / "out missing"
            target.mkdir()
            config_path = root / "config.toml"
            answers = InputSequence(
                [
                    "2",
                    f'  "{target}"  ',
                    "3",
                    str(extract),
                    "y",
                    "2",
                    "1",
                    "0",
                ]
            )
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
            self.assertEqual(loaded.paths.target_dir, str(target))
            self.assertEqual(loaded.paths.extract_dir, str(extract))
            self.assertTrue(extract.is_dir())
            self.assertEqual(loaded.paths.recent_target_dirs[0], str(target))
            self.assertEqual(loaded.paths.recent_extract_dirs[0], str(extract))
            text = "\n".join(output)
            self.assertIn("扫描目录校验通过：可写，剩余空间=", text)
            self.assertIn("解压目录校验通过：可写，剩余空间=", text)

    def test_directory_invalid_stays_same_nested_warns_and_confirms(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "scan"
            nested = target / "out"
            target.mkdir()
            nested.mkdir()
            config_path = root / "config.toml"
            answers = InputSequence(
                [
                    "2",
                    str(root / "not-exist"),
                    str(target),
                    "2",
                    "0",
                    "3",
                    str(nested),
                    "n",
                    "3",
                    str(nested),
                    "y",
                    "0",
                ]
            )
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
            self.assertIn("错误：扫描目录 不存在", text)
            self.assertIn("重复扫描风险", text)
            self.assertIn("已取消保存", text)
            loaded = load_config(config_path)
            self.assertEqual(loaded.paths.target_dir, str(target))
            self.assertEqual(loaded.paths.extract_dir, str(nested))

    def test_corrupt_config_shows_red_guidance_without_crash_or_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            broken = b"[run\nperformance_tier = 'balanced'\n"
            config_path.write_bytes(broken)
            output = []
            code = main(
                [],
                config_path=config_path,
                input_fn=InputSequence(["0"]),
                print_fn=output.append,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertIn("重新设置", text)
            self.assertIn("按 [2]", text)
            self.assertEqual(config_path.read_bytes(), broken)
            from archrecover.config import default_config

            ansi_screen = render_main_screen(
                default_config(),
                config_error="配置文件损坏",
                ansi=True,
                width=100,
            )
            self.assertIn("\x1b[31m", ansi_screen)
            self.assertIn("重新设置", ansi_screen)

    def test_cli_overrides_temporary_only_and_dashboard_marks_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "t"
            extract = root / "e"
            target.mkdir()
            extract.mkdir()
            config = AppConfig(
                paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
                run=RunConfig(self_check=False),
            )
            config_path = root / "config.toml"
            save_config(config, config_path)
            before = config_path.read_bytes()
            args = build_parser().parse_args(
                [
                    "--config",
                    str(config_path),
                    "--target",
                    str(root / "other"),
                    "--engine",
                    "direct",
                ]
            )
            prepared = _prepare_run_config(args)
            self.assertEqual(prepared.paths.target_dir, str(root / "other"))
            self.assertEqual(prepared.run.engine, "direct")
            self.assertEqual(config_path.read_bytes(), before)
            temp_fields = _temporary_fields_from_args(args)
            self.assertIn("target_dir", temp_fields)
            self.assertIn("engine", temp_fields)

            output = []

            class QuickScheduler:
                def run(self, *, cancel_event=None):
                    return SimpleNamespace(
                        run_id="r-temp",
                        run_dir=str(root / "logs"),
                        total_archives=0,
                        solved=0,
                        unsolved=0,
                        quarantined=0,
                        duplicates=0,
                        suspended=0,
                        unencrypted=0,
                        failed=0,
                        stopped_reason=None,
                        deep_enabled=False,
                        elapsed_seconds=0.0,
                        known_hits=0,
                        pass_hits=0,
                        verified_failures=0,
                        output_dir=str(root / "output"),
                        engine="direct",
                    )

            summary = run_pipeline_live(
                prepared,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                scheduler_factory=lambda **kwargs: QuickScheduler(),
                temporary_fields=temp_fields,
            )
            self.assertIsNotNone(summary)
            self.assertIn("[临时]", "\n".join(output))
            self.assertEqual(config_path.read_bytes(), before)

    def test_menu_tier_cost_order_engine_rotation_and_title_summary_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            output = []
            answers = InputSequence(["4", "4", "5", "0"])
            code = run_menu(
                config_path,
                input_fn=answers,
                print_fn=output.append,
                ansi=True,
            )
            self.assertEqual(code, 0)
            loaded = load_config(config_path)
            self.assertEqual(loaded.run.performance_tier, "max")
            self.assertEqual(loaded.run.engine, "direct")
            text = "\n".join(output)
            self.assertIn("档位:均衡 引擎:自动 深挖:关", text)
            self.assertIn("档位:节能 引擎:自动 深挖:关", text)
            self.assertIn("档位:榨干 引擎:自动 深挖:关", text)
            self.assertIn("档位:榨干 引擎:直接试 深挖:关", text)
            self.assertNotIn("档位代价", text)
            self.assertNotIn("配置文件:", text)
            self.assertIn("\x1b[1m[1] 开始运行", text)
            self.assertNotIn("解压布局", text)
            self.assertNotIn("删包策略", text)

    def test_title_summary_right_aligned_and_narrow_truncates_engine_then_deep(self):
        with tempfile.TemporaryDirectory() as tmp:
            pass_dir = Path(tmp) / "pass"
            pass_dir.mkdir()
            config = AppConfig(
                paths=PathsConfig(target_dir="D:/in", extract_dir="D:/out"),
                run=RunConfig(
                    performance_tier="max",
                    engine="direct",
                    deep_enabled=True,
                ),
            )
            status = {"hashcat": True, "7zip": True, "john": True}
            wide = render_main_screen(
                config, pass_dir=pass_dir, tool_status=status, ansi=False, width=80
            )
            title_wide = next(
                line for line in wide.splitlines() if "神经病暴力穷举密码-支持显卡加速" in line
            )
            self.assertIn("神经病暴力穷举密码-支持显卡加速  档位:榨干 引擎:直接试 深挖:开", title_wide)
            self.assertEqual(display_width(title_wide), 80)
            medium = render_main_screen(
                config, pass_dir=pass_dir, tool_status=status, ansi=False, width=60
            )
            title_medium = next(
                line for line in medium.splitlines() if "神经病暴力穷举密码-支持显卡加速" in line
            )
            self.assertIn("档位:榨干 引擎:直接试", title_medium)
            self.assertNotIn("深挖:", title_medium)
            self.assertIn("神经病暴力穷举密码-支持显卡加速  档位:榨干 引擎:直接试", title_medium)
            self.assertEqual(display_width(title_medium), 60)
            narrow = render_main_screen(
                config, pass_dir=pass_dir, tool_status=status, ansi=False, width=48
            )
            title_narrow = next(
                line for line in narrow.splitlines() if "神经病暴力穷举密码-支持显卡加速" in line
            )
            self.assertIn("档位:榨干", title_narrow)
            self.assertNotIn("引擎:", title_narrow)
            self.assertNotIn("深挖:", title_narrow)
            self.assertIn("神经病暴力穷举密码-支持显卡加速  档位:榨干", title_narrow)
            self.assertEqual(display_width(title_narrow), 48)
            ansi_text = render_main_screen(
                config, pass_dir=pass_dir, tool_status=status, ansi=True, width=60
            )
            title_ansi = next(
                line for line in ansi_text.splitlines() if "神经病暴力穷举密码-支持显卡加速" in line
            )
            self.assertEqual(display_width(title_ansi), 60)


class TestLayoutScannerAndDeleteModes(unittest.TestCase):
    def test_output_directory_always_datetime_with_collision_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            moment = datetime(2026, 12, 18, 22, 31, 42)
            first, created1 = resolve_output_directory(root, now=moment)
            self.assertEqual(first.name, "2026-12-18_223142")
            self.assertEqual(first.parent, root)
            self.assertTrue(created1)
            second, created2 = resolve_output_directory(root, now=moment)
            self.assertEqual(second.name, "2026-12-18_223142-2")
            self.assertTrue(created2)
            third, created3 = resolve_output_directory(root, now=moment)
            self.assertEqual(third.name, "2026-12-18_223142-3")
            self.assertTrue(created3)
            planned, created_planned = resolve_output_directory(
                root, now=moment, create=False
            )
            self.assertEqual(planned.name, "2026-12-18_223142-4")
            self.assertTrue(created_planned)
            self.assertFalse(planned.exists())
            empty = root / "empty_run"
            empty.mkdir()
            self.assertTrue(cleanup_empty_output_directory(empty, True))
            self.assertFalse(empty.exists())

    def test_scanner_excludes_extract_directory_and_date_subfolders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = target / "output"
            target.mkdir()
            extract.mkdir()
            make_zip(target / "root.zip", [("a.txt", b"root")])
            make_zip(extract / "in_extract.zip", [("b.txt", b"extract")])
            date_dir = target / "2026-12-18_223142"
            date_dir.mkdir()
            make_zip(date_dir / "in_date.zip", [("c.txt", b"date")])
            date_only = target / "2026-12-18"
            date_only.mkdir()
            make_zip(date_only / "in_date_only.zip", [("d.txt", b"date+)")])
            result = scan_directory(
                target,
                project_root=root / "project",
                exclude_dirs=(extract,),
            )
            names = [Path(finding.primary_path).name for finding in result.findings]
            self.assertEqual(names, ["root.zip"])
            self.assertTrue(any("output" in item for item in result.skipped_directories))
            self.assertTrue(any("2026-12-18" in item for item in result.skipped_directories))

    def test_zero_hit_datetime_folder_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    post = Postprocessor(config, store, project_root=root, runlog=runlog)
                    summary = post.process_all("empty-run")
            self.assertEqual(summary.done, 0)
            self.assertTrue(summary.empty_output_cleaned)
            output = Path(config.paths.extract_dir)
            self.assertEqual(list(output.iterdir()), [])

    def test_round_end_asks_once_for_all_success_packages_and_keeps_when_no(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = root / "target"
            make_zip(target / "plain_a.zip", [("a.txt", b"aaa")], password="TestPass123")
            make_zip(target / "plain_b.zip", [("b.txt", b"bbb")], password="TestPass123")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            calls = []

            def handler(pending):
                calls.append(pending)
                return "keep"

            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="ask-run",
                        enable_postprocess=True,
                        delete_ask_handler=handler,
                    ).run()
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(calls[0]), 2)
            self.assertTrue((target / "plain_a.zip").is_file())
            self.assertTrue((target / "plain_b.zip").is_file())
            self.assertEqual(summary.postprocess["delete_decision"], "keep")
            self.assertEqual(summary.delete_report["decision"], "keep")
            self.assertEqual(summary.delete_report["kept_count"], 2)
            self.assertIn("用户选择保留原包（2 包）", summary.delete_report["summary_text"])
            self.assertEqual(summary.postprocess["done"], 2)
            out = Path(summary.output_dir)
            self.assertTrue(out.is_dir())
            self.assertRegex(out.name, r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$")
            self.assertEqual(len(list(out.rglob("a.txt"))), 1)
            self.assertEqual(len(list(out.rglob("b.txt"))), 1)
            self.assertEqual(summary.solved, 2)

    def test_no_success_packages_does_not_ask_and_reports_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("WrongOnly\n", encoding="utf-8")
            calls = []
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="no-success",
                        enable_postprocess=True,
                        delete_ask_handler=lambda pending: calls.append(pending) or "permanent",
                    ).run()
            self.assertEqual(calls, [])
            self.assertEqual(summary.postprocess["delete_decision"], "none")
            self.assertEqual(summary.delete_report["decision"], "none")
            self.assertIn("无成功解压并校验通过的包，未询问", summary.delete_report["summary_text"])
            self.assertEqual(list((root / "output").iterdir()), [])

    def test_round_end_permanent_choice_deletes_and_writes_deletion_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = root / "target"
            make_zip(target / "plain_a.zip", [("a.txt", b"aaa")], password="TestPass123")
            make_zip(target / "plain_b.zip", [("b.txt", b"bbb")], password="TestPass123")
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
                        run_id="perm-run",
                        enable_postprocess=True,
                        delete_ask_handler=lambda pending: "permanent",
                    ).run()
                    hits_text = (runlog.run_dir / "hits.log").read_text(encoding="utf-8")
            self.assertFalse((target / "plain_a.zip").exists())
            self.assertFalse((target / "plain_b.zip").exists())
            self.assertEqual(summary.delete_report["deleted_count"], 2)
            self.assertIn("永久删除 2 包", summary.delete_report["summary_text"])
            self.assertIn("ArchiveDeleted", hits_text)
            self.assertIn("permanent", hits_text)
            out = Path(summary.output_dir)
            self.assertEqual(len(list(out.rglob("a.txt"))), 1)
            self.assertEqual(len(list(out.rglob("b.txt"))), 1)

    def test_keep_mode_keeps_original_and_permanent_deletes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "a.zip"
            make_zip(archive, [("a.txt", b"a")])
            self.assertEqual(delete_original_paths([archive], "keep"), ())
            self.assertTrue(archive.exists())
            self.assertEqual(delete_original_paths([archive], "ask"), ())
            self.assertTrue(archive.exists())
            deleted = delete_original_paths([archive], "permanent")
            self.assertEqual(len(deleted), 1)
            self.assertFalse(archive.exists())

    def test_recycle_unavailable_downgrades_to_keep_with_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)
            target = root / "target"
            make_zip(target / "plain.zip", [("a.txt", b"payload")], password="TestPass123")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            from archrecover.events import EventBus

            events = []
            bus = EventBus()
            bus.subscribe(events.append)
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    with mock.patch.object(
                        ctypes.windll.kernel32, "GetDriveTypeW", return_value=4
                    ):
                        summary = Scheduler(
                            config,
                            project_root=root,
                            pass_dir=pass_dir,
                            store=store,
                            runlog=runlog,
                            event_bus=bus,
                            run_id="r-recycle",
                            enable_postprocess=True,
                            delete_ask_handler=lambda pending: "recycle",
                        ).run()
            self.assertTrue((target / "plain.zip").is_file())
            self.assertEqual(summary.delete_report["decision"], "recycle")
            self.assertEqual(summary.delete_report["degraded_count"], 1)
            self.assertIn("回收站不可用", summary.delete_report["summary_text"])
            self.assertIn("降级保留", summary.delete_report["summary_text"])
            self.assertTrue(
                any(
                    getattr(item, "code", "") == "DELETE_RECYCLE_UNAVAILABLE"
                    for item in events
                )
            )
            self.assertTrue(any("回收站不可用" in item for item in summary.warnings))
            out = Path(summary.output_dir)
            self.assertTrue(out.is_dir())
            self.assertEqual(len(list(out.rglob("a.txt"))), 1)

    def test_cli_args_non_interactive_does_not_ask_and_summary_notes_default_keep(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            target.mkdir()
            extract.mkdir()
            make_zip(target / "plain.zip", [("a.txt", b"payload")], password="TestPass123")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("TestPass123\n", encoding="utf-8")
            config_path = root / "config.toml"
            save_config(
                AppConfig(
                    paths=PathsConfig(
                        target_dir=str(target), extract_dir=str(extract)
                    ),
                    run=RunConfig(self_check=False),
                ),
                config_path,
            )
            output = []

            def forbidden_input(prompt):
                raise AssertionError("非交互运行不应出现询问：" + str(prompt))

            code = main(
                ["--config", str(config_path), "--skip-selfcheck"],
                input_fn=forbidden_input,
                print_fn=output.append,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertIn("非交互运行，原包默认保留", text)
            self.assertTrue((target / "plain.zip").is_file())
            dirs = [
                item
                for item in extract.iterdir()
                if item.is_dir() and item.name != ".archrecover_staging"
            ]
            self.assertEqual(len(dirs), 1)
            self.assertRegex(dirs[0].name, r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$")
            self.assertEqual(len(list(dirs[0].rglob("a.txt"))), 1)

    def test_cli_ask_handler_lists_packages_and_permanent_requires_red_double_confirm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(root)

            def run_once(tag, answers):
                decisions = []
                output = []
                inputs = InputSequence(answers)

                class PromptScheduler:
                    def __init__(self, handler):
                        self.handler = handler

                    def run(self, *, cancel_event=None):
                        decision = self.handler(
                            [
                                {
                                    "archive_id": "a1",
                                    "paths": ["D:/t/a.zip"],
                                    "extracted_to": "D:/out/a",
                                    "file_count": 1,
                                    "total_size": 3,
                                },
                                {
                                    "archive_id": "a2",
                                    "paths": ["D:/t/b.zip"],
                                    "extracted_to": "D:/out/b",
                                    "file_count": 1,
                                    "total_size": 4,
                                },
                            ]
                        )
                        decisions.append(decision)
                        return SimpleNamespace(
                            run_id="r-prompt",
                            run_dir=str(root / "logs"),
                            total_archives=2,
                            solved=2,
                            unsolved=0,
                            quarantined=0,
                            duplicates=0,
                            suspended=0,
                            unencrypted=2,
                            failed=0,
                            stopped_reason=None,
                            deep_enabled=False,
                            elapsed_seconds=0.1,
                            known_hits=0,
                            pass_hits=0,
                            verified_failures=0,
                            output_dir=str(root / "output"),
                            engine="auto",
                        )

                summary = run_pipeline_live(
                    config,
                    logs_dir=root / ("logs_" + tag),
                    db_path=root / ("state_" + tag + ".db"),
                    skip_selfcheck=True,
                    interactive=True,
                    print_fn=output.append,
                    input_fn=inputs,
                    scheduler_factory=lambda **kwargs: PromptScheduler(
                        kwargs["delete_ask_handler"]
                    ),
                )
                return summary, decisions, "\n".join(output), inputs.prompts

            summary, decisions, text, prompts = run_once("cancel", ["3", "n"])
            self.assertIsNotNone(summary)
            self.assertEqual(decisions, ["keep"])
            self.assertIn("本轮成功解压并校验通过的压缩包", text)
            self.assertIn("包=a1", text)
            self.assertIn("路径=D:/t/a.zip", text)
            self.assertIn("路径=D:/t/b.zip", text)
            self.assertIn("解压到=D:/out/a", text)
            self.assertIn("[1] 移入回收站 [2] 保留原包 [3] 永久删除", text)
            self.assertIn("\x1b[31m", text)
            self.assertIn("永久删除不可恢复", text)
            self.assertTrue(any("再次确认" in item for item in prompts))
            self.assertIn("已取消永久删除", text)

            summary2, decisions2, text2, prompts2 = run_once("confirm", ["3", "y"])
            self.assertIsNotNone(summary2)
            self.assertEqual(decisions2, ["permanent"])
            self.assertTrue(any("再次确认" in item for item in prompts2))

            summary3, decisions3, text3, prompts3 = run_once("recycle", ["1"])
            self.assertIsNotNone(summary3)
            self.assertEqual(decisions3, ["recycle"])

            summary4, decisions4, text4, prompts4 = run_once("default", [""])
            self.assertIsNotNone(summary4)
            self.assertEqual(decisions4, ["keep"])
            self.assertIn("默认", prompts4[0])


class TestEngineSelection(unittest.TestCase):
    def test_auto_engine_crossover_and_forced_modes(self):
        small = plan_engine("auto", 300, 1)
        large = plan_engine("auto", 50000, 1)
        self.assertEqual(small.engine, "direct")
        self.assertEqual(large.engine, "hashcat")
        self.assertGreaterEqual(small.crossover_candidates, 800.0)
        self.assertLessEqual(small.crossover_candidates, 2000.0)
        self.assertEqual(plan_engine("direct", 50000, 1).engine, "direct")
        self.assertEqual(plan_engine("hashcat", 10, 1).engine, "hashcat")
        self.assertGreater(small.direct_seconds, 0)
        self.assertGreater(small.hashcat_seconds, 0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eco = _tier_worker_count(make_config(root, performance_tier="eco"))
            balanced = _tier_worker_count(make_config(root, performance_tier="balanced"))
            maximum = _tier_worker_count(make_config(root, performance_tier="max"))
            self.assertLessEqual(eco, balanced)
            self.assertLessEqual(balanced, maximum)

    def test_forced_direct_real_small_sample_runs_through_verify_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = make_config(
                root,
                engine="direct",
                self_check=False,
            )
            target = root / "target"
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("wrong1\nTestPass123\nwrong2\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="direct-real",
                        enable_postprocess=True,
                    ).run()
            self.assertEqual(summary.errors, ())
            self.assertEqual(summary.solved, 1)
            self.assertEqual(summary.pass_hits, 1)
            self.assertTrue((target / "enc_zipcrypto.zip").is_file())
            out = Path(summary.output_dir)
            self.assertTrue(out.is_dir())
            extracted = list(out.rglob("known_payload.txt"))
            self.assertEqual(len(extracted), 1)
            self.assertTrue(any(
                '"chosen_engine":"direct"' in path.read_text(encoding="utf-8", errors="ignore")
                for path in (runlog.run_dir).rglob("*.log")
            ))


if __name__ == "__main__":
    unittest.main()
