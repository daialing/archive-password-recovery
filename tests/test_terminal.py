import contextlib
import io
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.domain import (
    ArchiveFormat,
    CandidateLayer,
    EncryptionKind,
    HardwareSnapshot,
    PerformanceMode,
    QuarantineReason,
    StageResult,
)
from archrecover.events import (
    ArchiveDiscovered,
    ArchiveQuarantined,
    ErrorRaised,
    ExtractFinished,
    ExtractProgress,
    ExtractStarted,
    HardwareUpdated,
    HitFound,
    RunFinished,
    RunStarted,
    ScanProgress,
    StageFinished,
    StageProgress,
    StageStarted,
    StationUpdated,
    VerifyFinished,
    WarningRaised,
)
from archrecover.hardware import (
    GpuSample,
    HardwareSample,
    ProcessMemoryBreakdown,
)
from archrecover.terminal import (
    KeyboardController,
    TerminalDashboard,
    TerminalState,
    build_star_entries,
    format_duration,
    human_bytes,
)


def sample_hardware():
    return HardwareSample(
        timestamp="2026-01-01T00:00:00+00:00",
        cpu_total_percent=37.5,
        cpu_per_core=(10.0, 20.0, 30.0, 40.0),
        cpu_available=True,
        cpu_reason="",
        memory_total_bytes=16 * 1024**3,
        memory_used_bytes=10 * 1024**3,
        memory_available_bytes=6 * 1024**3,
        memory_available=True,
        memory_reason="",
        process_memory=ProcessMemoryBreakdown(
            main_bytes=100 * 1024**2,
            worker_bytes=50 * 1024**2,
            hashcat_bytes=2 * 1024**3,
            sevenzip_bytes=30 * 1024**2,
            other_bytes=0,
            total_bytes=(100 + 50) * 1024**2 + 2 * 1024**3 + 30 * 1024**2,
        ),
        gpu=GpuSample(
            available=True,
            name="Test GPU",
            utilization_percent=88.0,
            temperature_celsius=71.0,
            memory_used_bytes=3 * 1024**3,
            memory_total_bytes=8 * 1024**3,
        ),
    )


class TestTerminalSnapshot(unittest.TestCase):
    def test_recorded_event_sequence_snapshot_and_redaction(self):
        state = TerminalState(performance_mode="balanced", budget_seconds=3600)
        state.extract_dir = "D:/out"
        dashboard = TerminalDashboard(state=state)
        dashboard.apply_event(
            RunStarted(run_id="r1", root=Path("D:/target"), profile_mode="BALANCED")
        )
        dashboard.apply_event(ScanProgress(root=Path("D:/target"), scanned=10, discovered=4, quarantined=1))
        dashboard.apply_event(
            ArchiveDiscovered(
                archive_id="a1",
                paths=(Path("D:/target/a.zip"),),
                format=ArchiveFormat.ZIP,
                encryption=EncryptionKind.ZIPCRYPTO,
            )
        )
        dashboard.apply_event(
            ArchiveQuarantined(
                archive_id="q1",
                paths=(Path("D:/target/q.zip"),),
                reason=QuarantineReason.CORRUPTED,
                detail="truncated",
            )
        )
        dashboard.apply_event(
            StageStarted(
                stage_id="s1",
                layer=CandidateLayer.USER_BOOK,
                format_group=(ArchiveFormat.ZIP,),
                candidate_count=100,
                salt_count=1,
            )
        )
        dashboard.apply_event(
            StageProgress(stage_id="s1", tested=50, total=100, solved=0, speed_per_second=25.0)
        )
        secret = b"SuperSecret123"
        dashboard.apply_event(
            HitFound(
                archive_id="a1",
                hash_id="h1",
                password=secret,
                layer=CandidateLayer.USER_BOOK,
                source_name="pass",
            )
        )
        dashboard.apply_event(VerifyFinished(archive_id="a1", hash_id="h1", verified=True, tool="7z"))
        dashboard.apply_event(ExtractStarted(archive_id="a1", paths=(Path("D:/target/a.zip"),)))
        dashboard.apply_event(
            ExtractProgress(
                archive_id="a1",
                files_done=2,
                bytes_done=512 * 1024**2,
                total_bytes=1024**3,
            )
        )
        dashboard.apply_event(
            ExtractFinished(archive_id="a1", success=True, verified=True, deleted=True, detail="D:/out/a")
        )
        dashboard.apply_event(
            StageFinished(
                stage_id="s1",
                result=StageResult(
                    stage_id="s1",
                    layer=CandidateLayer.USER_BOOK,
                    candidate_count=100,
                    salt_count=1,
                    elapsed_seconds=4.0,
                    solved_count=1,
                    stop_reason="completed",
                ),
            )
        )
        dashboard.apply_event(
            WarningRaised(code="TEMP_DOWNGRADE", message="GPU 温度过高，自动降档到均衡")
        )
        dashboard.apply_event(
            WarningRaised(code="SPACE_INSUFFICIENT", message="解压空间不足，已挂起")
        )
        dashboard.update_hardware_sample(sample_hardware())
        dashboard.state.set_stars(
            current=[
                {"password": secret, "solved_count": 1, "layer": "USER_BOOK", "source": "pass"},
                {"password": b"other-pass", "solved_count": 2, "layer": "PASSWORD_DB", "source": "db"},
            ],
            cumulative=[
                {"password": b"cumulative-secret", "solved_count": 9, "layer": "USER_BOOK", "source": "pass"},
            ],
        )
        state.refresh_solved_from_store(
            [{"id": "a1", "status": "DONE"}, {"id": "q1", "status": "QUARANTINED"}]
        )
        dashboard.apply_event(RunFinished(run_id="r1", exit_code=0, summary="completed", elapsed_seconds=10.0))
        text = dashboard.render(width=100, ansi=False)
        self.assertIn("神经病暴力穷举密码-支持显卡加速", text)
        self.assertIn("档位:均衡", text)
        self.assertIn("引擎:自动", text)
        self.assertIn("深挖:关", text)
        self.assertIn("扫描", text)
        self.assertIn("target", text)
        self.assertIn("输出", text)
        self.assertIn("成功 1", text)
        self.assertIn("未解 0", text)
        self.assertIn("隔离 1", text)
        self.assertIn("剩余", text)
        self.assertIn("积压", text)
        self.assertIn("进度 [", text)
        self.assertIn("█", text)
        self.assertIn("2/2", text)
        self.assertIn("ETA", text)
        self.assertIn("pass用户密码本 100/100", text)
        self.assertIn("▁▂▃▄", text)
        self.assertIn("[扫描-1]", text)
        self.assertIn("明星密码:", text)
        hw_line = next(line for line in text.splitlines() if "CPU" in line)
        cpu_pos = hw_line.index("CPU")
        mem_pos = hw_line.index("内存")
        gpu_pos = hw_line.index("显卡")
        self.assertLess(cpu_pos, mem_pos)
        self.assertLess(mem_pos, gpu_pos)
        self.assertIn("任务 2.2GB", text)
        self.assertIn("88%", text)
        self.assertIn("71C", text)
        self.assertIn("3.0GB/8.0GB", text)
        self.assertIn("降档", state.downgrade_notice)
        self.assertNotIn("\x1b[", text)
        self.assertIn("[动态]", text)
        self.assertNotIn("SuperSecret123", text)
        self.assertNotIn("other-pass", text)
        self.assertIn("ot*** (len=10)", text)
        self.assertNotIn("历史事件", text)

    def test_unavailable_sampling_is_explicit_not_fabricated(self):
        state = TerminalState()
        state.update_hardware_sample(
            HardwareSample(
                timestamp="t",
                cpu_total_percent=None,
                cpu_per_core=(),
                cpu_available=False,
                cpu_reason="注入 CPU 不可用",
                memory_total_bytes=0,
                memory_used_bytes=0,
                memory_available_bytes=0,
                memory_available=False,
                memory_reason="注入内存不可用",
                process_memory=None,
                gpu=GpuSample(available=False, reason="NVML 缺失"),
            )
        )
        text = TerminalDashboard(state=state).render(width=140, ansi=False, height=30)
        self.assertIn("CPU —（注入 CPU 不可用）", text)
        self.assertIn("内存 —（注入内存不可用）", text)
        self.assertIn("显卡 —（NVML 缺失）", text)
        hardware_lines = [line for line in text.splitlines() if line.startswith("🖥")]
        self.assertEqual(len(hardware_lines), 1)
        self.assertNotIn("0.0%", hardware_lines[0])
        self.assertIn("—", hardware_lines[0])

    def test_width_changes_no_crash_and_lines_not_overflow(self):
        state = TerminalState()
        state.started_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        state.target_dir = "D:/very/long/path/" + "x" * 100
        state.extract_dir = "E:/very/long/output/" + "y" * 100
        state.stage_total = 1000000
        state.stage_tested = 123456
        state.stage_speed = 12345.6
        state.set_stars(current=[{"password": b"p" * 80, "solved_count": 3, "layer": "USER_BOOK"}])
        state.update_hardware_sample(sample_hardware())
        dashboard = TerminalDashboard(state=state)
        for width in (40, 60, 80, 120):
            text = dashboard.render(width=width, ansi=False)
            for line in text.splitlines():
                self.assertLessEqual(len(line), width, (width, line))
            self.assertIn("CPU", text)
            self.assertIn("内存", text)
            self.assertIn("显卡", text)

    def test_non_interactive_redirect_has_no_ansi(self):
        state = TerminalState()
        state.target_dir = "D:/t"
        dashboard = TerminalDashboard(state=state)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            text = dashboard.render(width=100)
        self.assertNotIn("\x1b[", text)
        colored = dashboard.render(width=100, ansi=True)
        self.assertIn("\x1b[", colored)

    def test_star_ranking_and_source_label(self):
        entries = build_star_entries(
            [
                {"password": b"low", "solved_count": 1, "layer": "PASSWORD_DB"},
                {"password": b"high", "solved_count": 5, "layer": "USER_BOOK", "source": "pass"},
                {"password": b"mid", "solved_count": 3, "layer": "RULES"},
            ]
        )
        self.assertEqual(entries[0].password, b"high")
        self.assertEqual(entries[0].solved_count, 5)
        self.assertEqual(entries[0].source_label, "用户密码本")
        self.assertEqual(entries[1].password, b"mid")
        self.assertEqual(entries[1].source_label, "其他")
        self.assertEqual(entries[2].password, b"low")

    def test_help_helpers(self):
        self.assertEqual(format_duration(3661), "01:01:01")
        self.assertEqual(human_bytes(1024), "1.0 KB")
        self.assertEqual(human_bytes(None), "—")


class TestEventQueueAndKeyboard(unittest.TestCase):
    def test_bounded_queue_drops_progress_not_errors_or_hits(self):
        dashboard = TerminalDashboard(queue_size=2)
        for index in range(10):
            dashboard.handle_event(
                StageProgress(stage_id="s", tested=index, total=100)
            )
        self.assertGreaterEqual(dashboard.dropped_progress_events, 8)
        dashboard.handle_event(
            ErrorRaised(code="E1", message="重要错误")
        )
        dashboard.handle_event(
            HitFound(archive_id="a1", hash_id="h1", password=b"SecretPass", source_name="pass")
        )
        applied = dashboard.drain_events()
        self.assertGreaterEqual(applied, 2)
        text = dashboard.render(width=100, ansi=False)
        self.assertTrue(any("E1: 重要错误" in line for line in dashboard.state.log_lines))
        self.assertNotIn("SecretPass", text)
        self.assertIn("Se*** (len=10)", text)

    def test_keyboard_controls_pause_tiers_quit(self):
        events = []
        cancel = __import__("threading").Event()
        controller = KeyboardController(
            on_pause=lambda paused: events.append(("pause", paused)),
            on_mode_change=lambda mode: events.append(("mode", mode)),
            on_quit=lambda: events.append(("quit", True)),
            cancel_event=cancel,
            allow_tier_switch=True,
        )
        action = controller.handle_key("p")
        self.assertEqual(action.action, "pause")
        self.assertTrue(controller.paused)
        action = controller.handle_key("p")
        self.assertEqual(action.action, "resume")
        self.assertFalse(controller.paused)
        self.assertEqual(controller.handle_key("1").requested_mode, PerformanceMode.MAX)
        self.assertEqual(controller.handle_key("2").requested_mode, PerformanceMode.BALANCED)
        self.assertEqual(controller.handle_key("3").requested_mode, PerformanceMode.ECO)
        quit_action = controller.handle_key("q")
        self.assertTrue(quit_action.quit_requested)
        self.assertTrue(controller.quit_requested)
        self.assertTrue(cancel.is_set())
        self.assertIsNone(controller.handle_key("x"))
        self.assertIsNone(controller.poll_windows_key())


if __name__ == "__main__":
    unittest.main()
