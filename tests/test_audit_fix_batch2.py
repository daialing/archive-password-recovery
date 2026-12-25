"""审计剩余项修复批次验收测试（旧式分卷 ZIP / 看板事件 / 主界面缓存 / 自动降档与键盘 / 密码库归并 / 深挖来源 / 校准 / 低优先级 5 条）。"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import JohnAdapter, SevenZipAdapter
from archrecover.cli import run_pipeline_live
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.deep import SpeedCalibrator
from archrecover.errors import ExtractionError, StoreError
from archrecover.events import EventBus, RunStarted
from archrecover.hardware import (
    AutoDowngradeController,
    GpuSample,
    HardwareSample,
    RuntimeControl,
    tier_parameters_for,
)
from archrecover.menu import _pass_count_info, render_main_screen, run_menu
from archrecover.password_db import LibrarySourceSpec, PasswordLibrary, _ScoreSpiller
from archrecover.postprocess import delete_original_paths
from archrecover.probe import is_legacy_zip_volumes
from archrecover.runlog import RunLog
from archrecover.scanner import group_volume_files, scan_directory
from archrecover.store import StateStore
from archrecover.terminal import TerminalDashboard, TerminalState

SAMPLES = ROOT / "fixtures" / "samples"
ENC_ZIP = SAMPLES / "enc_zipcrypto.zip"
ENC_AES = SAMPLES / "enc_aes256.zip"
PASS = "TestPass123"


def _make_config(root: Path, *, engine: str = "direct", deep: bool = False, tier: str = "balanced") -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(self_check=False, engine=engine, deep_enabled=deep, performance_tier=tier),
    )


def _write_pass(root: Path, lines: list[str]) -> Path:
    pass_dir = root / "pass"
    pass_dir.mkdir(exist_ok=True)
    (pass_dir / "book.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return pass_dir


def _split_old_zip(raw: bytes, directory: Path, stem: str = "old") -> list[Path]:
    n = len(raw) // 3
    parts = [raw[:n], raw[n : 2 * n], raw[2 * n :]]
    paths = []
    for suffix, data in zip((".z01", ".z02", ".zip"), parts):
        path = directory / f"{stem}{suffix}"
        path.write_bytes(data)
        paths.append(path)
    return paths


def _latest_run_dir(root: Path) -> Path:
    logs = root / "logs"
    return sorted(item for item in logs.iterdir() if item.is_dir())[-1]


def _json_lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _hw_sample(gpu_temperature: float, *, memory_available: int = 12 * 1024**3) -> HardwareSample:
    total = 16 * 1024**3
    return HardwareSample(
        timestamp="t",
        cpu_total_percent=10.0,
        cpu_per_core=(10.0,),
        cpu_available=True,
        cpu_reason="ok",
        memory_total_bytes=total,
        memory_used_bytes=total - memory_available,
        memory_available_bytes=memory_available,
        memory_available=True,
        memory_reason="ok",
        process_memory=None,
        gpu=GpuSample(
            available=True,
            name="FakeGPU",
            utilization_percent=50.0,
            temperature_celsius=gpu_temperature,
        ),
    )


class TestLegacyZipVolumes(unittest.TestCase):
    def test_old_style_zip_volume_order_primary_and_missing_labels(self):
        raw = ENC_ZIP.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            n = len(raw) // 3
            raw_parts = [raw[:n], raw[n : 2 * n], raw[2 * n :]]
            paths = _split_old_zip(raw, root)
            self.assertTrue(is_legacy_zip_volumes(paths))
            groups, singles = group_volume_files(paths)
            self.assertEqual(singles, [])
            self.assertEqual(len(groups), 1)
            group = groups[0]
            # 旧式分卷 ZIP：.z01 < .z02 < .zip，.zip 末卷 index 最大
            self.assertEqual([p.name for p in group.paths], ["old.z01", "old.z02", "old.zip"])
            self.assertEqual(group.indices, (1, 2, 3))
            self.assertEqual(group.primary_path.name, "old.z01")
            self.assertTrue(group.is_complete)

            result = scan_directory(root, project_root=root)
            self.assertEqual(len(result.findings), 1)
            finding = result.findings[0]
            self.assertEqual(finding.primary_path.name, "old.z01")
            self.assertEqual(finding.info.format.value, "ZIP")
            self.assertEqual(finding.info.encryption.value, "ZIPCRYPTO")
            self.assertIsNone(finding.info.quarantine_reason)
            self.assertEqual(finding.info.file_count, 1)
            self.assertEqual([p.name for p in finding.info.paths], ["old.z01", "old.z02", "old.zip"])

            # 缺中间卷：EOCD 差额识别出缺 .z02
            (root / "old.z02").unlink()
            missing_mid = scan_directory(root, project_root=root)
            self.assertEqual(len(missing_mid.findings), 1)
            self.assertEqual(missing_mid.findings[0].info.quarantine_reason.value, "MISSING_VOLUME")
            self.assertIn("缺卷", missing_mid.findings[0].detail)
            self.assertIn("old.z02", missing_mid.findings[0].detail)

            # 缺末卷 .zip
            (root / "old.z02").write_bytes(raw_parts[1])
            (root / "old.zip").unlink()
            missing_main = scan_directory(root, project_root=root)
            self.assertEqual(missing_main.findings[0].info.quarantine_reason.value, "MISSING_VOLUME")
            self.assertIn("old.zip", missing_main.findings[0].detail)

            # 缺首卷 .z01
            (root / "old.zip").write_bytes(raw_parts[2])
            (root / "old.z01").unlink()
            missing_first = scan_directory(root, project_root=root)
            self.assertEqual(missing_first.findings[0].info.quarantine_reason.value, "MISSING_VOLUME")
            self.assertIn("old.z01", missing_first.findings[0].detail)

            # 编号空洞 .z01/.z03/.zip（缺 .z02）
            (root / "old.z01").write_bytes(raw_parts[0])
            (root / "old.z02").unlink()
            (root / "old.z03").write_bytes(b"xx")
            gap = scan_directory(root, project_root=root)
            self.assertEqual(gap.findings[0].info.quarantine_reason.value, "MISSING_VOLUME")
            self.assertIn("old.z02", gap.findings[0].detail)

    def test_old_style_zip_hash_extraction_and_end_to_end_direct_hit(self):
        raw = ENC_ZIP.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            parts = _split_old_zip(raw, target)
            # 哈希提取：按卷序拼接后 zip2john 与单文件样本提取结果一致
            john = JohnAdapter()
            legacy_hash = john.extract_hash(parts)
            single = root / "single.zip"
            single.write_bytes(raw)
            self.assertEqual(legacy_hash, john.extract_hash(single))

            # 端到端：扫描 READY -> 直试命中 -> 原工具复核 -> 解压校验通过
            pass_dir = _write_pass(root, ["WrongPass1", PASS])
            config = _make_config(root, engine="direct")
            output: list[str] = []
            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, None)
            self.assertEqual(summary.pass_hits, 1)
            self.assertEqual(summary.verified_failures, 0)
            self.assertEqual(summary.round_solved, 1)
            self.assertEqual(summary.postprocess["done"], 1)
            extracted = [p for p in (root / "extract").rglob("known_payload.txt")]
            self.assertEqual(len(extracted), 1)


class TestDashboardQuarantineEvents(unittest.TestCase):
    def test_scanner_publishes_discovered_and_quarantined_and_runstarted_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            shutil.copyfile(ENC_ZIP, target / "enc.zip")
            (target / "bad.zip").write_bytes(b"PK\x03\x04corrupt")
            state = TerminalState()
            # 预置脏集合：RunStarted 必须重置 unsolved/quarantined
            state.unsolved_archives = {"stale"}
            state.quarantined_archives = {"stale-q"}
            dashboard = TerminalDashboard(state=state)
            bus = EventBus()
            bus.subscribe(dashboard.handle_event)
            dashboard.apply_event(RunStarted(run_id="r1", root=target, profile_mode="BALANCED"))
            self.assertEqual(state.unsolved_archives, set())
            self.assertEqual(state.quarantined_archives, set())

            with StateStore(root / "state.db") as store:
                scan_directory(
                    target,
                    project_root=root,
                    store=store,
                    run_id="r1",
                    event_bus=bus,
                )
            dashboard.drain_events()
            counts = state.counts()
            self.assertEqual(counts["unsolved"], 1)
            self.assertEqual(counts["quarantined"], 1)
            self.assertEqual(counts["total"], 2)
            processed, total, ratio, known = dashboard._overall_progress()
            # 进度条 processed 计入隔离
            self.assertEqual((processed, total), (1, 2))
            self.assertTrue(known)
            self.assertAlmostEqual(ratio, 0.5, places=3)
            frame = dashboard.render(width=120, ansi=False, height=26)
            self.assertIn("未解 1", frame)
            self.assertIn("隔离 1", frame)
            dynamic_line = frame.splitlines()[-1]
            self.assertIn("[动态]", dynamic_line)
            self.assertIn("隔离", dynamic_line)
            self.assertIn("损坏", dynamic_line)


class TestMenuCacheAndInvalidPath(unittest.TestCase):
    def test_menu_wait_redraw_uses_cache_and_invalidates_after_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "a.txt").write_text("one\ntwo\n", encoding="utf-8")
            db_path = root / "state.db"
            with StateStore(db_path) as store:
                store.upsert_pass_candidates(
                    [(b"one", "a.txt"), (b"two", "a.txt")],
                    [],
                    now="2026-01-01T00:00:00+00:00",
                )
            config_path = root / "config.toml"
            output: list[str] = []
            counters = {"popen": 0, "reads": 0}
            baseline: dict[str, int] = {}
            wait_snapshot: dict[str, int] = {}
            clock = {"t": 0.0}
            phase = {"n": 0}
            original_popen = subprocess.Popen
            original_read_bytes = Path.read_bytes

            def counting_popen(*args, **kwargs):
                counters["popen"] += 1
                return original_popen(*args, **kwargs)

            def counting_read_bytes(self):
                if pass_dir in self.parents:
                    counters["reads"] += 1
                return original_read_bytes(self)

            def sleep_fn(dt):
                clock["t"] += dt

            def monotonic_fn():
                return clock["t"]

            def poll_fn():
                if not baseline:
                    baseline["popen"] = counters["popen"]
                    baseline["reads"] = counters["reads"]
                    baseline["screens"] = len(output)
                if clock["t"] >= 5.0 and phase["n"] == 0:
                    # 停放 5 秒期间：不得再启动子进程、不得重读 pass 文件
                    wait_snapshot["popen"] = counters["popen"]
                    wait_snapshot["reads"] = counters["reads"]
                    wait_snapshot["screens"] = len(output)
                    phase["n"] = 1
                    # pass 库内计数变化后按 [4] 进出子菜单 -> 重绘缓存失效并更新计数
                    with StateStore(db_path) as store:
                        store.clear_pass_candidates(backup=False)
                        store.upsert_pass_candidates(
                            [(b"one", "a.txt")],
                            [],
                            now="2026-01-02T00:00:00+00:00",
                        )
                    return "4"
                if clock["t"] >= 5.0 and phase["n"] == 1:
                    phase["n"] = 2
                    return "0"
                return None

            subprocess.Popen = counting_popen
            Path.read_bytes = counting_read_bytes
            try:
                code = run_menu(
                    config_path,
                    pass_dir=pass_dir,
                    db_path=db_path,
                    input_fn=lambda prompt: "",
                    print_fn=output.append,
                    ansi=False,
                    poll_key_fn=poll_fn,
                    sleep_fn=sleep_fn,
                    monotonic_fn=monotonic_fn,
                    redraw_interval=1.0,
                )
            finally:
                subprocess.Popen = original_popen
                Path.read_bytes = original_read_bytes
            self.assertEqual(code, 0)
            # 初始绘制允许探测一次工具（构造缓存），此后停放期间不得重算
            self.assertGreaterEqual(baseline["screens"], 1)
            screens_during_wait = wait_snapshot["screens"] - baseline["screens"]
            self.assertGreaterEqual(screens_during_wait, 4, "5 秒停放期间应发生多次定时重绘")
            self.assertEqual(wait_snapshot["popen"], baseline["popen"], "停放重绘不得再启动子进程")
            self.assertEqual(wait_snapshot["reads"], 0, "pass 计数读库，停放重绘不得读 pass 文件")
            before_key = "\n".join(output[: wait_snapshot["screens"]])
            self.assertIn("pass密码本条数: 2", before_key)
            after_key = "\n".join(output[wait_snapshot["screens"] :])
            self.assertIn("pass密码本条数: 1", after_key)
            # 子菜单操作后缓存失效：工具探测确实重新发生了一次
            self.assertGreater(counters["popen"], baseline["popen"])
            self.assertEqual(counters["reads"], 0, "全程不得读取 pass 文件内容")

    def test_pass_count_prefers_db_and_does_not_read_pass_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("a\nb\nc\nd\ne\n", encoding="utf-8")
            db_path = root / "state.db"
            with StateStore(db_path) as store:
                store.upsert_pass_candidates(
                    [(b"db-one", "book.txt"), (b"db-two", "book.txt")],
                    [],
                    now="2026-01-01T00:00:00+00:00",
                )
            reads = {"n": 0}
            original = Path.read_bytes

            def counting(self):
                if pass_dir in self.parents:
                    reads["n"] += 1
                return original(self)

            with mock.patch.object(Path, "read_bytes", counting):
                count, history_only = _pass_count_info(pass_dir, db_path=db_path)
            self.assertEqual(count, 2)
            self.assertFalse(history_only)
            self.assertEqual(reads["n"], 0, "库内已有 pass 来源计数时不得重读 pass 文件")

            empty_dir = root / "empty_pass"
            empty_dir.mkdir()
            with mock.patch.object(Path, "read_bytes", counting):
                count2, history_only2 = _pass_count_info(empty_dir, db_path=db_path)
            self.assertEqual(count2, 2)
            self.assertTrue(history_only2)
            self.assertEqual(reads["n"], 0)

    def test_invalid_target_directory_is_red_in_main_frame(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = "D:/no_such_target_dir_xyz"
            config = AppConfig(
                paths=PathsConfig(target_dir=missing, extract_dir=str(root)),
                run=RunConfig(),
            )
            status = {"hashcat": True, "7zip": True, "john": True, "sevenzip_label": "7-Zip ZS 26.05"}
            frame = render_main_screen(
                config,
                pass_dir=root,
                tool_status=status,
                validation_errors=(f"目标目录 不存在：{missing}",),
                ansi=True,
                width=120,
                star_text="无",
                pass_count=0,
                pass_history_only=False,
            )
            directory_line = next(line for line in frame.splitlines() if "扫描:" in line)
            self.assertIn("\x1b[31m" + missing + "\x1b[0m", directory_line)
            extract_line_plain = render_main_screen(
                config,
                pass_dir=root,
                tool_status=status,
                validation_errors=(f"目标目录 不存在：{missing}",),
                ansi=False,
                width=120,
                star_text="无",
                pass_count=0,
                pass_history_only=False,
            )
            self.assertNotIn("\x1b[", extract_line_plain)


class TestRuntimeTierAndKeyboard(unittest.TestCase):
    def test_auto_downgrade_actually_changes_later_stage_worker_parameters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct", tier="balanced")
            target = Path(config.paths.target_dir)
            shutil.copyfile(ENC_ZIP, target / "z.zip")
            shutil.copyfile(ENC_AES, target / "a.zip")
            pass_lines = [f"Wrong{i:05d}" for i in range(500)] + [PASS]
            pass_dir = _write_pass(root, pass_lines)
            started = time.monotonic()

            class _TimedSampler:
                def sample(self):
                    # 模拟负载：首秒温度正常，之后 GPU 温度超阈值
                    temperature = 95.0 if time.monotonic() - started >= 1.1 else 50.0
                    return _hw_sample(temperature)

                def close(self):
                    pass

            output: list[str] = []
            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
                hardware_interval=0.05,
                hardware_sampler_factory=lambda: _TimedSampler(),
                downgrade_controller_factory=lambda tier: AutoDowngradeController(
                    tier, recovery_seconds=60.0
                ),
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, None)
            self.assertEqual(summary.pass_hits, 2)
            records = _json_lines(_latest_run_dir(root) / "main.log")
            balanced_params = tier_parameters_for("balanced")
            eco_params = tier_parameters_for("eco")
            self.assertNotEqual(balanced_params["worker_count"], eco_params["worker_count"])
            downgrade_messages = [
                str(record.get("message"))
                for record in records
                if record.get("stage") == "WarningRaised"
                and "已自动降档" in str(record.get("message"))
            ]
            self.assertTrue(downgrade_messages, "应记录自动降档事件")
            self.assertTrue(
                any(
                    f"worker 数 {balanced_params['worker_count']}→{eco_params['worker_count']}"
                    in message
                    and f"hashcat -w {balanced_params['hashcat_workload']}→{eco_params['hashcat_workload']}"
                    in message
                    for message in downgrade_messages
                ),
                downgrade_messages,
            )
            stage_records = [
                record
                for record in records
                if str(record.get("message", "")).startswith("阶段开始：pass")
            ]
            self.assertGreaterEqual(len(stage_records), 2)
            tiers = [(record.get("performance_mode"), record.get("worker_count")) for record in stage_records]
            self.assertIn(("BALANCED", balanced_params["worker_count"]), tiers)
            self.assertIn(("ECO", eco_params["worker_count"]), tiers)
            # 降档发生在后续阶段之前：至少有一个阶段真实使用 ECO worker 数
            eco_index = next(index for index, item in enumerate(tiers) if item[0] == "ECO")
            self.assertGreater(eco_index, 0)
            switch_records = [
                record
                for record in records
                if record.get("stage") == "runtime-tier"
                and "运行档位切换" in str(record.get("message"))
            ]
            self.assertTrue(
                any(
                    record.get("tier") == "ECO"
                    and record.get("worker_count") == eco_params["worker_count"]
                    for record in switch_records
                ),
                switch_records,
            )

    def test_keyboard_pause_resume_and_tier_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct", tier="balanced")
            target = Path(config.paths.target_dir)
            shutil.copyfile(ENC_ZIP, target / "z.zip")
            pass_dir = _write_pass(
                root, [f"Wrong{i:05d}" for i in range(600)] + [PASS]
            )
            output: list[str] = []
            started = time.monotonic()
            sent = {"pause": False, "resume": False, "mode": False}
            eco_params = tier_parameters_for("eco")

            def key_poll():
                elapsed = time.monotonic() - started
                if not sent["pause"] and elapsed >= 0.35:
                    sent["pause"] = True
                    return "p"
                if not sent["resume"] and elapsed >= 0.95:
                    sent["resume"] = True
                    return "p"
                if not sent["mode"] and elapsed >= 1.5:
                    sent["mode"] = True
                    return "3"
                return None

            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=True,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
                key_poll_fn=key_poll,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, None)
            self.assertEqual(summary.pass_hits, 1)
            text = "\n".join(output)
            self.assertIn("已暂停", text)
            self.assertIn("⏸已暂停", text)
            self.assertIn("档位:节能", text)
            self.assertNotIn("Traceback", text)
            records = _json_lines(_latest_run_dir(root) / "main.log")
            messages = [str(record.get("message")) for record in records]
            self.assertTrue(any("用户暂停：已到安全点" in message for message in messages), messages[-20:])
            self.assertTrue(any("用户恢复运行" in message for message in messages))
            switch = [
                record
                for record in records
                if record.get("stage") == "runtime-tier"
                and record.get("tier") == "ECO"
                and "运行档位切换" in str(record.get("message"))
            ]
            self.assertTrue(switch, messages[-20:])
            self.assertEqual(switch[-1].get("worker_count"), eco_params["worker_count"])
            self.assertEqual(switch[-1].get("hashcat_workload"), eco_params["hashcat_workload"])

    def test_keyboard_q_graceful_exit_summary_cancelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct")
            target = Path(config.paths.target_dir)
            shutil.copyfile(ENC_ZIP, target / "z.zip")
            pass_dir = _write_pass(root, [f"Wrong{i:05d}" for i in range(500)] + [PASS])
            output: list[str] = []
            started = time.monotonic()
            sent = {"quit": False}

            def key_poll():
                if not sent["quit"] and time.monotonic() - started >= 0.45:
                    sent["quit"] = True
                    return "q"
                return None

            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
                key_poll_fn=key_poll,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, "cancelled")
            text = "\n".join(output)
            self.assertEqual(text.count("运行总结"), 1)
            self.assertIn("已取消", text)
            self.assertNotIn("Traceback", text)

    def test_hardware_thread_auto_downgrade_then_recovery_clears_notice(self):
        from archrecover.cli import _HardwareSamplingThread

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = TerminalState(performance_mode="balanced")
            dashboard = TerminalDashboard(state=state)
            bus = EventBus()
            control = RuntimeControl("balanced")
            stop = threading.Event()
            started = time.monotonic()

            class _Sampler:
                def sample(self):
                    # 前 0.25 秒高温触发降档，之后恢复凉爽触发滞回回升
                    temperature = 95.0 if time.monotonic() - started < 0.25 else 50.0
                    return _hw_sample(temperature)

                def close(self):
                    pass

            thread = _HardwareSamplingThread(
                dashboard,
                bus,
                "balanced",
                stop,
                interval=0.02,
                runtime_control=control,
                sampler_factory=lambda: _Sampler(),
                controller_factory=lambda tier: AutoDowngradeController(
                    tier,
                    recovery_seconds=0.08,
                    gpu_temp_down_c=85.0,
                    gpu_temp_up_c=60.0,
                ),
            )
            warnings: list[tuple[str, str]] = []
            bus.subscribe(
                lambda event: warnings.append((event.code, event.message))
                if hasattr(event, "code")
                else None
            )
            thread.start()
            try:
                deadline = time.monotonic() + 3.0
                saw_notice = False
                while time.monotonic() < deadline:
                    if dashboard.state.downgrade_notice:
                        saw_notice = True
                    if saw_notice and not dashboard.state.downgrade_notice:
                        break
                    time.sleep(0.01)
                self.assertTrue(saw_notice, "高温样本应产生自动降档提示")
                self.assertEqual(dashboard.state.downgrade_notice, "", "回升后提示应清除")
                self.assertEqual(control.effective_mode().value, "BALANCED")
                codes = [code for code, _message in warnings]
                self.assertIn("AUTO_DOWNGRADE", codes)
                self.assertIn("AUTO_UPGRADE", codes)
            finally:
                stop.set()
                thread.join(timeout=2.0)


class TestScoreSpillerMerge(unittest.TestCase):
    def test_cross_chunk_duplicate_scores_sum_and_output_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            spiller = _ScoreSpiller(Path(tmp), 100)
            for index in range(110):
                spiller.add(f"pw-{index:03d}".encode(), 1.0)
            spiller.add(b"pw-050", 5.0)  # 跨块重复
            output = list(spiller.finish())
            self.assertEqual(len(output), 110)
            scores = dict(output)
            self.assertEqual(len(scores), 110)
            self.assertAlmostEqual(scores[b"pw-050"], 6.0)
            self.assertEqual(output[0][0], b"pw-050")
            self.assertEqual(output[0][1], 6.0)

    def test_password_library_build_hot_count_with_cross_chunk_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            values = [f"pw-{index:03d}".encode() for index in range(110)]
            specs = [
                LibrarySourceSpec(
                    key="s1", kind="pass", entries=tuple(values), factory=lambda: iter(values)
                ),
                LibrarySourceSpec(
                    key="s2", kind="pass", entries=(b"pw-050",), factory=lambda: iter((b"pw-050",))
                ),
            ]
            library = PasswordLibrary(root / "data", hot_cap=200, chunk_limit=100)
            result = library.build(specs)
            self.assertEqual(result.hot_count, 110)
            self.assertEqual(result.total_count, 110)
            ranked = list(library.iter_ranks(1, None))
            self.assertEqual(len(ranked), 110)
            self.assertEqual(len(set(ranked)), 110)
            self.assertEqual(ranked[0], b"pw-050")


class TestDeepSourceFailure(unittest.TestCase):
    def test_corrupt_gz_skipped_other_source_continues_and_summary_notes_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct", deep=True)
            target = Path(config.paths.target_dir)
            shutil.copyfile(ENC_ZIP, target / "enc.zip")
            pass_dir = _write_pass(root, ["WrongPassOnly"])
            inbox = root / "inbox"
            inbox.mkdir()
            # 损坏 gz：合法 gzip 魔数 + 损坏流（zlib.error -> CandidateSourceError）
            (inbox / "bad.gz").write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 20 + b"garbage-not-gzip-stream")
            (inbox / "good.txt").write_text("Wrong2\n" + PASS + "\n", encoding="utf-8")
            output: list[str] = []
            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, None)
            self.assertEqual(summary.solved, 1)
            self.assertEqual(summary.pass_hits, 0)
            self.assertEqual(summary.deep_sources_skipped, 1)
            self.assertTrue(
                any("来源 inbox:bad.gz 读取失败已跳过" in warning for warning in summary.warnings),
                summary.warnings,
            )
            text = "\n".join(output)
            self.assertIn("深挖跳过来源: 1 个（读取失败已跳过）", text)
            self.assertIn("运行总结", text)
            records = _json_lines(_latest_run_dir(root) / "main.log")
            self.assertTrue(
                any(
                    record.get("module") == "scheduler"
                    and record.get("stage") == "deep-candidates"
                    and "来源 inbox:bad.gz 读取失败已跳过" in str(record.get("message"))
                    for record in records
                )
            )
            self.assertTrue(
                any(
                    record.get("stage") == "ErrorRaised"
                    and record.get("event_data", {}).get("code") == "INBOX_GZIP_FAILED"
                    for record in records
                )
            )


class TestSpeedCalibratorSalt(unittest.TestCase):
    def test_record_single_salt_speed_consistent_with_salt_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "calibration.json"
            calibrator = SpeedCalibrator(path)
            estimate = calibrator.record(
                11600, candidate_count=1000, salt_count=4, elapsed_seconds=2.0
            )
            # 单盐速度 = 候选数 × 盐数 ÷ 耗时 = 2000
            self.assertAlmostEqual(estimate.single_salt_speed, 2000.0)
            predicted = calibrator.estimate_seconds(11600, 1000, 4)
            self.assertAlmostEqual(predicted, 2.0)
            ratio = max(predicted, 2.0) / min(predicted, 2.0)
            self.assertLessEqual(ratio, 2.0, "估算与实测偏差应在 2 倍内（修复前为 4 倍）")
            reloaded = SpeedCalibrator(path)
            self.assertAlmostEqual(reloaded.estimate_seconds(11600, 1000, 4), 2.0)


class TestLowPriorityFixes(unittest.TestCase):
    def test_runlog_keeps_password_length_but_redacts_password_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with RunLog(root / "logs") as runlog:
                runlog.log(
                    "INFO",
                    "test",
                    "脱敏检查",
                    password=b"SuperSecret99",
                    password_length=13,
                    secret_count=2,
                    secret=b"TopSecretValue",
                    nested={"password": "PlainPassword", "password_length": 13},
                )
                main_log = runlog.main_log.base_path
            records = _json_lines(main_log)
            record = records[-1]
            self.assertEqual(record["password_length"], 13)
            self.assertEqual(record["secret_count"], 2)
            self.assertEqual(record["password"], "Su*** (len=13)")
            self.assertNotIn("SuperSecret99", json.dumps(record, ensure_ascii=False))
            self.assertNotIn("TopSecretValue", json.dumps(record, ensure_ascii=False))
            self.assertNotIn("PlainPassword", json.dumps(record, ensure_ascii=False))
            self.assertEqual(record["nested"]["password_length"], 13)
            self.assertEqual(record["nested"]["password"], "Pl*** (len=13)")

    def test_permanent_delete_unlink_failure_rolls_back_all_volumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "grp.zip.001"
            v2 = root / "grp.zip.002"
            v1.write_bytes(b"VOLUME-ONE")
            v2.write_bytes(b"VOLUME-TWO")
            os.chmod(v2, stat.S_IREAD)  # Windows：只读文件 unlink 失败（第 2 卷）
            try:
                with self.assertRaises(ExtractionError) as ctx:
                    delete_original_paths([v1, v2], "permanent")
                error = ctx.exception
                self.assertEqual(error.code, "DELETE_FAILED")
                self.assertIn("已回滚恢复全部原包路径", error.message)
                self.assertEqual(error.details.get("rollback_errors"), [])
                self.assertTrue(v1.exists(), "已删除的第 1 卷必须从备份恢复回原路径")
                self.assertTrue(v2.exists(), "第 2 卷原包路径必须保留")
                self.assertEqual(v1.read_bytes(), b"VOLUME-ONE")
                self.assertEqual(v2.read_bytes(), b"VOLUME-TWO")
            finally:
                for leftover in root.glob(".archrecover_bak_*"):
                    try:
                        os.chmod(leftover, stat.S_IREAD | stat.S_IWRITE)
                        leftover.unlink()
                    except OSError:
                        pass
                os.chmod(v2, stat.S_IREAD | stat.S_IWRITE)

    def test_same_hash_two_archives_both_register_verified_hits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct")
            target = Path(config.paths.target_dir)
            raw = ENC_ZIP.read_bytes()
            # 第二个归档：同一加密数据 + 合法 ZIP 注释，指纹不同、规范化哈希相同
            comment = b"second-copy-comment"
            eocd = raw.rfind(b"PK\x05\x06")
            patched = bytearray(raw)
            patched[eocd + 20 : eocd + 22] = len(comment).to_bytes(2, "little")
            second = bytes(patched) + comment
            (target / "a.zip").write_bytes(raw)
            (target / "b.zip").write_bytes(second)
            self.assertNotEqual(raw, second)
            pass_dir = _write_pass(root, ["WrongPass", PASS])
            output: list[str] = []
            summary = run_pipeline_live(
                config,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                print_fn=output.append,
                input_fn=lambda prompt: "",
                project_root=root,
                pass_dir=pass_dir,
                allow_delete_prompt=False,
            )
            self.assertIsNotNone(summary)
            self.assertEqual(summary.stopped_reason, None)
            self.assertEqual(summary.pass_hits, 2)
            self.assertEqual(summary.verified_failures, 0)
            self.assertEqual(summary.round_total, 2)
            self.assertEqual(summary.round_solved, 2)
            with StateStore(root / "state.db", readonly=True) as store:
                rows = {row["id"]: row for row in store.list_archives()}
                self.assertEqual(len(rows), 2)
                for archive_id, row in rows.items():
                    self.assertIn(row["status"], ("SOLVED", "DONE"), row)
                all_hashes = store.list_hashes()
                self.assertEqual(len(all_hashes), 2, "每个归档各自登记一条哈希行")
                self.assertEqual(len({item["normalized_hash"] for item in all_hashes}), 1)
                self.assertEqual(len({item["archive_id"] for item in all_hashes}), 2)

    def test_readonly_store_on_missing_path_raises_and_creates_no_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = root / "nested" / "state.db"
            with self.assertRaises(StoreError) as ctx:
                StateStore(missing, readonly=True)
            self.assertEqual(ctx.exception.code, "STORE_NOT_FOUND")
            self.assertFalse(missing.exists())
            self.assertFalse(missing.parent.exists())
            # 目录中也不产生任何新文件
            self.assertEqual(list(root.rglob("*")), [])
            # 已存在库的只读打开仍可正常查询
            db_path = root / "state.db"
            with StateStore(db_path) as store:
                store.upsert_pass_candidates(
                    [(b"pw", "book.txt")], [], now="2026-01-01T00:00:00+00:00"
                )
            with StateStore(db_path, readonly=True) as ro:
                self.assertEqual(ro.count_pass_candidates(), 1)


if __name__ == "__main__":
    unittest.main()
