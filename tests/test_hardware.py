import os
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.domain import HardwareSnapshot, PerformanceMode
from archrecover.hardware import (
    AutoDowngradeController,
    HardwareSampler,
    build_tier_profile,
    compute_concurrency,
    mode_from_string,
    probe_hardware,
    read_system_memory,
    sample_process_tree_memory,
)


def fake_snapshot(**overrides):
    values = dict(
        cpu_name="Test CPU",
        cpu_logical_cores=16,
        cpu_physical_cores=8,
        memory_total_bytes=16 * 1024**3,
        memory_available_bytes=8 * 1024**3,
        gpu_names=("Test GPU",),
        gpu_memory_bytes=8 * 1024**3,
        gpu_backend="cuda",
        disk_type="fixed:ssd",
        free_disk_bytes=100 * 1024**3,
        gil_enabled=True,
    )
    values.update(overrides)
    return HardwareSnapshot(**values)


class TestTiersAndConcurrency(unittest.TestCase):
    def test_three_tier_parameter_table(self):
        hw = fake_snapshot()
        eco = build_tier_profile(PerformanceMode.ECO, hw)
        balanced = build_tier_profile(PerformanceMode.BALANCED, hw)
        maximum = build_tier_profile(PerformanceMode.MAX, hw)
        self.assertEqual((eco.max_workers, eco.hashcat_workload, eco.memory_budget_ratio), (8, 1, 0.25))
        self.assertEqual((eco.extract_threads, eco.status_refresh_hz, eco.process_priority), (2, 1, "low"))
        self.assertEqual((balanced.max_workers, balanced.hashcat_workload, balanced.memory_budget_ratio), (14, 3, 0.5))
        self.assertEqual((balanced.extract_threads, balanced.status_refresh_hz, balanced.process_priority), (8, 2, "normal"))
        self.assertEqual((maximum.max_workers, maximum.hashcat_workload, maximum.memory_budget_ratio), (16,4,0.85))
        self.assertEqual((maximum.extract_threads, maximum.status_refresh_hz, maximum.process_priority), (16, 4, "high"))
        self.assertEqual(mode_from_string("balanced"), PerformanceMode.BALANCED)

    def test_manual_override_priority(self):
        hw = fake_snapshot()
        profile = build_tier_profile(
            "eco",
            hw,
            overrides={"max_workers": 3, "hashcat_workload": 4, "status_refresh_hz": 9},
        )
        self.assertEqual(profile.max_workers, 3)
        self.assertEqual(profile.hashcat_workload, 4)
        self.assertEqual(profile.status_refresh_hz, 9)
        plan = compute_concurrency(
            profile,
            hw,
            single_task_memory_bytes=512 * 1024**2,
            manual_overrides={"worker_count": 2, "io_limit": 1, "worker_pool_kind": "thread_pool"},
        )
        self.assertEqual(plan.worker_count, 2)
        self.assertEqual(plan.io_limit, 1)
        self.assertEqual(plan.worker_pool_kind, "thread_pool")

    def test_concurrency_formula_memory_and_io_limits(self):
        hw = fake_snapshot(memory_available_bytes=1024**3, cpu_logical_cores=32)
        profile = build_tier_profile("max", hw)
        plan = compute_concurrency(profile, hw, single_task_memory_bytes=256 * 1024**2)
        # 内存预算 0.85 GiB / 256 MiB = 3.4 -> 3 个 worker，且受 io_limit=8 限制
        self.assertEqual(plan.worker_count, 3)
        self.assertEqual(plan.memory_budget_bytes, int(1024**3 * 0.85))
        self.assertEqual(plan.worker_pool_kind, "process_pool")
        free_threaded = compute_concurrency(profile, fake_snapshot(gil_enabled=False))
        self.assertEqual(free_threaded.worker_pool_kind, "thread_pool")

    def test_auto_downgrade_thresholds_hysteresis_and_recovery(self):
        controller = AutoDowngradeController(PerformanceMode.MAX, recovery_seconds=30)
        decision = controller.evaluate(gpu_temp_celsius=90, memory_available_bytes=8 * 1024**3, memory_total_bytes=16 * 1024**3, now=0)
        self.assertEqual(decision.action, "downgrade")
        self.assertEqual(decision.to_mode, PerformanceMode.BALANCED)
        decision2 = controller.evaluate(gpu_temp_celsius=70, memory_available_bytes=8 * 1024**3, memory_total_bytes=16 * 1024**3, now=1)
        self.assertEqual(decision2.action, "none")
        self.assertEqual(decision2.to_mode, PerformanceMode.BALANCED)
        decision3 = controller.evaluate(gpu_temp_celsius=70, memory_available_bytes=8 * 1024**3, memory_total_bytes=16 * 1024**3, now=20)
        self.assertEqual(decision3.action, "none")
        decision4 = controller.evaluate(gpu_temp_celsius=70, memory_available_bytes=8 * 1024**3, memory_total_bytes=16 * 1024**3, now=40)
        self.assertEqual(decision4.action, "upgrade")
        self.assertEqual(decision4.to_mode, PerformanceMode.MAX)
        # 记忆压力降档
        controller2 = AutoDowngradeController(PerformanceMode.BALANCED)
        decision5 = controller2.evaluate(memory_available_bytes=512 * 1024**2, memory_total_bytes=16 * 1024**3, now=1)
        self.assertEqual(decision5.action, "downgrade")
        self.assertEqual(decision5.to_mode, PerformanceMode.ECO)
        self.assertIn("可用内存", " ".join(decision5.reasons))
        # 滞回：未降到恢复阈值以下不回升
        controller3 = AutoDowngradeController(PerformanceMode.ECO, recovery_seconds=1)
        self.assertEqual(controller3.evaluate(gpu_temp_celsius=80, now=0).action, "none")
        self.assertEqual(controller3.evaluate(gpu_temp_celsius=70, now=2).action, "none")
        self.assertEqual(controller3.evaluate(gpu_temp_celsius=70, now=4).action, "upgrade")


class TestRealSampling(unittest.TestCase):
    def test_probe_hardware_real(self):
        snapshot = probe_hardware()
        self.assertGreater(snapshot.cpu_logical_cores, 0)
        self.assertGreater(snapshot.memory_total_bytes, 0)
        self.assertTrue(snapshot.disk_type)
        self.assertTrue(snapshot.gpu_names)
        self.assertEqual(snapshot.gpu_backend, "cuda")
        self.assertEqual(snapshot.cpu_logical_cores, os.cpu_count())
        memory = read_system_memory()
        self.assertIsNotNone(memory)
        self.assertGreater(memory[0], 0)

    def test_hardware_sampler_ctypes_fields_and_unavailable_reason(self):
        sampler = HardwareSampler()
        try:
            time.sleep(0.05)
            first = sampler.sample()
            time.sleep(0.05)
            second = sampler.sample()
        finally:
            sampler.close()
        self.assertTrue(second.memory_available)
        self.assertGreater(second.memory_total_bytes, 0)
        self.assertGreater(second.memory_used_bytes, 0)
        self.assertIsNotNone(second.process_memory)
        self.assertGreater(second.process_memory.main_bytes, 0)
        self.assertGreater(second.process_memory.total_bytes, 0)
        if second.cpu_available:
            self.assertEqual(len(second.cpu_per_core), os.cpu_count())
            self.assertIsNotNone(second.cpu_total_percent)
        else:
            self.assertTrue(second.cpu_reason)
        if second.gpu.available:
            self.assertTrue(second.gpu.name)
            self.assertIsNotNone(second.gpu.temperature_celsius)
        else:
            self.assertTrue(second.gpu.reason)
        data = second.to_dict()
        self.assertIn("process_memory", data)
        self.assertIn("gpu", data)
        tree = sample_process_tree_memory()
        self.assertGreater(tree.main_bytes, 0)


if __name__ == "__main__":
    unittest.main()
