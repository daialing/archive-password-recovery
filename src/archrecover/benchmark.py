"""本机性能实测脚本：只记录实测值，不用公开基准冒充实测。"""

from __future__ import annotations

import json
import sys
import tempfile
import time
import tracemalloc
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters import HashcatAdapter, JohnAdapter, SevenZipAdapter
from .config import AppConfig, PathsConfig
from .domain import PerformanceMode
from .hardware import HardwareSampler, build_tier_profile, compute_concurrency, probe_hardware
from .scanner import scan_directory
from .tool_manifest import PROJECT_ROOT


def _phase(clock_start: float) -> float:
    return round((time.perf_counter() - clock_start) * 1000.0, 3)


def run_benchmarks(project_root: Path | str | None = None) -> dict[str, Any]:
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    samples = root / "fixtures" / "samples"
    results: dict[str, Any] = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "note": "本机单次实测；小样本与短预算，仅用于本机校准记录，不构成公开基准承诺",
    }
    snapshot = probe_hardware(target_path=root)
    results["hardware"] = {
        "cpu": snapshot.cpu_name,
        "logical_cores": snapshot.cpu_logical_cores,
        "physical_cores": snapshot.cpu_physical_cores,
        "memory_total_bytes": snapshot.memory_total_bytes,
        "gpu_names": list(snapshot.gpu_names),
        "gpu_backend": snapshot.gpu_backend,
        "gpu_memory_bytes": snapshot.gpu_memory_bytes,
        "disk_type": snapshot.disk_type,
        "gil_enabled": snapshot.gil_enabled,
    }
    tiers = {}
    for mode in (PerformanceMode.ECO, PerformanceMode.BALANCED, PerformanceMode.MAX):
        profile = build_tier_profile(mode, snapshot)
        plan = compute_concurrency(profile, snapshot)
        tiers[mode.value] = {
            "profile": profile.to_dict(),
            "concurrency": plan.to_dict(),
        }
    results["tiers"] = tiers

    # 扫描与内存峰值
    tracemalloc.start()
    t0 = time.perf_counter()
    scan_result = scan_directory(samples, project_root=root)
    scan_ms = _phase(t0)
    _current, scan_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    results["scan"] = {
        "files_seen": scan_result.total_files_seen,
        "archives": len(scan_result.findings),
        "elapsed_ms": scan_ms,
        "peak_bytes": int(scan_peak),
    }

    # 提取哈希
    john = JohnAdapter()
    extract_times = []
    for filename in (
        "enc_zipcrypto.zip",
        "enc_aes256.zip",
        "enc_rar5.rar",
        "enc_7z_aes.7z",
    ):
        t0 = time.perf_counter()
        hash_text = john.extract_hash(samples / filename)
        extract_times.append(
            {
                "sample": filename,
                "elapsed_ms": _phase(t0),
                "hash_length": len(hash_text),
            }
        )
    results["hash_extraction"] = extract_times

    # 候选生成吞吐
    from .deep import chinese_weak_candidates, mask_candidates, rule_candidates

    t0 = time.perf_counter()
    mask_count = sum(1 for _ in mask_candidates("?d?d?d?d", max_count=10000))
    mask_ms = _phase(t0)
    t0 = time.perf_counter()
    chinese_count = sum(1 for _ in chinese_weak_candidates(max_total=50000))
    chinese_ms = _phase(t0)
    t0 = time.perf_counter()
    rule_count = sum(
        1 for _ in rule_candidates([b"password", b"admin", b"123456"], max_total=1000)
    )
    rule_ms = _phase(t0)
    results["candidate_generation"] = {
        "mask_10k_candidates": mask_count,
        "mask_10k_ms": mask_ms,
        "mask_10k_per_second": round(mask_count / max(mask_ms / 1000.0, 0.000001), 1),
        "chinese_candidates": chinese_count,
        "chinese_ms": chinese_ms,
        "chinese_per_second": round(chinese_count / max(chinese_ms / 1000.0, 0.000001), 1),
        "rule_candidates": rule_count,
        "rule_ms": rule_ms,
        "rule_per_second": round(rule_count / max(rule_ms / 1000.0, 0.000001), 1),
    }

    # hashcat 实测（单样本 ZipCrypto）
    hashcat = HashcatAdapter()
    hash_text = john.extract_hash(samples / "enc_zipcrypto.zip")
    crack = hashcat.crack_wordlist(
        hash_text,
        17200,
        [b"definitely-wrong-benchmark", b"TestPass123"],
        timeout=120,
    )
    results["hashcat"] = {
        "sample": "enc_zipcrypto.zip",
        "mode": 17200,
        "found": [item.decode("utf-8", "replace") for item in crack.found],
        "status": crack.status,
        "progress": crack.progress,
        "speed": crack.speed,
        "temp_celsius": crack.temp_celsius,
        "elapsed_seconds": round(crack.elapsed_seconds, 3),
        "wall_candidates_per_second": round(
            2.0 / max(crack.elapsed_seconds, 0.0001), 2
        ),
    }

    # 解压吞吐实测（临时 8MB 存储 zip）
    with tempfile.TemporaryDirectory(prefix="archrecover-bench-") as temp_text:
        temp = Path(temp_text)
        payload = (b"A" * 1024 * 1024) * 8
        archive_path = temp / "bench.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.bin", payload)
        destination = temp / "out"
        sevenzip = SevenZipAdapter()
        tracemalloc.start()
        t0 = time.perf_counter()
        extract_result = sevenzip.extract(archive_path, destination)
        extract_ms = _phase(t0)
        _current, extract_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        results["extraction"] = {
            "bytes": len(payload),
            "elapsed_ms": extract_ms,
            "throughput_mb_per_second": round(
                (len(payload) / (1024 * 1024)) / max(extract_ms / 1000.0, 0.000001), 2
            ),
            "exit_code": extract_result.exit_code,
            "peak_bytes": int(extract_peak),
        }

    # 实时采样一次
    sampler = HardwareSampler()
    try:
        time.sleep(0.05)
        sample = sampler.sample()
    finally:
        sampler.close()
    results["realtime_sample"] = sample.to_dict()
    return results


def write_report(results: dict[str, Any], path: Path | str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    hw = results["hardware"]
    tiers = results["tiers"]
    lines = [
        "# archrecover 性能实测记录",
        "",
        "- 实测时间（UTC）：" + str(results["measured_at"]),
        "- 说明：" + str(results["note"]),
        "",
        "## 本机硬件",
        "",
        "| 项 | 实测值 |",
        "|---|---|",
        "| CPU | " + str(hw["cpu"]) + f"（{hw['logical_cores']} 逻辑 / {hw['physical_cores']} 物理） |",
        "| 内存总量 | " + f"{hw['memory_total_bytes'] / 1024**3:.1f} GiB" + " |",
        "| GPU | " + ", ".join(hw["gpu_names"]) + f"（后端 {hw['gpu_backend']}，显存 {hw['gpu_memory_bytes'] / 1024**3:.1f} GiB） |",
        "| 盘类型 | " + str(hw["disk_type"]) + " |",
        "| GIL | " + str(hw["gil_enabled"]) + " |",
        "",
        "## 三档参数与并发计划（本机实测计算）",
        "",
        "| 档位 | worker | 内存预算 | hashcat -w | 解压线程 | 刷新 Hz | 优先级 | 进程池 |",
        "|---|---:|---:|---:|---:|---:|---|---|",
    ]
    for key in ("ECO", "BALANCED", "MAX"):
        plan = tiers[key]["concurrency"]
        lines.append(
            f"| {key} | {plan['worker_count']} | {plan['memory_budget_bytes'] / 1024**3:.1f} GiB | "
            f"{plan['hashcat_workload']} | {plan['extract_threads']} | {plan['status_refresh_hz']} | "
            f"{plan['process_priority']} | {plan['worker_pool_kind']} |"
        )
    scan = results["scan"]
    lines += [
        "",
        "## 实测结果",
        "",
        "| 项目 | 实测值 |",
        "|---|---|",
        f"| 扫描 {scan['files_seen']} 个文件 / {scan['archives']} 归档 | {scan['elapsed_ms']} ms，峰值内存 {scan['peak_bytes']} B |",
    ]
    for item in results["hash_extraction"]:
        lines.append(
            f"| John 提取 {item['sample']} | {item['elapsed_ms']} ms（哈希长度 {item['hash_length']}） |"
        )
    gen = results["candidate_generation"]
    lines += [
        f"| 掩码候选生成 | {gen['mask_10k_candidates']} 条 / {gen['mask_10k_ms']} ms（{gen['mask_10k_per_second']} 条/秒） |",
        f"| 中文弱口令生成 | {gen['chinese_candidates']} 条 / {gen['chinese_ms']} ms（{gen['chinese_per_second']} 条/秒） |",
        f"| 规则候选生成 | {gen['rule_candidates']} 条 / {gen['rule_ms']} ms（{gen['rule_per_second']} 条/秒） |",
    ]
    hc = results["hashcat"]
    lines.append(
        f"| hashcat 模式 {hc['mode']}（{hc['sample']}，2 候选，含启动） | {hc['elapsed_seconds']} s，状态 {hc['status']}，速度字段 {hc['speed']}，温度 {hc['temp_celsius']} C |"
    )
    ex = results["extraction"]
    lines.append(
        f"| 解压吞吐（{ex['bytes']} B 存储 zip，单次 7z） | {ex['elapsed_ms']} ms，{ex['throughput_mb_per_second']} MiB/s，退出码 {ex['exit_code']} |"
    )
    lines += [
        "",
        "说明：hashcat 为短候选含进程/内核启动开销的真实单次耗时，不是持续吞吐基准；"
        "解压吞吐使用本机临时 8 MiB 存储包；更大大包与不同格式需以本机校准值为准。",
        "",
    ]
    target.write_text("\n".join(lines), encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m archrecover.benchmark")
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    project_root = PROJECT_ROOT
    output = args.output or (project_root / "docs" / "性能实测记录.md")
    results = run_benchmarks(project_root)
    write_report(results, output)
    (output.with_suffix(".json")).write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print("wrote " + str(output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
