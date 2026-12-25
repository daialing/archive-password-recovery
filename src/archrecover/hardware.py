"""硬件探测、三档性能、并发预算、ctypes 采样与自动降档。

零第三方依赖；硬件采样使用 ctypes 调 Windows API/NVML。取不到的指标明确标记不可用，
不编造数值；自动降档支持滞回与恢复冷却时间。
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from .domain import HardwareSnapshot, PerformanceMode, PerformanceProfile
from .errors import ArchRecoverError


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _cpu_model() -> str:
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if isinstance(value, str):
                    return value.strip()
        except OSError as exc:
            return f"{platform.processor()} (registry unavailable: {exc})"
    return platform.processor()


def _physical_cores() -> int | None:
    if os.name != "nt":
        return None
    class _Union(ctypes.Union):
        _fields_ = [("reserved", ctypes.c_ulonglong * 2)]

    class SYSTEM_LOGICAL_PROCESSOR_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("ProcessorMask", ctypes.c_size_t),
            ("Relationship", ctypes.c_int),
            ("u", _Union),
        ]

    kernel32 = ctypes.windll.kernel32
    length = ctypes.c_ulong(0)
    kernel32.GetLogicalProcessorInformation(None, ctypes.byref(length))
    if length.value == 0:
        return None
    buffer = ctypes.create_string_buffer(length.value)
    if not kernel32.GetLogicalProcessorInformation(buffer, ctypes.byref(length)):
        return None
    size = ctypes.sizeof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION)
    count = length.value // size
    physical = 0
    for index in range(count):
        item = SYSTEM_LOGICAL_PROCESSOR_INFORMATION.from_buffer(buffer, index * size)
        if item.Relationship == 0:
            physical += 1
    return physical or None


class _MemoryStatus(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def read_system_memory() -> tuple[int, int] | None:
    if os.name != "nt":
        return None
    status = _MemoryStatus()
    status.dwLength = ctypes.sizeof(_MemoryStatus)
    try:
        ok = ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    except (OSError, AttributeError):
        return None
    if not ok:
        return None
    return int(status.ullTotalPhys), int(status.ullAvailPhys)


def detect_disk_type(target_path: Path | str) -> str:
    path = Path(target_path)
    anchor = path.anchor or (str(path)[:3] if len(str(path)) >= 2 else "C:\\")
    if os.name != "nt":
        return "unknown"
    drive_type = ctypes.windll.kernel32.GetDriveTypeW(anchor)
    mapping = {
        2: "removable",
        3: "fixed",
        4: "network",
        5: "optical",
        6: "ramdisk",
    }
    base = mapping.get(int(drive_type), "unknown")
    if base != "fixed":
        return base
    # 尽力查询 seek penalty（SSD 通常为 0），失败不编造
    class STORAGE_PROPERTY_QUERY(ctypes.Structure):
        _fields_ = [
            ("PropertyId", ctypes.c_uint),
            ("QueryType", ctypes.c_uint),
            ("AdditionalParameters", ctypes.c_ubyte * 1),
        ]

    class DEVICE_SEEK_PENALTY_DESCRIPTOR(ctypes.Structure):
        _fields_ = [("Version", ctypes.c_uint), ("IncursSeekPenalty", ctypes.c_ubyte)]

    device = "\\\\.\\" + anchor.rstrip("\\")
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    handle = kernel32.CreateFileW(
        device,
        0,
        0x00000001 | 0x00000002,
        None,
        3,
        0,
        None,
    )
    if handle in (None, ctypes.c_void_p(-1).value):
        return base
    try:
        query = STORAGE_PROPERTY_QUERY()
        query.PropertyId = 7  # StorageDeviceSeekPenaltyProperty
        query.QueryType = 0
        descriptor = DEVICE_SEEK_PENALTY_DESCRIPTOR()
        returned = ctypes.c_ulong(0)
        ok = kernel32.DeviceIoControl(
            ctypes.c_void_p(handle),
            0x002D1400,
            ctypes.byref(query),
            ctypes.sizeof(query),
            ctypes.byref(descriptor),
            ctypes.sizeof(descriptor),
            ctypes.byref(returned),
            None,
        )
        if ok:
            media = "hdd" if descriptor.IncursSeekPenalty else "ssd"
            return f"{base}:{media}"
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
    return base


def _gil_enabled() -> bool | None:
    checker = getattr(sys, "_is_gil_enabled", None)
    if checker is None:
        return True
    try:
        return bool(checker())
    except Exception:
        return None


def probe_hardware(
    *,
    hashcat_devices: Sequence[Any] | None = None,
    target_path: Path | str | None = None,
) -> HardwareSnapshot:
    logical = os.cpu_count() or 0
    physical = _physical_cores()
    memory = read_system_memory()
    gpu_names: list[str] = []
    gpu_memory: int | None = None
    gpu_backend = ""
    if hashcat_devices is None:
        try:
            from .adapters import HashcatAdapter

            hashcat_devices = HashcatAdapter().devices()
        except (OSError, ArchRecoverError, AttributeError):
            hashcat_devices = []
    if hashcat_devices:
        chosen = None
        for device in hashcat_devices:
            if getattr(device, "backend", "") == "cuda":
                chosen = device
                break
        if chosen is None and hashcat_devices:
            chosen = hashcat_devices[0]
        if chosen is not None:
            gpu_names = [str(chosen.name)]
            gpu_backend = str(chosen.backend)
            if chosen.memory_mb:
                gpu_memory = int(chosen.memory_mb) * 1024 * 1024
    disk_path = Path(target_path) if target_path else Path.cwd()
    free_disk: int | None = None
    try:
        free_disk = shutil.disk_usage(disk_path).free
    except OSError:
        free_disk = None
    return HardwareSnapshot(
        cpu_name=_cpu_model(),
        cpu_logical_cores=logical,
        cpu_physical_cores=physical,
        memory_total_bytes=memory[0] if memory else 0,
        memory_available_bytes=memory[1] if memory else None,
        gpu_names=tuple(gpu_names),
        gpu_memory_bytes=gpu_memory,
        gpu_backend=gpu_backend,
        free_disk_bytes=free_disk,
        disk_type=detect_disk_type(disk_path),
        gil_enabled=_gil_enabled(),
    )


# ---------------------------------------------------------------------------
# 三档参数与并发预算
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class TierParameters:
    mode: PerformanceMode
    cpu_worker_rule: str
    hashcat_workload: int
    memory_ratio: float
    candidate_buffer: str
    io_concurrency: str
    extract_threads_rule: str
    status_refresh_hz: int
    process_priority: str


TIER_TABLE: dict[PerformanceMode, TierParameters] = {
    PerformanceMode.ECO: TierParameters(
        PerformanceMode.ECO,
        "half_logical",
        1,
        0.25,
        "small",
        "low",
        "2",
        1,
        "low",
    ),
    PerformanceMode.BALANCED: TierParameters(
        PerformanceMode.BALANCED,
        "logical_minus_2",
        3,
        0.50,
        "double",
        "auto",
        "physical_cores",
        2,
        "normal",
    ),
    PerformanceMode.MAX: TierParameters(
        PerformanceMode.MAX,
        "all_logical",
        4,
        0.85,
        "ring_large",
        "max",
        "logical",
        4,
        "high",
    ),
}

MODE_LABELS = {
    PerformanceMode.ECO: "节能",
    PerformanceMode.BALANCED: "均衡",
    PerformanceMode.MAX: "榨干",
}


def mode_from_string(value: str | PerformanceMode) -> PerformanceMode:
    if isinstance(value, PerformanceMode):
        return value
    try:
        return PerformanceMode(str(value).upper())
    except ValueError as exc:
        raise ValueError(f"未知性能档位：{value}") from exc


def _tier_workers(mode: PerformanceMode, logical: int) -> int:
    logical = max(1, int(logical or 1))
    if mode == PerformanceMode.ECO:
        return max(1, logical // 2)
    if mode == PerformanceMode.BALANCED:
        return max(1, logical - 2)
    return logical


def _tier_extract_threads(
    mode: PerformanceMode, logical: int, physical: int | None
) -> int:
    logical = max(1, int(logical or 1))
    if mode == PerformanceMode.ECO:
        return 2
    if mode == PerformanceMode.BALANCED:
        return max(1, int(physical or max(1, logical // 2)))
    return logical


def build_tier_profile(
    mode: PerformanceMode | str,
    hardware: HardwareSnapshot,
    *,
    overrides: Mapping[str, Any] | None = None,
) -> PerformanceProfile:
    resolved = mode_from_string(mode)
    params = TIER_TABLE[resolved]
    profile = PerformanceProfile(
        mode=resolved,
        max_workers=_tier_workers(resolved, hardware.cpu_logical_cores),
        gpu_enabled=True,
        hashcat_workload=params.hashcat_workload,
        memory_budget_ratio=params.memory_ratio,
        candidate_buffer=params.candidate_buffer,
        io_concurrency=params.io_concurrency,
        extract_threads=_tier_extract_threads(
            resolved,
            hardware.cpu_logical_cores,
            hardware.cpu_physical_cores,
        ),
        status_refresh_hz=params.status_refresh_hz,
        process_priority=params.process_priority,
    )
    if overrides:
        allowed = {
            "max_workers",
            "gpu_enabled",
            "hashcat_workload",
            "memory_budget_ratio",
            "candidate_buffer",
            "io_concurrency",
            "extract_threads",
            "status_refresh_hz",
            "process_priority",
            "notes",
        }
        changes = {
            key: value for key, value in overrides.items() if key in allowed and value is not None
        }
        if "memory_budget_ratio" in changes:
            changes["memory_budget_ratio"] = float(changes["memory_budget_ratio"])
        if changes:
            from dataclasses import replace

            profile = replace(profile, **changes)
    return profile


@dataclass(frozen=True, slots=True)
class ConcurrencyPlan:
    mode: PerformanceMode
    worker_count: int
    memory_budget_bytes: int
    io_limit: int
    extract_threads: int
    hashcat_workload: int
    candidate_buffer: str
    status_refresh_hz: int
    process_priority: str
    worker_pool_kind: str
    memory_budget_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "worker_count": self.worker_count,
            "memory_budget_bytes": self.memory_budget_bytes,
            "io_limit": self.io_limit,
            "extract_threads": self.extract_threads,
            "hashcat_workload": self.hashcat_workload,
            "candidate_buffer": self.candidate_buffer,
            "status_refresh_hz": self.status_refresh_hz,
            "process_priority": self.process_priority,
            "worker_pool_kind": self.worker_pool_kind,
            "memory_budget_ratio": self.memory_budget_ratio,
        }


DEFAULT_SINGLE_TASK_MEMORY = 256 * 1024 * 1024


def compute_concurrency(
    profile: PerformanceProfile,
    hardware: HardwareSnapshot,
    *,
    single_task_memory_bytes: int = DEFAULT_SINGLE_TASK_MEMORY,
    io_limit: int | None = None,
    manual_overrides: Mapping[str, Any] | None = None,
) -> ConcurrencyPlan:
    available = hardware.memory_available_bytes or hardware.memory_total_bytes or 0
    memory_budget = int(available * float(profile.memory_budget_ratio))
    memory_workers = max(1, memory_budget // max(1, int(single_task_memory_bytes)))
    if io_limit is None:
        io_limits = {"low": 2, "auto": 4, "max": 8}
        resolved_io = io_limits.get(profile.io_concurrency, 4)
    else:
        resolved_io = max(1, int(io_limit))
    logical = max(1, int(hardware.cpu_logical_cores or 1))
    core_workers = max(1, int(profile.max_workers or logical))
    worker_count = max(1, min(core_workers, memory_workers, resolved_io))
    gil = hardware.gil_enabled
    pool_kind = "thread_pool" if gil is False else "process_pool"
    plan_values: dict[str, Any] = {
        "mode": profile.mode,
        "worker_count": worker_count,
        "memory_budget_bytes": memory_budget,
        "io_limit": resolved_io,
        "extract_threads": max(1, int(profile.extract_threads)),
        "hashcat_workload": int(profile.hashcat_workload),
        "candidate_buffer": profile.candidate_buffer,
        "status_refresh_hz": int(profile.status_refresh_hz),
        "process_priority": profile.process_priority,
        "worker_pool_kind": pool_kind,
    }
    if manual_overrides:
        allowed = {
            "worker_count",
            "io_limit",
            "extract_threads",
            "hashcat_workload",
            "candidate_buffer",
            "status_refresh_hz",
            "process_priority",
            "worker_pool_kind",
        }
        for key, value in manual_overrides.items():
            if key in allowed and value is not None:
                if key in ("worker_count", "io_limit", "extract_threads", "hashcat_workload", "status_refresh_hz"):
                    plan_values[key] = max(1, int(value))
                else:
                    plan_values[key] = value
    return ConcurrencyPlan(
        mode=plan_values["mode"],
        worker_count=plan_values["worker_count"],
        memory_budget_bytes=memory_budget,
        io_limit=plan_values["io_limit"],
        extract_threads=plan_values["extract_threads"],
        hashcat_workload=plan_values["hashcat_workload"],
        candidate_buffer=plan_values["candidate_buffer"],
        status_refresh_hz=plan_values["status_refresh_hz"],
        process_priority=plan_values["process_priority"],
        worker_pool_kind=plan_values["worker_pool_kind"],
        memory_budget_ratio=float(profile.memory_budget_ratio),
    )


# ---------------------------------------------------------------------------
# ctypes 采样
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class ProcessMemoryBreakdown:
    main_bytes: int = 0
    worker_bytes: int = 0
    hashcat_bytes: int = 0
    sevenzip_bytes: int = 0
    other_bytes: int = 0
    total_bytes: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "main_bytes": self.main_bytes,
            "worker_bytes": self.worker_bytes,
            "hashcat_bytes": self.hashcat_bytes,
            "sevenzip_bytes": self.sevenzip_bytes,
            "other_bytes": self.other_bytes,
            "total_bytes": self.total_bytes,
        }


@dataclass(frozen=True, slots=True)
class GpuSample:
    available: bool
    name: str = ""
    utilization_percent: float | None = None
    temperature_celsius: float | None = None
    memory_used_bytes: int | None = None
    memory_total_bytes: int | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "name": self.name,
            "utilization_percent": self.utilization_percent,
            "temperature_celsius": self.temperature_celsius,
            "memory_used_bytes": self.memory_used_bytes,
            "memory_total_bytes": self.memory_total_bytes,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class HardwareSample:
    timestamp: str
    cpu_total_percent: float | None
    cpu_per_core: tuple[float | None, ...]
    cpu_available: bool
    cpu_reason: str
    memory_total_bytes: int
    memory_used_bytes: int
    memory_available_bytes: int
    memory_available: bool
    memory_reason: str
    process_memory: ProcessMemoryBreakdown | None
    gpu: GpuSample

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "cpu_total_percent": self.cpu_total_percent,
            "cpu_per_core": list(self.cpu_per_core),
            "cpu_available": self.cpu_available,
            "cpu_reason": self.cpu_reason,
            "memory_total_bytes": self.memory_total_bytes,
            "memory_used_bytes": self.memory_used_bytes,
            "memory_available_bytes": self.memory_available_bytes,
            "memory_available": self.memory_available,
            "memory_reason": self.memory_reason,
            "process_memory": self.process_memory.to_dict() if self.process_memory else None,
            "gpu": self.gpu.to_dict(),
        }


class _LargeInteger(ctypes.Structure):
    _fields_ = [("QuadPart", ctypes.c_longlong)]


class _ProcessorPerformance(ctypes.Structure):
    _fields_ = [
        ("IdleTime", _LargeInteger),
        ("KernelTime", _LargeInteger),
        ("UserTime", _LargeInteger),
        ("DpcTime", _LargeInteger),
        ("InterruptTime", _LargeInteger),
        ("InterruptCount", ctypes.c_ulong),
        ("Pad", ctypes.c_ulong),
    ]


class CpuSampler:
    def __init__(self) -> None:
        self._ntdll = None
        self._count = os.cpu_count() or 0
        self._previous = None
        self._available = False
        self._reason = ""
        if os.name == "nt" and self._count > 0:
            try:
                self._ntdll = ctypes.windll.ntdll
                self._available = True
            except (OSError, AttributeError) as exc:
                self._reason = f"ntdll 不可用：{exc}"
        else:
            self._reason = "非 Windows 或无法读取 CPU 数量"
        if self._available:
            self._previous = self._read_raw()
            if self._previous is None:
                self._available = False
                self._reason = "NtQuerySystemInformation 读取失败"

    def _read_raw(self):
        if self._ntdll is None or self._count <= 0:
            return None
        array_type = _ProcessorPerformance * self._count
        buffer = array_type()
        size = ctypes.sizeof(buffer)
        returned = ctypes.c_ulong(0)
        try:
            status = self._ntdll.NtQuerySystemInformation(
                8, ctypes.byref(buffer), size, ctypes.byref(returned)
            )
        except (OSError, AttributeError) as exc:
            self._reason = f"NtQuerySystemInformation 调用失败：{exc}"
            return None
        if status != 0:
            self._reason = f"NtQuerySystemInformation 返回 0x{status & 0xFFFFFFFF:08x}"
            return None
        values = []
        for index in range(self._count):
            item = buffer[index]
            idle = int(item.IdleTime.QuadPart)
            total = int(item.KernelTime.QuadPart) + int(item.UserTime.QuadPart)
            values.append((idle, total))
        return values

    def sample(self) -> tuple[bool, float | None, tuple[float | None, ...], str]:
        if not self._available:
            return False, None, (), self._reason
        current = self._read_raw()
        if current is None:
            return False, None, (), self._reason
        previous = self._previous
        self._previous = current
        if previous is None:
            return True, None, tuple(None for _ in range(self._count)), ""
        per_core: list[float | None] = []
        busy_total = 0.0
        capacity_total = 0.0
        for index in range(self._count):
            prev_idle, prev_total = previous[index]
            cur_idle, cur_total = current[index]
            delta_total = cur_total - prev_total
            delta_idle = cur_idle - prev_idle
            if delta_total <= 0:
                per_core.append(None)
                continue
            busy = delta_total - delta_idle
            usage = max(0.0, min(100.0, 100.0 * busy / delta_total))
            per_core.append(usage)
            busy_total += busy
            capacity_total += delta_total
        total = (
            max(0.0, min(100.0, 100.0 * busy_total / capacity_total))
            if capacity_total > 0
            else None
        )
        return True, total, tuple(per_core), ""


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_ulong),
        ("cntUsage", ctypes.c_ulong),
        ("th32ProcessID", ctypes.c_ulong),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_ulong),
        ("cntThreads", ctypes.c_ulong),
        ("th32ParentProcessID", ctypes.c_ulong),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_ulong),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _snapshot_processes() -> list[tuple[int, int, str]]:
    if os.name != "nt":
        return [(os.getpid(), os.getppid(), Path(sys.executable).name)]
    kernel32 = ctypes.windll.kernel32
    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)
    if snapshot in (None, ctypes.c_void_p(-1).value):
        return [(os.getpid(), os.getppid(), Path(sys.executable).name)]
    processes: list[tuple[int, int, str]] = []
    entry = _ProcessEntry()
    entry.dwSize = ctypes.sizeof(_ProcessEntry)
    try:
        if kernel32.Process32FirstW(ctypes.c_void_p(snapshot), ctypes.byref(entry)):
            while True:
                processes.append(
                    (int(entry.th32ProcessID), int(entry.th32ParentProcessID), str(entry.szExeFile))
                )
                if not kernel32.Process32NextW(ctypes.c_void_p(snapshot), ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(snapshot))
    return processes


def _working_set_bytes(pid: int) -> int:
    if os.name != "nt":
        return 0
    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    process = kernel32.OpenProcess(0x1000 | 0x0010, False, int(pid))
    if not process:
        return 0
    try:
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
        getter = getattr(kernel32, "K32GetProcessMemoryInfo", None)
        if getter is None:
            getter = getattr(psapi, "GetProcessMemoryInfo", None)
        if getter is None:
            return 0
        getter.restype = ctypes.c_int
        getter.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_ProcessMemoryCounters),
            ctypes.c_ulong,
        ]
        if getter(ctypes.c_void_p(process), ctypes.byref(counters), counters.cb):
            return int(counters.WorkingSetSize)
        return 0
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(process))


def sample_process_tree_memory() -> ProcessMemoryBreakdown:
    root_pid = os.getpid()
    processes = _snapshot_processes()
    children: dict[int, list[tuple[int, str]]] = {}
    names: dict[int, str] = {}
    for pid, ppid, name in processes:
        names[pid] = name
        children.setdefault(ppid, []).append((pid, name))
    stack = [(root_pid, names.get(root_pid, Path(sys.executable).name))]
    seen: set[int] = set()
    breakdown = {
        "main": 0,
        "worker": 0,
        "hashcat": 0,
        "sevenzip": 0,
        "other": 0,
    }
    while stack:
        pid, name = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        size = _working_set_bytes(pid)
        lowered = name.lower()
        if pid == root_pid:
            breakdown["main"] += size
        elif "hashcat" in lowered:
            breakdown["hashcat"] += size
        elif lowered.startswith("7z") or "7-zip" in lowered:
            breakdown["sevenzip"] += size
        elif "python" in lowered:
            breakdown["worker"] += size
        else:
            breakdown["other"] += size
        for child_pid, child_name in children.get(pid, []):
            stack.append((child_pid, child_name))
    total = sum(breakdown.values())
    return ProcessMemoryBreakdown(
        main_bytes=breakdown["main"],
        worker_bytes=breakdown["worker"],
        hashcat_bytes=breakdown["hashcat"],
        sevenzip_bytes=breakdown["sevenzip"],
        other_bytes=breakdown["other"],
        total_bytes=total,
    )


class _NvmlUtilization(ctypes.Structure):
    _fields_ = [("gpu", ctypes.c_uint), ("memory", ctypes.c_uint)]


class _NvmlMemory(ctypes.Structure):
    _fields_ = [
        ("total", ctypes.c_ulonglong),
        ("free", ctypes.c_ulonglong),
        ("used", ctypes.c_ulonglong),
    ]


class GpuSampler:
    def __init__(self) -> None:
        self._lib = None
        self._device = None
        self._name = ""
        self._reason = ""
        self._initialized = False
        if os.name != "nt":
            self._reason = "非 Windows 平台未启用 NVML"
            return
        try:
            self._lib = ctypes.WinDLL("nvml.dll")
        except OSError as exc:
            self._reason = f"NVML 不可用：{exc}"
            return
        try:
            result = self._lib.nvmlInit_v2()
            if result != 0:
                self._reason = f"nvmlInit_v2 返回 {result}"
                self._lib = None
                return
            self._initialized = True
            count = ctypes.c_uint(0)
            if self._lib.nvmlDeviceGetCount_v2(ctypes.byref(count)) != 0 or count.value == 0:
                self._reason = "未发现 NVML GPU"
                return
            handle = ctypes.c_void_p()
            if self._lib.nvmlDeviceGetHandleByIndex_v2(0, ctypes.byref(handle)) != 0:
                self._reason = "nvmlDeviceGetHandleByIndex_v2 失败"
                return
            self._device = handle
            name_buffer = ctypes.create_string_buffer(96)
            if self._lib.nvmlDeviceGetName(handle, name_buffer, 96) == 0:
                self._name = name_buffer.value.decode("utf-8", "replace")
        except (OSError, AttributeError) as exc:
            self._reason = f"NVML 调用失败：{exc}"
            self._lib = None

    def close(self) -> None:
        if self._initialized and self._lib is not None:
            try:
                self._lib.nvmlShutdown()
            except (OSError, AttributeError) as exc:
                self._reason = f"nvmlShutdown 失败：{exc}"
            self._initialized = False

    def sample(self) -> GpuSample:
        if self._lib is None or self._device is None:
            return GpuSample(available=False, reason=self._reason or "NVML 未初始化")
        utilization = None
        temperature = None
        memory_used = None
        memory_total = None
        try:
            util = _NvmlUtilization()
            if self._lib.nvmlDeviceGetUtilizationRates(self._device, ctypes.byref(util)) == 0:
                utilization = float(util.gpu)
            temp = ctypes.c_uint(0)
            if self._lib.nvmlDeviceGetTemperature(self._device, 0, ctypes.byref(temp)) == 0:
                temperature = float(temp.value)
            mem = _NvmlMemory()
            if self._lib.nvmlDeviceGetMemoryInfo(self._device, ctypes.byref(mem)) == 0:
                memory_used = int(mem.used)
                memory_total = int(mem.total)
        except (OSError, AttributeError) as exc:
            return GpuSample(available=False, name=self._name, reason=f"NVML 采样失败：{exc}")
        return GpuSample(
            available=True,
            name=self._name,
            utilization_percent=utilization,
            temperature_celsius=temperature,
            memory_used_bytes=memory_used,
            memory_total_bytes=memory_total,
        )


class HardwareSampler:
    def __init__(self) -> None:
        self.cpu = CpuSampler()
        self.gpu = GpuSampler()

    def sample(self) -> HardwareSample:
        cpu_ok, cpu_total, per_core, cpu_reason = self.cpu.sample()
        memory = read_system_memory()
        if memory is None:
            mem_total = 0
            mem_avail = 0
            mem_used = 0
            mem_ok = False
            mem_reason = "GlobalMemoryStatusEx 读取失败"
        else:
            mem_total, mem_avail = memory
            mem_used = max(0, mem_total - mem_avail)
            mem_ok = True
            mem_reason = ""
        try:
            process_memory = sample_process_tree_memory()
        except (OSError, AttributeError) as exc:
            process_memory = None
            mem_reason = (mem_reason + "；进程树采样失败：" + str(exc)).lstrip("；")
        gpu_sample = self.gpu.sample()
        return HardwareSample(
            timestamp=utc_now_iso(),
            cpu_total_percent=cpu_total,
            cpu_per_core=per_core,
            cpu_available=cpu_ok,
            cpu_reason=cpu_reason,
            memory_total_bytes=mem_total,
            memory_used_bytes=mem_used,
            memory_available_bytes=mem_avail,
            memory_available=mem_ok,
            memory_reason=mem_reason,
            process_memory=process_memory,
            gpu=gpu_sample,
        )

    def close(self) -> None:
        self.gpu.close()


# ---------------------------------------------------------------------------
# 自动降档
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class DowngradeDecision:
    action: str
    from_mode: PerformanceMode
    to_mode: PerformanceMode
    reasons: tuple[str, ...] = ()

    @property
    def changed(self) -> bool:
        return self.from_mode != self.to_mode

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "from_mode": self.from_mode.value,
            "to_mode": self.to_mode.value,
            "reasons": list(self.reasons),
        }


_ORDER = [PerformanceMode.ECO, PerformanceMode.BALANCED, PerformanceMode.MAX]


class AutoDowngradeController:
    def __init__(
        self,
        initial_mode: PerformanceMode | str = PerformanceMode.BALANCED,
        *,
        gpu_temp_down_c: float = 85.0,
        gpu_temp_up_c: float = 75.0,
        cpu_temp_down_c: float = 90.0,
        cpu_temp_up_c: float = 80.0,
        memory_down_ratio: float = 0.10,
        memory_up_ratio: float = 0.18,
        recovery_seconds: float = 30.0,
    ) -> None:
        self.mode = mode_from_string(initial_mode)
        self.gpu_temp_down_c = float(gpu_temp_down_c)
        self.gpu_temp_up_c = float(gpu_temp_up_c)
        self.cpu_temp_down_c = float(cpu_temp_down_c)
        self.cpu_temp_up_c = float(cpu_temp_up_c)
        self.memory_down_ratio = float(memory_down_ratio)
        self.memory_up_ratio = float(memory_up_ratio)
        self.recovery_seconds = float(recovery_seconds)
        self._safe_since: float | None = None
        self._last_reasons: tuple[str, ...] = ()

    def sync_mode(self, mode: PerformanceMode | str) -> None:
        """用户手动切档后同步控制器当前档位（清空滞回计时，不触发报警）。"""
        resolved = mode_from_string(mode)
        if resolved != self.mode:
            self.mode = resolved
            self._safe_since = None
            self._last_reasons = ()

    def evaluate(
        self,
        *,
        gpu_temp_celsius: float | None = None,
        cpu_temp_celsius: float | None = None,
        memory_available_bytes: int | None = None,
        memory_total_bytes: int | None = None,
        now: float | None = None,
    ) -> DowngradeDecision:
        current_time = time.monotonic() if now is None else float(now)
        reasons: list[str] = []
        if gpu_temp_celsius is not None and gpu_temp_celsius >= self.gpu_temp_down_c:
            reasons.append(f"GPU 温度 {gpu_temp_celsius:.1f}C >= {self.gpu_temp_down_c:.1f}C")
        if cpu_temp_celsius is not None and cpu_temp_celsius >= self.cpu_temp_down_c:
            reasons.append(f"CPU 温度 {cpu_temp_celsius:.1f}C >= {self.cpu_temp_down_c:.1f}C")
        if (
            memory_available_bytes is not None
            and memory_total_bytes
            and memory_total_bytes > 0
            and memory_available_bytes / memory_total_bytes < self.memory_down_ratio
        ):
            reasons.append(
                f"可用内存比例 {memory_available_bytes / memory_total_bytes:.1%} < {self.memory_down_ratio:.0%}"
            )
        index = _ORDER.index(self.mode)
        if reasons:
            self._safe_since = None
            self._last_reasons = tuple(reasons)
            if index > 0:
                new_mode = _ORDER[index - 1]
                self.mode = new_mode
                return DowngradeDecision("downgrade", _ORDER[index], new_mode, tuple(reasons))
            return DowngradeDecision("none", self.mode, self.mode, tuple(reasons))
        recovered = index < len(_ORDER) - 1
        if recovered:
            if gpu_temp_celsius is not None and gpu_temp_celsius > self.gpu_temp_up_c:
                recovered = False
            if cpu_temp_celsius is not None and cpu_temp_celsius > self.cpu_temp_up_c:
                recovered = False
            if (
                memory_available_bytes is not None
                and memory_total_bytes
                and memory_total_bytes > 0
                and memory_available_bytes / memory_total_bytes < self.memory_up_ratio
            ):
                recovered = False
        if recovered:
            if self._safe_since is None:
                self._safe_since = current_time
            if current_time - self._safe_since >= self.recovery_seconds:
                new_mode = _ORDER[index + 1]
                self.mode = new_mode
                self._safe_since = None
                return DowngradeDecision(
                    "upgrade",
                    _ORDER[index],
                    new_mode,
                    ("温度与内存恢复超过滞回冷却时间",),
                )
        else:
            self._safe_since = None
        return DowngradeDecision("none", self.mode, self.mode, self._last_reasons)


class RuntimeControl:
    """运行期共享控制：有效档位（手动切档/自动降档）与暂停闸门。

    - selected_mode：用户在本次运行中选定的档位（不写回持久配置）；
    - effective_mode：实际生效档位（自动降档/回升时变化）；
    - 暂停闸门：p 键清事件进入暂停，恢复时置位；等待期间可被 cancel 事件打断。
    """

    def __init__(
        self,
        initial_mode: PerformanceMode | str = PerformanceMode.BALANCED,
        *,
        cancel_event: Any | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._selected_mode = mode_from_string(initial_mode)
        self._effective_mode = self._selected_mode
        self._auto_active = False
        self._auto_reason = ""
        self._resume_event = threading.Event()
        self._resume_event.set()
        self.cancel_event = cancel_event

    def selected_mode(self) -> PerformanceMode:
        with self._lock:
            return self._selected_mode

    def effective_mode(self) -> PerformanceMode:
        with self._lock:
            return self._effective_mode

    def auto_active(self) -> bool:
        with self._lock:
            return self._auto_active

    def auto_reason(self) -> str:
        with self._lock:
            return self._auto_reason

    def set_selected_mode(self, mode: PerformanceMode | str) -> tuple[PerformanceMode, PerformanceMode]:
        with self._lock:
            old = self._effective_mode
            new = mode_from_string(mode)
            self._selected_mode = new
            self._effective_mode = new
            self._auto_active = False
            self._auto_reason = ""
            return old, new

    def apply_auto_mode(
        self, mode: PerformanceMode | str, reason: str = ""
    ) -> tuple[PerformanceMode, PerformanceMode]:
        with self._lock:
            old = self._effective_mode
            new = mode_from_string(mode)
            self._effective_mode = new
            self._auto_active = new != self._selected_mode
            self._auto_reason = reason if self._auto_active else ""
            return old, new

    def is_paused(self) -> bool:
        return not self._resume_event.is_set()

    def set_paused(self, paused: bool) -> None:
        if paused:
            self._resume_event.clear()
        else:
            self._resume_event.set()

    def wait_until_resumed(self, cancel_event: Any | None = None) -> bool:
        """阻塞至恢复；若等待期间收到取消事件返回 False。"""
        while not self._resume_event.is_set():
            if cancel_event is not None and cancel_event.is_set():
                return False
            self._resume_event.wait(0.05)
        return not (cancel_event is not None and cancel_event.is_set())


def tier_parameters_for(mode: PerformanceMode | str, logical: int | None = None) -> dict[str, int]:
    """按档位返回真实生效参数（worker 数 / hashcat -w / 解压线程），供降档提示与日志使用。"""
    resolved = mode_from_string(mode)
    logical_cores = max(1, int(logical or os.cpu_count() or 1))
    profile = build_tier_profile(
        resolved, HardwareSnapshot(cpu_logical_cores=logical_cores)
    )
    return {
        "worker_count": max(1, int(profile.max_workers or logical_cores)),
        "hashcat_workload": max(1, int(profile.hashcat_workload)),
        "extract_threads": max(1, int(profile.extract_threads)),
    }


__all__ = [
    "utc_now_iso",
    "TierParameters",
    "TIER_TABLE",
    "MODE_LABELS",
    "ConcurrencyPlan",
    "DEFAULT_SINGLE_TASK_MEMORY",
    "ProcessMemoryBreakdown",
    "GpuSample",
    "HardwareSample",
    "CpuSampler",
    "GpuSampler",
    "HardwareSampler",
    "DowngradeDecision",
    "AutoDowngradeController",
    "RuntimeControl",
    "tier_parameters_for",
    "probe_hardware",
    "read_system_memory",
    "detect_disk_type",
    "mode_from_string",
    "build_tier_profile",
    "compute_concurrency",
    "sample_process_tree_memory",
]
