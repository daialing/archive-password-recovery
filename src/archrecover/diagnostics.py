"""环境快照、崩溃现场与脱敏诊断包。

只使用标准库；硬件内存信息通过 ctypes 读取，零第三方依赖。
诊断包只收集本次运行日志、环境快照、配置摘要、工具版本，不收集 pass/ 或 data/ 内容。
"""

from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import sys
import traceback
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .config import AppConfig


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _windows_memory() -> dict[str, int | None]:
    if sys.platform != "win32":
        return {"total_bytes": None, "available_bytes": None}

    class MEMORYSTATUSEX(ctypes.Structure):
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

    status = MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    try:
        ok = ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
    except (OSError, AttributeError) as exc:
        return {
            "total_bytes": None,
            "available_bytes": None,
            "error": str(exc),
        }
    if not ok:
        return {
            "total_bytes": None,
            "available_bytes": None,
            "error": "GlobalMemoryStatusEx 调用失败",
        }
    return {
        "total_bytes": int(status.ullTotalPhys),
        "available_bytes": int(status.ullAvailPhys),
    }


def _cpu_model() -> str:
    if sys.platform == "win32":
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


def _directory_snapshot(value: str) -> dict[str, Any]:
    if not value:
        return {"path": "", "exists": False, "drive": None, "free_bytes": None, "total_bytes": None}
    path = Path(value)
    drive = path.drive or None
    snapshot: dict[str, Any] = {
        "path": str(path),
        "exists": path.exists(),
        "drive": drive,
        "free_bytes": None,
        "total_bytes": None,
    }
    try:
        usage = shutil.disk_usage(path if path.exists() else Path(drive or "."))
        snapshot["free_bytes"] = usage.free
        snapshot["total_bytes"] = usage.total
    except OSError as exc:
        snapshot["error"] = str(exc)
    return snapshot


def collect_environment_snapshot(
    config: AppConfig | None = None,
    tool_versions: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """采集环境快照；不读取密码本或状态数据内容。"""
    memory = _windows_memory()
    snapshot: dict[str, Any] = {
        "generated_at": _utc_now_iso(),
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "cpu": {
            "model": _cpu_model(),
            "logical_cores": os.cpu_count(),
        },
        "memory": memory,
        "performance_tier": config.run.performance_tier if config is not None else None,
        "directories": {
            "target_dir": _directory_snapshot(config.paths.target_dir if config else ""),
            "extract_dir": _directory_snapshot(config.paths.extract_dir if config else ""),
        },
        "tools": dict(tool_versions or {}),
    }
    return snapshot


def write_environment_snapshot(
    run_dir: Path | str,
    config: AppConfig | None = None,
    tool_versions: Mapping[str, Any] | None = None,
) -> Path:
    target = Path(run_dir) / "environment.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    snapshot = collect_environment_snapshot(config, tool_versions)
    target.write_text(
        json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return target


def _redact_structure(value: Any) -> Any:
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            lowered = key_text.lower()
            if "password" in lowered or "secret" in lowered:
                redacted[key_text] = "***"
            else:
                redacted[key_text] = _redact_structure(item)
        return redacted
    if isinstance(value, (list, tuple)):
        return [_redact_structure(item) for item in value]
    if isinstance(value, bytes):
        return f"<bytes:{len(value)}>"
    return value


def write_crash_report(
    run_dir: Path | str,
    exc: BaseException,
    *,
    stage: str | None = None,
    counts: Mapping[str, Any] | None = None,
    config: AppConfig | None = None,
    traceback_text: str | None = None,
) -> Path:
    target = Path(run_dir) / "crash.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    if traceback_text is None:
        traceback_text = "".join(
            traceback.format_exception(type(exc), exc, exc.__traceback__)
        )
    payload = {
        "time": _utc_now_iso(),
        "exception": {
            "type": type(exc).__name__,
            "message": str(exc),
            "code": getattr(exc, "code", None),
        },
        "traceback": traceback_text,
        "stage": stage,
        "counts": _redact_structure(dict(counts or {})),
        "config_summary": _redact_structure(
            config.safe_summary() if config is not None else {}
        ),
    }
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return target


_DIAGNOSE_LOG_PATTERNS = (
    "main.log*",
    "errors.log*",
    "stages.jsonl*",
    "hits.log*",
)


def build_diagnose_zip(
    run_dir: Path | str,
    output_zip: Path | str,
    *,
    config: AppConfig | None = None,
    tool_versions: Mapping[str, Any] | None = None,
) -> Path:
    """生成脱敏诊断 zip；只收集白名单日志与摘要，不包含 pass/data 明文。"""
    source_dir = Path(run_dir)
    destination = Path(output_zip)
    destination.parent.mkdir(parents=True, exist_ok=True)

    files: list[Path] = []
    for pattern in _DIAGNOSE_LOG_PATTERNS:
        files.extend(sorted(source_dir.glob(pattern)))
    for extra_name in ("environment.json", "crash.json"):
        candidate = source_dir / extra_name
        if candidate.is_file():
            files.append(candidate)
    tools_dir = source_dir / "tools"
    if tools_dir.is_dir():
        files.extend(sorted(path for path in tools_dir.rglob("*") if path.is_file()))

    if destination.exists():
        destination.unlink()

    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        seen: set[str] = set()
        for path in files:
            if not path.is_file():
                continue
            arcname = path.relative_to(source_dir).as_posix()
            if arcname in seen:
                continue
            seen.add(arcname)
            archive.write(path, arcname)
        archive.writestr(
            "config_summary.json",
            json.dumps(
                _redact_structure(config.safe_summary() if config is not None else {}),
                ensure_ascii=False,
                indent=2,
            ),
        )
        archive.writestr(
            "tool_versions.json",
            json.dumps(dict(tool_versions or {}), ensure_ascii=False, indent=2),
        )
        archive.writestr(
            "diagnose_info.json",
            json.dumps(
                {
                    "generated_at": _utc_now_iso(),
                    "source_run_dir": str(source_dir),
                    "note": "仅包含白名单日志、环境快照、配置摘要与工具版本；不含密码本或状态数据明文。",
                },
                ensure_ascii=False,
                indent=2,
            ),
        )
    return destination


__all__ = [
    "collect_environment_snapshot",
    "write_environment_snapshot",
    "write_crash_report",
    "build_diagnose_zip",
]
