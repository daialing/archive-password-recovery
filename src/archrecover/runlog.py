"""按运行分目录的结构化日志、轮转、保留、工具输出与事件适配。

目录形态：
logs/<YYYY-MM-DD_HHMMSS>/
  main.log / errors.log / stages.jsonl / hits.log / environment.json / crash.json
  tools/<tool>-<n>.log

密码脱敏规则：日志只记录长度和至多前两个字符，短密码不显示前缀，完整密码绝不进日志。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .config import AppConfig, default_config
from .diagnostics import build_diagnose_zip, write_environment_snapshot
from .domain import CandidateLayer, HitEvent
from .events import (
    ArchiveDiscovered,
    ArchiveQuarantined,
    ErrorRaised,
    Event,
    HitFound,
    StageFinished,
    StageProgress,
    StageStarted,
    WarningRaised,
)

_RUN_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$")
_SENSITIVE_KEY_PARTS = ("password", "secret")
_NON_SENSITIVE_KEY_SUFFIXES = ("_length", "_len", "_count", "_size", "_chars")
_PASSWORD_SUMMARY_RE = re.compile(
    r"^(?:.{1,2})?\*\*\* \(len=\d+\)$|^<(?:empty|none)>$"
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _as_bytes(value: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8", "surrogatepass")
    return bytes(value)


def password_summary(password: bytes | bytearray | memoryview | str | None) -> str:
    """日志用密码摘要：只含长度与至多前两字符；短密码不露前缀。"""
    if password is None:
        return "<none>"
    if isinstance(password, str):
        if not password:
            return "<empty>"
        length = len(password)
        if length <= 2:
            return f"*** (len={length})"
        prefix = password[:2]
        return f"{prefix}*** (len={length})"
    raw = bytes(password)
    length = len(raw)
    if length == 0:
        return "<empty>"
    if length <= 2:
        return f"*** (len={length})"
    prefix = raw[:2].decode("utf-8", "backslashreplace")
    return f"{prefix}*** (len={length})"


def _secret_variants(secret: bytes | bytearray | memoryview | str) -> list[str]:
    if isinstance(secret, str):
        return [secret] if secret else []
    raw = bytes(secret)
    if not raw:
        return []
    variants = [raw.hex()]
    for encoding in ("utf-8", "latin-1"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text and text not in variants:
            variants.append(text)
    return variants


def redact_text(text: str, secrets: Iterable[bytes | bytearray | memoryview | str] = ()) -> str:
    result = text
    for secret in secrets:
        for variant in _secret_variants(secret):
            result = result.replace(variant, "***REDACTED***")
    return result


def _is_sensitive_key(key_text: str) -> bool:
    lowered = key_text.lower()
    if not any(part in lowered for part in _SENSITIVE_KEY_PARTS):
        return False
    # 长度/计数类键不脱敏（如 password_length），密码本体仍脱敏
    if lowered.endswith(_NON_SENSITIVE_KEY_SUFFIXES):
        return False
    return True


def _sanitize_extra(value: Any) -> Any:
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if _is_sensitive_key(key_text):
                if isinstance(item, str) and _PASSWORD_SUMMARY_RE.match(item):
                    result[key_text] = item
                elif isinstance(item, (bytes, bytearray, memoryview, str)) or item is None:
                    result[key_text] = password_summary(item)
                else:
                    result[key_text] = "***"
            else:
                result[key_text] = _sanitize_extra(item)
        return result
    if isinstance(value, (list, tuple)):
        return [_sanitize_extra(item) for item in value]
    if isinstance(value, bytes):
        return f"<bytes:{len(value)}>"
    if hasattr(value, "value") and type(value).__module__ != "builtins":
        return getattr(value, "value")
    return value


class RotatingJsonlWriter:
    """按字节上限切分的 JSONL 写入器；切分文件使用 .1 .2 后缀，不覆盖旧块。"""

    def __init__(self, path: Path | str, max_bytes: int | None = None) -> None:
        self.base_path = Path(path)
        self.max_bytes = max_bytes if max_bytes and max_bytes > 0 else None
        self._lock = threading.Lock()
        self._current_path: Path | None = None
        self._current_size = 0
        self._index = 0
        self.base_path.parent.mkdir(parents=True, exist_ok=True)
        self._choose_initial_path()

    def _candidate_path(self, index: int) -> Path:
        if index == 0:
            return self.base_path
        return self.base_path.with_name(f"{self.base_path.name}.{index}")

    def _choose_initial_path(self) -> None:
        index = 0
        while True:
            candidate = self._candidate_path(index)
            if not candidate.exists():
                self._current_path = candidate
                self._current_size = 0
                self._index = index
                return
            size = candidate.stat().st_size
            if self.max_bytes is None or size < self.max_bytes:
                self._current_path = candidate
                self._current_size = size
                self._index = index
                return
            index += 1

    def _rotate(self) -> None:
        self._index += 1
        while self._candidate_path(self._index).exists():
            self._index += 1
        self._current_path = self._candidate_path(self._index)
        self._current_size = 0

    @property
    def current_path(self) -> Path:
        assert self._current_path is not None
        return self._current_path

    def write(self, record: Mapping[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        encoded_len = len(line.encode("utf-8"))
        with self._lock:
            if (
                self.max_bytes is not None
                and self._current_size > 0
                and self._current_size + encoded_len > self.max_bytes
            ):
                self._rotate()
            path = self.current_path
            with path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line)
                handle.flush()
            self._current_size += encoded_len
            if self.max_bytes is not None and self._current_size >= self.max_bytes:
                self._rotate()

    def close(self) -> None:
        # 每次写入都即开即关，这里保留接口供调用方统一关闭。
        return None


class RunLog:
    """单次运行日志管理器；线程安全写入，可注册为 EventBus 订阅者。"""

    def __init__(
        self,
        logs_root: Path | str,
        *,
        config: AppConfig | None = None,
        now: datetime | None = None,
    ) -> None:
        self.logs_root = Path(logs_root)
        self.config = config or default_config()
        self.logs_root.mkdir(parents=True, exist_ok=True)
        stamp = (now or datetime.now()).strftime("%Y-%m-%d_%H%M%S")
        self.run_dir = self._unique_run_dir(stamp)
        self.tools_dir = self.run_dir / "tools"
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        max_bytes = int(self.config.limits.log_max_file_mb) * 1024 * 1024
        self.main_log = RotatingJsonlWriter(self.run_dir / "main.log", max_bytes)
        self.error_log = RotatingJsonlWriter(self.run_dir / "errors.log", max_bytes)
        self.stage_log = RotatingJsonlWriter(self.run_dir / "stages.jsonl", max_bytes)
        self.hit_log = RotatingJsonlWriter(self.run_dir / "hits.log", max_bytes)
        self._write_lock = threading.Lock()
        self._tool_counters: dict[str, int] = {}
        self.environment_path = write_environment_snapshot(
            self.run_dir, self.config, tool_versions={}
        )
        self.cleanup_old_runs(self.config.limits.log_keep_runs)

    def _unique_run_dir(self, stamp: str) -> Path:
        candidate = self.logs_root / stamp
        if not candidate.exists():
            candidate.mkdir(parents=True)
            return candidate
        suffix = 1
        while True:
            candidate = self.logs_root / f"{stamp}-{suffix}"
            if not candidate.exists():
                candidate.mkdir(parents=True)
                return candidate
            suffix += 1

    def cleanup_old_runs(self, keep: int | None = None) -> tuple[Path, ...]:
        keep_count = self.config.limits.log_keep_runs if keep is None else keep
        if keep_count < 1:
            keep_count = 1
        run_dirs = sorted(
            (
                path
                for path in self.logs_root.iterdir()
                if path.is_dir() and _RUN_DIR_RE.match(path.name)
            ),
            key=lambda path: path.name,
        )
        removed: list[Path] = []
        protected = {self.run_dir.name}
        removable = [path for path in run_dirs if path.name not in protected]
        while len(run_dirs) > keep_count and removable:
            victim = removable.pop(0)
            try:
                shutil.rmtree(victim)
            except OSError as exc:
                self.log_error(
                    "logs",
                    f"清理旧运行日志失败：{victim}",
                    details={"path": str(victim), "error": str(exc)},
                )
                continue
            removed.append(victim)
            run_dirs = [path for path in run_dirs if path != victim]
        if removed:
            self.log(
                "INFO",
                "logs",
                f"清理旧运行日志 {len(removed)} 个",
                removed=[str(path) for path in removed],
                kept=len(run_dirs),
            )
        return tuple(removed)

    def _base_record(
        self,
        level: str,
        module: str,
        message: str,
        *,
        archive_id: str | None = None,
        stage: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "time": _utc_now_iso(),
            "level": level.upper(),
            "module": module,
            "archive_id": archive_id,
            "stage": stage,
            "message": message,
        }
        for key, value in _sanitize_extra(extra).items():
            record[key] = value
        return record

    def log(
        self,
        level: str,
        module: str,
        message: str,
        *,
        archive_id: str | None = None,
        stage: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        record = self._base_record(
            level,
            module,
            message,
            archive_id=archive_id,
            stage=stage,
            **extra,
        )
        with self._write_lock:
            self.main_log.write(record)
        return record

    def log_error(
        self,
        module: str,
        message: str,
        *,
        archive_id: str | None = None,
        stage: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        record = self._base_record(
            "ERROR",
            module,
            message,
            archive_id=archive_id,
            stage=stage,
            **extra,
        )
        with self._write_lock:
            self.main_log.write(record)
            self.error_log.write(record)
        return record

    def log_hit(self, hit: HitEvent | HitFound) -> dict[str, Any]:
        password = hit.password
        raw = _as_bytes(password)
        layer = hit.layer
        if isinstance(layer, CandidateLayer):
            layer_value = layer.value
        else:
            layer_value = str(layer)
        found_at = hit.found_at.isoformat()
        record = {
            "time": _utc_now_iso(),
            "archive_id": hit.archive_id,
            "hash_id": hit.hash_id,
            "password": password_summary(password),
            "password_length": len(raw),
            "layer": layer_value,
            "source_name": hit.source_name,
            "found_at": found_at,
        }
        with self._write_lock:
            self.hit_log.write(record)
        self.log(
            "INFO",
            "hits",
            f"命中已记录 archive={hit.archive_id}",
            archive_id=hit.archive_id,
            stage="hit",
            password=password_summary(password),
            password_length=len(raw),
            hash_id=hit.hash_id,
            layer=layer_value,
            source_name=hit.source_name,
        )
        return record

    def log_deletion(
        self,
        *,
        archive_id: str,
        extracted_to: str,
        deleted_at: str,
        file_count: int,
        total_size: int,
        delete_mode: str,
        deleted_paths: Sequence[str] = (),
    ) -> dict[str, Any]:
        record = {
            "time": _utc_now_iso(),
            "event": "ArchiveDeleted",
            "archive_id": archive_id,
            "extracted_to": extracted_to,
            "deleted_at": deleted_at,
            "file_count": int(file_count),
            "total_size": int(total_size),
            "delete_mode": delete_mode,
            "deleted_paths": list(deleted_paths),
        }
        with self._write_lock:
            self.hit_log.write(record)
        self.log(
            "INFO",
            "postprocess",
            "原包已删除并登记",
            archive_id=archive_id,
            stage="postprocess",
            extracted_to=extracted_to,
            deleted_at=deleted_at,
            file_count=int(file_count),
            total_size=int(total_size),
            delete_mode=delete_mode,
        )
        return record

    def log_stage(self, event: Event) -> dict[str, Any]:
        event_data = event.to_dict()
        record = {
            "time": _utc_now_iso(),
            "event": type(event).__name__,
            "event_data": event_data,
        }
        with self._write_lock:
            self.stage_log.write(record)
        return record

    def write_tool_output(
        self,
        tool_name: str,
        *,
        command: Sequence[str] | str,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        call_index: int | None = None,
        secrets: Iterable[bytes | bytearray | memoryview | str] = (),
        cwd: Path | str | None = None,
        duration_seconds: float | None = None,
    ) -> Path:
        safe_tool = re.sub(r"[^A-Za-z0-9_.-]+", "_", tool_name) or "tool"
        if call_index is None:
            call_index = self._tool_counters.get(safe_tool, 0) + 1
        self._tool_counters[safe_tool] = max(
            self._tool_counters.get(safe_tool, 0), call_index
        )
        target = self.tools_dir / f"{safe_tool}-{call_index}.log"
        command_text = command if isinstance(command, str) else " ".join(str(part) for part in command)
        content = (
            f"time: {_utc_now_iso()}\n"
            f"tool: {tool_name}\n"
            f"cwd: {cwd if cwd is not None else ''}\n"
            f"command: {command_text}\n"
            f"exit_code: {exit_code}\n"
            f"duration_seconds: {duration_seconds if duration_seconds is not None else ''}\n"
            f"--- stdout ---\n{stdout}\n"
            f"--- stderr ---\n{stderr}\n"
        )
        content = redact_text(content, secrets)
        target.write_text(content, encoding="utf-8")
        self.log(
            "INFO",
            "tools",
            f"外部工具输出已落盘：{target.name}",
            tool=tool_name,
            exit_code=exit_code,
            log_file=str(target),
        )
        return target

    def write_crash(
        self,
        exc: BaseException,
        *,
        stage: str | None = None,
        counts: Mapping[str, Any] | None = None,
    ) -> Path:
        from .diagnostics import write_crash_report

        return write_crash_report(
            self.run_dir,
            exc,
            stage=stage,
            counts=counts,
            config=self.config,
        )

    def build_diagnose_zip(
        self,
        output_zip: Path | str,
        *,
        tool_versions: Mapping[str, Any] | None = None,
    ) -> Path:
        return build_diagnose_zip(
            self.run_dir,
            output_zip,
            config=self.config,
            tool_versions=tool_versions,
        )

    def handle_event(self, event: Event) -> None:
        event_data = event.to_dict()
        event_name = type(event).__name__
        archive_id = getattr(event, "archive_id", None)
        stage = event_name
        if isinstance(event, HitFound):
            summary = password_summary(event.password)
            event_data["password"] = summary
            self.log_hit(event)
            self.log(
                "INFO",
                "events",
                event_name,
                archive_id=event.archive_id,
                stage="hit",
                event=event_name,
                event_data=event_data,
            )
            return
        if isinstance(event, ErrorRaised):
            record = self._base_record(
                "ERROR",
                "events",
                event.message,
                archive_id=archive_id,
                stage=stage,
                event=event_name,
                event_data=event_data,
            )
            with self._write_lock:
                self.main_log.write(record)
                self.error_log.write(record)
            return
        if isinstance(event, WarningRaised):
            self.log(
                "WARNING",
                "events",
                event.message,
                archive_id=archive_id,
                stage=stage,
                event=event_name,
                event_data=event_data,
            )
            return
        if isinstance(event, (StageStarted, StageProgress, StageFinished)):
            self.log_stage(event)
            self.log(
                "INFO",
                "stage",
                event_name,
                archive_id=archive_id,
                stage=getattr(event, "stage_id", stage),
                event=event_name,
                event_data=event_data,
            )
            return
        self.log(
            "INFO",
            "events",
            event_name,
            archive_id=archive_id,
            stage=stage,
            event=event_name,
            event_data=event_data,
        )

    def close(self) -> None:
        self.main_log.close()
        self.error_log.close()
        self.stage_log.close()
        self.hit_log.close()

    def __enter__(self) -> "RunLog":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc is not None:
            self.write_crash(exc)
        self.close()


__all__ = [
    "RunLog",
    "RotatingJsonlWriter",
    "password_summary",
    "redact_text",
]
