"""不可变事件与容错事件总线。

调度器发布事件，终端与日志订阅。事件对象不可变；
单个订阅者抛错不得拖死调度器，错误通过 on_error 钩子交给日志层写入 errors.log。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .domain import (
    ArchiveFormat,
    CandidateLayer,
    EncryptionKind,
    HardwareSnapshot,
    QuarantineReason,
    StageResult,
    dataclass_to_dict,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class Event:
    """事件基类：只提供基础类型序列化，事件本身必须保持不可变。"""

    def to_dict(self) -> dict[str, Any]:
        data = dataclass_to_dict(self)
        return {"event_type": type(self).__name__, **data}


@dataclass(frozen=True, slots=True)
class RunStarted(Event):
    run_id: str
    root: Path = Path(".")
    profile_mode: str = "BALANCED"
    occurred_at: datetime = field(default_factory=_utc_now)
    engine: str = "auto"
    output_dir: str = ""
    temporary_fields: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RunInfoUpdated(Event):
    """运行中的附加信息：pass 条数、三引擎就绪与实际 7z 版本等。"""

    pass_count: int | None = None
    seven_zip_label: str = ""
    hashcat_ready: bool | None = None
    seven_zip_ready: bool | None = None
    john_ready: bool | None = None
    third_party_note: str = ""


@dataclass(frozen=True, slots=True)
class RunFinished(Event):
    run_id: str
    exit_code: int = 0
    summary: str = ""
    elapsed_seconds: float = 0.0
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class ScanProgress(Event):
    root: Path
    scanned: int = 0
    discovered: int = 0
    quarantined: int = 0
    current_path: Path | None = None
    occurred_at: datetime = field(default_factory=_utc_now)
    worker_id: str = "1"
    # 该 worker 自己扫描的文件数与自己发现的包数（None 表示旧式全局事件）
    worker_scanned: int | None = None
    worker_discovered: int | None = None


@dataclass(frozen=True, slots=True)
class StationUpdated(Event):
    """工位状态更新：扫描 / 哈希提取 / GPU(hashcat) / 后处理。

    station 取 scan / hash_extract / gpu / postprocess；worker_id 用于并行 worker 逐行列示。
    status 取 idle / running / done / failed / cancelled。
    """

    station: str
    worker_id: str = "1"
    status: str = "running"
    target: str = ""
    current_file: str = ""
    tested: int | None = None
    total: int | None = None
    speed: float | None = None
    eta_seconds: float | None = None
    detail: str = ""
    phase: str = ""
    phase_elapsed_seconds: float | None = None
    discovered: int | None = None
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class ArchiveDiscovered(Event):
    archive_id: str
    paths: tuple[Path, ...]
    format: ArchiveFormat
    encryption: EncryptionKind
    total_size: int = 0
    fingerprint: str = ""
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class ArchiveQuarantined(Event):
    archive_id: str
    paths: tuple[Path, ...]
    reason: QuarantineReason
    detail: str = ""
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class StageStarted(Event):
    stage_id: str
    layer: CandidateLayer
    format_group: tuple[ArchiveFormat, ...] = ()
    candidate_count: int = 0
    salt_count: int = 0
    occurred_at: datetime = field(default_factory=_utc_now)
    engine: str = ""
    estimate_text: str = ""


@dataclass(frozen=True, slots=True)
class StageProgress(Event):
    stage_id: str
    tested: int = 0
    total: int | None = None
    solved: int = 0
    speed_per_second: float | None = None
    occurred_at: datetime = field(default_factory=_utc_now)
    current_file: str = ""
    worker_id: str = "1"
    eta_seconds: float | None = None
    format_group: str = ""


@dataclass(frozen=True, slots=True)
class StageFinished(Event):
    stage_id: str
    result: StageResult
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class HitFound(Event):
    archive_id: str
    hash_id: str
    password: bytes = field(repr=False, metadata={"sensitive": True})
    layer: CandidateLayer = CandidateLayer.USER_BOOK
    source_name: str = ""
    found_at: datetime = field(default_factory=_utc_now)
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class VerifyFinished(Event):
    archive_id: str
    hash_id: str
    verified: bool
    tool: str = ""
    detail: str = ""
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class ExtractStarted(Event):
    archive_id: str
    paths: tuple[Path, ...] = ()
    destination: Path | None = None
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class ExtractProgress(Event):
    archive_id: str
    files_done: int = 0
    bytes_done: int = 0
    total_bytes: int | None = None
    current_path: Path | None = None
    speed_bps: float | None = None
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class ExtractFinished(Event):
    archive_id: str
    success: bool
    verified: bool = False
    deleted: bool = False
    detail: str = ""
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class HardwareUpdated(Event):
    snapshot: HardwareSnapshot
    occurred_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True, slots=True)
class WarningRaised(Event):
    code: str
    message: str
    detail: str = ""
    occurred_at: datetime = field(default_factory=_utc_now)
    auto_downgraded: bool = False


@dataclass(frozen=True, slots=True)
class ErrorRaised(Event):
    code: str
    message: str
    detail: str = ""
    error_type: str = "ArchRecoverError"
    occurred_at: datetime = field(default_factory=_utc_now)


Subscriber = Callable[[Event], None]
ErrorHook = Callable[[Exception, Event], None]


class EventBus:
    """同步事件总线；单个订阅者抛错会被隔离并记录到 on_error 钩子。"""

    def __init__(self, on_error: ErrorHook | None = None) -> None:
        self._subscribers: list[Subscriber] = []
        self._on_error = on_error

    @property
    def subscribers(self) -> tuple[Subscriber, ...]:
        return tuple(self._subscribers)

    def subscribe(self, handler: Subscriber) -> Subscriber:
        if handler not in self._subscribers:
            self._subscribers.append(handler)
        return handler

    def unsubscribe(self, handler: Subscriber) -> None:
        if handler in self._subscribers:
            self._subscribers.remove(handler)

    def publish(self, event: Event) -> tuple[Exception, ...]:
        errors: list[Exception] = []
        for handler in tuple(self._subscribers):
            try:
                handler(event)
            except Exception as exc:  # 订阅者错误必须隔离，不能拖死调度器
                errors.append(exc)
                if self._on_error is not None:
                    try:
                        self._on_error(exc, event)
                    except Exception as hook_exc:
                        errors.append(hook_exc)
        return tuple(errors)


@dataclass(frozen=True, slots=True)
class BacklogUpdated(Event):
    backlog_count: int
    occurred_at: datetime = field(default_factory=_utc_now)


EventPublisher = EventBus


__all__ = [
    "Event",
    "RunStarted",
    "RunInfoUpdated",
    "RunFinished",
    "ScanProgress",
    "StationUpdated",
    "ArchiveDiscovered",
    "ArchiveQuarantined",
    "StageStarted",
    "StageProgress",
    "StageFinished",
    "HitFound",
    "VerifyFinished",
    "ExtractStarted",
    "ExtractProgress",
    "ExtractFinished",
    "HardwareUpdated",
    "BacklogUpdated",
    "WarningRaised",
    "ErrorRaised",
    "EventBus",
    "EventPublisher",
    "Subscriber",
    "ErrorHook",
]
