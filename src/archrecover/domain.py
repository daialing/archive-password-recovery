"""领域模型、枚举、状态机与密码脱敏。

本模块只依赖标准库与 errors.py，不导入调度器、适配器、终端等实现模块。
所有记录类型使用 frozen + slots，密码与候选流字段不进入 repr 与日志序列化。
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from .errors import InvalidTransitionError


class ArchiveFormat(str, Enum):
    ZIP = "ZIP"
    RAR3 = "RAR3"
    RAR5 = "RAR5"
    SEVEN_ZIP = "SEVEN_ZIP"
    UNKNOWN = "UNKNOWN"


class EncryptionKind(str, Enum):
    NONE = "NONE"
    ZIPCRYPTO = "ZIPCRYPTO"
    WINZIP_AES_128 = "WINZIP_AES_128"
    WINZIP_AES_192 = "WINZIP_AES_192"
    WINZIP_AES_256 = "WINZIP_AES_256"
    RAR3 = "RAR3"
    RAR5 = "RAR5"
    SEVEN_ZIP_AES = "SEVEN_ZIP_AES"
    UNSUPPORTED = "UNSUPPORTED"


class ArchiveStatus(str, Enum):
    DISCOVERED = "DISCOVERED"
    READY = "READY"
    QUARANTINED = "QUARANTINED"
    CRACKING = "CRACKING"
    SOLVED = "SOLVED"
    EXTRACTING = "EXTRACTING"
    DONE = "DONE"
    FAILED = "FAILED"
    SUSPENDED_SPACE = "SUSPENDED_SPACE"
    DUPLICATE = "DUPLICATE"
    ABANDONED = "ABANDONED"


class QuarantineReason(str, Enum):
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    UNSUPPORTED_ENCRYPTION = "UNSUPPORTED_ENCRYPTION"
    CORRUPTED = "CORRUPTED"
    MISSING_VOLUME = "MISSING_VOLUME"
    FALSE_NEGATIVE_RISK = "FALSE_NEGATIVE_RISK"
    UNSUPPORTED_CODEC = "UNSUPPORTED_CODEC"
    OTHER = "OTHER"


class CandidateLayer(str, Enum):
    KNOWN = "KNOWN"
    USER_BOOK = "USER_BOOK"
    PASSWORD_DB = "PASSWORD_DB"
    RULES = "RULES"
    CLUES = "CLUES"
    MASK = "MASK"


class PerformanceMode(str, Enum):
    ECO = "ECO"
    BALANCED = "BALANCED"
    MAX = "MAX"


# ---------------------------------------------------------------------------
# 状态机
# ---------------------------------------------------------------------------

_ALLOWED_TRANSITIONS: dict[ArchiveStatus, frozenset[ArchiveStatus]] = {
    ArchiveStatus.DISCOVERED: frozenset(
        {
            ArchiveStatus.READY,
            ArchiveStatus.QUARANTINED,
            ArchiveStatus.DUPLICATE,
            ArchiveStatus.FAILED,
        }
    ),
    ArchiveStatus.READY: frozenset(
        {
            ArchiveStatus.CRACKING,
            ArchiveStatus.EXTRACTING,
            ArchiveStatus.QUARANTINED,
            ArchiveStatus.DUPLICATE,
            ArchiveStatus.SUSPENDED_SPACE,
            ArchiveStatus.FAILED,
            ArchiveStatus.ABANDONED,
        }
    ),
    ArchiveStatus.CRACKING: frozenset(
        {
            ArchiveStatus.SOLVED,
            ArchiveStatus.FAILED,
            ArchiveStatus.QUARANTINED,
            ArchiveStatus.SUSPENDED_SPACE,
            ArchiveStatus.ABANDONED,
        }
    ),
    ArchiveStatus.SOLVED: frozenset(
        {
            ArchiveStatus.READY,
            ArchiveStatus.EXTRACTING,
            ArchiveStatus.FAILED,
            ArchiveStatus.SUSPENDED_SPACE,
            ArchiveStatus.ABANDONED,
        }
    ),
    ArchiveStatus.EXTRACTING: frozenset(
        {
            ArchiveStatus.READY,
            ArchiveStatus.DONE,
            ArchiveStatus.FAILED,
            ArchiveStatus.SUSPENDED_SPACE,
            ArchiveStatus.SOLVED,
            ArchiveStatus.ABANDONED,
        }
    ),
    ArchiveStatus.SUSPENDED_SPACE: frozenset(
        {
            ArchiveStatus.READY,
            ArchiveStatus.FAILED,
            ArchiveStatus.ABANDONED,
        }
    ),
    # 重扫重新探针后，隔离/失败归档可因环境变化（如安装 7-Zip ZS）合法恢复
    ArchiveStatus.QUARANTINED: frozenset({ArchiveStatus.READY}),
    ArchiveStatus.DONE: frozenset(),
    ArchiveStatus.FAILED: frozenset(
        {
            ArchiveStatus.READY,
            ArchiveStatus.QUARANTINED,
        }
    ),
    ArchiveStatus.DUPLICATE: frozenset(),
    ArchiveStatus.ABANDONED: frozenset(),
}


def allowed_next_statuses(status: ArchiveStatus) -> frozenset[ArchiveStatus]:
    """返回某个状态允许迁移到的状态集合。"""
    if not isinstance(status, ArchiveStatus):
        raise TypeError(f"status 必须是 ArchiveStatus，收到 {type(status).__name__}")
    return _ALLOWED_TRANSITIONS[status]


def can_transition(current: ArchiveStatus, target: ArchiveStatus) -> bool:
    """判断 current -> target 是否合法；同状态迁移视为非法。"""
    if not isinstance(current, ArchiveStatus):
        raise TypeError(f"current 必须是 ArchiveStatus，收到 {type(current).__name__}")
    if not isinstance(target, ArchiveStatus):
        raise TypeError(f"target 必须是 ArchiveStatus，收到 {type(target).__name__}")
    return target in _ALLOWED_TRANSITIONS[current]


def validate_transition(current: ArchiveStatus, target: ArchiveStatus) -> ArchiveStatus:
    """校验状态迁移，合法时返回 target，非法时抛 InvalidTransitionError。"""
    if not can_transition(current, target):
        allowed = sorted(item.value for item in _ALLOWED_TRANSITIONS[current])
        raise InvalidTransitionError(
            f"不允许的状态迁移：{current.value} -> {target.value}",
            details={
                "from": current.value,
                "to": target.value,
                "allowed": allowed,
            },
        )
    return target


validate_status_transition = validate_transition


# ---------------------------------------------------------------------------
# 脱敏与基础类型序列化
# ---------------------------------------------------------------------------

def redact_password(
    password: bytes | bytearray | memoryview | str | None,
) -> str:
    """返回不包含密码原文的固定脱敏标记。

    不暴露长度、前缀或字符片段，避免短密码被还原。
    """
    if password is None:
        return "<none>"
    if isinstance(password, str):
        raw = password.encode("utf-8", "surrogatepass")
    else:
        raw = bytes(password)
    if not raw:
        return "<empty>"
    return "***"


_REDACTED = "<redacted>"


def _serialize_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, tuple):
        return [_serialize_value(item) for item in value]
    if isinstance(value, (list, set, frozenset)):
        return [_serialize_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _serialize_value(item) for key, item in value.items()}
    if is_dataclass(value) and not isinstance(value, type):
        return dataclass_to_dict(value)
    return value


def _serialize_sensitive(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview, str)) or value is None:
        return redact_password(value)
    return _REDACTED


def dataclass_to_dict(record: Any) -> dict[str, Any]:
    """把领域记录/事件转为日志和数据库可接受的基础类型。

    标记为 sensitive 的字段只输出脱敏标记，绝不输出原文。
    """
    result: dict[str, Any] = {}
    for item in fields(record):
        value = getattr(record, item.name)
        if item.metadata.get("sensitive"):
            result[item.name] = _serialize_sensitive(value)
        else:
            result[item.name] = _serialize_value(value)
    return result


# ---------------------------------------------------------------------------
# 领域记录
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class ArchiveInfo:
    archive_id: str = ""
    paths: tuple[Path, ...] = ()
    format: ArchiveFormat = ArchiveFormat.UNKNOWN
    encryption: EncryptionKind = EncryptionKind.NONE
    header_encrypted: bool | None = None
    codec_ids: tuple[str, ...] = ()
    total_size: int = 0
    unpacked_size: int | None = None
    file_count: int | None = None
    fingerprint: str = ""
    extension_mismatch: bool = False
    quarantine_reason: QuarantineReason | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class HashRecord:
    archive_id: str
    hashcat_mode: int
    normalized_hash: bytes
    extractor: str
    raw_output_ref: str

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class CandidateBatch:
    source_name: str
    layer: CandidateLayer
    candidates: Iterable[bytes] = field(
        default=(),
        repr=False,
        metadata={"sensitive": True},
    )
    estimated_count: int | None = None
    source_ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class HitEvent:
    archive_id: str
    hash_id: str
    password: bytes = field(repr=False, metadata={"sensitive": True})
    layer: CandidateLayer = CandidateLayer.USER_BOOK
    source_name: str = ""
    found_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class StagePlan:
    stage_id: str
    layer: CandidateLayer
    format_group: tuple[ArchiveFormat, ...] = ()
    candidate_count: int = 0
    salt_count: int = 0
    estimated_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class StageResult:
    stage_id: str
    layer: CandidateLayer
    format_group: tuple[ArchiveFormat, ...] = ()
    candidate_count: int = 0
    salt_count: int = 0
    elapsed_seconds: float = 0.0
    solved_count: int = 0
    stop_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class HardwareSnapshot:
    cpu_name: str = ""
    cpu_logical_cores: int = 0
    memory_total_bytes: int = 0
    memory_available_bytes: int | None = None
    gpu_names: tuple[str, ...] = ()
    free_disk_bytes: int | None = None
    captured_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    cpu_physical_cores: int | None = None
    gpu_memory_bytes: int | None = None
    gpu_backend: str = ""
    disk_type: str = ""
    gil_enabled: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


@dataclass(frozen=True, slots=True)
class PerformanceProfile:
    mode: PerformanceMode = PerformanceMode.BALANCED
    max_workers: int | None = None
    gpu_enabled: bool = True
    notes: str = ""
    hashcat_workload: int = 3
    memory_budget_ratio: float = 0.5
    candidate_buffer: str = "double"
    io_concurrency: str = "auto"
    extract_threads: int = 1
    status_refresh_hz: int = 2
    process_priority: str = "normal"

    def to_dict(self) -> dict[str, Any]:
        return dataclass_to_dict(self)


__all__ = [
    "ArchiveFormat",
    "EncryptionKind",
    "ArchiveStatus",
    "QuarantineReason",
    "CandidateLayer",
    "PerformanceMode",
    "ArchiveInfo",
    "HashRecord",
    "CandidateBatch",
    "HitEvent",
    "StagePlan",
    "StageResult",
    "HardwareSnapshot",
    "PerformanceProfile",
    "allowed_next_statuses",
    "can_transition",
    "validate_transition",
    "validate_status_transition",
    "redact_password",
    "dataclass_to_dict",
]
