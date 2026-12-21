"""错误分类与稳定错误码。

所有业务异常继承 ArchRecoverError，携带：
- code: 稳定错误码，供日志、测试与上层分支使用
- message: 用户可读消息
- details: 内部详情（不直接展示给用户）
"""

from __future__ import annotations

from typing import Any, Mapping


class ArchRecoverError(Exception):
    """archrecover 所有受控错误的基类。"""

    code = "ARCHRECOVER_ERROR"
    default_message = "archrecover 运行失败"

    def __init__(
        self,
        message: str | None = None,
        *,
        details: Mapping[str, Any] | None = None,
        code: str | None = None,
    ) -> None:
        if code is not None:
            self.code = code
        self.message = message if message else self.default_message
        self.details: dict[str, Any] = dict(details) if details is not None else {}
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "details": dict(self.details),
        }


class ConfigError(ArchRecoverError):
    code = "CONFIG_ERROR"
    default_message = "配置无效"


class ToolMissingError(ArchRecoverError):
    code = "TOOL_MISSING"
    default_message = "所需外部工具缺失"


class ToolFailedError(ArchRecoverError):
    code = "TOOL_FAILED"
    default_message = "外部工具执行失败"


class ProbeError(ArchRecoverError):
    code = "PROBE_ERROR"
    default_message = "压缩包探测失败"


class QuarantineError(ArchRecoverError):
    code = "QUARANTINE_ERROR"
    default_message = "隔离包处理失败"


class StoreError(ArchRecoverError):
    code = "STORE_ERROR"
    default_message = "状态库操作失败"


class CandidateSourceError(ArchRecoverError):
    code = "CANDIDATE_SOURCE_ERROR"
    default_message = "候选来源读取失败"


class ExtractionError(ArchRecoverError):
    code = "EXTRACTION_ERROR"
    default_message = "解压失败"


class VerificationError(ArchRecoverError):
    code = "VERIFICATION_ERROR"
    default_message = "完整性校验失败"


class SpaceInsufficientError(ArchRecoverError):
    code = "SPACE_INSUFFICIENT"
    default_message = "可用磁盘空间不足"


class UserAbort(ArchRecoverError):
    code = "USER_ABORT"
    default_message = "用户中止运行"


class InvalidTransitionError(ArchRecoverError, ValueError):
    """非法状态迁移。同时继承 ValueError，方便调用方按值错误处理。"""

    code = "INVALID_STATE_TRANSITION"
    default_message = "非法状态迁移"


# 兼容命名：语义相同，避免调用方因长短名产生分叉。
InvalidStateTransitionError = InvalidTransitionError
StateTransitionError = InvalidTransitionError


__all__ = [
    "ArchRecoverError",
    "ConfigError",
    "ToolMissingError",
    "ToolFailedError",
    "ProbeError",
    "QuarantineError",
    "StoreError",
    "CandidateSourceError",
    "ExtractionError",
    "VerificationError",
    "SpaceInsufficientError",
    "UserAbort",
    "InvalidTransitionError",
    "InvalidStateTransitionError",
    "StateTransitionError",
]
