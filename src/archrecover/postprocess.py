"""后处理：复核后解压到同盘暂存、校验、整理、移动与嵌套登记。

安全底线：
- 校验失败/解压失败绝不删除原包。
- 删除不在此阶段预设执行；本轮结束后由调度器汇总成功包统一询问。
- 分卷整组全删或整组保留；重复副本默认不删。
- 暂存目录与解压目标同盘，校验后 rename 移动。
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import shutil
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .adapters import SevenZipAdapter
from .config import AppConfig
from .domain import ArchiveStatus, EncryptionKind
from .errors import (
    ArchRecoverError,
    ExtractionError,
    SpaceInsufficientError,
    VerificationError,
)
from .events import (
    EventBus,
    ExtractFinished,
    ExtractProgress,
    ExtractStarted,
    WarningRaised,
)
from .probe import CombinedVolumeWorkspace
from .runlog import RunLog
from .scanner import scan_directory
from .store import StateStore

STAGING_DIR_NAME = ".archrecover_staging"
PROCESSED_DIR_NAME = "_processed"
DEFAULT_SPACE_MARGIN_BYTES = 64 * 1024 * 1024
FULL_PATH_BUDGET = 250
MAX_COMPONENT_CHARS = 255
MAX_NESTING_DEPTH_DEFAULT = 5

_ILLEGAL_CHARS = set('<>:"|?*')
_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
}
_VOLUME_SUFFIX_RE = re.compile(
    r"(?:\.part\d+\.rar|\.r\d{2}|\.z\d{2}|\.(?:7z|zip|rar)\.\d{3}|\.\d{3})$",
    re.I,
)
_EXTENSION_RE = re.compile(r"\.(?:zipx?|rar|7z)$", re.I)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve_output_directory(
    extract_dir: Path | str,
    *,
    now: datetime | None = None,
    create: bool = True,
) -> tuple[Path, bool]:
    """本轮输出目录强制为 YYYY-MM-DD_HHMMSS 日期时间子文件夹（同秒冲突加序号）。"""
    root = Path(extract_dir)
    moment = now or datetime.now()
    if create:
        root.mkdir(parents=True, exist_ok=True)
    stem = moment.strftime("%Y-%m-%d_%H%M%S")
    counter = 1
    while True:
        name = stem if counter == 1 else f"{stem}-{counter}"
        target = root / name
        if create:
            try:
                target.mkdir(parents=True, exist_ok=False)
                return target, True
            except FileExistsError:
                counter += 1
                continue
        if not target.exists():
            return target, True
        counter += 1


def cleanup_empty_output_directory(path: Path, created: bool) -> bool:
    if not created:
        return False
    try:
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
            return True
    except OSError:
        return False
    return False


@dataclass(frozen=True, slots=True)
class RenameRecord:
    original_name: str
    actual_name: str
    reason: str


@dataclass(frozen=True, slots=True)
class PlannedFile:
    source: Path
    original_rel: str
    target_rel: str
    reason: str


@dataclass(frozen=True, slots=True)
class PostprocessResult:
    archive_id: str
    status: str
    extracted_to: str | None = None
    deleted_paths: tuple[str, ...] = ()
    file_count: int = 0
    total_size: int = 0
    renames: tuple[RenameRecord, ...] = ()
    nested_archive_ids: tuple[str, ...] = ()
    error: str | None = None
    original_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_id": self.archive_id,
            "status": self.status,
            "extracted_to": self.extracted_to,
            "deleted_paths": list(self.deleted_paths),
            "file_count": self.file_count,
            "total_size": self.total_size,
            "renames": [
                {
                    "original_name": item.original_name,
                    "actual_name": item.actual_name,
                    "reason": item.reason,
                }
                for item in self.renames
            ],
            "nested_archive_ids": list(self.nested_archive_ids),
            "error": self.error,
            "original_paths": list(self.original_paths),
        }


@dataclass(frozen=True, slots=True)
class PostprocessSummary:
    run_id: str
    processed: int
    done: int
    suspended: int
    failed: int
    recovered_staging: int
    nested_registered: int
    results: tuple[PostprocessResult, ...]
    output_dir: str = ""
    pending_delete: tuple[dict[str, Any], ...] = ()
    empty_output_cleaned: bool = False
    cancelled: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "processed": self.processed,
            "done": self.done,
            "suspended": self.suspended,
            "failed": self.failed,
            "cancelled": self.cancelled,
            "recovered_staging": self.recovered_staging,
            "nested_registered": self.nested_registered,
            "output_dir": self.output_dir,
            "pending_delete": [dict(item) for item in self.pending_delete],
            "empty_output_cleaned": self.empty_output_cleaned,
            "results": [item.to_dict() for item in self.results],
        }


def is_7z_folder_entry(entry: Mapping[str, str]) -> bool:
    """判断 7z l -slt 输出条目是否为目录（排除目录后再统计期望文件数与总大小）。"""
    folder_flag = entry.get("Folder", "").strip()
    if folder_flag == "+":
        return True
    entry_type = entry.get("Type", "").strip().lower()
    if entry_type in ("dir", "directory", "folder"):
        return True
    attrs = entry.get("Attributes", "").strip()
    if attrs:
        head = attrs.split()[0]
        # Unix mode string: drwxr-xr-x
        if len(head) >= 10 and head[0] == "d":
            return True
        # DOS/Windows attributes: D, D...., D_..., DA, etc.
        if head.startswith("D") and all(ch in "RHSADLN._-" for ch in head):
            return True
    path_val = entry.get("Path", "")
    if path_val.endswith(("/", "\\")):
        return True
    return False


def _sample_staging_tree(root: Path) -> tuple[int, int]:
    """统计暂存目录内已落盘普通文件数与字节数（忽略目录与符号链接）。"""
    files = 0
    total_bytes = 0
    try:
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                files += 1
                                total_bytes += entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            continue
            except OSError:
                continue
    except OSError:
        return files, total_bytes
    return files, total_bytes


def normalize_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def sanitize_component(name: str) -> tuple[str, str | None]:
    original = name
    reasons: list[str] = []
    chars: list[str] = []
    for char in name:
        if char in _ILLEGAL_CHARS or ord(char) < 32:
            chars.append("_")
        else:
            chars.append(char)
    value = "".join(chars)
    if value != original:
        reasons.append("illegal_chars")
    stripped = value.rstrip(" .")
    if stripped != value:
        reasons.append("trailing_dot_space")
        value = stripped
    if not value:
        value = "_"
        reasons.append("empty_name")
    stem = value.split(".", 1)[0].upper()
    if stem in _RESERVED_NAMES:
        value = "_" + value
        reasons.append("reserved_name")
    if len(value) > MAX_COMPONENT_CHARS:
        value = _shorten_name(value, MAX_COMPONENT_CHARS, original)
        reasons.append("long_component")
    return value, "+".join(reasons) if reasons else None


def _shorten_name(name: str, max_len: int, original: str | None = None) -> str:
    if len(name) <= max_len:
        return name
    base = original if original is not None else name
    digest = hashlib.sha1(base.encode("utf-8", "replace")).hexdigest()[:8]
    suffix = Path(name).suffix
    if len(suffix) > 16 or suffix == name:
        suffix = ""
    stem = name[: len(name) - len(suffix)] if suffix else name
    budget = max_len - len(suffix) - len(digest) - 1
    budget = max(1, budget)
    shortened = stem[:budget] + "~" + digest + suffix
    if len(shortened) > max_len:
        shortened = shortened[:max_len]
    return shortened


def is_safe_archive_entry(name: str) -> bool:
    if not name or "\x00" in name:
        return False
    if name.startswith(("/", "\\")):
        return False
    if re.match(r"^[A-Za-z]:", name):
        return False
    parts = re.split(r"[\\/]+", name)
    for part in parts:
        if part == "..":
            return False
    return True


def entry_requires_isolation(name: str) -> bool:
    parts = [part for part in re.split(r"[\\/]+", name) if part]
    for part in parts:
        if any(char in _ILLEGAL_CHARS or ord(char) < 32 for char in part):
            return True
        if part != part.rstrip(" ."):
            return True
        if part.split(".", 1)[0].upper() in _RESERVED_NAMES:
            return True
    return False


def archive_base_name(paths: Sequence[Path | str], fallback: str = "archive") -> str:
    first = Path(paths[0]).name if paths else fallback
    value = first
    for _ in range(3):
        new_value = _VOLUME_SUFFIX_RE.sub("", value)
        if new_value == value:
            break
        value = new_value
    value = _EXTENSION_RE.sub("", value)
    value = value.strip(" .")
    return value or fallback


def verify_tree(
    root: Path | str,
    expected_file_count: int,
    expected_total_size: int,
) -> tuple[bool, str]:
    base = Path(root)
    if not base.is_dir():
        return False, "解压目录不存在"
    files = 0
    total_size = 0
    for path in base.rglob("*"):
        if path.is_symlink():
            return False, f"解压结果包含符号链接：{path}"
        if path.is_file():
            files += 1
            total_size += path.stat().st_size
    if files != expected_file_count:
        return False, f"文件数不符：期望 {expected_file_count}，实际 {files}"
    if total_size != expected_total_size:
        return False, f"总大小不符：期望 {expected_total_size}，实际 {total_size}"
    return True, "ok"


def _unique_name(directory: Path, candidate: str, *, is_dir: bool, create: bool = False) -> str:
    base = candidate
    index = 1
    while True:
        name = base if index == 1 else f"{base}~{index}"
        target = directory / name
        exists = target.exists()
        if is_dir:
            exists = exists or target.is_dir() or target.is_file()
        if not exists:
            if create:
                if is_dir:
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.touch(exist_ok=False)
            return name
        index += 1


class _NameAllocator:
    def __init__(self) -> None:
        self._used: dict[tuple[str, ...], set[str]] = {}

    def allocate(
        self,
        parent_parts: tuple[str, ...],
        name: str,
        *,
        reason: str | None = None,
    ) -> tuple[str, str | None]:
        used = self._used.setdefault(parent_parts, set())
        key = normalize_key(name)
        if key not in used:
            used.add(key)
            return name, reason
        stem, suffix = os.path.splitext(name)
        index = 2
        while True:
            candidate = f"{stem}~{index}{suffix}"
            candidate_key = normalize_key(candidate)
            if candidate_key not in used:
                used.add(candidate_key)
                combined = "conflict_case_or_unicode"
                if reason:
                    combined = reason + "+" + combined
                return candidate, combined
            index += 1


def _fit_parts(
    final_root: Path,
    parts: list[str],
    original_rel: str,
) -> tuple[list[str], str | None]:
    reasons: list[str] = []
    parts = list(parts)
    full = final_root.joinpath(*parts)
    if len(str(full)) <= FULL_PATH_BUDGET:
        return parts, None
    reasons.append("long_path")
    for index in range(len(parts) - 1):
        if len(parts[index]) > 36:
            digest = hashlib.sha1(parts[index].encode("utf-8", "replace")).hexdigest()[:8]
            parts[index] = parts[index][:24] + "~" + digest
    full = final_root.joinpath(*parts)
    if len(str(full)) > FULL_PATH_BUDGET:
        dir_len = len(str(final_root))
        if len(parts) > 1:
            dir_len += 1 + sum(len(item) for item in parts[:-1]) + len(parts[:-1]) - 1
        allowed = max(12, FULL_PATH_BUDGET - dir_len - 1)
        parts[-1] = _shorten_name(parts[-1], min(MAX_COMPONENT_CHARS, allowed), original_rel)
    full = final_root.joinpath(*parts)
    if len(str(full)) > FULL_PATH_BUDGET:
        for index in range(len(parts) - 1):
            if len(parts[index]) > 12:
                digest = hashlib.sha1(parts[index].encode("utf-8", "replace")).hexdigest()[:6]
                parts[index] = parts[index][:6] + "~" + digest
        dir_len = len(str(final_root))
        if len(parts) > 1:
            dir_len += 1 + sum(len(item) for item in parts[:-1]) + len(parts[:-1]) - 1
        allowed = max(10, FULL_PATH_BUDGET - dir_len - 1)
        parts[-1] = _shorten_name(parts[-1], min(MAX_COMPONENT_CHARS, allowed), original_rel)
    return parts, "+".join(reasons)


def plan_source_files(
    sources: Sequence[tuple[Path, str]],
    archive_base: str,
    extract_dir: Path,
    policy: str,
) -> tuple[str, list[PlannedFile]]:
    if policy not in ("strip_same_root", "keep", "flatten"):
        raise ExtractionError(
            f"未知目录整理策略：{policy}",
            code="POSTPROCESS_BAD_POLICY",
        )
    extract_dir = Path(extract_dir)
    source_map: list[tuple[Path, str]] = []
    for source_path, original_name in sources:
        normalized = original_name.replace("\\", "/").lstrip("/")
        source_map.append((Path(source_path), normalized))
    relative_parts: list[tuple[Path, str, list[str], str | None]] = []
    base_key = normalize_key(archive_base)
    for source_path, rel in sorted(source_map, key=lambda item: item[1].lower()):
        parts = rel.split("/")
        policy_reason: str | None = None
        if policy == "strip_same_root":
            stripped = False
            while len(parts) > 1:
                first = parts[0]
                if normalize_key(first) != base_key:
                    break
                parts = parts[1:]
                stripped = True
            if stripped:
                policy_reason = "strip_same_root"
        elif policy == "flatten":
            if len(parts) > 1:
                policy_reason = "flatten"
            parts = [parts[-1]]
        relative_parts.append((source_path, rel, parts, policy_reason))

    final_dir, _ = sanitize_component(archive_base)
    final_dir = _unique_name(extract_dir, final_dir, is_dir=True)
    allocator = _NameAllocator()
    planned: list[PlannedFile] = []
    for source_path, original_rel, raw_parts, policy_reason in relative_parts:
        sanitized: list[str] = []
        reasons: list[str] = []
        if policy_reason:
            reasons.append(policy_reason)
        for part in raw_parts:
            clean, reason = sanitize_component(part)
            sanitized.append(clean)
            if reason and reason not in reasons:
                reasons.append(reason)
        final_root = extract_dir / final_dir
        fitted, fit_reason = _fit_parts(final_root, sanitized, original_rel)
        if fit_reason:
            reasons.append(fit_reason)
        parent_parts = tuple(fitted[:-1])
        reason_text = "+".join(reasons) if reasons else None
        allocated, conflict_reason = allocator.allocate(
            parent_parts, fitted[-1], reason=reason_text
        )
        if conflict_reason:
            reason_text = conflict_reason
        actual_parts = list(parent_parts) + [allocated]
        actual_rel = "/".join(actual_parts)
        target_rel = actual_rel
        if target_rel == original_rel and not reasons:
            final_reason = ""
        else:
            final_reason = reason_text or "renamed"
        planned.append(
            PlannedFile(
                source=source_path,
                original_rel=original_rel,
                target_rel=target_rel,
                reason=final_reason,
            )
        )
    return final_dir, planned


def plan_extracted_files(
    raw_dir: Path,
    archive_base: str,
    extract_dir: Path,
    policy: str,
) -> tuple[str, list[PlannedFile]]:
    raw_dir = Path(raw_dir)
    sources: list[tuple[Path, str]] = []
    for path in sorted(raw_dir.rglob("*"), key=lambda item: str(item).lower()):
        if path.is_symlink():
            raise ExtractionError(
                f"解压结果包含符号链接，拒绝继续：{path}",
                code="POSTPROCESS_SYMLINK_BLOCKED",
            )
        if path.is_file():
            sources.append((path, path.relative_to(raw_dir).as_posix()))
    return plan_source_files(sources, archive_base, extract_dir, policy)


def check_disk_space(
    extract_dir: Path | str,
    required_bytes: int,
    *,
    margin_bytes: int = DEFAULT_SPACE_MARGIN_BYTES,
) -> int:
    target = Path(extract_dir)
    target.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(target)
    required = max(0, int(required_bytes)) + max(0, int(margin_bytes))
    if usage.free < required:
        raise SpaceInsufficientError(
            f"解压空间不足：需要 {required} 字节，可用 {usage.free} 字节",
            code="SPACE_INSUFFICIENT",
            details={
                "extract_dir": str(target),
                "free_bytes": usage.free,
                "required_bytes": required,
                "unpacked_bytes": int(required_bytes),
                "margin_bytes": int(margin_bytes),
            },
        )
    return usage.free


def send_to_recycle_bin(paths: Sequence[Path | str]) -> None:
    if os.name != "nt":
        raise ExtractionError("回收站删除仅支持 Windows", code="RECYCLE_UNSUPPORTED")
    absolute = [str(Path(path).resolve()) for path in paths]
    if not absolute:
        return
    try:
        drive_root = os.path.splitdrive(absolute[0])[0] + os.sep
        drive_type = int(ctypes.windll.kernel32.GetDriveTypeW(drive_root))
        if drive_type == 4:  # DRIVE_REMOTE
            raise ExtractionError(
                "回收站不可用：网络驱动器不支持回收站",
                code="RECYCLE_UNSUPPORTED",
                details={"path": absolute[0], "drive_type": drive_type},
            )
    except ExtractionError:
        raise
    except (OSError, AttributeError):
        pass
    encoded = "\x00".join(absolute) + "\x00\x00"
    buffer = ctypes.create_unicode_buffer(encoded, len(encoded))

    class SHFILEOPSTRUCTW(ctypes.Structure):
        _fields_ = [
            ("hwnd", ctypes.c_void_p),
            ("wFunc", ctypes.c_uint),
            ("pFrom", ctypes.c_void_p),
            ("pTo", ctypes.c_void_p),
            ("fFlags", ctypes.c_ushort),
            ("fAnyOperationsAborted", ctypes.c_int),
            ("hNameMappings", ctypes.c_void_p),
            ("lpszProgressTitle", ctypes.c_wchar_p),
        ]

    operation = SHFILEOPSTRUCTW()
    operation.hwnd = None
    operation.wFunc = 3  # FO_DELETE
    operation.pFrom = ctypes.addressof(buffer)
    operation.pTo = None
    operation.fFlags = 0x0004 | 0x0010 | 0x0040 | 0x0400  # SILENT|NOCONFIRMATION|ALLOWUNDO|NOERRORUI
    result = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(operation))
    if result != 0:
        raise ExtractionError(
            f"移入回收站失败：SHFileOperationW={result}",
            code="RECYCLE_FAILED",
            details={"paths": absolute, "result": result},
        )


def delete_original_paths(
    paths: Sequence[Path],
    mode: str,
    *,
    processed_dir: Path | None = None,
) -> tuple[str, ...]:
    originals = [Path(path) for path in paths]
    if not originals:
        raise ExtractionError("没有可删除的原包路径", code="DELETE_NO_PATHS")
    missing = [str(path) for path in originals if not path.is_file()]
    if missing:
        raise ExtractionError(
            "删除前检查失败：原包文件缺失，整组保留",
            code="DELETE_PREFLIGHT_FAILED",
            details={"missing": missing},
        )
    if mode == "keep":
        return ()
    if mode == "ask":
        return ()
    if mode in ("delete", "permanent"):
        # 先为每个原包建立同卷硬链接备份：任一卷 unlink 失败时，已删除的卷可用备份
        # 原子恢复回原名，确保“整组保留”不是只保留尚未删除的那部分。
        backups: list[tuple[Path, Path]] = []
        for path in originals:
            backup = path.with_name(f".archrecover_bak_{uuid.uuid4().hex[:8]}_{path.name}")
            try:
                os.link(path, backup)
            except OSError as exc:
                for _orig, created in backups:
                    try:
                        if created.exists():
                            created.unlink()
                    except OSError:
                        pass
                raise ExtractionError(
                    "删除准备失败（无法创建回滚备份），整组保留",
                    code="DELETE_FAILED",
                    details={"path": str(path), "error": str(exc)},
                ) from exc
            backups.append((path, backup))
        deleted: list[Path] = []
        failure: OSError | None = None
        failed_path: Path | None = None
        for path, _backup in backups:
            try:
                path.unlink()
            except OSError as exc:
                failure = exc
                failed_path = path
                break
            deleted.append(path)
        if failure is not None:
            restore_errors: list[str] = []
            restored: list[str] = []
            for path, backup in backups:
                if path.exists():
                    continue
                try:
                    os.replace(backup, path)
                    restored.append(str(path))
                except OSError as rollback_exc:
                    restore_errors.append(f"{path}: {rollback_exc}")
            cleanup_errors: list[str] = []
            for _path, backup in backups:
                if backup.exists():
                    try:
                        backup.unlink()
                    except OSError as cleanup_exc:
                        cleanup_errors.append(f"{backup}: {cleanup_exc}")
            details = {
                "path": str(failed_path),
                "error": str(failure),
                "restored": restored,
                "rollback_errors": restore_errors,
                "backup_cleanup_errors": cleanup_errors,
            }
            if restore_errors:
                raise ExtractionError(
                    "永久删除失败且回滚恢复不完整",
                    code="DELETE_ROLLBACK_FAILED",
                    details=details,
                ) from failure
            message = (
                f"永久删除失败（{failed_path.name if failed_path else '未知卷'} 删除失败），"
                "已回滚恢复全部原包路径，整组保留"
            )
            if cleanup_errors:
                message += "（部分回滚备份链接清理失败，见详情）"
            raise ExtractionError(message, code="DELETE_FAILED", details=details) from failure
        backup_cleanup_errors: list[str] = []
        for _path, backup in backups:
            try:
                if backup.exists():
                    backup.unlink()
            except OSError as cleanup_exc:
                backup_cleanup_errors.append(f"{backup}: {cleanup_exc}")
        if backup_cleanup_errors:
            raise ExtractionError(
                "原包已删除，但回滚备份链接清理失败（备份名仍有残留）",
                code="DELETE_BACKUP_CLEANUP_FAILED",
                details={"cleanup_errors": backup_cleanup_errors},
            )
        return tuple(str(path) for path in originals)
    if mode == "move_processed":
        target_dir = processed_dir or (originals[0].parent / PROCESSED_DIR_NAME)
        target_dir.mkdir(parents=True, exist_ok=True)
        moved: list[tuple[Path, Path]] = []
        try:
            for path in originals:
                name = _unique_name(target_dir, path.name, is_dir=False)
                destination = target_dir / name
                os.rename(path, destination)
                moved.append((path, destination))
        except OSError as exc:
            for original, destination in reversed(moved):
                try:
                    os.rename(destination, original)
                except OSError as rollback_exc:
                    raise ExtractionError(
                        "移动已处理目录失败且回滚失败",
                        code="DELETE_ROLLBACK_FAILED",
                        details={
                            "error": str(exc),
                            "rollback_error": str(rollback_exc),
                        },
                    ) from exc
            raise ExtractionError(
                "移动到已处理目录失败，整组保留",
                code="DELETE_FAILED",
                details={"error": str(exc)},
            ) from exc
        return tuple(str(path) for path in originals)
    if mode == "recycle":
        send_to_recycle_bin(originals)
        remaining = [str(path) for path in originals if path.exists()]
        if remaining:
            raise ExtractionError(
                "回收站删除后仍有原包残留",
                code="RECYCLE_INCOMPLETE",
                details={"remaining": remaining},
            )
        return tuple(str(path) for path in originals)
    raise ExtractionError(f"未知删除方式：{mode}", code="DELETE_MODE_INVALID")


class Postprocessor:
    def __init__(
        self,
        config: AppConfig,
        store: StateStore,
        *,
        project_root: Path | str | None = None,
        runlog: RunLog | None = None,
        sevenzip: SevenZipAdapter | None = None,
        event_bus: EventBus | None = None,
        processed_dir: Path | str | None = None,
        space_margin_bytes: int = DEFAULT_SPACE_MARGIN_BYTES,
        max_nesting_depth: int = MAX_NESTING_DEPTH_DEFAULT,
        max_workers: int = 1,
        output_dir: Path | str | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.project_root = Path(project_root) if project_root is not None else Path(__file__).resolve().parents[2]
        self.runlog = runlog
        self.sevenzip = sevenzip or SevenZipAdapter(runlog=runlog)
        self.event_bus = event_bus
        self.extract_dir = Path(config.paths.extract_dir)
        if output_dir is not None:
            self.output_dir = Path(output_dir)
            existed = self.output_dir.exists()
            self.output_dir.mkdir(parents=True, exist_ok=True)
            self._output_created = not existed
        else:
            self.output_dir, self._output_created = resolve_output_directory(
                self.extract_dir
            )
        self.staging_root = self.extract_dir / STAGING_DIR_NAME
        self.processed_dir = (
            Path(processed_dir)
            if processed_dir is not None
            else self.extract_dir / PROCESSED_DIR_NAME
        )
        self.space_margin_bytes = int(space_margin_bytes)
        self.max_nesting_depth = int(max_nesting_depth)
        self.max_workers = max(1, int(max_workers))
        self._processed_ids: set[str] = set()
        self._nested_ids: list[str] = []

    def _publish(self, event: Any) -> None:
        if self.event_bus is not None:
            self.event_bus.publish(event)

    def _log(self, level: str, message: str, **extra: Any) -> None:
        if self.runlog is not None:
            self.runlog.log(level, "postprocess", message, stage="postprocess", **extra)

    def _log_error(self, message: str, **extra: Any) -> None:
        if self.runlog is not None:
            self.runlog.log_error("postprocess", message, stage="postprocess", **extra)

    def recover_stale_staging(
        self,
        *,
        allowed_ids: set[str] | None = None,
    ) -> int:
        recovered = 0
        self.extract_dir.mkdir(parents=True, exist_ok=True)
        if self.staging_root.exists():
            for child in list(self.staging_root.iterdir()):
                try:
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                except OSError as exc:
                    self._log_error(
                        "清理暂存残留失败",
                        path=str(child),
                        error=str(exc),
                    )
            try:
                self.staging_root.rmdir()
            except OSError as exc:
                self._log_error(
                    "清理暂存根目录失败",
                    path=str(self.staging_root),
                    error=str(exc),
                )
        for row in self.store.list_archives(ArchiveStatus.EXTRACTING):
            archive_id = str(row["id"])
            if allowed_ids is not None and archive_id not in allowed_ids:
                continue
            try:
                self.store.transition_archive(
                    archive_id,
                    ArchiveStatus.SOLVED,
                    reason="recover interrupted extraction",
                )
                recovered += 1
                self._log(
                    "WARNING",
                    "恢复中断的解压任务，清理暂存并重试",
                    archive_id=archive_id,
                )
            except ArchRecoverError as exc:
                self._log_error(
                    "恢复中断解压状态失败：" + exc.message,
                    archive_id=archive_id,
                )
        return recovered

    def process_all(
        self,
        run_id: str,
        *,
        cancel_event: Any | None = None,
        allowed_archive_ids: set[str] | None = None,
        priority_archive_ids: set[str] | None = None,
        include_unencrypted: bool = True,
        reextract_archive_ids: set[str] | None = None,
        pause_wait: Any | None = None,
    ) -> PostprocessSummary:
        recovered = self.recover_stale_staging(allowed_ids=allowed_archive_ids)
        results: list[PostprocessResult] = []
        self._processed_ids = set()
        self._nested_ids = []
        reextract_set = {str(item) for item in (reextract_archive_ids or ())}
        while True:
            rows = self.store.list_archives()
            candidates = []
            for row in rows:
                archive_id = str(row["id"])
                if archive_id in self._processed_ids:
                    continue
                if allowed_archive_ids is not None and archive_id not in allowed_archive_ids:
                    continue
                status = row["status"]
                encryption = row["encryption"]
                if row.get("quarantine_reason"):
                    continue
                if status == ArchiveStatus.SOLVED.value:
                    candidates.append(row)
                elif status == ArchiveStatus.DONE.value and archive_id in reextract_set:
                    candidates.append(row)
                elif (
                    include_unencrypted
                    and status == ArchiveStatus.READY.value
                    and encryption == EncryptionKind.NONE.value
                ):
                    candidates.append(row)
            if not candidates:
                break
            if priority_archive_ids:
                candidates.sort(
                    key=lambda r: (0 if str(r["id"]) in priority_archive_ids else 1)
                )
            for row in candidates:
                archive_id = str(row["id"])
                self._processed_ids.add(archive_id)
                if pause_wait is not None:
                    try:
                        pause_wait()
                    except Exception:
                        pass
                if cancel_event is not None and cancel_event.is_set():
                    self._log(
                        "WARNING",
                        "后处理已取消，剩余包保持待续状态",
                        archive_id=archive_id,
                        state="cancelled_pending",
                    )
                    results.append(
                        PostprocessResult(
                            archive_id=archive_id,
                            status="cancelled",
                            error="cancelled",
                        )
                    )
                    continue
                res = self._process_archive(row, run_id, cancel_event)
                results.append(res)
                if res.nested_archive_ids and allowed_archive_ids is not None:
                    allowed_archive_ids.update(res.nested_archive_ids)
        done = sum(1 for item in results if item.status == "done")
        suspended = sum(1 for item in results if item.status == "suspended")
        failed = sum(1 for item in results if item.status == "failed")
        cancelled_count = sum(1 for item in results if item.status == "cancelled")
        pending_delete: list[dict[str, Any]] = []
        for item in results:
            if item.status == "done":
                item_paths = list(item.original_paths)
                if not item_paths:
                    raw_rows = self.store.list_archive_paths(item.archive_id)
                    prim = [
                        str(r["path"])
                        for r in raw_rows
                        if int(r.get("is_duplicate", 0)) == 0
                    ]
                    item_paths = prim or [str(r["path"]) for r in raw_rows]
                pending_delete.append(
                    {
                        "archive_id": item.archive_id,
                        "paths": item_paths,
                        "extracted_to": item.extracted_to or "",
                        "file_count": item.file_count,
                        "total_size": item.total_size,
                    }
                )
        empty_cleaned = False
        if done == 0:
            empty_cleaned = cleanup_empty_output_directory(
                self.output_dir, self._output_created
            )
        return PostprocessSummary(
            run_id=run_id,
            processed=len(results),
            done=done,
            suspended=suspended,
            failed=failed,
            recovered_staging=recovered,
            nested_registered=len(self._nested_ids),
            results=tuple(results),
            output_dir=str(self.output_dir),
            pending_delete=tuple(pending_delete),
            empty_output_cleaned=empty_cleaned,
            cancelled=cancelled_count,
        )

    def _fail_archive(
        self,
        archive_id: str,
        *,
        current_status: ArchiveStatus,
        error: BaseException,
        paths: tuple[Path, ...],
        staging_dir: Path | None,
        detail_code: str | None = None,
    ) -> PostprocessResult:
        message = str(error)
        if isinstance(error, ArchRecoverError):
            message = error.message
            detail_code = detail_code or error.code
        self._log_error(
            "后处理失败，保留原包：" + message,
            archive_id=archive_id,
            error_code=detail_code or "POSTPROCESS_FAILED",
        )
        try:
            if current_status == ArchiveStatus.EXTRACTING:
                self.store.transition_archive(
                    archive_id,
                    ArchiveStatus.FAILED,
                    reason=f"postprocess failed: {detail_code or message}",
                )
        except ArchRecoverError as exc:
            self._log_error(
                "标记后处理失败状态失败：" + exc.message,
                archive_id=archive_id,
            )
        if staging_dir is not None and staging_dir.exists():
            try:
                shutil.rmtree(staging_dir)
            except OSError as exc:
                self._log_error(
                    "清理失败暂存目录失败",
                    archive_id=archive_id,
                    error=str(exc),
                )
        self._publish(
            ExtractFinished(
                archive_id=archive_id,
                success=False,
                verified=False,
                deleted=False,
                detail=message,
            )
        )
        return PostprocessResult(
            archive_id=archive_id,
            status="failed",
            error=message,
        )

    def _cancel_archive(
        self,
        archive_id: str,
        *,
        staging_dir: Path | None,
        reason: str = "用户中断解压，已清理暂存并保持待续状态",
    ) -> None:
        self._log(
            "WARNING",
            reason,
            archive_id=archive_id,
            state="cancelled_pending",
        )
        try:
            current = self.store.get_archive(archive_id)
            if current is not None and current["status"] == ArchiveStatus.EXTRACTING.value:
                self.store.transition_archive(
                    archive_id,
                    ArchiveStatus.SOLVED,
                    reason="cancelled during extract; keep pending",
                )
        except ArchRecoverError as exc:
            self._log_error(
                "回退已取消解压状态失败：" + exc.message,
                archive_id=archive_id,
            )
        if staging_dir is not None and staging_dir.exists():
            try:
                shutil.rmtree(staging_dir)
                self._log(
                    "INFO",
                    "已清理取消解压的暂存目录",
                    archive_id=archive_id,
                    staging=str(staging_dir),
                )
            except OSError as exc:
                self._log_error(
                    "清理取消解压暂存目录失败",
                    archive_id=archive_id,
                    error=str(exc),
                )
        self._publish(
            ExtractFinished(
                archive_id=archive_id,
                success=False,
                verified=False,
                deleted=False,
                detail="已取消（待续）",
            )
        )

    def _process_archive(
        self,
        row: Mapping[str, Any],
        run_id: str,
        cancel_event: Any | None,
    ) -> PostprocessResult:
        archive_id = str(row["id"])
        encryption = str(row["encryption"])
        paths_rows = [
            item
            for item in self.store.list_archive_paths(archive_id)
            if int(item.get("is_duplicate", 0)) == 0
        ]
        if not paths_rows:
            paths_rows = self.store.list_archive_paths(archive_id)
        paths = tuple(Path(item["path"]) for item in paths_rows)
        if not paths:
            return self._fail_archive(
                archive_id,
                current_status=ArchiveStatus(row["status"]),
                error=ExtractionError("原包路径缺失", code="POSTPROCESS_PATH_MISSING"),
                paths=paths,
                staging_dir=None,
            )
        password: bytes | None = None
        if encryption != EncryptionKind.NONE.value:
            solution = self.store.get_verified_solution(archive_id)
            if solution is None:
                return self._fail_archive(
                    archive_id,
                    current_status=ArchiveStatus(row["status"]),
                    error=ExtractionError(
                        "已解归档缺少已验证密码", code="POSTPROCESS_NO_PASSWORD"
                    ),
                    paths=paths,
                    staging_dir=None,
                )
            password = bytes(solution["password"])
        current_status = ArchiveStatus(row["status"])
        is_reextract = current_status == ArchiveStatus.DONE
        if current_status == ArchiveStatus.READY:
            try:
                self.store.transition_archive(
                    archive_id,
                    ArchiveStatus.EXTRACTING,
                    reason="postprocess unencrypted archive",
                    run_id=run_id,
                )
            except ArchRecoverError as exc:
                return self._fail_archive(
                    archive_id,
                    current_status=current_status,
                    error=exc,
                    paths=paths,
                    staging_dir=None,
                )
        elif current_status == ArchiveStatus.SOLVED:
            try:
                self.store.transition_archive(
                    archive_id,
                    ArchiveStatus.EXTRACTING,
                    reason="postprocess verified solution",
                    run_id=run_id,
                )
            except ArchRecoverError as exc:
                return self._fail_archive(
                    archive_id,
                    current_status=current_status,
                    error=exc,
                    paths=paths,
                    staging_dir=None,
                )
        elif is_reextract:
            self._log(
                "INFO",
                "重新解压历史已解压包（保持 DONE 终态，输出至本轮 datetime 目录）",
                archive_id=archive_id,
                output_dir=str(self.output_dir),
            )
        elif current_status != ArchiveStatus.EXTRACTING:
            return PostprocessResult(
                archive_id=archive_id,
                status="skipped",
                error=f"状态不可后处理：{current_status.value}",
            )

        staging_dir = self.staging_root / archive_id
        raw_dir = staging_dir / "raw"
        final_stage = staging_dir / "final"
        relative_path = str(paths[0])
        volume_workspace = CombinedVolumeWorkspace()
        try:
            archive_source = volume_workspace.prepare(paths)
            entries = self.sevenzip.list_entries(
                archive_source,
                password=password,
                cancel_event=cancel_event,
            )
            manifest_files: list[tuple[str, str, int]] = []
            for entry in entries:
                entry_path = entry.get("Path", "")
                if not is_safe_archive_entry(entry_path):
                    raise ExtractionError(
                        f"路径穿越或非法绝对路径已拦截：{entry_path}",
                        code="PATH_TRAVERSAL_BLOCKED",
                        details={"entry": entry_path},
                    )
                if is_7z_folder_entry(entry):
                    continue
                try:
                    size = int(entry.get("Size", "0") or 0)
                except ValueError:
                    size = 0
                normalized_name = entry_path.replace("\\", "/")
                manifest_files.append((entry_path, normalized_name, size))
            expected_count = len(manifest_files)
            expected_total_size = sum(size for _, _, size in manifest_files)
            normalized_names = [item[1] for item in manifest_files]
            needs_isolation = (
                len({normalize_key(name) for name in normalized_names})
                < len(normalized_names)
                or any(entry_requires_isolation(name) for name in normalized_names)
            )
            try:
                check_disk_space(
                    self.output_dir,
                    expected_total_size,
                    margin_bytes=self.space_margin_bytes,
                )
            except SpaceInsufficientError as exc:
                if not is_reextract:
                    self.store.transition_archive(
                        archive_id,
                        ArchiveStatus.SUSPENDED_SPACE,
                        reason="insufficient free space",
                        run_id=run_id,
                    )
                self._log(
                    "WARNING",
                    "空间不足，已挂起，原包保留，密码保留在库",
                    archive_id=archive_id,
                    free_bytes=exc.details.get("free_bytes"),
                    required_bytes=exc.details.get("required_bytes"),
                )
                self._publish(
                    WarningRaised(
                        code="SPACE_INSUFFICIENT",
                        message=exc.message,
                        detail=archive_id,
                    )
                )
                return PostprocessResult(
                    archive_id=archive_id,
                    status="suspended",
                    error=exc.message,
                    file_count=expected_count,
                    total_size=expected_total_size,
                )
            if staging_dir.exists():
                shutil.rmtree(staging_dir)
            raw_dir.mkdir(parents=True, exist_ok=True)
            final_stage.mkdir(parents=True, exist_ok=True)
            self._publish(
                ExtractStarted(
                    archive_id=archive_id,
                    paths=paths,
                    destination=self.output_dir,
                )
            )
            self._log(
                "INFO",
                "开始解压到同盘暂存",
                archive_id=archive_id,
                staging=str(staging_dir),
                file_count=expected_count,
                total_size=expected_total_size,
            )
            source_entries: list[tuple[Path, str]] = []
            if needs_isolation:
                entries_root = staging_dir / "entries"
                entries_root.mkdir(parents=True, exist_ok=True)
                for index, (raw_entry_path, normalized_name, _size) in enumerate(
                    manifest_files
                ):
                    entry_out = entries_root / str(index)
                    self.sevenzip.extract_entry(
                        archive_source,
                        entry_out,
                        raw_entry_path,
                        password=password,
                        cancel_event=cancel_event,
                    )
                    extracted = [
                        item
                        for item in entry_out.rglob("*")
                        if item.is_file() and not item.is_symlink()
                    ]
                    if len(extracted) != 1:
                        raise ExtractionError(
                            f"单条目提取结果异常：{normalized_name}",
                            code="POSTPROCESS_ENTRY_EXTRACT_FAILED",
                        )
                    source_entries.append((extracted[0], normalized_name))
            else:
                stop_sampler = threading.Event()
                sample_start_mono = time.monotonic()

                def _progress_sampler() -> None:
                    while not stop_sampler.wait(0.25):
                        files_now, bytes_now = _sample_staging_tree(raw_dir)
                        elapsed_now = max(0.05, time.monotonic() - sample_start_mono)
                        speed_now = (bytes_now / elapsed_now) if bytes_now > 0 else 0.0
                        self._publish(
                            ExtractProgress(
                                archive_id=archive_id,
                                files_done=files_now,
                                bytes_done=bytes_now,
                                total_bytes=expected_total_size,
                                speed_bps=speed_now if bytes_now > 0 else None,
                            )
                        )

                sampler_thread = threading.Thread(
                    target=_progress_sampler,
                    name="archrecover-extract-sampler",
                    daemon=True,
                )
                sampler_thread.start()
                try:
                    extract_result = self.sevenzip.extract(
                        archive_source,
                        raw_dir,
                        password=password,
                        cancel_event=cancel_event,
                    )
                finally:
                    stop_sampler.set()
                    sampler_thread.join(timeout=1.0)
                if extract_result.cancelled:
                    self._cancel_archive(
                        archive_id,
                        staging_dir=staging_dir,
                        reason="用户中断解压，已清理暂存并保持待续状态",
                    )
                    return PostprocessResult(
                        archive_id=archive_id,
                        status="cancelled",
                        error="cancelled",
                    )
                if extract_result.timed_out:
                    raise ExtractionError(
                        "解压超时",
                        code="EXTRACT_INTERRUPTED",
                    )
                for item in sorted(
                    raw_dir.rglob("*"), key=lambda value: str(value).lower()
                ):
                    if item.is_symlink():
                        raise ExtractionError(
                            f"解压结果包含符号链接：{item}",
                            code="POSTPROCESS_SYMLINK_BLOCKED",
                        )
                    if item.is_file():
                        source_entries.append(
                            (item, item.relative_to(raw_dir).as_posix())
                        )
            self._publish(
                ExtractProgress(
                    archive_id=archive_id,
                    files_done=expected_count,
                    bytes_done=expected_total_size,
                    total_bytes=expected_total_size,
                )
            )
            final_dir_name, planned = plan_source_files(
                source_entries,
                archive_base_name(paths, archive_id),
                self.output_dir,
                self.config.run.nested_policy,
            )
            if not planned and expected_count > 0:
                raise VerificationError(
                    "解压清单与落盘文件不一致",
                    code="EXTRACT_VERIFY_MISMATCH",
                )
            renames: list[RenameRecord] = []
            for plan in planned:
                destination = final_stage / plan.target_rel
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists():
                    raise VerificationError(
                        f"目标重名冲突：{plan.target_rel}",
                        code="EXTRACT_TARGET_CONFLICT",
                    )
                os.rename(plan.source, destination)
                if plan.target_rel != plan.original_rel or plan.reason:
                    renames.append(
                        RenameRecord(
                            original_name=plan.original_rel,
                            actual_name=plan.target_rel,
                            reason=plan.reason or "renamed",
                        )
                    )
            verified_ok, verify_message = verify_tree(
                final_stage, expected_count, expected_total_size
            )
            if not verified_ok:
                raise VerificationError(
                    "解压完整性校验失败：" + verify_message,
                    code="EXTRACT_VERIFY_FAILED",
                )
            if not self.sevenzip.test(
                archive_source,
                password=password,
                cancel_event=cancel_event,
            ):
                raise VerificationError(
                    "原包最终测试未通过，拒绝删包",
                    code="EXTRACT_FINAL_TEST_FAILED",
                )
            final_root = self.output_dir / final_dir_name
            if final_root.exists():
                alt_name = _unique_name(self.output_dir, final_dir_name, is_dir=True)
                final_dir_name = alt_name
                final_root = self.output_dir / final_dir_name
            os.rename(final_stage, final_root)
            try:
                shutil.rmtree(staging_dir)
            except OSError as exc:
                self._log_error(
                    "清理暂存目录失败",
                    archive_id=archive_id,
                    error=str(exc),
                )
            for rename in renames:
                try:
                    self.store.add_rename_map(
                        archive_id,
                        rename.original_name,
                        rename.actual_name,
                        rename.reason,
                    )
                except ArchRecoverError as exc:
                    self._log_error(
                        "登记改名映射失败：" + exc.message,
                        archive_id=archive_id,
                    )
            nested_ids: list[str] = []
            try:
                try:
                    from .hardware import HardwareSnapshot, build_tier_profile, mode_from_string

                    nested_workers = max(
                        1,
                        int(
                            build_tier_profile(
                                mode_from_string(self.config.run.performance_tier),
                                HardwareSnapshot(cpu_logical_cores=max(1, int(os.cpu_count() or 1))),
                            ).max_workers
                            or 1
                        ),
                    )
                except (ValueError, AttributeError):
                    nested_workers = None
                # 嵌套扫描根目录就是本轮输出目录（位于 extract_dir 内），不能再排除 extract_dir，
                # 否则输出目录下带层级的子目录会被整棵剪掉；同时传入当前 7z 实际支持的 codec，
                # 避免嵌套的第三方 codec 7z 被误判 UNSUPPORTED_CODEC 隔离。
                nested_selection = getattr(self.sevenzip, "selection", None)
                nested_supported_codecs = (
                    nested_selection.supported_codecs
                    if nested_selection is not None
                    else frozenset()
                )
                nested_scan = scan_directory(
                    final_root,
                    project_root=self.project_root,
                    store=self.store,
                    runlog=self.runlog,
                    run_id=run_id,
                    worker_count=nested_workers,
                    supported_codecs=nested_supported_codecs,
                )
                nested_ids = self._register_nested(
                    nested_scan.findings, archive_id, run_id
                )
            except ArchRecoverError as exc:
                self._log_error(
                    "嵌套包扫描登记失败：" + exc.message,
                    archive_id=archive_id,
                )
            original_paths = tuple(
                str(item["path"])
                for item in paths_rows
                if int(item.get("is_duplicate", 0)) == 0
            )
            if not original_paths:
                # 兜底：若历史库中 archive_paths 全部被误标 is_duplicate=1，仍使用本次实际解压的 paths
                original_paths = tuple(dict.fromkeys(str(p) for p in paths))
            deleted_paths: tuple[str, ...] = ()
            deleted_flag = False
            checked_at = _utc_now_iso()
            self.store.mark_extracted(archive_id, str(final_root), deleted_at=None)
            if not is_reextract:
                self.store.transition_archive(
                    archive_id,
                    ArchiveStatus.DONE,
                    reason="extracted verified; delete pending round-end decision",
                    run_id=run_id,
                )
            if self.runlog is not None:
                self.runlog.log(
                    "INFO",
                    "postprocess",
                    "校验通过，原包暂保留待本轮结束统一询问",
                    archive_id=archive_id,
                    stage="postprocess",
                    extracted_to=str(final_root),
                    original_paths=list(original_paths),
                    file_count=expected_count,
                    total_size=expected_total_size,
                    time=checked_at,
                )
            self._publish(
                ExtractFinished(
                    archive_id=archive_id,
                    success=True,
                    verified=True,
                    deleted=deleted_flag,
                    detail=str(final_root),
                )
            )
            self._log(
                "INFO",
                "后处理完成：已解压校验",
                archive_id=archive_id,
                extracted_to=str(final_root),
                deleted_paths=[],
                file_count=expected_count,
                total_size=expected_total_size,
                renames=len(renames),
            )
            return PostprocessResult(
                archive_id=archive_id,
                status="done",
                extracted_to=str(final_root),
                deleted_paths=deleted_paths,
                file_count=expected_count,
                total_size=expected_total_size,
                renames=tuple(renames),
                nested_archive_ids=tuple(nested_ids),
                original_paths=original_paths,
            )
        except SpaceInsufficientError as exc:
            if not is_reextract:
                try:
                    self.store.transition_archive(
                        archive_id,
                        ArchiveStatus.SUSPENDED_SPACE,
                        reason="insufficient free space",
                        run_id=run_id,
                    )
                except ArchRecoverError as transition_exc:
                    return self._fail_archive(
                        archive_id,
                        current_status=ArchiveStatus.EXTRACTING,
                        error=transition_exc,
                        paths=paths,
                        staging_dir=staging_dir,
                    )
            self._log(
                "WARNING",
                "空间不足，已挂起，原包保留",
                archive_id=archive_id,
                error=exc.message,
            )
            return PostprocessResult(
                archive_id=archive_id,
                status="suspended",
                error=exc.message,
            )
        except (ArchRecoverError, OSError, ValueError) as exc:
            return self._fail_archive(
                archive_id,
                current_status=ArchiveStatus.DONE if is_reextract else ArchiveStatus.EXTRACTING,
                error=exc,
                paths=paths,
                staging_dir=staging_dir,
            )
        finally:
            volume_workspace.close()

    def _register_nested(
        self,
        findings: Sequence[Any],
        parent_archive_id: str,
        run_id: str,
    ) -> list[str]:
        if not findings:
            return []
        parent_depth_row = self.store.get_archive_nesting(parent_archive_id)
        parent_depth = int(parent_depth_row["depth"]) if parent_depth_row else 0
        depth = parent_depth + 1
        nested_ids: list[str] = []
        for finding in findings:
            nested_id = finding.info.archive_id
            nested_ids.append(nested_id)
            self._nested_ids.append(nested_id)
            try:
                self.store.set_archive_nesting(nested_id, depth, parent_archive_id)
            except ArchRecoverError as exc:
                self._log_error(
                    "登记嵌套深度失败：" + exc.message,
                    archive_id=nested_id,
                )
            if depth > self.max_nesting_depth:
                try:
                    current = self.store.get_archive(nested_id)
                    if current is not None and current["status"] == ArchiveStatus.READY.value:
                        self.store.transition_archive(
                            nested_id,
                            ArchiveStatus.QUARANTINED,
                            reason=f"nest depth limit exceeded: {depth}>{self.max_nesting_depth}",
                            run_id=run_id,
                        )
                except ArchRecoverError as exc:
                    self._log_error(
                        "嵌套深度超限隔离失败：" + exc.message,
                        archive_id=nested_id,
                    )
                warning = (
                    f"嵌套深度超限 {depth}>{self.max_nesting_depth}，已隔离：{finding.relative_path}"
                )
                self._log("WARNING", warning, archive_id=nested_id)
                self._publish(WarningRaised(code="NEST_DEPTH_EXCEEDED", message=warning))
            else:
                self._log(
                    "INFO",
                    "嵌套包已登记进队列",
                    archive_id=nested_id,
                    parent_archive_id=parent_archive_id,
                    depth=depth,
                    relative_path=finding.relative_path,
                )
        return nested_ids


__all__ = [
    "STAGING_DIR_NAME",
    "PROCESSED_DIR_NAME",
    "DEFAULT_SPACE_MARGIN_BYTES",
    "FULL_PATH_BUDGET",
    "MAX_NESTING_DEPTH_DEFAULT",
    "RenameRecord",
    "PostprocessResult",
    "PostprocessSummary",
    "Postprocessor",
    "normalize_key",
    "sanitize_component",
    "is_safe_archive_entry",
    "archive_base_name",
    "verify_tree",
    "is_7z_folder_entry",
    "plan_extracted_files",
    "check_disk_space",
    "send_to_recycle_bin",
    "delete_original_paths",
    "resolve_output_directory",
    "cleanup_empty_output_directory",
]
