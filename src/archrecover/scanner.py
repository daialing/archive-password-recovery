"""递归扫描、分卷归组、清单报告与状态库登记。

识别认魔数不认扩展名；不跟随符号链接/目录联接；跳过脚本自身运行与工具目录。
扫描先产出清单报告，再按需登记入 StateStore；重复副本按指纹初步合并。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Collection, Iterable, Sequence

from .domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    QuarantineReason,
)
from .errors import ArchRecoverError, ProbeError
from .events import ArchiveDiscovered, ArchiveQuarantined, ScanProgress
from .fingerprint import (
    compute_file_fingerprint,
    compute_group_fingerprint,
)
from .probe import (
    detect_magic_format,
    direct_only_codecs,
    format_hint_from_name,
    probe_archive_paths,
    read_head_bytes,
)

SCRIPT_SKIP_DIRS = frozenset({"data", "tools", "logs", "pass", "inbox"})
ARCHIVE_SUFFIXES = frozenset({".zip", ".zipx", ".rar", ".7z"})
_DATE_SUBFOLDER_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:_\d{6}(?:-\d+)?)?$"
)

_PATTERN_EXT_001 = re.compile(r"^(?P<base>.+)\.(?P<ext>7z|zip|rar)\.(?P<num>\d{3})$", re.I)
_PATTERN_PART_RAR = re.compile(r"^(?P<base>.+)\.part(?P<num>\d+)\.rar$", re.I)
_PATTERN_OLD_RAR = re.compile(r"^(?P<base>.+)\.r(?P<num>\d{2})$", re.I)
_PATTERN_OLD_ZIP = re.compile(r"^(?P<base>.+)\.z(?P<num>\d{2})$", re.I)
_PATTERN_GENERIC_001 = re.compile(r"^(?P<base>.+)\.(?P<num>\d{3})$")

_QUARANTINE_LABELS = {
    "UNSUPPORTED_FORMAT": "不支持的格式",
    "UNSUPPORTED_ENCRYPTION": "不支持的加密",
    "CORRUPTED": "损坏",
    "MISSING_VOLUME": "缺卷",
    "FALSE_NEGATIVE_RISK": "假阴性风险",
    "UNSUPPORTED_CODEC": "不支持的 codec",
    "OTHER": "其他",
}


def _lightweight_fingerprint(path: Path, head: bytes) -> str:
    """非归档/无魔数文件只用文件头与大小算轻量指纹，禁止全文件哈希。"""
    hasher = hashlib.sha256()
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    hasher.update(b"head-v1\x00")
    hasher.update(size.to_bytes(8, "big"))
    hasher.update(head)
    return "head-v1:" + hasher.hexdigest()


@dataclass(frozen=True, slots=True)
class VolumeNameInfo:
    group_key: str
    index: int
    kind: str
    expected_start: int
    format_hint: ArchiveFormat | None = None


@dataclass(frozen=True, slots=True)
class VolumeGroup:
    key: str
    kind: str
    expected_start: int
    paths: tuple[Path, ...]
    indices: tuple[int, ...]
    missing_indices: tuple[int, ...]
    duplicate_indices: tuple[int, ...]
    format_hint: ArchiveFormat | None = None

    @property
    def is_complete(self) -> bool:
        return not self.missing_indices and not self.duplicate_indices

    @property
    def primary_path(self) -> Path:
        return self.paths[0]


@dataclass(frozen=True, slots=True)
class ScanFinding:
    info: ArchiveInfo
    primary_path: Path
    relative_path: str
    no_suffix: bool
    volume_group: VolumeGroup | None = None
    detail: str = ""

    def to_dict(self, root: Path | None = None) -> dict[str, Any]:
        data = self.info.to_dict()
        data.update(
            {
                "primary_path": str(self.primary_path),
                "relative_path": self.relative_path,
                "no_suffix": self.no_suffix,
                "detail": self.detail,
            }
        )
        if self.volume_group is not None:
            data["volume_group"] = {
                "key": self.volume_group.key,
                "paths": [str(path) for path in self.volume_group.paths],
                "indices": list(self.volume_group.indices),
                "missing_indices": list(self.volume_group.missing_indices),
                "duplicate_indices": list(self.volume_group.duplicate_indices),
            }
        return data


@dataclass(frozen=True, slots=True)
class ScanResult:
    root: Path
    total_files_seen: int
    findings: tuple[ScanFinding, ...]
    skipped_directories: tuple[str, ...] = ()
    permission_errors: tuple[str, ...] = ()
    duplicate_groups: tuple[tuple[str, ...], ...] = ()
    cancelled: bool = False
    registered_archive_ids: tuple[str, ...] = ()

    def summary(self) -> dict[str, Any]:
        format_distribution: dict[str, int] = {}
        quarantine_reasons: dict[str, int] = {}
        no_suffix_count = 0
        extension_mismatch_count = 0
        volume_groups = 0
        incomplete_volume_groups = 0
        duplicate_count = sum(max(0, len(group) - 1) for group in self.duplicate_groups)
        unencrypted_count = 0
        quarantined_count = 0
        for finding in self.findings:
            info = finding.info
            format_distribution[info.format.value] = (
                format_distribution.get(info.format.value, 0) + 1
            )
            if finding.no_suffix:
                no_suffix_count += 1
            if info.extension_mismatch:
                extension_mismatch_count += 1
            if finding.volume_group is not None:
                volume_groups += 1
                if not finding.volume_group.is_complete:
                    incomplete_volume_groups += 1
            if info.quarantine_reason is not None:
                quarantined_count += 1
                key = info.quarantine_reason.value
                quarantine_reasons[key] = quarantine_reasons.get(key, 0) + 1
            if info.encryption.value == "NONE":
                unencrypted_count += 1
        return {
            "root": str(self.root),
            "total_files_seen": self.total_files_seen,
            "archive_count": len(self.findings),
            "format_distribution": format_distribution,
            "no_suffix_count": no_suffix_count,
            "extension_mismatch_count": extension_mismatch_count,
            "volume_group_count": volume_groups,
            "incomplete_volume_group_count": incomplete_volume_groups,
            "duplicate_count": duplicate_count,
            "duplicate_groups": [list(group) for group in self.duplicate_groups],
            "quarantined_count": quarantined_count,
            "quarantine_reasons": quarantine_reasons,
            "unencrypted_count": unencrypted_count,
            "skipped_directories": list(self.skipped_directories),
            "permission_errors": list(self.permission_errors),
            "cancelled": bool(self.cancelled),
            "entries": [
                finding.to_dict(self.root) for finding in self.findings
            ],
        }

    def to_dict(self) -> dict[str, Any]:
        return self.summary()


def parse_volume_name(path: Path | str) -> VolumeNameInfo | None:
    name = Path(path).name
    match = _PATTERN_EXT_001.match(name)
    if match:
        base = match.group("base")
        ext = match.group("ext").lower()
        index = int(match.group("num"))
        hint = {
            "zip": ArchiveFormat.ZIP,
            "rar": ArchiveFormat.RAR3,
            "7z": ArchiveFormat.SEVEN_ZIP,
        }[ext]
        return VolumeNameInfo(
            group_key=f"{base.lower()}.{ext}",
            index=index,
            kind=ext,
            expected_start=1,
            format_hint=hint,
        )
    match = _PATTERN_PART_RAR.match(name)
    if match:
        base = match.group("base")
        index = int(match.group("num"))
        return VolumeNameInfo(
            group_key=f"{base.lower()}.rar",
            index=index,
            kind="rar_part",
            expected_start=1,
            format_hint=ArchiveFormat.RAR3,
        )
    match = _PATTERN_OLD_RAR.match(name)
    if match:
        base = match.group("base")
        index = int(match.group("num")) + 1
        return VolumeNameInfo(
            group_key=f"{base.lower()}.rar",
            index=index,
            kind="rar_old",
            expected_start=0,
            format_hint=ArchiveFormat.RAR3,
        )
    match = _PATTERN_OLD_ZIP.match(name)
    if match:
        base = match.group("base")
        # 旧式分卷 ZIP：.z01 是首卷（1-based），.zip 是末卷（index 最大）
        index = int(match.group("num"))
        return VolumeNameInfo(
            group_key=f"{base.lower()}.zip",
            index=index,
            kind="zip_old",
            expected_start=1,
            format_hint=ArchiveFormat.ZIP,
        )
    match = _PATTERN_GENERIC_001.match(name)
    if match:
        base = match.group("base")
        index = int(match.group("num"))
        return VolumeNameInfo(
            group_key=base.lower(),
            index=index,
            kind="numbered",
            expected_start=1,
            format_hint=None,
        )
    return None


def group_volume_files(
    paths: Sequence[Path | str],
) -> tuple[list[VolumeGroup], list[Path]]:
    normalized = [Path(item) for item in paths]
    named_infos: dict[Path, VolumeNameInfo] = {}
    buckets: dict[str, list[tuple[int, Path, VolumeNameInfo]]] = {}
    for path in normalized:
        info = parse_volume_name(path)
        if info is None:
            continue
        named_infos[path] = info
        buckets.setdefault(info.group_key, []).append((info.index, path, info))

    # 老式 .rar/.r00 与 .zip/.z01 的主卷补入分组
    consumed: set[Path] = set(path for path in named_infos)
    for path in normalized:
        if path in named_infos:
            continue
        lower = path.name.lower()
        if lower.endswith(".rar"):
            key = lower
            entries = buckets.get(key)
            if entries and entries[0][2].kind == "rar_old":
                buckets[key].append((0, path, VolumeNameInfo(key, 0, "rar_main", 0, ArchiveFormat.RAR3)))
                consumed.add(path)
        elif lower.endswith(".zip"):
            key = lower
            entries = buckets.get(key)
            if entries and entries[0][2].kind == "zip_old":
                # 旧式 .zip 主文件是末卷：排序必须 .z01 < .z02 < ... < .zip
                main_index = max(item[0] for item in entries) + 1
                buckets[key].append(
                    (main_index, path, VolumeNameInfo(key, main_index, "zip_main", 1, ArchiveFormat.ZIP))
                )
                consumed.add(path)

    groups: list[VolumeGroup] = []
    for key in sorted(buckets):
        entries = sorted(buckets[key], key=lambda item: (item[0], str(item[1]).lower()))
        group_kind = entries[0][2].kind
        if group_kind == "zip_old":
            old_entries = [item for item in entries if item[2].kind == "zip_old"]
            main_entries = [item for item in entries if item[2].kind == "zip_main"]
            if main_entries:
                total_missing_est = _old_zip_missing_tail_count(
                    [item[1] for item in old_entries], main_entries[0][1]
                )
                old_indices = {item[0] for item in old_entries}
                known_prefix_missing = max(0, max(old_indices) - len(old_indices))
                missing_tail = max(0, total_missing_est - known_prefix_missing)
                if missing_tail > 0:
                    old_main = main_entries[0]
                    new_index = old_main[0] + missing_tail
                    entries = [
                        item for item in entries if item[2].kind != "zip_main"
                    ]
                    entries.append(
                        (
                            new_index,
                            old_main[1],
                            VolumeNameInfo(
                                old_main[2].group_key,
                                new_index,
                                "zip_main",
                                1,
                                ArchiveFormat.ZIP,
                            ),
                        )
                    )
                    entries.sort(key=lambda item: (item[0], str(item[1]).lower()))
        indices = [item[0] for item in entries]
        seen: set[int] = set()
        duplicates: set[int] = set()
        for index in indices:
            if index in seen:
                duplicates.add(index)
            seen.add(index)
        expected_start = entries[0][2].expected_start
        group_kind = entries[0][2].kind
        if indices:
            max_index = max(indices)
            if group_kind == "zip_old" and not any(
                item[2].kind == "zip_main" for item in entries
            ):
                # 旧式分卷 ZIP 缺少末卷 .zip：在末卷位置记一个缺卷号（index 最大）
                missing = tuple(
                    index
                    for index in range(expected_start, max_index + 2)
                    if index not in seen
                )
            else:
                missing = tuple(
                    index
                    for index in range(expected_start, max_index + 1)
                    if index not in seen
                )
        else:
            missing = ()
        group = VolumeGroup(
            key=key,
            kind=group_kind,
            expected_start=expected_start,
            paths=tuple(item[1] for item in entries),
            indices=tuple(indices),
            missing_indices=missing,
            duplicate_indices=tuple(sorted(duplicates)),
            format_hint=next(
                (item[2].format_hint for item in entries if item[2].format_hint is not None),
                None,
            ),
        )
        groups.append(group)

    grouped_paths = set(consumed)
    for group in groups:
        grouped_paths.update(group.paths)
    singles = [path for path in normalized if path not in grouped_paths]
    return groups, singles


def _zip_old_volume_label(group: VolumeGroup, index: int) -> str:
    base = group.key[:-4] if group.key.lower().endswith(".zip") else group.key
    main_index: int | None = None
    for path, entry_index in zip(group.paths, group.indices):
        if not _PATTERN_OLD_ZIP.match(path.name):
            main_index = entry_index
    if main_index is not None and index == main_index:
        return f"{base}.zip"
    if main_index is None and index == max(group.indices) + 1:
        return f"{base}.zip"
    return f"{base}.z{index:02d}"


def _missing_volume_labels(group: VolumeGroup) -> tuple[str, ...]:
    if group.kind == "zip_old":
        return tuple(_zip_old_volume_label(group, index) for index in group.missing_indices)
    return tuple(str(index) for index in group.missing_indices)


def _old_zip_missing_tail_count(old_volumes: Sequence[Path], main_volume: Path) -> int:
    """根据旧式 ZIP 末卷 EOCD 的中央目录偏移与实际总分卷大小差，估算缺失的卷总数。

    只在 EOCD 可用且差额为正时返回估算值；结构不符/zip64 返回 0（不误报）。
    """
    sizes: list[int] = []
    try:
        for path in old_volumes:
            sizes.append(int(path.stat().st_size))
        main_size = int(main_volume.stat().st_size)
    except OSError:
        return 0
    if not sizes:
        return 0
    actual_total = sum(sizes) + main_size
    try:
        with main_volume.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            read_len = min(size, 65557)
            handle.seek(size - read_len)
            tail = handle.read(read_len)
    except OSError:
        return 0
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        return 0
    cd_size, cd_offset, comment_len = struct.unpack("<IIH", tail[pos + 12 : pos + 22])
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        return 0
    expected_total = cd_offset + cd_size + 22 + comment_len
    deficit = expected_total - actual_total
    if deficit <= 0:
        return 0
    full_chunk = max(sizes)
    if full_chunk <= 0:
        return 1
    return max(1, int(round(deficit / full_chunk)))


def _is_link_or_junction(path: Path, entry: os.DirEntry[str] | None = None) -> bool:
    try:
        if entry is not None and entry.is_symlink():
            return True
        if path.is_symlink():
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if is_junction is not None and is_junction(path):
            return True
    except OSError:
        return True
    return False


def _should_skip_directory(path: Path, project_root: Path) -> bool:
    try:
        root_text = os.path.normcase(os.path.abspath(str(project_root)))
        path_text = os.path.normcase(os.path.abspath(str(path)))
    except OSError:
        return False
    if path_text == root_text:
        return False
    prefix = root_text + os.sep
    if not path_text.startswith(prefix):
        return False
    relative = path_text[len(prefix) :]
    first = relative.split(os.sep, 1)[0]
    return first in SCRIPT_SKIP_DIRS


def _should_skip_excluded_directory(
    path: Path, exclude_dirs: Sequence[Path], scan_root: Path
) -> str | None:
    try:
        resolved_path = os.path.normcase(os.path.abspath(str(path)))
        resolved_root = os.path.normcase(os.path.abspath(str(scan_root)))
    except OSError:
        resolved_path = str(path)
        resolved_root = str(scan_root)
    if resolved_path != resolved_root and _DATE_SUBFOLDER_RE.match(path.name):
        return "日期时间子文件夹"
    for excluded in exclude_dirs:
        try:
            excluded_text = os.path.normcase(os.path.abspath(str(excluded)))
        except OSError:
            continue
        if resolved_path == resolved_root:
            continue
        if resolved_path == excluded_text or resolved_path.startswith(
            excluded_text + os.sep
        ):
            return "解压目录"
    return None


def _archive_like_suffix(path: Path) -> bool:
    if parse_volume_name(path) is not None:
        return True
    return path.suffix.lower() in ARCHIVE_SUFFIXES


def _extension_flags(path: Path, fmt: ArchiveFormat, *, is_group: bool = False, key: str = "") -> tuple[bool, bool]:
    """返回 (no_suffix, extension_mismatch)。"""
    if is_group and key:
        lower_key = key
        suffix = Path(lower_key).suffix.lower()
        if not suffix:
            return False, False
        if suffix in (".rar",) and fmt in (ArchiveFormat.RAR3, ArchiveFormat.RAR5):
            return False, False
        expected = {
            ".zip": ArchiveFormat.ZIP,
            ".zipx": ArchiveFormat.ZIP,
            ".rar": ArchiveFormat.RAR3,
            ".7z": ArchiveFormat.SEVEN_ZIP,
        }.get(suffix)
        if expected is None:
            return False, True
        return False, fmt != expected
    suffix = path.suffix.lower()
    if not suffix:
        return True, False
    if suffix in (".rar",) and fmt in (ArchiveFormat.RAR3, ArchiveFormat.RAR5):
        return False, False
    expected = {
        ".zip": ArchiveFormat.ZIP,
        ".zipx": ArchiveFormat.ZIP,
        ".rar": ArchiveFormat.RAR3,
        ".7z": ArchiveFormat.SEVEN_ZIP,
    }.get(suffix)
    if expected is None:
        return False, True
    return False, fmt != expected


def _format_for_group_hint(group: VolumeGroup) -> ArchiveFormat | None:
    if group.format_hint is not None:
        return group.format_hint
    return format_hint_from_name(group.key)


def _build_finding_for_paths(
    paths: Sequence[Path] | Path | str,
    root: Path,
    *,
    volume_group: VolumeGroup | None = None,
    format_hint: ArchiveFormat | None = None,
    supported_codecs: Collection[str] | None = None,
) -> ScanFinding | None:
    if isinstance(paths, (str, Path)):
        normalized = [Path(paths)]
    else:
        normalized = [Path(path) for path in paths]
    first = normalized[0]
    head = read_head_bytes(first, 32)
    detected = detect_magic_format(head)
    if volume_group is not None:
        if (
            detected is None
            and volume_group.format_hint is None
            and not _archive_like_suffix(first)
            and not volume_group.missing_indices
        ):
            return None
    else:
        if detected is None and not _archive_like_suffix(first):
            return None

    if detected is None:
        # 无魔数：只按文件头+大小做轻量指纹，不对普通文件做全文件哈希
        fingerprint = _lightweight_fingerprint(first, head)
    elif volume_group is not None:
        if len(normalized) == 1:
            fingerprint = compute_file_fingerprint(normalized[0])
        else:
            fingerprint = compute_group_fingerprint(normalized)
    else:
        fingerprint = compute_file_fingerprint(first)

    hint = format_hint
    if volume_group is not None:
        hint = hint or _format_for_group_hint(volume_group)
    probe_info = probe_archive_paths(
        normalized,
        archive_id=str(uuid.uuid4()),
        fingerprint=fingerprint,
        extension_mismatch=False,
        missing_indices=volume_group.missing_indices if volume_group else (),
        duplicate_indices=volume_group.duplicate_indices if volume_group else (),
        format_hint=hint,
        supported_codecs=supported_codecs,
    )
    if volume_group is not None:
        no_suffix = False
        _, extension_mismatch = _extension_flags(
            first,
            probe_info.format,
            is_group=True,
            key=volume_group.key,
        )
    else:
        no_suffix, extension_mismatch = _extension_flags(first, probe_info.format)
    info = ArchiveInfo(
        archive_id=probe_info.archive_id,
        paths=probe_info.paths,
        format=probe_info.format,
        encryption=probe_info.encryption,
        header_encrypted=probe_info.header_encrypted,
        codec_ids=probe_info.codec_ids,
        total_size=probe_info.total_size,
        unpacked_size=probe_info.unpacked_size,
        file_count=probe_info.file_count,
        fingerprint=probe_info.fingerprint,
        extension_mismatch=extension_mismatch,
        quarantine_reason=probe_info.quarantine_reason,
    )
    try:
        relative = first.relative_to(root).as_posix()
    except ValueError:
        relative = str(first)
    detail = ""
    if volume_group is not None and volume_group.missing_indices:
        detail = "缺卷：" + ", ".join(_missing_volume_labels(volume_group))
    elif volume_group is not None and volume_group.duplicate_indices:
        detail = "重号卷：" + ", ".join(str(index) for index in volume_group.duplicate_indices)
    if probe_info.quarantine_reason is not None:
        reason_label = _QUARANTINE_LABELS.get(
            probe_info.quarantine_reason.value, probe_info.quarantine_reason.value
        )
        third = direct_only_codecs(probe_info.codec_ids)
        reason_text = f"隔离：{reason_label}"
        if third:
            reason_text += "（" + ",".join(third) + "，当前 7z 不支持）"
        detail = (detail + "；" if detail else "") + reason_text
    elif probe_info.quarantine_reason is None:
        third = direct_only_codecs(probe_info.codec_ids)
        if third:
            detail = (detail + "；" if detail else "") + (
                "仅直试（第三方 codec/非标准加密：" + ",".join(third) + "）"
            )
    return ScanFinding(
        info=info,
        primary_path=first,
        relative_path=relative,
        no_suffix=no_suffix,
        volume_group=volume_group,
        detail=detail,
    )


def _default_scan_workers() -> int:
    logical = max(1, int(os.cpu_count() or 1))
    return max(1, logical - 2)


def _collect_files_parallel(
    scan_root: Path,
    project_root_path: Path,
    excluded_paths: Sequence[Path],
    worker_count: int,
    event_bus: Any | None,
    runlog: Any | None,
    *,
    cancel_event: threading.Event | None = None,
    worker_scanned: list[int] | None = None,
    worker_discovered: list[int] | None = None,
) -> tuple[list[Path], list[str], list[str], int, bool]:
    files: list[Path] = []
    skipped_dirs: list[str] = []
    permission_errors: list[str] = []
    lock = threading.Lock()
    condition = threading.Condition()
    stack: list[Path] = [scan_root]
    pending = 1
    last_progress = {"mono": 0.0}
    if worker_scanned is None:
        worker_scanned = [0] * worker_count
    if worker_discovered is None:
        worker_discovered = [0] * worker_count
    cancelled = {"value": False}

    def cancel_requested() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    def publish(current_path: Path | None, worker_index: int) -> None:
        if event_bus is None:
            return
        idx = max(0, min(len(worker_scanned) - 1, worker_index - 1))
        with lock:
            scanned_total = len(files)
            discovered_total = sum(worker_discovered)
            w_scanned = int(worker_scanned[idx])
            w_disc = int(worker_discovered[idx])
        event_bus.publish(
            ScanProgress(
                root=scan_root,
                scanned=scanned_total,
                discovered=discovered_total,
                current_path=current_path,
                worker_id=str(worker_index),
                worker_scanned=w_scanned,
                worker_discovered=w_disc,
            )
        )

    def abort_all() -> None:
        cancelled["value"] = True
        with condition:
            stack.clear()
            pending = 0
            condition.notify_all()

    def worker(worker_index: int) -> None:
        nonlocal pending
        worker_id = str(worker_index)
        idx = worker_index - 1
        last_path: Path | None = None
        try:
            while True:
                if cancel_requested():
                    abort_all()
                    return
                with condition:
                    while not stack and pending > 0 and not cancel_requested():
                        condition.wait(timeout=0.02)
                    if cancel_requested():
                        cancelled["value"] = True
                        stack.clear()
                        pending = 0
                        condition.notify_all()
                        return
                    if not stack and pending == 0:
                        return
                    current = stack.pop()
                new_dirs: list[Path] = []
                try:
                    entries = list(os.scandir(current))
                except OSError as exc:
                    with lock:
                        permission_errors.append(f"{current}: {exc}")
                    if runlog is not None:
                        runlog.log(
                            "WARNING",
                            "scanner",
                            "目录无权限或不可读，跳过",
                            path=str(current),
                            error=str(exc),
                        )
                    entries = []
                else:
                    entries.sort(key=lambda entry: entry.name.lower())
                for entry in entries:
                    if cancel_requested():
                        abort_all()
                        return
                    path = Path(entry.path)
                    if _is_link_or_junction(path, entry):
                        continue
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                        is_file = entry.is_file(follow_symlinks=False)
                    except OSError as exc:
                        with lock:
                            permission_errors.append(f"{path}: {exc}")
                        continue
                    if is_dir:
                        excluded_reason = _should_skip_excluded_directory(
                            path, excluded_paths, scan_root
                        )
                        if excluded_reason is not None:
                            with lock:
                                skipped_dirs.append(str(path))
                            if runlog is not None:
                                runlog.log(
                                    "INFO",
                                    "scanner",
                                    "跳过排除目录",
                                    path=str(path),
                                    reason=excluded_reason,
                                )
                            continue
                        if _should_skip_directory(path, project_root_path):
                            with lock:
                                skipped_dirs.append(str(path))
                            if runlog is not None:
                                runlog.log(
                                    "INFO",
                                    "scanner",
                                    "跳过脚本自身目录",
                                    path=str(path),
                                )
                            continue
                        new_dirs.append(path)
                    elif is_file:
                        should_publish = False
                        with lock:
                            files.append(path)
                            if 0 <= idx < len(worker_scanned):
                                worker_scanned[idx] += 1
                            count_now = len(files)
                            now_mono = time.monotonic()
                            if (
                                count_now <= 2
                                or count_now % 200 == 0
                                or now_mono - last_progress["mono"] >= 0.15
                            ):
                                last_progress["mono"] = now_mono
                                should_publish = True
                        last_path = path
                        if should_publish:
                            publish(path, worker_index)
                if cancel_requested():
                    abort_all()
                    return
                with condition:
                    stack.extend(new_dirs)
                    pending = pending - 1 + len(new_dirs)
                    condition.notify_all()
        finally:
            if not cancel_requested() and not cancelled["value"]:
                publish(last_path, worker_index)

    if worker_count <= 1:
        worker(1)
    else:
        threads = [
            threading.Thread(
                target=worker,
                args=(index,),
                name=f"scan-dir-{index}",
                daemon=True,
            )
            for index in range(1, worker_count + 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    return (
        files,
        skipped_dirs,
        permission_errors,
        worker_count,
        bool(cancelled["value"] or cancel_requested()),
    )


def _reconcile_rescanned_archive(
    store: Any,
    archive_id: str,
    info: ArchiveInfo,
    finding: ScanFinding,
    runlog: Any | None,
    run_id: str | None,
) -> str | None:
    """同路径同指纹重扫后的状态自洽：隔离/失败归档重新探针，可恢复时合法迁移。

    探针字段（含 quarantine_reason）已在 register_or_merge_archive 中刷新；
    这里只负责状态迁移：QUARANTINED/FAILED --(环境变化可恢复)--> READY；
    FAILED --(探针判定隔离)--> QUARANTINED；READY/CRACKING --(环境退化)--> QUARANTINED。
    """
    row = store.get_archive(archive_id)
    if row is None:
        return None
    status = str(row["status"])
    reason = info.quarantine_reason
    try:
        if status in (
            ArchiveStatus.QUARANTINED.value,
            ArchiveStatus.FAILED.value,
        ):
            if reason is None:
                store.transition_archive(
                    archive_id,
                    ArchiveStatus.READY,
                    reason="rescan: quarantine resolved",
                    run_id=run_id,
                )
                if runlog is not None:
                    runlog.log(
                        "INFO",
                        "scanner",
                        f"重扫解封：{finding.primary_path.name} 环境变化后可恢复，重新进入待破解队列",
                        archive_id=archive_id,
                        stage="scan",
                        name=finding.primary_path.name,
                        path=str(finding.primary_path),
                        previous_status=status,
                    )
                return ArchiveStatus.READY.value
            if status == ArchiveStatus.FAILED.value:
                store.transition_archive(
                    archive_id,
                    ArchiveStatus.QUARANTINED,
                    reason=f"rescan quarantine: {reason.value}",
                    run_id=run_id,
                )
                return ArchiveStatus.QUARANTINED.value
            return status
        if status in (
            ArchiveStatus.READY.value,
            ArchiveStatus.CRACKING.value,
        ) and reason is not None:
            store.transition_archive(
                archive_id,
                ArchiveStatus.QUARANTINED,
                reason=f"scan quarantine: {reason.value}",
                run_id=run_id,
            )
            if runlog is not None:
                reason_label = _QUARANTINE_LABELS.get(reason.value, reason.value)
                runlog.log(
                    "WARNING",
                    "scanner",
                    f"重扫隔离：{finding.primary_path.name}（{reason_label}）",
                    archive_id=archive_id,
                    stage="scan",
                    quarantine_reason=reason.value,
                )
            return ArchiveStatus.QUARANTINED.value
    except ArchRecoverError as exc:
        if runlog is not None:
            runlog.log(
                "WARNING",
                "scanner",
                "重扫状态迁移失败：" + exc.message,
                archive_id=archive_id,
                stage="scan",
            )
    return status


def _publish_archive_events(
    event_bus: Any | None,
    info: ArchiveInfo,
    finding: ScanFinding,
    *,
    include_quarantined: bool = False,
) -> None:
    """登记后发布归档发现/隔离事件：看板未解/隔离计数与动态行由此驱动。"""
    if event_bus is None:
        return
    paths = tuple(info.paths)
    event_bus.publish(
        ArchiveDiscovered(
            archive_id=info.archive_id,
            paths=paths,
            format=info.format,
            encryption=info.encryption,
            total_size=info.total_size,
            fingerprint=info.fingerprint,
        )
    )
    if include_quarantined and info.quarantine_reason is not None:
        reason_label = _QUARANTINE_LABELS.get(
            info.quarantine_reason.value, info.quarantine_reason.value
        )
        event_bus.publish(
            ArchiveQuarantined(
                archive_id=info.archive_id,
                paths=paths,
                reason=info.quarantine_reason,
                detail=finding.detail or reason_label,
            )
        )


def _publish_quarantine_event(
    event_bus: Any | None,
    info: ArchiveInfo,
    finding: ScanFinding,
) -> None:
    if event_bus is None or info.quarantine_reason is None:
        return
    reason_label = _QUARANTINE_LABELS.get(
        info.quarantine_reason.value, info.quarantine_reason.value
    )
    event_bus.publish(
        ArchiveQuarantined(
            archive_id=info.archive_id,
            paths=tuple(info.paths),
            reason=info.quarantine_reason,
            detail=finding.detail or reason_label,
        )
    )


def scan_directory(
    root: Path | str,
    *,
    project_root: Path | str | None = None,
    store: Any | None = None,
    runlog: Any | None = None,
    run_id: str | None = None,
    event_bus: Any | None = None,
    exclude_dirs: Sequence[Path | str] = (),
    worker_count: int | None = None,
    supported_codecs: Collection[str] | None = None,
    cancel_event: threading.Event | None = None,
) -> ScanResult:
    scan_root = Path(root)
    excluded_paths = tuple(Path(item) for item in exclude_dirs if str(item))
    if not scan_root.exists() or not scan_root.is_dir():
        raise ProbeError(
            f"扫描根目录不存在或不是目录：{scan_root}",
            code="SCAN_ROOT_INVALID",
            details={"root": str(scan_root)},
        )
    if project_root is None:
        project_root = Path(__file__).resolve().parents[2]
    project_root_path = Path(project_root)
    workers = max(1, int(worker_count)) if worker_count is not None else _default_scan_workers()
    worker_scanned = [0] * workers
    worker_discovered = [0] * workers

    def is_cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    files, skipped_dirs, permission_errors, workers, cancelled = _collect_files_parallel(
        scan_root,
        project_root_path,
        excluded_paths,
        workers,
        event_bus,
        runlog,
        cancel_event=cancel_event,
        worker_scanned=worker_scanned,
        worker_discovered=worker_discovered,
    )
    if cancelled or is_cancelled():
        if runlog is not None:
            runlog.log(
                "WARNING",
                "scanner",
                "扫描被用户取消，目录队列丢弃，未登记任何结果",
                stage="scan",
                scanned=len(files),
                worker_count=workers,
            )
        return ScanResult(
            root=scan_root,
            total_files_seen=len(files),
            findings=(),
            skipped_directories=tuple(sorted(skipped_dirs)),
            permission_errors=tuple(permission_errors),
            cancelled=True,
        )
    files.sort(key=lambda path: os.path.normcase(str(path)))

    groups, singles = group_volume_files(files)
    tasks: list[tuple[str, Any]] = [("group", group) for group in groups] + [
        ("single", path) for path in singles
    ]

    def classify(task: tuple[str, Any]) -> ScanFinding | None:
        kind, payload = task
        if kind == "group":
            return _build_finding_for_paths(
                payload.paths,
                scan_root,
                volume_group=payload,
                supported_codecs=supported_codecs,
            )
        return _build_finding_for_paths(
            payload,
            scan_root,
            supported_codecs=supported_codecs,
        )

    findings: list[ScanFinding] = []
    lock = threading.Lock()
    last_classify_publish = {"mono": 0.0}
    done_count = {"value": 0}
    next_index = {"value": 0}
    total_tasks = len(tasks)

    def publish_worker(worker_index: int, current_path: Path | None, *, force: bool = False) -> None:
        if event_bus is None:
            return
        idx = max(0, min(workers - 1, worker_index - 1))
        now_mono = time.monotonic()
        with lock:
            done_now = int(done_count["value"])
            if not (
                force
                or done_now <= 2
                or done_now % 100 == 0
                or now_mono - last_classify_publish["mono"] >= 0.15
                or done_now == total_tasks
            ):
                return
            last_classify_publish["mono"] = now_mono
            discovered_total = sum(worker_discovered)
            w_scanned = int(worker_scanned[idx])
            w_disc = int(worker_discovered[idx])
        event_bus.publish(
            ScanProgress(
                root=scan_root,
                scanned=len(files),
                discovered=discovered_total,
                current_path=current_path or (files[-1] if files else scan_root),
                worker_id=str(worker_index),
                worker_scanned=w_scanned,
                worker_discovered=w_disc,
            )
        )

    def record_finding(finding: ScanFinding | None, worker_index: int) -> None:
        if finding is not None:
            with lock:
                findings.append(finding)
                idx = max(0, min(workers - 1, worker_index - 1))
                worker_discovered[idx] += 1

    if workers <= 1 or total_tasks <= 1:
        for index, task in enumerate(tasks, start=1):
            if is_cancelled():
                break
            try:
                finding = classify(task)
            except Exception as exc:  # 单个文件探针异常不得拖死整扫描
                if runlog is not None:
                    runlog.log(
                        "WARNING",
                        "scanner",
                        "探针异常，跳过该项",
                        task=str(task[1]),
                        error=str(exc),
                    )
                finding = None
            if is_cancelled():
                # 在途探针结果放弃
                break
            record_finding(finding, 1)
            with lock:
                done_count["value"] = index
            publish_worker(
                1,
                finding.primary_path if finding is not None else None,
                force=(index == total_tasks),
            )
    else:
        spawn = max(1, min(workers, total_tasks))

        def probe_worker(worker_index: int) -> None:
            last_path: Path | None = None
            while True:
                if is_cancelled():
                    return
                with lock:
                    index = int(next_index["value"])
                    if index >= total_tasks:
                        break
                    next_index["value"] = index + 1
                task = tasks[index]
                try:
                    finding = classify(task)
                except Exception as exc:
                    if runlog is not None:
                        runlog.log(
                            "WARNING",
                            "scanner",
                            "探针异常，跳过该项",
                            task=str(task[1]),
                            error=str(exc),
                        )
                    finding = None
                if is_cancelled():
                    # 在途探针结果放弃，不登记
                    return
                record_finding(finding, worker_index)
                if finding is not None:
                    last_path = finding.primary_path
                with lock:
                    done_count["value"] += 1
                publish_worker(worker_index, finding.primary_path if finding is not None else last_path)
            if not is_cancelled():
                publish_worker(worker_index, last_path, force=True)

        threads = [
            threading.Thread(
                target=probe_worker,
                args=(index,),
                name=f"scan-probe-{index}",
                daemon=True,
            )
            for index in range(1, spawn + 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    if is_cancelled():
        if runlog is not None:
            runlog.log(
                "WARNING",
                "scanner",
                "扫描被用户取消，放弃在途探针结果",
                stage="scan",
                scanned=len(files),
                classified=len(findings),
            )
        return ScanResult(
            root=scan_root,
            total_files_seen=len(files),
            findings=(),
            skipped_directories=tuple(sorted(skipped_dirs)),
            permission_errors=tuple(permission_errors),
            cancelled=True,
        )
    findings.sort(key=lambda item: os.path.normcase(str(item.primary_path)))

    by_fingerprint: dict[str, list[str]] = {}
    for finding in findings:
        if finding.info.fingerprint in ("", "missing"):
            continue
        by_fingerprint.setdefault(finding.info.fingerprint, []).append(
            finding.relative_path
        )
    duplicate_groups = tuple(
        tuple(paths)
        for paths in by_fingerprint.values()
        if len(paths) > 1
    )

    result = ScanResult(
        root=scan_root,
        total_files_seen=len(files),
        findings=tuple(findings),
        skipped_directories=tuple(sorted(skipped_dirs)),
        permission_errors=tuple(permission_errors),
        duplicate_groups=duplicate_groups,
    )

    merged_duplicates = 0
    canonical_ids: list[str] = []
    event_queue: list[tuple[ArchiveInfo, ScanFinding]] = []
    if store is not None:
        for finding in result.findings:
            info = finding.info
            duplicate_id, original_id = store.register_or_merge_archive(
                info, run_id=run_id
            )
            if original_id is not None:
                if duplicate_id == original_id:
                    # 同一路径同一指纹重复扫描：幂等复用原归档，不新增登记行也不计入重复合并；
                    # 重新探针后可恢复的隔离/失败归档给出合法状态迁移。
                    canonical_ids.append(original_id)
                    _reconcile_rescanned_archive(
                        store, original_id, info, finding, runlog, run_id
                    )
                    current = store.get_archive(original_id)
                    if current is not None and str(current["status"]) in (
                        ArchiveStatus.READY.value,
                        ArchiveStatus.CRACKING.value,
                        ArchiveStatus.QUARANTINED.value,
                    ):
                        event_queue.append((info, finding))
                else:
                    merged_duplicates += 1
                continue
            canonical_ids.append(duplicate_id)
            if info.quarantine_reason is not None:
                store.transition_archive(
                    duplicate_id,
                    ArchiveStatus.QUARANTINED,
                    reason=f"scan quarantine: {info.quarantine_reason.value}",
                    run_id=run_id,
                )
                if runlog is not None:
                    reason_label = _QUARANTINE_LABELS.get(
                        info.quarantine_reason.value, info.quarantine_reason.value
                    )
                    runlog.log(
                        "WARNING",
                        "scanner",
                        f"包已隔离：{finding.primary_path.name}（{reason_label}）",
                        archive_id=duplicate_id,
                        stage="scan",
                        name=finding.primary_path.name,
                        path=str(finding.primary_path),
                        quarantine_reason=info.quarantine_reason.value,
                        detail=finding.detail or reason_label,
                    )
            else:
                store.transition_archive(
                    duplicate_id,
                    ArchiveStatus.READY,
                    reason="scan complete",
                    run_id=run_id,
                )
            event_queue.append((info, finding))
            if runlog is not None:
                runlog.log(
                    "INFO",
                    "scanner",
                    "归档登记",
                    archive_id=duplicate_id,
                    stage="scan",
                    format=info.format.value,
                    encryption=info.encryption.value,
                    quarantine_reason=(
                        info.quarantine_reason.value
                        if info.quarantine_reason is not None
                        else None
                    ),
                    detail=finding.detail or None,
                )
        if runlog is not None and merged_duplicates > 0:
            runlog.log(
                "INFO",
                "scanner",
                f"重复副本已合并（共 {merged_duplicates} 个）",
                stage="scan",
                duplicate_count=merged_duplicates,
            )
        # 先发布全部发现，再发布隔离：动态行最终停留在隔离原因上（含隔离包样本运行时可见）
        for info, finding in event_queue:
            _publish_archive_events(event_bus, info, finding)
        for info, finding in event_queue:
            if info.quarantine_reason is not None:
                _publish_quarantine_event(event_bus, info, finding)

    if runlog is not None:
        summary = result.summary()
        dup_logged = merged_duplicates if store is not None else summary["duplicate_count"]
        runlog.log(
            "INFO",
            "scanner",
            "扫描完成",
            stage="scan",
            total_files_seen=summary["total_files_seen"],
            archive_count=summary["archive_count"],
            quarantined_count=summary["quarantined_count"],
            duplicate_count=dup_logged,
        )
    if canonical_ids:
        result = ScanResult(
            root=result.root,
            total_files_seen=result.total_files_seen,
            findings=result.findings,
            skipped_directories=result.skipped_directories,
            permission_errors=result.permission_errors,
            duplicate_groups=result.duplicate_groups,
            cancelled=result.cancelled,
            registered_archive_ids=tuple(dict.fromkeys(canonical_ids)),
        )
    return result


def write_scan_report(result: ScanResult, path: Path | str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(result.summary(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return target


__all__ = [
    "SCRIPT_SKIP_DIRS",
    "VolumeNameInfo",
    "VolumeGroup",
    "ScanFinding",
    "ScanResult",
    "parse_volume_name",
    "group_volume_files",
    "scan_directory",
    "write_scan_report",
]
