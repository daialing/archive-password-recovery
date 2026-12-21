"""默认候选：pass/ 用户密码本扫描与增量同步。

默认轮次只使用本模块的 PassBook；本模块绝不读取 inbox/、合并密码库或深层候选。
规则：UTF-8（兼容 BOM）、CRLF/LF、只去行尾换行并保留首尾空格、空行跳过、
非法 UTF-8 行逐行计数并报告；候选统一保持 bytes。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

UTF8_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True, slots=True)
class PassFileEntry:
    path: Path
    relative_path: str
    size: int
    mtime_ns: int
    checksum: str
    total_nonempty_lines: int
    candidate_count: int
    invalid_count: int
    invalid_lines: tuple[int, ...]
    candidates: tuple[bytes, ...]

    def to_source_dict(self) -> dict[str, Any]:
        return {
            "kind": "pass",
            "path": str(self.path),
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "entry_count": self.candidate_count,
            "checksum": self.checksum,
        }


@dataclass(frozen=True, slots=True)
class PassScanResult:
    pass_dir: Path
    files: tuple[PassFileEntry, ...]
    changed_files: tuple[str, ...]
    unchanged_files: tuple[str, ...]
    removed_files: tuple[str, ...]
    candidate_count: int
    invalid_count: int

    @property
    def is_empty(self) -> bool:
        return self.candidate_count == 0

    @property
    def metadata(self) -> dict[str, tuple[int, int]]:
        return {str(entry.path): (entry.size, entry.mtime_ns) for entry in self.files}

    def invalid_reports(self) -> list[dict[str, Any]]:
        reports: list[dict[str, Any]] = []
        for entry in self.files:
            if entry.invalid_count:
                reports.append(
                    {
                        "file": entry.relative_path,
                        "invalid_count": entry.invalid_count,
                        "invalid_lines": list(entry.invalid_lines),
                    }
                )
        return reports

    def iter_candidates(self, *, dedup: bool = True) -> Iterator[bytes]:
        seen: set[bytes] = set()
        for entry in self.files:
            for candidate in entry.candidates:
                if dedup:
                    if candidate in seen:
                        continue
                    seen.add(candidate)
                yield candidate

    def to_dict(self) -> dict[str, Any]:
        return {
            "pass_dir": str(self.pass_dir),
            "file_count": len(self.files),
            "files": [entry.relative_path for entry in self.files],
            "changed_files": list(self.changed_files),
            "unchanged_files": list(self.unchanged_files),
            "removed_files": list(self.removed_files),
            "candidate_count": self.candidate_count,
            "invalid_count": self.invalid_count,
            "is_empty": self.is_empty,
        }


def _parse_pass_file(path: Path, pass_dir: Path) -> PassFileEntry:
    raw = path.read_bytes()
    checksum = hashlib.sha256(raw).hexdigest()
    stat = path.stat()
    data = raw[3:] if raw.startswith(UTF8_BOM) else raw
    parts = data.split(b"\n")
    if parts and parts[-1] == b"":
        parts = parts[:-1]
    candidates: list[bytes] = []
    invalid_lines: list[int] = []
    total_nonempty = 0
    for line_number, part in enumerate(parts, start=1):
        line = part[:-1] if part.endswith(b"\r") else part
        if line == b"":
            continue
        total_nonempty += 1
        try:
            line.decode("utf-8")
        except UnicodeDecodeError:
            invalid_lines.append(line_number)
            continue
        candidates.append(line)
    try:
        relative = path.relative_to(pass_dir).as_posix()
    except ValueError:
        relative = path.name
    return PassFileEntry(
        path=path,
        relative_path=relative,
        size=stat.st_size,
        mtime_ns=stat.st_mtime_ns,
        checksum=checksum,
        total_nonempty_lines=total_nonempty,
        candidate_count=len(candidates),
        invalid_count=len(invalid_lines),
        invalid_lines=tuple(invalid_lines),
        candidates=tuple(candidates),
    )


def _discover_txt_files(pass_dir: Path) -> list[Path]:
    if not pass_dir.is_dir():
        return []
    files: list[Path] = []
    for path in pass_dir.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() != ".txt":
            continue
        files.append(path)
    files.sort(key=lambda item: str(item).lower())
    return files


class PassBook:
    """pass/ 用户密码本；增量同步按 mtime_ns + size 判断变化，新增/变更文件优先。"""

    def __init__(self, pass_dir: Path | str) -> None:
        self.pass_dir = Path(pass_dir)
        self._cache: dict[str, PassFileEntry] = {}

    def sync(
        self,
        previous_metadata: Mapping[str, tuple[int, int]] | Mapping[str, Any] | None = None,
    ) -> PassScanResult:
        previous = dict(previous_metadata or {})
        current_files = _discover_txt_files(self.pass_dir)
        current_keys: set[str] = set()
        parsed: dict[str, PassFileEntry] = {}
        changed: list[PassFileEntry] = []
        unchanged: list[PassFileEntry] = []
        for path in current_files:
            key = str(path)
            current_keys.add(key)
            stat = path.stat()
            signature = (stat.st_size, stat.st_mtime_ns)
            cached = self._cache.get(key)
            if cached is not None and (cached.size, cached.mtime_ns) == signature:
                entry = cached
            else:
                entry = _parse_pass_file(path, self.pass_dir)
            parsed[key] = entry
            previous_signature = None
            if key in previous:
                value = previous[key]
                if isinstance(value, tuple) and len(value) == 2:
                    previous_signature = (int(value[0]), int(value[1]))
                elif isinstance(value, Mapping):
                    previous_signature = (
                        int(value.get("size", -1)),
                        int(value.get("mtime_ns", -1)),
                    )
            if previous_signature is not None and previous_signature == signature:
                unchanged.append(entry)
            else:
                changed.append(entry)
        removed = tuple(sorted(key for key in previous if key not in current_keys))
        self._cache = parsed
        ordered = sorted(changed, key=lambda item: item.relative_path.lower()) + sorted(
            unchanged, key=lambda item: item.relative_path.lower()
        )
        candidate_count = sum(entry.candidate_count for entry in ordered)
        invalid_count = sum(entry.invalid_count for entry in ordered)
        return PassScanResult(
            pass_dir=self.pass_dir,
            files=tuple(ordered),
            changed_files=tuple(entry.relative_path for entry in changed),
            unchanged_files=tuple(entry.relative_path for entry in unchanged),
            removed_files=removed,
            candidate_count=candidate_count,
            invalid_count=invalid_count,
        )


__all__ = [
    "UTF8_BOM",
    "PassFileEntry",
    "PassScanResult",
    "PassBook",
]
