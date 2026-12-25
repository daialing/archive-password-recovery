"""inbox/ 字典流式解析：按魔数识别 txt/gz/xz/zst/7z/zip/tar。

候选保持原始字节，不强行 UTF-8 解码；逐行流式读取，大文件不整载入内存。
7z 通过适配器解到临时目录后流式读取，外部程序仍只在适配器模块调用。
"""

from __future__ import annotations

import gzip
import hashlib
import lzma
import shutil
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

from .errors import ArchRecoverError, CandidateSourceError
from .fingerprint import compute_file_fingerprint

UTF8_BOM = b"\xef\xbb\xbf"
MAGIC_GZIP = b"\x1f\x8b"
MAGIC_XZ = b"\xfd7zXZ\x00"
MAGIC_ZSTD = b"\x28\xb5\x2f\xfd"
MAGIC_7Z = b"7z\xbc\xaf\x27\x1c"
MAGIC_ZIP_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
TAR_MAGIC_OFFSET = 257


@dataclass(frozen=True, slots=True)
class InboxSource:
    path: Path
    kind: str
    size: int
    mtime_ns: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "kind": self.kind,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
        }


@dataclass(frozen=True, slots=True)
class InboxScanResult:
    inbox_dir: Path
    sources: tuple[InboxSource, ...]
    candidate_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "inbox_dir": str(self.inbox_dir),
            "sources": [source.to_dict() for source in self.sources],
            "candidate_count": self.candidate_count,
        }


def detect_source_kind(path: Path | str) -> str:
    target = Path(path)
    try:
        with target.open("rb") as handle:
            head = handle.read(512)
    except OSError as exc:
        raise CandidateSourceError(
            f"无法读取字典来源：{target}（{exc}）",
            code="INBOX_READ_FAILED",
            details={"path": str(target)},
        ) from exc
    if head.startswith(MAGIC_GZIP):
        return "gz"
    if head.startswith(MAGIC_XZ):
        return "xz"
    if head.startswith(MAGIC_ZSTD):
        return "zst"
    if head.startswith(MAGIC_7Z):
        return "7z"
    if any(head.startswith(prefix) for prefix in MAGIC_ZIP_PREFIXES):
        return "zip"
    if len(head) >= TAR_MAGIC_OFFSET + 5 and head[TAR_MAGIC_OFFSET : TAR_MAGIC_OFFSET + 5] == b"ustar":
        return "tar"
    return "txt"


def _iter_stream_lines(stream: Any) -> Iterator[bytes]:
    first = True
    for raw_line in stream:
        line = bytes(raw_line)
        if line.endswith(b"\n"):
            line = line[:-1]
        if line.endswith(b"\r"):
            line = line[:-1]
        if first:
            if line.startswith(UTF8_BOM):
                line = line[3:]
            first = False
        if line == b"":
            continue
        yield line


def _iter_plain_bytes(path: Path) -> Iterator[bytes]:
    with path.open("rb") as handle:
        yield from _iter_stream_lines(handle)


def _iter_gzip(path: Path) -> Iterator[bytes]:
    try:
        with gzip.open(path, "rb") as handle:
            yield from _iter_stream_lines(handle)
    except (OSError, EOFError, lzma.LZMAError, zlib.error) as exc:
        raise CandidateSourceError(
            f"gzip 字典解析失败：{path}（{exc}）",
            code="INBOX_GZIP_FAILED",
            details={"path": str(path)},
        ) from exc


def _iter_xz(path: Path) -> Iterator[bytes]:
    try:
        with lzma.open(path, "rb") as handle:
            yield from _iter_stream_lines(handle)
    except (OSError, EOFError, lzma.LZMAError, zlib.error) as exc:
        raise CandidateSourceError(
            f"xz 字典解析失败：{path}（{exc}）",
            code="INBOX_XZ_FAILED",
            details={"path": str(path)},
        ) from exc


def _iter_zstd(path: Path) -> Iterator[bytes]:
    try:
        from compression import zstd as zstd_module
    except ImportError as exc:
        raise CandidateSourceError(
            "当前 Python 标准库没有 compression.zstd",
            code="INBOX_ZSTD_UNAVAILABLE",
        ) from exc
    try:
        with zstd_module.open(path, "rb") as handle:
            yield from _iter_stream_lines(handle)
    except (OSError, EOFError, zstd_module.ZstdError) as exc:
        raise CandidateSourceError(
            f"zstd 字典解析失败：{path}（{exc}）",
            code="INBOX_ZSTD_FAILED",
            details={"path": str(path)},
        ) from exc


def _iter_zip(path: Path) -> Iterator[bytes]:
    try:
        with zipfile.ZipFile(path, "r") as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                with archive.open(info, "r") as handle:
                    yield from _iter_stream_lines(handle)
    except (OSError, zipfile.BadZipFile, RuntimeError, EOFError, zlib.error) as exc:
        raise CandidateSourceError(
            f"zip 字典解析失败：{path}（{exc}）",
            code="INBOX_ZIP_FAILED",
            details={"path": str(path)},
        ) from exc


def _iter_tar(path: Path) -> Iterator[bytes]:
    try:
        with tarfile.open(path, mode="r|*") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                try:
                    yield from _iter_stream_lines(handle)
                finally:
                    handle.close()
    except (OSError, tarfile.TarError, EOFError, lzma.LZMAError, zlib.error) as exc:
        raise CandidateSourceError(
            f"tar 字典解析失败：{path}（{exc}）",
            code="INBOX_TAR_FAILED",
            details={"path": str(path)},
        ) from exc


def _iter_7z(path: Path, sevenzip: Any | None) -> Iterator[bytes]:
    if sevenzip is None:
        raise CandidateSourceError(
            "7z 字典解析需要 SevenZipAdapter",
            code="INBOX_7Z_ADAPTER_REQUIRED",
        )
    try:
        with tempfile.TemporaryDirectory(prefix="archrecover-inbox7z-") as temp_text:
            temp_dir = Path(temp_text)
            sevenzip.extract(path, temp_dir)
            for child in sorted(temp_dir.rglob("*"), key=lambda item: str(item).lower()):
                if child.is_symlink() or not child.is_file():
                    continue
                yield from iter_source_candidates(child, sevenzip=sevenzip)
    except CandidateSourceError:
        raise
    except ArchRecoverError as exc:
        raise CandidateSourceError(
            f"7z 字典解析失败：{path}（{exc.message}）",
            code="INBOX_7Z_FAILED",
            details={"path": str(path), "error_code": exc.code},
        ) from exc


def iter_source_candidates(
    path: Path | str,
    *,
    sevenzip: Any | None = None,
) -> Iterator[bytes]:
    target = Path(path)
    kind = detect_source_kind(target)
    if kind == "gz":
        yield from _iter_gzip(target)
    elif kind == "xz":
        yield from _iter_xz(target)
    elif kind == "zst":
        yield from _iter_zstd(target)
    elif kind == "zip":
        yield from _iter_zip(target)
    elif kind == "tar":
        yield from _iter_tar(target)
    elif kind == "7z":
        yield from _iter_7z(target, sevenzip)
    else:
        yield from _iter_plain_bytes(target)


class InboxParser:
    def __init__(self, inbox_dir: Path | str, *, sevenzip: Any | None = None) -> None:
        self.inbox_dir = Path(inbox_dir)
        self.sevenzip = sevenzip

    def discover(self) -> list[InboxSource]:
        if not self.inbox_dir.is_dir():
            return []
        sources: list[InboxSource] = []
        for path in sorted(self.inbox_dir.rglob("*"), key=lambda item: str(item).lower()):
            if path.is_symlink() or not path.is_file():
                continue
            stat = path.stat()
            sources.append(
                InboxSource(
                    path=path,
                    kind=detect_source_kind(path),
                    size=stat.st_size,
                    mtime_ns=stat.st_mtime_ns,
                )
            )
        return sources

    def iter_file(self, source: InboxSource | Path | str) -> Iterator[bytes]:
        path = source.path if isinstance(source, InboxSource) else Path(source)
        yield from iter_source_candidates(path, sevenzip=self.sevenzip)

    def iter_all(self) -> Iterator[bytes]:
        for source in self.discover():
            yield from self.iter_file(source)

    def scan(self) -> InboxScanResult:
        sources = tuple(self.discover())
        count = 0
        for source in sources:
            for _candidate in self.iter_file(source):
                count += 1
        return InboxScanResult(
            inbox_dir=self.inbox_dir,
            sources=sources,
            candidate_count=count,
        )


def file_checksum(path: Path | str) -> str:
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


__all__ = [
    "InboxSource",
    "InboxScanResult",
    "InboxParser",
    "detect_source_kind",
    "iter_source_candidates",
    "file_checksum",
]
