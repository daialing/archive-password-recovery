"""合并密码库：inbox/pass/已破密码评分、分段 zstd 存储与按层读取。

- 评分：多来源倒数名次加权；用户密码本权重最高；中文表加权；实际破出密码置顶。
- 分块溢出到临时 run 文件后归并，避免用一个大 set/dict 裸存上亿条。
- 热库按 hot_cap 截断，超出部分写冷存档；zstd 分段按排名范围读写。
"""

from __future__ import annotations

import hashlib
import heapq
import itertools
import json
import os
import shutil
import struct
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from .errors import CandidateSourceError
from .inbox import file_checksum

try:
    from compression import zstd as _zstd
except ImportError:
    _zstd = None

SEGMENT_BOUNDS_DEFAULT = (100_000, 1_000_000, 10_000_000)
CACHE_MAX_ENTRIES = 200_000
SOURCE_WEIGHTS = {
    "known": 1_000_000.0,
    "pass": 100.0,
    "inbox": 1.0,
}
CHINESE_WEIGHT_MULTIPLIER = 2.5


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_zstd() -> Any:
    if _zstd is None:
        raise CandidateSourceError(
            "当前 Python 标准库没有 compression.zstd，无法读写密码段",
            code="PASSWORD_DB_ZSTD_UNAVAILABLE",
        )
    return _zstd


def _write_record(handle: Any, password: bytes) -> None:
    handle.write(struct.pack("<I", len(password)))
    handle.write(password)


def _iter_records_from_handle(handle: Any) -> Iterator[bytes]:
    while True:
        header = handle.read(4)
        if not header:
            return
        if len(header) != 4:
            raise CandidateSourceError(
                "密码段记录头截断", code="PASSWORD_DB_SEGMENT_CORRUPT"
            )
        length = struct.unpack("<I", header)[0]
        password = handle.read(length)
        if len(password) != length:
            raise CandidateSourceError(
                "密码段记录体截断", code="PASSWORD_DB_SEGMENT_CORRUPT"
            )
        yield password


def _iter_segment_file(path: Path) -> Iterator[bytes]:
    zstd = _require_zstd()
    try:
        with zstd.open(path, "rb") as handle:
            yield from _iter_records_from_handle(handle)
    except (OSError, zstd.ZstdError) as exc:
        raise CandidateSourceError(
            f"读取密码段失败：{path}（{exc}）",
            code="PASSWORD_DB_SEGMENT_READ_FAILED",
            details={"path": str(path)},
        ) from exc


@dataclass(frozen=True, slots=True)
class LibrarySourceSpec:
    key: str
    kind: str
    factory: Callable[[], Iterator[bytes]]
    path: Path | None = None
    entries: tuple[bytes, ...] | None = None
    weight: float | None = None

    def signature(self) -> tuple[Any, ...]:
        if self.path is not None:
            stat = self.path.stat()
            return ("path", self.path.name, stat.st_size, stat.st_mtime_ns)
        if self.entries is not None:
            hasher = hashlib.sha256()
            for item in self.entries:
                hasher.update(len(item).to_bytes(4, "little"))
                hasher.update(item)
            return ("entries", len(self.entries), hasher.hexdigest())
        return ("static", self.key)

    def checksum(self) -> str:
        if self.path is not None:
            return file_checksum(self.path)
        if self.entries is not None:
            hasher = hashlib.sha256()
            for item in self.entries:
                hasher.update(len(item).to_bytes(4, "little"))
                hasher.update(item)
            return hasher.hexdigest()
        return ""


def _is_chinese_sample(lines: Sequence[bytes]) -> bool:
    for line in lines:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for char in text:
            if "\u4e00" <= char <= "\u9fff":
                return True
    return False


def _auto_weight(kind: str, path: Path | None, sample: Sequence[bytes]) -> float:
    weight = SOURCE_WEIGHTS.get(kind, 1.0)
    if kind == "inbox":
        name = path.name.lower() if path is not None else ""
        chinese_name = any(token in name for token in ("中文", "chinese", "cn_", "_cn", "cn."))
        if chinese_name or _is_chinese_sample(sample):
            weight *= CHINESE_WEIGHT_MULTIPLIER
    return weight


@dataclass(slots=True)
class _CachedSource:
    signature: tuple[Any, ...]
    checksum: str
    entry_count: int
    weight: float
    contribution: dict[bytes, float] | None


class _ScoreSpiller:
    """分块累计 score，溢写到临时 run 文件，再按密码 K 路归并累加后按分数排序。

    每个 run 内按 password 字节序排序；finish 先以 password 为键 K 路归并，
    把跨 run 的同密码分数全部相加，再按 (-score, password) 分块外排输出。
    内存占用仍受 chunk_limit 约束，不会因 chunk_limit 触发而把同密码拆成多条。
    """

    def __init__(self, temp_dir: Path, chunk_limit: int) -> None:
        self.temp_dir = temp_dir
        self.chunk_limit = max(100, int(chunk_limit))
        self._entries: dict[bytes, float] = {}
        self._runs: list[Path] = []
        self._rank_runs: list[Path] = []

    def add(self, password: bytes, score: float) -> None:
        self._entries[password] = self._entries.get(password, 0.0) + float(score)
        if len(self._entries) >= self.chunk_limit:
            self._spill()

    def _write_run(self, path: Path, items: Sequence[tuple[bytes, float]]) -> None:
        with path.open("wb") as handle:
            for password, score in items:
                handle.write(struct.pack("<I", len(password)))
                handle.write(password)
                handle.write(struct.pack("<d", score))

    def _spill(self) -> None:
        if not self._entries:
            return
        # 第一层 run：按密码字节序排序，供 K 路按密码归并聚合
        items = sorted(self._entries.items(), key=lambda item: item[0])
        run_path = self.temp_dir / f"run-{len(self._runs):05d}.bin"
        self._write_run(run_path, items)
        self._runs.append(run_path)
        self._entries = {}

    def _open_run(self, path: Path) -> Iterator[tuple[bytes, float]]:
        handle = path.open("rb")
        try:
            while True:
                head = handle.read(4)
                if not head:
                    return
                if len(head) != 4:
                    raise CandidateSourceError("临时评分文件截断", code="PASSWORD_DB_TMP_CORRUPT")
                length = struct.unpack("<I", head)[0]
                password = handle.read(length)
                score_bytes = handle.read(8)
                if len(password) != length or len(score_bytes) != 8:
                    raise CandidateSourceError("临时评分文件截断", code="PASSWORD_DB_TMP_CORRUPT")
                yield password, struct.unpack("<d", score_bytes)[0]
        finally:
            handle.close()

    def _merge_by_password(self) -> Iterator[tuple[bytes, float]]:
        """K 路归并：以 password 为键，相同密码跨 run 的分数相加。"""
        iterators = [self._open_run(path) for path in self._runs]
        heap: list[tuple[bytes, float, int]] = []

        def advance(index: int) -> None:
            try:
                password, score = next(iterators[index])
            except StopIteration:
                return
            heapq.heappush(heap, (password, score, index))

        for index in range(len(iterators)):
            advance(index)

        def merged() -> Iterator[tuple[bytes, float]]:
            try:
                while heap:
                    password, score, index = heapq.heappop(heap)
                    total = score
                    advance(index)
                    while heap and heap[0][0] == password:
                        _same_password, next_score, next_index = heapq.heappop(heap)
                        total += next_score
                        advance(next_index)
                    yield password, total
            finally:
                for iterator in iterators:
                    close = getattr(iterator, "close", None)
                    if close is not None:
                        close()

        return merged()

    def _merge_ranked(self) -> Iterator[tuple[bytes, float]]:
        iterators = [self._open_run(path) for path in self._rank_runs]
        heap: list[tuple[float, bytes, int]] = []
        for index, iterator in enumerate(iterators):
            try:
                password, score = next(iterator)
            except StopIteration:
                continue
            heapq.heappush(heap, (-score, password, index))

        def merged() -> Iterator[tuple[bytes, float]]:
            try:
                while heap:
                    negative_score, password, index = heapq.heappop(heap)
                    yield password, -negative_score
                    try:
                        next_password, next_score = next(iterators[index])
                        heapq.heappush(heap, (-next_score, next_password, index))
                    except StopIteration:
                        pass
            finally:
                for iterator in iterators:
                    close = getattr(iterator, "close", None)
                    if close is not None:
                        close()

        return merged()

    def finish(self) -> Iterator[tuple[bytes, float]]:
        self._spill()
        if not self._runs:
            return iter(())
        # 先按密码聚合去重；聚合结果按 (-score, password) 分块外排，保持内存有界
        bucket: list[tuple[bytes, float]] = []
        for password, total in self._merge_by_password():
            bucket.append((password, total))
            if len(bucket) >= self.chunk_limit:
                bucket.sort(key=lambda item: (-item[1], item[0]))
                rank_path = self.temp_dir / f"rank-{len(self._rank_runs):05d}.bin"
                self._write_run(rank_path, bucket)
                self._rank_runs.append(rank_path)
                bucket = []
        if bucket:
            bucket.sort(key=lambda item: (-item[1], item[0]))
            rank_path = self.temp_dir / f"rank-{len(self._rank_runs):05d}.bin"
            self._write_run(rank_path, bucket)
            self._rank_runs.append(rank_path)
        if not self._rank_runs:
            return iter(())
        return self._merge_ranked()


@dataclass(frozen=True, slots=True)
class LibraryBuildResult:
    hot_count: int
    cold_count: int
    total_count: int
    segments: tuple[dict[str, Any], ...]
    sources_processed: int
    sources_reused: int
    elapsed_seconds: float
    source_records: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "hot_count": self.hot_count,
            "cold_count": self.cold_count,
            "total_count": self.total_count,
            "segments": list(self.segments),
            "sources_processed": self.sources_processed,
            "sources_reused": self.sources_reused,
            "elapsed_seconds": self.elapsed_seconds,
            "source_records": list(self.source_records),
        }


class PasswordLibrary:
    def __init__(
        self,
        data_dir: Path | str,
        *,
        store: Any | None = None,
        hot_cap: int = 100_000_000,
        segment_bounds: Sequence[int] = SEGMENT_BOUNDS_DEFAULT,
        chunk_limit: int = 200_000,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.segments_dir = self.data_dir / "segments"
        self.index_path = self.data_dir / "library_index.json"
        self.store = store
        self.hot_cap = int(hot_cap)
        self.segment_bounds = tuple(int(value) for value in segment_bounds)
        self.chunk_limit = int(chunk_limit)
        self._index: dict[str, Any] = {}
        self._source_cache: dict[str, _CachedSource] = {}
        self._load_index()

    def _load_index(self) -> None:
        if not self.index_path.is_file():
            self._index = {}
            return
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._index = {}
            return
        self._index = data if isinstance(data, dict) else {}

    def _save_index(self, payload: Mapping[str, Any]) -> None:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.index_path.with_name(self.index_path.name + ".tmp")
        temp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temp, self.index_path)
        self._index = dict(payload)

    def migrate_legacy_inbox_segments(self, *, runlog: Any | None = None) -> int:
        """迁移清理旧库中含 inbox 来源的 segments / library_index.json。

        返回被清除的旧段文件数量；无 legacy inbox 来源时返回 0。
        """
        raw_sources = self._index.get("sources", [])
        if not isinstance(raw_sources, list):
            return 0
        has_inbox = any(
            isinstance(item, Mapping) and str(item.get("kind") or "").lower() == "inbox"
            for item in raw_sources
        )
        if not has_inbox:
            return 0
        removed_segments = 0
        if self.segments_dir.is_dir():
            for seg_file in list(self.segments_dir.glob("*.zst")):
                if seg_file.is_file():
                    try:
                        seg_file.unlink()
                        removed_segments += 1
                    except OSError:
                        pass
        if self.index_path.is_file():
            try:
                self.index_path.unlink()
            except OSError:
                pass
        old_seg_meta = self._index.get("segments", [])
        db_removed = 0
        if self.store is not None and not getattr(self.store, "_readonly", False):
            res = self.store.clear_segments(backup=True)
            db_removed = int(res.get("deleted_segments", 0) or 0)
        cleared_count = max(removed_segments, db_removed, len(old_seg_meta) if isinstance(old_seg_meta, list) else 0)
        self._index = {}
        self._source_cache.clear()
        if runlog is not None:
            runlog.log(
                "WARNING",
                "password_db",
                f"迁移清理旧库中含 inbox 来源的密码段：清除 {cleared_count} 段（inbox 候选永不入库）",
                stage="library-migrate",
                cleared_segments=cleared_count,
                removed_files=removed_segments,
                db_removed=db_removed,
            )
        return cleared_count

    def build(
        self,
        sources: Sequence[LibrarySourceSpec],
        *,
        hot_cap: int | None = None,
        force: bool = False,
    ) -> LibraryBuildResult:
        zstd = _require_zstd()
        self.migrate_legacy_inbox_segments()
        # 铁律：候选库 segments 只允许 pass 与已破解（known）来源，禁止 inbox 候选入库
        allowed_sources = [
            spec for spec in sources if str(spec.kind or "").lower() != "inbox"
        ]
        started = time.monotonic()
        cap = self.hot_cap if hot_cap is None else int(hot_cap)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.segments_dir.mkdir(parents=True, exist_ok=True)
        temp_parent = self.data_dir / "tmp"
        temp_parent.mkdir(parents=True, exist_ok=True)
        temp_dir = Path(tempfile.mkdtemp(prefix="lib-", dir=temp_parent))
        spiller = _ScoreSpiller(temp_dir, self.chunk_limit)
        source_records: list[dict[str, Any]] = []
        processed = 0
        reused = 0
        try:
            for spec in allowed_sources:
                signature = spec.signature()
                cached = self._source_cache.get(spec.key)
                if (
                    not force
                    and cached is not None
                    and cached.signature == signature
                    and cached.contribution is not None
                ):
                    for password, score in cached.contribution.items():
                        spiller.add(password, score)
                    source_records.append(
                        {
                            "key": spec.key,
                            "kind": spec.kind,
                            "path": str(spec.path) if spec.path is not None else None,
                            "entry_count": cached.entry_count,
                            "weight": cached.weight,
                            "checksum": cached.checksum,
                        }
                    )
                    reused += 1
                    continue
                checksum = spec.checksum()
                iterator = iter(spec.factory())
                sample = list(itertools.islice(iterator, 20))
                weight = (
                    float(spec.weight)
                    if spec.weight is not None
                    else _auto_weight(spec.kind, spec.path, sample)
                )
                iterator = itertools.chain(sample, iterator)
                contribution: dict[bytes, float] | None = {}
                rank = 0
                count = 0
                for raw in iterator:
                    password = bytes(raw)
                    if password == b"":
                        continue
                    rank += 1
                    count += 1
                    score = weight / float(rank)
                    spiller.add(password, score)
                    if contribution is not None:
                        contribution[password] = contribution.get(password, 0.0) + score
                        if len(contribution) > CACHE_MAX_ENTRIES:
                            contribution = None
                if contribution is not None:
                    self._source_cache[spec.key] = _CachedSource(
                        signature=signature,
                        checksum=checksum,
                        entry_count=count,
                        weight=weight,
                        contribution=contribution,
                    )
                else:
                    self._source_cache.pop(spec.key, None)
                source_records.append(
                    {
                        "key": spec.key,
                        "kind": spec.kind,
                        "path": str(spec.path) if spec.path is not None else None,
                        "entry_count": count,
                        "weight": weight,
                        "checksum": checksum,
                    }
                )
                processed += 1

            # 清理旧段文件
            for old in list(self.segments_dir.glob("*.zst")):
                try:
                    old.unlink()
                except OSError as exc:
                    raise CandidateSourceError(
                        f"清理旧密码段失败：{old}（{exc}）",
                        code="PASSWORD_DB_CLEAN_FAILED",
                    ) from exc

            bounds = list(self.segment_bounds)
            segment_meta: list[dict[str, Any]] = []
            hot_count = 0
            cold_count = 0
            rank = 1
            segment_index = 0
            bound_index = 0
            current_handle = None
            current_path: Path | None = None
            current_start = 1
            current_count = 0
            cold_handle = None
            cold_file_name = "segments/cold_overflow.zst"

            def close_segment() -> None:
                nonlocal current_handle, current_path, current_count, segment_index
                if current_handle is not None:
                    current_handle.close()
                    current_handle = None
                if current_path is not None and current_count > 0:
                    segment_meta.append(
                        {
                            "rank_start": current_start,
                            "rank_end": current_start + current_count - 1,
                            "entry_count": current_count,
                            "file_name": str(current_path.relative_to(self.data_dir).as_posix()),
                            "checksum": file_checksum(current_path),
                        }
                    )
                current_path = None
                current_count = 0

            def open_segment() -> None:
                nonlocal current_handle, current_path, current_start, current_count, segment_index
                current_path = self.segments_dir / f"seg-{segment_index:04d}.zst"
                current_handle = zstd.open(current_path, "wb")
                current_start = rank
                current_count = 0
                segment_index += 1

            try:
                merged = spiller.finish()
                for password, _score in merged:
                    if rank <= cap:
                        max_end = bounds[bound_index] if bound_index < len(bounds) else None
                        if current_handle is None or (max_end is not None and rank > max_end):
                            close_segment()
                            while bound_index < len(bounds) and rank > bounds[bound_index]:
                                bound_index += 1
                            open_segment()
                        _write_record(current_handle, password)
                        current_count += 1
                        hot_count += 1
                    else:
                        if cold_handle is None:
                            close_segment()
                            cold_handle = zstd.open(self.segments_dir / "cold_overflow.zst", "wb")
                        _write_record(cold_handle, password)
                        cold_count += 1
                    rank += 1
            finally:
                close_segment()
                if cold_handle is not None:
                    cold_handle.close()
            cold_file = cold_file_name if cold_count > 0 else None
            index_payload = {
                "schema_version": 1,
                "built_at": _utc_now_iso(),
                "hot_cap": cap,
                "hot_count": hot_count,
                "cold_count": cold_count,
                "total_count": hot_count + cold_count,
                "segment_bounds": bounds,
                "segments": segment_meta,
                "cold_file": cold_file,
                "sources": source_records,
            }
            self._save_index(index_payload)
            if self.store is not None:
                self.store.replace_segments(segment_meta)
            elapsed = time.monotonic() - started
            return LibraryBuildResult(
                hot_count=hot_count,
                cold_count=cold_count,
                total_count=hot_count + cold_count,
                segments=tuple(segment_meta),
                sources_processed=processed,
                sources_reused=reused,
                elapsed_seconds=elapsed,
                source_records=tuple(source_records),
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def segments(self) -> tuple[dict[str, Any], ...]:
        values = self._index.get("segments", [])
        if not values and self.store is not None:
            values = [
                {
                    "rank_start": item["rank_start"],
                    "rank_end": item["rank_end"],
                    "entry_count": item["entry_count"],
                    "file_name": item["file_name"],
                    "checksum": item.get("checksum"),
                }
                for item in self.store.list_segments()
            ]
        return tuple(sorted((dict(item) for item in values), key=lambda item: item["rank_start"]))

    def iter_segment(self, segment: Mapping[str, Any]) -> Iterator[bytes]:
        path = self.data_dir / str(segment["file_name"])
        yield from _iter_segment_file(path)

    def iter_ranks(self, start_rank: int = 1, end_rank: int | None = None) -> Iterator[bytes]:
        for segment in self.segments():
            seg_start = int(segment["rank_start"])
            seg_end = int(segment["rank_end"])
            if end_rank is not None and seg_start > end_rank:
                break
            if seg_end < start_rank:
                continue
            rank = seg_start
            for password in self.iter_segment(segment):
                if end_rank is not None and rank > end_rank:
                    break
                if rank >= start_rank:
                    yield password
                rank += 1

    def iter_cold(self) -> Iterator[bytes]:
        cold_file = self._index.get("cold_file")
        if not cold_file:
            return
        path = self.data_dir / str(cold_file)
        if path.is_file():
            yield from _iter_segment_file(path)

    def iter_layer(self, layer_name: str) -> Iterator[bytes]:
        normalized = layer_name.lower()
        if normalized == "full":
            yield from self.iter_ranks(1, None)
            yield from self.iter_cold()
            return
        mapping = {
            "top1000": 1000,
            "top10000": 10000,
            "top100000": 100000,
            "top1m": 1000000,
        }
        if normalized not in mapping:
            raise CandidateSourceError(
                f"未知密码库层：{layer_name}",
                code="PASSWORD_DB_LAYER_UNKNOWN",
            )
        yield from self.iter_ranks(1, mapping[normalized])

    def layer_count(self, layer_name: str) -> int:
        normalized = layer_name.lower()
        hot = int(self._index.get("hot_count", 0))
        cold = int(self._index.get("cold_count", 0))
        if normalized == "full":
            return hot + cold
        mapping = {
            "top1000": 1000,
            "top10000": 10000,
            "top100000": 100000,
            "top1m": 1000000,
        }
        if normalized not in mapping:
            return 0
        return min(hot, mapping[normalized])

    @property
    def hot_count(self) -> int:
        return int(self._index.get("hot_count", 0))

    @property
    def cold_count(self) -> int:
        return int(self._index.get("cold_count", 0))

    @property
    def total_count(self) -> int:
        return self.hot_count + self.cold_count


@dataclass(frozen=True, slots=True)
class ExportResult:
    scope: str
    path: Path | None
    count: int
    size_bytes: int
    empty: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "path": str(self.path) if self.path is not None else None,
            "count": self.count,
            "size_bytes": self.size_bytes,
            "empty": self.empty,
            "error": self.error,
        }


def _unique_export_path(exports_dir: Path, scope_label: str, *, now: datetime | None = None) -> Path:
    exports_dir.mkdir(parents=True, exist_ok=True)
    moment = now or datetime.now()
    stamp = moment.strftime("%Y-%m-%d_%H%M%S")
    base = f"{scope_label}_{stamp}"
    candidate = exports_dir / f"{base}.txt"
    index = 1
    while candidate.exists():
        index += 1
        candidate = exports_dir / f"{base}-{index}.txt"
    return candidate


def estimate_library_uncompressed_bytes(library: PasswordLibrary) -> int:
    """估算候选库未压缩导出字节大小（按分段压缩文件大小 * 经验膨胀系数或条目数估算）。"""
    compressed_bytes = 0
    for seg in library.segments():
        seg_path = library.data_dir / str(seg["file_name"])
        if seg_path.is_file():
            try:
                compressed_bytes += seg_path.stat().st_size
            except OSError:
                pass
    cold_file = library._index.get("cold_file")
    if cold_file:
        cold_path = library.data_dir / str(cold_file)
        if cold_path.is_file():
            try:
                compressed_bytes += cold_path.stat().st_size
            except OSError:
                pass
    count_estimate = max(0, int(library.total_count)) * 12
    compressed_estimate = int(compressed_bytes * 4)
    return max(count_estimate, compressed_estimate)


def export_candidate_library(
    library: PasswordLibrary,
    exports_dir: Path | str,
    *,
    progress_cb: Callable[[int, int], None] | None = None,
    runlog: Any | None = None,
    space_margin_bytes: int = 16 * 1024 * 1024,
    now: datetime | None = None,
) -> ExportResult:
    """流式导出整个候选密码库（含库内 pass 来源 + segments + cold，原始字节保真，永不覆盖）。"""
    exports_path = Path(exports_dir)
    segments = library.segments()
    cold_file = library._index.get("cold_file")
    has_cold = bool(cold_file and (library.data_dir / str(cold_file)).is_file())
    pass_count = (
        int(library.store.count_pass_candidates())
        if library.store is not None and hasattr(library.store, "count_pass_candidates")
        else 0
    )
    if not segments and not has_cold and pass_count <= 0:
        return ExportResult(scope="candidates", path=None, count=0, size_bytes=0, empty=True)
    total_hint = max(0, int(library.total_count)) + pass_count
    estimated = estimate_library_uncompressed_bytes(library) + pass_count * 12
    probe_dir = exports_path
    while not probe_dir.exists() and probe_dir.parent != probe_dir:
        probe_dir = probe_dir.parent
    try:
        free_bytes = shutil.disk_usage(probe_dir).free
    except OSError:
        free_bytes = None
    if free_bytes is not None and free_bytes < estimated + max(0, int(space_margin_bytes)):
        msg = (
            f"剩余磁盘空间不足：估算需要 {estimated} 字节（含预留 {space_margin_bytes}），"
            f"当前可用 {free_bytes} 字节"
        )
        return ExportResult(
            scope="candidates",
            path=None,
            count=0,
            size_bytes=0,
            empty=False,
            error=msg,
        )
    target_path = _unique_export_path(exports_path, "candidates", now=now)
    temp_path = target_path.with_suffix(".txt.tmp")
    count = 0
    size_bytes = 0
    seen_pass: set[bytes] = set()
    try:
        with open(temp_path, "wb") as handle:
            if pass_count > 0 and library.store is not None:
                for password in library.store.iter_pass_candidates():
                    raw = bytes(password)
                    if raw in seen_pass:
                        continue
                    seen_pass.add(raw)
                    line = raw + b"\n"
                    handle.write(line)
                    count += 1
                    size_bytes += len(line)
                    if progress_cb is not None and count % 10000 == 0:
                        progress_cb(count, total_hint)
            if segments or has_cold:
                for password in library.iter_layer("full"):
                    raw = bytes(password)
                    if raw in seen_pass:
                        continue
                    line = raw + b"\n"
                    handle.write(line)
                    count += 1
                    size_bytes += len(line)
                    if progress_cb is not None and count % 10000 == 0:
                        progress_cb(count, total_hint)
        if count == 0:
            temp_path.unlink(missing_ok=True)
            return ExportResult(scope="candidates", path=None, count=0, size_bytes=0, empty=True)
        os.replace(temp_path, target_path)
    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        return ExportResult(
            scope="candidates",
            path=None,
            count=count,
            size_bytes=size_bytes,
            empty=False,
            error=f"导出写入失败：{exc}",
        )
    if progress_cb is not None:
        progress_cb(count, max(total_hint, count))
    if runlog is not None:
        runlog.log(
            "INFO",
            "export",
            "密码库导出完成",
            scope="candidates",
            path=str(target_path),
            count=count,
            size_bytes=size_bytes,
        )
    return ExportResult(scope="candidates", path=target_path, count=count, size_bytes=size_bytes)


def export_solved_passwords(
    store: Any,
    exports_dir: Path | str,
    *,
    runlog: Any | None = None,
    now: datetime | None = None,
) -> ExportResult:
    """从 solutions 导出已破解密码（去重，按解开包数明星序，原始字节保真，永不覆盖）。"""
    rows = store.export_solved_passwords_by_star()
    if not rows:
        return ExportResult(scope="solved", path=None, count=0, size_bytes=0, empty=True)
    exports_path = Path(exports_dir)
    target_path = _unique_export_path(exports_path, "solved", now=now)
    temp_path = target_path.with_suffix(".txt.tmp")
    count = 0
    size_bytes = 0
    try:
        with open(temp_path, "wb") as handle:
            for password, _solved_count in rows:
                line = bytes(password) + b"\n"
                handle.write(line)
                count += 1
                size_bytes += len(line)
        os.replace(temp_path, target_path)
    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        return ExportResult(
            scope="solved",
            path=None,
            count=count,
            size_bytes=size_bytes,
            empty=False,
            error=f"导出写入失败：{exc}",
        )
    if runlog is not None:
        runlog.log(
            "INFO",
            "export",
            "已破解密码导出完成",
            scope="solved",
            path=str(target_path),
            count=count,
            size_bytes=size_bytes,
        )
    return ExportResult(scope="solved", path=target_path, count=count, size_bytes=size_bytes)


@dataclass(frozen=True, slots=True)
class ClearResult:
    scope: str
    removed_entries: int
    removed_files: int
    removed_db_rows: int = 0
    backup_path: Path | None = None
    empty: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "removed_entries": self.removed_entries,
            "removed_files": self.removed_files,
            "removed_db_rows": self.removed_db_rows,
            "backup_path": str(self.backup_path) if self.backup_path is not None else None,
            "empty": self.empty,
            "error": self.error,
        }


def inspect_candidate_library(library: PasswordLibrary) -> dict[str, int]:
    """统计候选密码库当前条目数、段/索引文件数、数据库 segments 表行数与 pass_candidates 行数。"""
    seg_entries = sum(int(seg.get("entry_count", 0) or 0) for seg in library.segments())
    seg_total = max(int(library.total_count), seg_entries)
    pass_count = (
        int(library.store.count_pass_candidates())
        if library.store is not None and hasattr(library.store, "count_pass_candidates")
        else 0
    )
    entries = max(seg_total, pass_count)
    file_count = 0
    if library.segments_dir.is_dir():
        file_count += sum(1 for item in library.segments_dir.glob("*.zst") if item.is_file())
    if library.index_path.is_file():
        file_count += 1
    db_segments = len(library.store.list_segments()) if library.store is not None else 0
    return {
        "entries": entries,
        "files": file_count,
        "db_segments": db_segments,
        "pass_count": pass_count,
    }


def clear_candidate_library(
    library: PasswordLibrary,
    *,
    backup_store: bool = True,
    runlog: Any | None = None,
) -> ClearResult:
    """清空候选密码库（pass_candidates 表、segments/*.zst、library_index.json 及 segments 表），不影响 pass/ 与 inbox/。"""
    stats = inspect_candidate_library(library)
    if stats["files"] <= 0 and stats["db_segments"] <= 0 and stats["pass_count"] <= 0:
        return ClearResult(
            scope="candidates",
            removed_entries=0,
            removed_files=0,
            removed_db_rows=0,
            empty=True,
        )

    removed_files = 0
    removed_db_rows = 0
    backup_path: Path | None = None
    do_backup = backup_store
    try:
        if library.segments_dir.is_dir():
            for seg_file in list(library.segments_dir.glob("*.zst")):
                if seg_file.is_file():
                    seg_file.unlink()
                    removed_files += 1
            try:
                if not any(library.segments_dir.iterdir()):
                    library.segments_dir.rmdir()
            except OSError:
                pass
        if library.index_path.is_file():
            library.index_path.unlink()
            removed_files += 1
        library._index = {}
        library._source_cache.clear()
        if library.store is not None and stats["pass_count"] > 0:
            pass_res = library.store.clear_pass_candidates(backup=do_backup)
            removed_db_rows += int(pass_res.get("deleted_pass", 0) or 0)
            if do_backup and pass_res.get("backup_path"):
                backup_path = Path(str(pass_res["backup_path"]))
                do_backup = False
        if library.store is not None and stats["db_segments"] > 0:
            db_res = library.store.clear_segments(backup=do_backup)
            removed_db_rows += int(db_res.get("deleted_segments", 0) or 0)
            if do_backup and db_res.get("backup_path"):
                backup_path = Path(str(db_res["backup_path"]))
    except Exception as exc:
        return ClearResult(
            scope="candidates",
            removed_entries=stats["entries"],
            removed_files=removed_files,
            removed_db_rows=removed_db_rows,
            backup_path=backup_path,
            empty=False,
            error=f"清空候选密码库失败：{exc}",
        )

    if runlog is not None:
        runlog.log(
            "INFO",
            "password_db",
            "候选密码库已清空",
            scope="candidates",
            removed_entries=stats["entries"],
            removed_files=removed_files,
            removed_db_rows=removed_db_rows,
            backup_path=str(backup_path) if backup_path is not None else None,
        )
    return ClearResult(
        scope="candidates",
        removed_entries=stats["entries"],
        removed_files=removed_files,
        removed_db_rows=removed_db_rows,
        backup_path=backup_path,
        empty=False,
    )


__all__ = [
    "SEGMENT_BOUNDS_DEFAULT",
    "SOURCE_WEIGHTS",
    "CHINESE_WEIGHT_MULTIPLIER",
    "LibrarySourceSpec",
    "LibraryBuildResult",
    "PasswordLibrary",
    "ExportResult",
    "ClearResult",
    "estimate_library_uncompressed_bytes",
    "export_candidate_library",
    "export_solved_passwords",
    "inspect_candidate_library",
    "clear_candidate_library",
]
