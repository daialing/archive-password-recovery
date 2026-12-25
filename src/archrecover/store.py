"""SQLite 状态库：WAL、单写队列、schema 迁移、登记与查询。

唯一真数据库 data/state.db。所有写操作经单写线程批量提交；读操作使用独立只读连接。
状态迁移一律经过 domain.validate_transition 并写入 archive_status_history。
"""

from __future__ import annotations

import json
import os
import queue
import shutil
import sqlite3
import threading
import uuid
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from .domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
    HashRecord,
    HitEvent,
    validate_transition,
)
from .errors import ArchRecoverError, InvalidTransitionError, StoreError

SCHEMA_VERSION = 2
STAGE_STATUSES = frozenset({"pending", "running", "completed", "failed", "skipped"})
# 重扫时允许刷新探针字段的状态（终态 SOLVED/DONE/DUPLICATE/ABANDONED 不覆盖已定结果）
_REFRESHABLE_PROBE_STATUSES = frozenset(
    {
        ArchiveStatus.DISCOVERED.value,
        ArchiveStatus.READY.value,
        ArchiveStatus.CRACKING.value,
        ArchiveStatus.QUARANTINED.value,
        ArchiveStatus.FAILED.value,
        ArchiveStatus.SUSPENDED_SPACE.value,
    }
)

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    config_summary_json TEXT NOT NULL DEFAULT '{}',
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS archives (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    format TEXT NOT NULL,
    encryption TEXT NOT NULL,
    header_encrypted INTEGER,
    codec_ids_json TEXT NOT NULL DEFAULT '[]',
    total_size INTEGER NOT NULL DEFAULT 0,
    unpacked_size INTEGER,
    file_count INTEGER,
    status TEXT NOT NULL,
    quarantine_reason TEXT,
    priority INTEGER NOT NULL DEFAULT 0,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    extracted_to TEXT,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_archives_fingerprint ON archives(fingerprint);
CREATE INDEX IF NOT EXISTS idx_archives_status ON archives(status);

CREATE TABLE IF NOT EXISTS archive_paths (
    archive_id TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    volume_index INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL DEFAULT 0,
    mtime_ns INTEGER NOT NULL DEFAULT 0,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (archive_id, path)
);

CREATE TABLE IF NOT EXISTS hashes (
    id TEXT PRIMARY KEY,
    archive_id TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
    hashcat_mode INTEGER NOT NULL,
    normalized_hash BLOB NOT NULL,
    extractor TEXT NOT NULL,
    raw_output_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(archive_id, normalized_hash)
);
CREATE INDEX IF NOT EXISTS idx_hashes_archive ON hashes(archive_id);
CREATE INDEX IF NOT EXISTS idx_hashes_normalized ON hashes(normalized_hash);

CREATE TABLE IF NOT EXISTS solutions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_id TEXT NOT NULL REFERENCES hashes(id) ON DELETE CASCADE,
    password BLOB NOT NULL,
    layer TEXT NOT NULL,
    source_name TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    found_at TEXT NOT NULL,
    extracted_to TEXT,
    deleted_at TEXT,
    run_id TEXT,
    UNIQUE(hash_id, layer, source_name)
);
CREATE INDEX IF NOT EXISTS idx_solutions_hash ON solutions(hash_id);
CREATE INDEX IF NOT EXISTS idx_solutions_password ON solutions(password);

CREATE TABLE IF NOT EXISTS stage_progress (
    archive_id TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
    layer TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    status TEXT NOT NULL,
    completed_at TEXT,
    PRIMARY KEY (archive_id, layer, source_ref)
);

CREATE TABLE IF NOT EXISTS stage_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    layer TEXT NOT NULL,
    format_group TEXT NOT NULL DEFAULT '',
    candidate_count INTEGER NOT NULL DEFAULT 0,
    salt_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    solved_count INTEGER NOT NULL DEFAULT 0,
    stop_reason TEXT
);

CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    mtime_ns INTEGER NOT NULL DEFAULT 0,
    entry_count INTEGER,
    weight REAL NOT NULL DEFAULT 1.0,
    ingested_at TEXT NOT NULL,
    checksum TEXT,
    UNIQUE(kind, path)
);

CREATE TABLE IF NOT EXISTS segments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rank_start INTEGER NOT NULL,
    rank_end INTEGER NOT NULL,
    entry_count INTEGER NOT NULL,
    file_name TEXT NOT NULL UNIQUE,
    checksum TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rename_map (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    archive_id TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    actual_name TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS archive_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    archive_id TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE,
    from_status TEXT,
    to_status TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    run_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_history_archive ON archive_status_history(archive_id);

CREATE TABLE IF NOT EXISTS archive_nesting (
    archive_id TEXT PRIMARY KEY REFERENCES archives(id) ON DELETE CASCADE,
    depth INTEGER NOT NULL DEFAULT 0,
    parent_archive_id TEXT
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_db_path(base_dir: Path | None = None) -> Path:
    if base_dir is None:
        base_dir = Path(__file__).resolve().parents[2]
    return Path(base_dir) / "data" / "state.db"


def _enum_value(value: Any) -> Any:
    if hasattr(value, "value") and type(value).__module__ != "builtins":
        return value.value
    return value


def _layer_value(layer: CandidateLayer | str) -> str:
    if isinstance(layer, CandidateLayer):
        return layer.value
    return str(layer)


def _status_value(status: ArchiveStatus | str) -> ArchiveStatus:
    if isinstance(status, ArchiveStatus):
        return status
    try:
        return ArchiveStatus(str(status))
    except ValueError as exc:
        raise StoreError(
            f"未知归档状态：{status}",
            code="STORE_INVALID_STATUS",
            details={"status": str(status)},
        ) from exc


@dataclass(slots=True)
class _WriteRequest:
    fn: Callable[[sqlite3.Connection], Any]
    future: Future[Any]


class _StopSentinel:
    pass


_STOP = _StopSentinel()


class StateStore:
    """单写队列状态库。线程安全；close 后拒绝新请求。"""

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        batch_size: int = 128,
        busy_timeout_ms: int = 30_000,
        readonly: bool = False,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self._readonly = bool(readonly)
        self.batch_size = max(1, int(batch_size))
        self.busy_timeout_ms = int(busy_timeout_ms)
        self._queue: queue.Queue[Any] = queue.Queue()
        self._closed = threading.Event()
        self._writer_ready = threading.Event()
        self._writer_startup_error: BaseException | None = None
        self._writer_thread: threading.Thread | None = None
        if self._readonly and not self.db_path.is_file():
            raise StoreError(
                "只读状态库不存在（不会创建新文件）",
                code="STORE_NOT_FOUND",
                details={"path": str(self.db_path)},
            )
        if not self._readonly:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_schema()
            self._writer_thread = threading.Thread(
                target=self._writer_loop,
                name="archrecover-store-writer",
                daemon=True,
            )
            self._writer_thread.start()
            self._writer_ready.wait(timeout=10.0)
            if self._writer_startup_error is not None:
                self._closed.set()
                raise StoreError(
                    "状态库写线程启动失败",
                    code="STORE_WRITER_START_FAILED",
                    details={"error": str(self._writer_startup_error)},
                ) from self._writer_startup_error

    # ------------------------------------------------------------------
    # 连接与初始化
    # ------------------------------------------------------------------

    def _sqlite_connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        if read_only:
            # 只读连接用 URI mode=ro：目标库不存在时直接报错，绝不落空文件
            if not self.db_path.is_file():
                raise StoreError(
                    "只读状态库不存在（不会创建新文件）",
                    code="STORE_NOT_FOUND",
                    details={"path": str(self.db_path)},
                )
            uri = self.db_path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=self.busy_timeout_ms / 1000.0,
                isolation_level=None,
            )
        else:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=self.busy_timeout_ms / 1000.0,
                isolation_level=None,
            )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        conn.execute("PRAGMA foreign_keys = ON")
        if read_only:
            conn.execute("PRAGMA query_only = ON")
        return conn

    def _init_schema(self) -> None:
        existed = self.db_path.exists() and self.db_path.stat().st_size > 0
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=self.busy_timeout_ms / 1000.0)
            conn.row_factory = sqlite3.Row
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise StoreError(
                    "状态数据库版本高于当前程序支持版本",
                    code="STORE_SCHEMA_TOO_NEW",
                    details={"db_version": version, "supported": SCHEMA_VERSION},
                )
            existing_tables = [
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            if existed and existing_tables and version < SCHEMA_VERSION:
                self._backup_before_migration(conn, version)
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA foreign_keys = ON")
            if version < SCHEMA_VERSION:
                conn.executescript(_SCHEMA_V1)
                if version == 1:
                    self._migrate_v1_to_v2_hashes(conn)
                now = _utc_now_iso()
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, now),
                )
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                conn.commit()
            else:
                conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS archive_nesting ("
                "archive_id TEXT PRIMARY KEY REFERENCES archives(id) ON DELETE CASCADE, "
                "depth INTEGER NOT NULL DEFAULT 0, parent_archive_id TEXT)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS reextract_muted ("
                "fingerprint TEXT PRIMARY KEY, "
                "archive_id TEXT, "
                "muted_at TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS pass_candidates ("
                "password BLOB PRIMARY KEY, "
                "source TEXT NOT NULL DEFAULT 'pass', "
                "source_file TEXT NOT NULL DEFAULT '', "
                "first_seen_at TEXT NOT NULL, "
                "last_seen_at TEXT NOT NULL, "
                "batch_seq INTEGER NOT NULL DEFAULT 0, "
                "batch_pos INTEGER NOT NULL DEFAULT 0)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pass_candidates_order "
                "ON pass_candidates(source, batch_seq DESC, batch_pos ASC, first_seen_at ASC)"
            )
            conn.commit()
        except StoreError:
            if conn is not None:
                conn.close()
            raise
        except sqlite3.DatabaseError as exc:
            if conn is not None:
                conn.close()
            raise StoreError(
                "状态数据库损坏或无法打开，已保留原文件",
                code="STORE_CORRUPT",
                details={"path": str(self.db_path), "error": str(exc)},
            ) from exc
        except OSError as exc:
            if conn is not None:
                conn.close()
            raise StoreError(
                "状态数据库初始化失败",
                code="STORE_INIT_FAILED",
                details={"path": str(self.db_path), "error": str(exc)},
            ) from exc
        else:
            conn.close()

    def _migrate_v1_to_v2_hashes(self, conn: sqlite3.Connection) -> None:
        """v1→v2：hashes 唯一约束从 normalized_hash 改为 (archive_id, normalized_hash)。

        同一哈希可被多个归档各自登记/命中，复核通过不再因归档不匹配失败。
        """
        conn.commit()
        conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "CREATE TABLE hashes_v2 ("
                "id TEXT PRIMARY KEY, "
                "archive_id TEXT NOT NULL REFERENCES archives(id) ON DELETE CASCADE, "
                "hashcat_mode INTEGER NOT NULL, "
                "normalized_hash BLOB NOT NULL, "
                "extractor TEXT NOT NULL, "
                "raw_output_ref TEXT NOT NULL DEFAULT '', "
                "created_at TEXT NOT NULL, "
                "UNIQUE(archive_id, normalized_hash))"
            )
            conn.execute(
                "INSERT INTO hashes_v2(id, archive_id, hashcat_mode, normalized_hash, "
                "extractor, raw_output_ref, created_at) "
                "SELECT id, archive_id, hashcat_mode, normalized_hash, extractor, "
                "raw_output_ref, created_at FROM hashes"
            )
            conn.execute("DROP TABLE hashes")
            conn.execute("ALTER TABLE hashes_v2 RENAME TO hashes")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_hashes_archive ON hashes(archive_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_hashes_normalized ON hashes(normalized_hash)"
            )
            conn.commit()
        except sqlite3.DatabaseError:
            conn.rollback()
            raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")

    def _backup_before_migration(self, conn: sqlite3.Connection, old_version: int) -> Path:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = self.db_path.with_name(
            f"{self.db_path.name}.bak-v{old_version}-{stamp}"
        )
        destination = sqlite3.connect(str(backup_path))
        try:
            conn.backup(destination)
            destination.commit()
        except sqlite3.DatabaseError as exc:
            raise StoreError(
                "迁移前备份数据库失败",
                code="STORE_BACKUP_FAILED",
                details={"backup_path": str(backup_path), "error": str(exc)},
            ) from exc
        finally:
            destination.close()
        return backup_path

    def _writer_loop(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            conn = self._sqlite_connect()
            self._writer_ready.set()
        except BaseException as exc:
            self._writer_startup_error = exc
            self._writer_ready.set()
            self._fail_pending(exc)
            return

        stop = False
        try:
            while not stop:
                first = self._queue.get()
                if first is _STOP:
                    break
                batch: list[_WriteRequest] = [first]
                while len(batch) < self.batch_size:
                    try:
                        item = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if item is _STOP:
                        stop = True
                        break
                    batch.append(item)
                self._process_batch(conn, batch)
        finally:
            conn.close()

    def _fail_pending(self, exc: BaseException) -> None:
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if item is _STOP:
                continue
            if isinstance(item, _WriteRequest):
                if not item.future.done():
                    item.future.set_exception(self._convert_error(exc))

    def _convert_error(self, exc: BaseException) -> BaseException:
        if isinstance(exc, ArchRecoverError):
            return exc
        if isinstance(exc, sqlite3.Error):
            return StoreError(
                f"状态库操作失败：{exc}",
                code="STORE_ERROR",
                details={"path": str(self.db_path), "error": str(exc)},
            )
        return exc

    def _process_batch(self, conn: sqlite3.Connection, batch: Sequence[_WriteRequest]) -> None:
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as exc:
            error = self._convert_error(exc)
            for request in batch:
                if not request.future.done():
                    request.future.set_exception(error)
            return

        outcomes: list[tuple[_WriteRequest, bool, Any]] = []
        txn_failed = False
        for request in batch:
            try:
                conn.execute("SAVEPOINT req")
                result = request.fn(conn)
                conn.execute("RELEASE SAVEPOINT req")
            except Exception as exc:
                converted = self._convert_error(exc)
                try:
                    conn.execute("ROLLBACK TO SAVEPOINT req")
                    conn.execute("RELEASE SAVEPOINT req")
                except sqlite3.Error as cleanup_exc:
                    txn_failed = True
                    outcomes.append((request, False, self._convert_error(cleanup_exc)))
                else:
                    outcomes.append((request, False, converted))
            else:
                outcomes.append((request, True, result))

        try:
            if txn_failed:
                conn.rollback()
            else:
                conn.commit()
        except sqlite3.Error as exc:
            converted = self._convert_error(exc)
            try:
                conn.rollback()
            except sqlite3.Error as rollback_exc:
                converted = self._convert_error(rollback_exc)
            for request in batch:
                if not request.future.done():
                    request.future.set_exception(converted)
            return

        for request, ok, value in outcomes:
            if request.future.done():
                continue
            if ok:
                request.future.set_result(value)
            else:
                request.future.set_exception(value)

    def _submit(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        if self._readonly:
            raise StoreError("只读状态库不支持写入", code="STORE_READONLY")
        if self._closed.is_set() or self._writer_thread is None or not self._writer_thread.is_alive():
            raise StoreError("状态库已关闭", code="STORE_CLOSED")
        future: Future[Any] = Future()
        self._queue.put(_WriteRequest(fn=fn, future=future))
        try:
            return future.result(timeout=120.0)
        except ArchRecoverError:
            raise
        except TimeoutError as exc:
            raise StoreError("等待状态库写入超时", code="STORE_TIMEOUT") from exc

    @contextmanager
    def _read_connection(self) -> Iterator[sqlite3.Connection]:
        conn: sqlite3.Connection | None = None
        try:
            conn = self._sqlite_connect(read_only=True)
            yield conn
        except sqlite3.DatabaseError as exc:
            raise StoreError(
                f"状态库读取失败：{exc}",
                code="STORE_READ_FAILED",
                details={"path": str(self.db_path), "error": str(exc)},
            ) from exc
        finally:
            if conn is not None:
                conn.close()

    # ------------------------------------------------------------------
    # 运行记录
    # ------------------------------------------------------------------

    def start_run(
        self,
        run_id: str,
        *,
        started_at: str | None = None,
        config_summary: Mapping[str, Any] | None = None,
    ) -> str:
        timestamp = started_at or _utc_now_iso()
        config_json = json.dumps(dict(config_summary or {}), ensure_ascii=False)

        def op(conn: sqlite3.Connection) -> str:
            conn.execute(
                "INSERT INTO runs(id, started_at, status, config_summary_json) VALUES (?, ?, 'running', ?) "
                "ON CONFLICT(id) DO UPDATE SET started_at=excluded.started_at, config_summary_json=excluded.config_summary_json",
                (run_id, timestamp, config_json),
            )
            return run_id

        return self._submit(op)

    def finish_run(
        self,
        run_id: str,
        *,
        status: str = "finished",
        finished_at: str | None = None,
        notes: str = "",
    ) -> None:
        timestamp = finished_at or _utc_now_iso()

        def op(conn: sqlite3.Connection) -> None:
            cursor = conn.execute(
                "UPDATE runs SET finished_at=?, status=?, notes=? WHERE id=?",
                (timestamp, status, notes, run_id),
            )
            if cursor.rowcount == 0:
                raise StoreError("运行记录不存在", code="STORE_RUN_NOT_FOUND", details={"run_id": run_id})

        self._submit(op)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            return dict(row) if row is not None else None

    # ------------------------------------------------------------------
    # 归档登记与状态迁移
    # ------------------------------------------------------------------

    def register_archive(
        self,
        info: ArchiveInfo,
        *,
        priority: int = 0,
        run_id: str | None = None,
    ) -> str:
        archive_id = info.archive_id or str(uuid.uuid4())
        now = _utc_now_iso()
        codec_json = json.dumps(list(info.codec_ids), ensure_ascii=False)
        format_value = _enum_value(info.format)
        encryption_value = _enum_value(info.encryption)
        header_value = None if info.header_encrypted is None else int(bool(info.header_encrypted))
        quarantine_value = _enum_value(info.quarantine_reason)

        def op(conn: sqlite3.Connection) -> str:
            existing = conn.execute(
                "SELECT status FROM archives WHERE id=?", (archive_id,)
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO archives(id, fingerprint, format, encryption, header_encrypted, "
                    "codec_ids_json, total_size, unpacked_size, file_count, status, quarantine_reason, "
                    "priority, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        archive_id,
                        info.fingerprint,
                        format_value,
                        encryption_value,
                        header_value,
                        codec_json,
                        int(info.total_size),
                        info.unpacked_size,
                        info.file_count,
                        ArchiveStatus.DISCOVERED.value,
                        quarantine_value,
                        int(priority),
                        now,
                        now,
                    ),
                )
                conn.execute(
                    "INSERT INTO archive_status_history(archive_id, from_status, to_status, changed_at, reason, run_id) "
                    "VALUES (?, NULL, ?, ?, ?, ?)",
                    (
                        archive_id,
                        ArchiveStatus.DISCOVERED.value,
                        now,
                        "discovered",
                        run_id,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE archives SET fingerprint=?, format=?, encryption=?, header_encrypted=?, "
                    "codec_ids_json=?, total_size=?, unpacked_size=?, file_count=?, quarantine_reason=?, "
                    "priority=?, last_seen_at=? WHERE id=?",
                    (
                        info.fingerprint,
                        format_value,
                        encryption_value,
                        header_value,
                        codec_json,
                        int(info.total_size),
                        info.unpacked_size,
                        info.file_count,
                        quarantine_value,
                        int(priority),
                        now,
                        archive_id,
                    ),
                )
            for index, path in enumerate(info.paths):
                path_text = str(Path(path))
                try:
                    stat = Path(path).stat()
                    size = int(stat.st_size)
                    mtime_ns = int(stat.st_mtime_ns)
                except OSError:
                    size = 0
                    mtime_ns = 0
                conn.execute(
                    "INSERT INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                    "VALUES (?, ?, ?, ?, ?, 0) "
                    "ON CONFLICT(archive_id, path) DO UPDATE SET volume_index=excluded.volume_index, "
                    "size=excluded.size, mtime_ns=excluded.mtime_ns",
                    (archive_id, path_text, index, size, mtime_ns),
                )
            return archive_id

        return self._submit(op)

    def add_archive_path(
        self,
        archive_id: str,
        path: Path | str,
        *,
        volume_index: int = 0,
        size: int | None = None,
        mtime_ns: int | None = None,
        is_duplicate: bool = False,
    ) -> None:
        path_text = str(Path(path))
        if size is None or mtime_ns is None:
            try:
                stat = Path(path).stat()
                actual_size = int(stat.st_size) if size is None else int(size)
                actual_mtime = int(stat.st_mtime_ns) if mtime_ns is None else int(mtime_ns)
            except OSError:
                actual_size = int(size or 0)
                actual_mtime = int(mtime_ns or 0)
        else:
            actual_size = int(size)
            actual_mtime = int(mtime_ns)

        def op(conn: sqlite3.Connection) -> None:
            self._require_archive(conn, archive_id)
            conn.execute(
                "INSERT INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(archive_id, path) DO UPDATE SET volume_index=excluded.volume_index, "
                "size=excluded.size, mtime_ns=excluded.mtime_ns, is_duplicate=excluded.is_duplicate",
                (archive_id, path_text, int(volume_index), actual_size, actual_mtime, int(bool(is_duplicate))),
            )

        self._submit(op)

    def _require_archive(self, conn: sqlite3.Connection, archive_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()
        if row is None:
            raise StoreError(
                "归档记录不存在",
                code="STORE_ARCHIVE_NOT_FOUND",
                details={"archive_id": archive_id},
            )
        return row

    def _transition_conn(
        self,
        conn: sqlite3.Connection,
        archive_id: str,
        target: ArchiveStatus | str,
        *,
        reason: str,
        run_id: str | None,
        now: str,
    ) -> ArchiveStatus:
        row = self._require_archive(conn, archive_id)
        current = ArchiveStatus(row["status"])
        target_status = _status_value(target)
        validate_transition(current, target_status)
        conn.execute(
            "UPDATE archives SET status=?, last_seen_at=? WHERE id=?",
            (target_status.value, now, archive_id),
        )
        conn.execute(
            "INSERT INTO archive_status_history(archive_id, from_status, to_status, changed_at, reason, run_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (archive_id, current.value, target_status.value, now, reason, run_id),
        )
        return target_status

    def transition_archive(
        self,
        archive_id: str,
        target: ArchiveStatus | str,
        *,
        reason: str = "",
        run_id: str | None = None,
    ) -> ArchiveStatus:
        now = _utc_now_iso()

        def op(conn: sqlite3.Connection) -> ArchiveStatus:
            return self._transition_conn(
                conn,
                archive_id,
                target,
                reason=reason,
                run_id=run_id,
                now=now,
            )

        return self._submit(op)

    def get_archive(self, archive_id: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute("SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()
            return self._archive_row(row) if row is not None else None

    def _archive_row(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            data["codec_ids"] = tuple(json.loads(data.get("codec_ids_json") or "[]"))
        except (TypeError, ValueError):
            data["codec_ids"] = ()
        return data

    def list_archives(self, status: ArchiveStatus | str | None = None) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM archives ORDER BY first_seen_at ASC, id ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM archives WHERE status=? ORDER BY first_seen_at ASC, id ASC",
                    (_status_value(status).value,),
                ).fetchall()
            return [self._archive_row(row) for row in rows]

    def archive_status_history(self, archive_id: str) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archive_status_history WHERE archive_id=? ORDER BY id ASC",
                (archive_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def list_archive_paths(self, archive_id: str) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archive_paths WHERE archive_id=? ORDER BY volume_index ASC, path ASC",
                (archive_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def find_archives_by_fingerprint(self, fingerprint: str) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archives WHERE fingerprint=? ORDER BY first_seen_at ASC, id ASC",
                (fingerprint,),
            ).fetchall()
            return [self._archive_row(row) for row in rows]

    def merge_duplicate(
        self,
        duplicate_id: str,
        original_id: str,
        *,
        reason: str = "duplicate fingerprint",
        run_id: str | None = None,
    ) -> None:
        if duplicate_id == original_id:
            raise StoreError("不能把归档合并到自己", code="STORE_MERGE_SELF")
        now = _utc_now_iso()

        def op(conn: sqlite3.Connection) -> None:
            self._require_archive(conn, original_id)
            self._require_archive(conn, duplicate_id)
            duplicate_paths = conn.execute(
                "SELECT * FROM archive_paths WHERE archive_id=?",
                (duplicate_id,),
            ).fetchall()
            for row in duplicate_paths:
                conn.execute(
                    "INSERT INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                    "VALUES (?, ?, ?, ?, ?, 1) "
                    "ON CONFLICT(archive_id, path) DO NOTHING",
                    (
                        original_id,
                        row["path"],
                        row["volume_index"],
                        row["size"],
                        row["mtime_ns"],
                    ),
                )
            self._transition_conn(
                conn,
                duplicate_id,
                ArchiveStatus.DUPLICATE,
                reason=reason,
                run_id=run_id,
                now=now,
            )

        self._submit(op)

    @staticmethod
    def _norm_path(raw: Path | str) -> str:
        try:
            return os.path.normcase(os.path.normpath(str(Path(raw).resolve())))
        except OSError:
            return os.path.normcase(os.path.normpath(str(raw)))

    @staticmethod
    def _status_completeness_rank(status: str) -> int:
        ranks = {
            ArchiveStatus.SOLVED.value: 100,
            ArchiveStatus.DONE.value: 95,
            ArchiveStatus.EXTRACTING.value: 85,
            ArchiveStatus.CRACKING.value: 70,
            ArchiveStatus.SUSPENDED_SPACE.value: 60,
            ArchiveStatus.READY.value: 50,
            ArchiveStatus.FAILED.value: 40,
            ArchiveStatus.QUARANTINED.value: 30,
            ArchiveStatus.DISCOVERED.value: 20,
            ArchiveStatus.ABANDONED.value: 10,
            ArchiveStatus.DUPLICATE.value: 0,
        }
        return ranks.get(str(status), 0)

    def _pick_canonical_row(
        self,
        conn: sqlite3.Connection,
        rows: Sequence[sqlite3.Row],
        *,
        preferred_paths_norm: set[str] | None = None,
    ) -> sqlite3.Row:
        """在同路径/同指纹的多条历史行中选出规范行：优先非 DUPLICATE、有已验证密码、SOLVED/状态最完整者。"""
        pref = preferred_paths_norm or set()

        def score(row: sqlite3.Row) -> tuple[int, int, int, int, str]:
            aid = str(row["id"])
            status = str(row["status"])
            not_dup = 1 if status != ArchiveStatus.DUPLICATE.value else 0
            has_sol_row = conn.execute(
                "SELECT 1 FROM hashes h JOIN solutions s ON s.hash_id = h.id "
                "WHERE h.archive_id=? AND s.verified=1 LIMIT 1",
                (aid,),
            ).fetchone()
            has_sol = 1 if has_sol_row is not None else 0
            rank = self._status_completeness_rank(status)
            owns_pref = 0
            if pref:
                p_rows = conn.execute(
                    "SELECT path FROM archive_paths WHERE archive_id=?", (aid,)
                ).fetchall()
                owned = {self._norm_path(r["path"]) for r in p_rows}
                if pref.issubset(owned):
                    owns_pref = 1
            # 元组越大越优先；同分时 first_seen_at 越早越优先（用空串/反转比较单独处理）
            return (not_dup, has_sol, rank, owns_pref, aid)

        best = max(
            rows,
            key=lambda r: (
                score(r)[:4],
                # 同分时优先最早 first_seen_at
                tuple(-ord(ch) for ch in str(r["first_seen_at"] or "")),
            ),
        )
        return best

    def register_or_merge_archive(
        self,
        info: ArchiveInfo,
        *,
        priority: int = 0,
        run_id: str | None = None,
    ) -> tuple[str, str | None]:
        """幂等登记或合并重复副本（完整覆盖历史重复行）。

        - 若同路径同指纹在库中已存在任意行（含历史重复行与多条非 DUPLICATE 行），绝不新增登记行，
          复用规范行（优先 SOLVED/有已验证密码/状态最完整者），自愈主路径 is_duplicate=0，
          返回 (canonical_id, canonical_id)。
        - 若同指纹但为全新路径，按重复副本登记并合并到规范原归档，返回 (new_dup_id, original_id)。
        - 否则按新归档登记，返回 (archive_id, None)。
        """
        incoming_paths = [str(Path(p)) for p in info.paths]
        incoming_norm = {self._norm_path(p) for p in incoming_paths}
        now = _utc_now_iso()

        def _refresh_paths(conn: sqlite3.Connection, cid: str, *, ensure_primary: bool) -> None:
            conn.execute("UPDATE archives SET last_seen_at=? WHERE id=?", (now, cid))
            if ensure_primary:
                status_row = conn.execute(
                    "SELECT status FROM archives WHERE id=?", (cid,)
                ).fetchone()
                current_status = str(status_row["status"]) if status_row is not None else ""
                if current_status in _REFRESHABLE_PROBE_STATUSES:
                    # 同路径同指纹重扫：探针字段以本次重新探针结果为准（环境变化可更新隔离原因）
                    codec_json = json.dumps(list(info.codec_ids), ensure_ascii=False)
                    conn.execute(
                        "UPDATE archives SET format=?, encryption=?, header_encrypted=?, "
                        "codec_ids_json=?, total_size=?, unpacked_size=?, file_count=?, "
                        "quarantine_reason=? WHERE id=?",
                        (
                            _enum_value(info.format),
                            _enum_value(info.encryption),
                            None
                            if info.header_encrypted is None
                            else int(bool(info.header_encrypted)),
                            codec_json,
                            int(info.total_size),
                            info.unpacked_size,
                            info.file_count,
                            _enum_value(info.quarantine_reason),
                            cid,
                        ),
                    )
            existing_rows = conn.execute(
                "SELECT path, is_duplicate FROM archive_paths WHERE archive_id=?",
                (cid,),
            ).fetchall()
            has_any_primary = any(int(r["is_duplicate"] or 0) == 0 for r in existing_rows)
            existing_by_norm = {self._norm_path(r["path"]): str(r["path"]) for r in existing_rows}
            for idx, p_text in enumerate(incoming_paths):
                try:
                    st = Path(p_text).stat()
                    size = int(st.st_size)
                    mtime_ns = int(st.st_mtime_ns)
                except OSError:
                    size = 0
                    mtime_ns = 0
                norm_p = self._norm_path(p_text)
                if norm_p in existing_by_norm:
                    db_path = existing_by_norm[norm_p]
                    if ensure_primary and not has_any_primary:
                        conn.execute(
                            "UPDATE archive_paths SET size=?, mtime_ns=?, is_duplicate=0 "
                            "WHERE archive_id=? AND path=?",
                            (size, mtime_ns, cid, db_path),
                        )
                    else:
                        conn.execute(
                            "UPDATE archive_paths SET size=?, mtime_ns=? "
                            "WHERE archive_id=? AND path=?",
                            (size, mtime_ns, cid, db_path),
                        )
                else:
                    is_dup_val = 0 if (ensure_primary and not has_any_primary) else 1
                    conn.execute(
                        "INSERT INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                        "VALUES (?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(archive_id, path) DO UPDATE SET size=excluded.size, mtime_ns=excluded.mtime_ns",
                        (cid, p_text, idx, size, mtime_ns, is_dup_val),
                    )
            # 若该规范归档全部路径都被历史 bug 标成 is_duplicate=1，自愈回 is_duplicate=0
            if ensure_primary and not has_any_primary and incoming_paths:
                for p_text in incoming_paths:
                    norm_p = self._norm_path(p_text)
                    db_path = existing_by_norm.get(norm_p, p_text)
                    conn.execute(
                        "UPDATE archive_paths SET is_duplicate=0 WHERE archive_id=? AND path=?",
                        (cid, db_path),
                    )

        def find_existing(conn: sqlite3.Connection) -> tuple[str, bool] | None:
            # 1) 按同指纹查找全部历史行（包含 DUPLICATE 行，防止历史库漏判导致继续新增重复行）
            if info.fingerprint not in ("", "missing"):
                all_fp_rows = conn.execute(
                    "SELECT * FROM archives WHERE fingerprint=? "
                    "ORDER BY first_seen_at ASC, id ASC",
                    (info.fingerprint,),
                ).fetchall()
                if all_fp_rows:
                    non_dup_rows = [
                        r for r in all_fp_rows if str(r["status"]) != ArchiveStatus.DUPLICATE.value
                    ]
                    # 检查库里任意一行（含历史 DUPLICATE 行）是否已登记了这些规范化路径
                    any_owns_path = False
                    if incoming_norm:
                        for row in all_fp_rows:
                            p_rows = conn.execute(
                                "SELECT path FROM archive_paths WHERE archive_id=?",
                                (str(row["id"]),),
                            ).fetchall()
                            owned_norm = {self._norm_path(r["path"]) for r in p_rows}
                            if incoming_norm.issubset(owned_norm):
                                any_owns_path = True
                                break
                    pool = non_dup_rows if non_dup_rows else all_fp_rows
                    canon = self._pick_canonical_row(
                        conn, pool, preferred_paths_norm=incoming_norm
                    )
                    cid = str(canon["id"])
                    if any_owns_path:
                        _refresh_paths(conn, cid, ensure_primary=True)
                        return cid, True
                    return cid, False
            # 2) 指纹缺失（如损坏文件）时按规范化路径去重
            if incoming_norm:
                all_path_rows = conn.execute(
                    "SELECT a.*, p.path AS matched_path FROM archives a "
                    "JOIN archive_paths p ON p.archive_id = a.id "
                    "WHERE a.fingerprint=?",
                    (info.fingerprint,),
                ).fetchall()
                matched_archives = [
                    r for r in all_path_rows if self._norm_path(r["matched_path"]) in incoming_norm
                ]
                if matched_archives:
                    canon = self._pick_canonical_row(
                        conn, matched_archives, preferred_paths_norm=incoming_norm
                    )
                    cid = str(canon["id"])
                    _refresh_paths(conn, cid, ensure_primary=True)
                    return cid, True
            return None

        existing = self._submit(find_existing)
        if existing is not None:
            original_id, same_path = existing
            if same_path:
                return original_id, original_id
            archive_id = self.register_archive(info, priority=priority, run_id=run_id)
            if archive_id != original_id:
                self.merge_duplicate(archive_id, original_id, run_id=run_id)
                return archive_id, original_id
            return archive_id, None

        archive_id = self.register_archive(info, priority=priority, run_id=run_id)
        return archive_id, None

    def cleanup_historical_duplicates(self, *, backup: bool = True) -> dict[str, Any]:
        """一次性清理历史重复登记行：清理前在线备份 state.db，合并同路径同指纹多行并自愈主路径。"""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path: Path | None = None
        if backup:
            candidate = self.db_path.with_name(f"{self.db_path.name}.bak-{stamp}")
            idx = 1
            while candidate.exists():
                idx += 1
                candidate = self.db_path.with_name(f"{self.db_path.name}.bak-{stamp}-{idx}")
            backup_path = candidate

        if backup_path is not None:
            with self._read_connection() as src_conn:
                dest_conn = sqlite3.connect(str(backup_path))
                try:
                    src_conn.backup(dest_conn)
                finally:
                    dest_conn.close()

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            before_total = int(conn.execute("SELECT COUNT(*) FROM archives").fetchone()[0])
            before_duplicates = int(
                conn.execute(
                    "SELECT COUNT(*) FROM archives WHERE status=?",
                    (ArchiveStatus.DUPLICATE.value,),
                ).fetchone()[0]
            )

            all_archives = conn.execute(
                "SELECT * FROM archives ORDER BY first_seen_at ASC, id ASC"
            ).fetchall()
            by_id = {str(r["id"]): r for r in all_archives}

            # 按 (fingerprint, 规范化路径集合) 与“DUPLICATE 行的路径已属于同指纹规范行”两种方式归组
            paths_by_id: dict[str, list[sqlite3.Row]] = {}
            norm_primary_by_id: dict[str, tuple[str, ...]] = {}
            norm_all_by_id: dict[str, set[str]] = {}
            for row in all_archives:
                aid = str(row["id"])
                p_rows = conn.execute(
                    "SELECT * FROM archive_paths WHERE archive_id=? ORDER BY is_duplicate ASC, volume_index ASC, path ASC",
                    (aid,),
                ).fetchall()
                paths_by_id[aid] = p_rows
                prim = [self._norm_path(r["path"]) for r in p_rows if int(r["is_duplicate"] or 0) == 0]
                all_n = [self._norm_path(r["path"]) for r in p_rows]
                norm_primary_by_id[aid] = tuple(sorted(set(prim or all_n)))
                norm_all_by_id[aid] = set(all_n)

            # 1) 同 (fingerprint, 主路径集合) 存在多条行 -> 全部归入同一组
            groups: dict[tuple[str, tuple[str, ...]], list[str]] = {}
            for row in all_archives:
                aid = str(row["id"])
                fp = str(row["fingerprint"] or "")
                pkey = norm_primary_by_id.get(aid, ())
                if not pkey:
                    continue
                groups.setdefault((fp, pkey), []).append(aid)

            # 2) 同指纹下，若某 DUPLICATE 行的主路径集合本身就是某非 DUPLICATE 行已登记路径的子集（且与规范行主路径相同），并入该规范组
            non_dup_by_fp: dict[str, list[str]] = {}
            for row in all_archives:
                if str(row["status"]) != ArchiveStatus.DUPLICATE.value:
                    non_dup_by_fp.setdefault(str(row["fingerprint"] or ""), []).append(str(row["id"]))

            merged_groups = 0
            removed_rows = 0
            removed_set: set[str] = set()

            for (fp, pkey), member_ids in list(groups.items()):
                alive = [aid for aid in member_ids if aid not in removed_set]
                if len(alive) <= 1:
                    continue
                member_rows = [by_id[aid] for aid in alive]
                canon_row = self._pick_canonical_row(
                    conn, member_rows, preferred_paths_norm=set(pkey)
                )
                canon_id = str(canon_row["id"])
                merged_groups += 1
                for aid in alive:
                    if aid == canon_id:
                        continue
                    # 迁移关联数据到规范行（不丢失任何已提取哈希、密码解、进度、改名映射）
                    # 同归一化哈希在规范行已有哈希时：把候选解迁移到规范哈希行后删除重复哈希行，
                    # 避免 (archive_id, normalized_hash) 唯一约束冲突。
                    for dup_hash in conn.execute(
                        "SELECT id, normalized_hash FROM hashes WHERE archive_id=?", (aid,)
                    ).fetchall():
                        dup_hash_id = str(dup_hash["id"])
                        existing_hash = conn.execute(
                            "SELECT id FROM hashes WHERE archive_id=? AND normalized_hash=?",
                            (canon_id, dup_hash["normalized_hash"]),
                        ).fetchone()
                        if existing_hash is None:
                            conn.execute(
                                "UPDATE hashes SET archive_id=? WHERE id=?",
                                (canon_id, dup_hash_id),
                            )
                        else:
                            canon_hash_id = str(existing_hash["id"])
                            conn.execute(
                                "UPDATE OR IGNORE solutions SET hash_id=? WHERE hash_id=?",
                                (canon_hash_id, dup_hash_id),
                            )
                            conn.execute(
                                "DELETE FROM solutions WHERE hash_id=?", (dup_hash_id,)
                            )
                            conn.execute(
                                "DELETE FROM hashes WHERE id=?", (dup_hash_id,)
                            )
                    conn.execute(
                        "INSERT OR IGNORE INTO stage_progress(archive_id, layer, source_ref, status, completed_at) "
                        "SELECT ?, layer, source_ref, status, completed_at FROM stage_progress WHERE archive_id=?",
                        (canon_id, aid),
                    )
                    conn.execute(
                        "UPDATE rename_map SET archive_id=? WHERE archive_id=?",
                        (canon_id, aid),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO archive_nesting(archive_id, depth, parent_archive_id) "
                        "SELECT ?, depth, parent_archive_id FROM archive_nesting WHERE archive_id=?",
                        (canon_id, aid),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                        "SELECT ?, path, volume_index, size, mtime_ns, is_duplicate FROM archive_paths WHERE archive_id=?",
                        (canon_id, aid),
                    )
                    conn.execute("DELETE FROM archives WHERE id=?", (aid,))
                    removed_set.add(aid)
                    removed_rows += 1

            # 3) 自愈所有非 DUPLICATE 归档的主路径 is_duplicate=0
            healed_primary_paths = 0
            remaining_non_dup = conn.execute(
                "SELECT id FROM archives WHERE status != ?",
                (ArchiveStatus.DUPLICATE.value,),
            ).fetchall()
            for row in remaining_non_dup:
                aid = str(row["id"])
                p_rows = conn.execute(
                    "SELECT path, is_duplicate FROM archive_paths WHERE archive_id=? ORDER BY volume_index ASC, path ASC",
                    (aid,),
                ).fetchall()
                if p_rows and all(int(r["is_duplicate"] or 0) != 0 for r in p_rows):
                    conn.execute(
                        "UPDATE archive_paths SET is_duplicate=0 WHERE archive_id=?",
                        (aid,),
                    )
                    healed_primary_paths += len(p_rows)

            after_total = int(conn.execute("SELECT COUNT(*) FROM archives").fetchone()[0])
            after_duplicates = int(
                conn.execute(
                    "SELECT COUNT(*) FROM archives WHERE status=?",
                    (ArchiveStatus.DUPLICATE.value,),
                ).fetchone()[0]
            )
            return {
                "backup_path": str(backup_path) if backup_path is not None else None,
                "before_total": before_total,
                "before_duplicates": before_duplicates,
                "after_total": after_total,
                "after_duplicates": after_duplicates,
                "merged_groups": merged_groups,
                "removed_rows": removed_rows,
                "healed_primary_paths": healed_primary_paths,
            }

        return self._submit(op)

    # ------------------------------------------------------------------
    # 哈希与已破解
    # ------------------------------------------------------------------

    def register_hash(self, record: HashRecord) -> str:
        return self.add_hash(
            record.archive_id,
            record.hashcat_mode,
            record.normalized_hash,
            record.extractor,
            record.raw_output_ref,
        )

    def add_hash(
        self,
        archive_id: str,
        hashcat_mode: int,
        normalized_hash: bytes,
        extractor: str,
        raw_output_ref: str = "",
    ) -> str:
        if not isinstance(normalized_hash, (bytes, bytearray, memoryview)):
            raise StoreError("规范化哈希必须是 bytes", code="STORE_INVALID_HASH")
        hash_bytes = bytes(normalized_hash)
        now = _utc_now_iso()
        new_id = str(uuid.uuid4())

        def op(conn: sqlite3.Connection) -> str:
            self._require_archive(conn, archive_id)
            existing = conn.execute(
                "SELECT id FROM hashes WHERE archive_id=? AND normalized_hash=?",
                (archive_id, sqlite3.Binary(hash_bytes)),
            ).fetchone()
            if existing is not None:
                return str(existing["id"])
            conn.execute(
                "INSERT INTO hashes(id, archive_id, hashcat_mode, normalized_hash, extractor, raw_output_ref, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    new_id,
                    archive_id,
                    int(hashcat_mode),
                    sqlite3.Binary(hash_bytes),
                    extractor,
                    raw_output_ref,
                    now,
                ),
            )
            return new_id

        return self._submit(op)

    def find_hash_by_normalized(self, normalized_hash: bytes) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM hashes WHERE normalized_hash=? "
                "ORDER BY created_at ASC, id ASC LIMIT 1",
                (sqlite3.Binary(bytes(normalized_hash)),),
            ).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["normalized_hash"] = bytes(data["normalized_hash"])
            return data

    def get_hash(self, hash_id: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute("SELECT * FROM hashes WHERE id=?", (hash_id,)).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["normalized_hash"] = bytes(data["normalized_hash"])
            return data

    def list_hashes(self, archive_id: str | None = None) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            if archive_id is None:
                rows = conn.execute(
                    "SELECT * FROM hashes ORDER BY created_at ASC, id ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM hashes WHERE archive_id=? ORDER BY created_at ASC, id ASC",
                    (archive_id,),
                ).fetchall()
            result = []
            for row in rows:
                data = dict(row)
                data["normalized_hash"] = bytes(data["normalized_hash"])
                result.append(data)
            return result

    def record_solution(
        self,
        hash_id: str,
        password: bytes,
        layer: CandidateLayer | str,
        source_name: str,
        *,
        verified: bool = False,
        found_at: str | None = None,
        run_id: str | None = None,
        extracted_to: str | None = None,
        deleted_at: str | None = None,
    ) -> None:
        if not isinstance(password, (bytes, bytearray, memoryview)):
            raise StoreError("密码必须按 bytes 处理", code="STORE_INVALID_PASSWORD")
        password_bytes = bytes(password)
        timestamp = found_at or _utc_now_iso()
        layer_text = _layer_value(layer)

        def op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO solutions(hash_id, password, layer, source_name, verified, found_at, "
                "extracted_to, deleted_at, run_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(hash_id, layer, source_name) DO UPDATE SET "
                "password=excluded.password, verified=excluded.verified, found_at=excluded.found_at, "
                "extracted_to=excluded.extracted_to, deleted_at=excluded.deleted_at, "
                "run_id=COALESCE(excluded.run_id, solutions.run_id)",
                (
                    hash_id,
                    sqlite3.Binary(password_bytes),
                    layer_text,
                    source_name,
                    int(bool(verified)),
                    timestamp,
                    extracted_to,
                    deleted_at,
                    run_id,
                ),
            )

        self._submit(op)

    def record_verified_hit(
        self,
        archive_id: str,
        hash_id: str,
        password: bytes,
        layer: CandidateLayer | str,
        source_name: str,
        *,
        found_at: str | None = None,
        run_id: str | None = None,
        reason: str = "verified hit",
    ) -> None:
        if not isinstance(password, (bytes, bytearray, memoryview)):
            raise StoreError("密码必须按 bytes 处理", code="STORE_INVALID_PASSWORD")
        password_bytes = bytes(password)
        timestamp = found_at or _utc_now_iso()
        layer_text = _layer_value(layer)

        def op(conn: sqlite3.Connection) -> None:
            hash_row = conn.execute(
                "SELECT archive_id FROM hashes WHERE id=?", (hash_id,)
            ).fetchone()
            if hash_row is None:
                raise StoreError("哈希记录不存在", code="STORE_HASH_NOT_FOUND", details={"hash_id": hash_id})
            if str(hash_row["archive_id"]) != str(archive_id):
                raise StoreError(
                    "哈希不属于该归档",
                    code="STORE_HASH_ARCHIVE_MISMATCH",
                    details={"hash_id": hash_id, "archive_id": archive_id},
                )
            conn.execute(
                "INSERT INTO solutions(hash_id, password, layer, source_name, verified, found_at, run_id) "
                "VALUES (?, ?, ?, ?, 1, ?, ?) "
                "ON CONFLICT(hash_id, layer, source_name) DO UPDATE SET "
                "password=excluded.password, verified=1, found_at=excluded.found_at, "
                "run_id=COALESCE(excluded.run_id, solutions.run_id)",
                (
                    hash_id,
                    sqlite3.Binary(password_bytes),
                    layer_text,
                    source_name,
                    timestamp,
                    run_id,
                ),
            )
            archive_row = self._require_archive(conn, archive_id)
            if ArchiveStatus(archive_row["status"]) != ArchiveStatus.SOLVED:
                self._transition_conn(
                    conn,
                    archive_id,
                    ArchiveStatus.SOLVED,
                    reason=reason,
                    run_id=run_id,
                    now=timestamp,
                )

        self._submit(op)

    def record_hit(
        self,
        hash_id: str,
        hit: HitEvent,
        *,
        archive_id: str | None = None,
        verified: bool = True,
        run_id: str | None = None,
    ) -> None:
        hash_row = self.get_hash(hash_id)
        if hash_row is None:
            raise StoreError("哈希记录不存在", code="STORE_HASH_NOT_FOUND", details={"hash_id": hash_id})
        target_archive = archive_id or hit.archive_id or str(hash_row["archive_id"])
        self.record_verified_hit(
            target_archive,
            hash_id,
            hit.password,
            hit.layer,
            hit.source_name,
            found_at=hit.found_at.isoformat(),
            run_id=run_id,
        )

    def lookup_known_password(self, normalized_hash: bytes) -> bytes | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT s.password FROM hashes h JOIN solutions s ON s.hash_id = h.id "
                "WHERE h.normalized_hash=? AND s.verified=1 "
                "ORDER BY s.found_at ASC, s.id ASC LIMIT 1",
                (sqlite3.Binary(bytes(normalized_hash)),),
            ).fetchone()
            return bytes(row["password"]) if row is not None else None

    def lookup_known_solution(self, normalized_hash: bytes) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT s.*, h.archive_id AS archive_id, h.hashcat_mode AS hashcat_mode "
                "FROM hashes h JOIN solutions s ON s.hash_id = h.id "
                "WHERE h.normalized_hash=? AND s.verified=1 "
                "ORDER BY s.found_at ASC, s.id ASC LIMIT 1",
                (sqlite3.Binary(bytes(normalized_hash)),),
            ).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["password"] = bytes(data["password"])
            return data

    def get_verified_solution(self, archive_id: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT s.*, h.archive_id AS archive_id, h.normalized_hash AS normalized_hash "
                "FROM hashes h JOIN solutions s ON s.hash_id = h.id "
                "WHERE h.archive_id=? AND s.verified=1 AND s.deleted_at IS NULL "
                "ORDER BY s.found_at DESC, s.id DESC LIMIT 1",
                (archive_id,),
            ).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["password"] = bytes(data["password"])
            data["normalized_hash"] = bytes(data["normalized_hash"])
            return data

    def _backup_database(self) -> Path:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        candidate = self.db_path.with_name(f"{self.db_path.name}.bak-{stamp}")
        idx = 1
        while candidate.exists():
            idx += 1
            candidate = self.db_path.with_name(f"{self.db_path.name}.bak-{stamp}-{idx}")
        with self._read_connection() as src_conn:
            dest_conn = sqlite3.connect(str(candidate))
            try:
                src_conn.backup(dest_conn)
            finally:
                dest_conn.close()
        return candidate

    def count_solutions(self) -> dict[str, int]:
        """统计 solutions 表记录条数与去重密码数。"""
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS rows, COUNT(DISTINCT password) AS distinct_passwords FROM solutions"
            ).fetchone()
            return {
                "rows": int(row["rows"] or 0),
                "distinct_passwords": int(row["distinct_passwords"] or 0),
            }

    def clear_solutions(self, *, backup: bool = True) -> dict[str, Any]:
        """清空 solutions 表中的所有已破解密码记录（清空前默认在线备份 state.db）。"""
        if self._readonly:
            raise StoreError("只读状态库不支持清空已破解密码", code="STORE_READONLY")
        counts = self.count_solutions()
        if counts["rows"] <= 0:
            return {
                "deleted_rows": 0,
                "deleted_distinct_passwords": 0,
                "reset_to_ready": 0,
                "backup_path": None,
            }
        backup_path = self._backup_database() if backup else None

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            now = _utc_now_iso()
            row = conn.execute(
                "SELECT COUNT(*) AS rows, COUNT(DISTINCT password) AS distinct_passwords FROM solutions"
            ).fetchone()
            deleted_rows = int(row["rows"] or 0)
            deleted_distinct = int(row["distinct_passwords"] or 0)
            conn.execute("DELETE FROM solutions")
            reset_to_ready = 0
            pending_rows = conn.execute(
                "SELECT id, status FROM archives "
                "WHERE status IN (?, ?) AND encryption != ?",
                (
                    ArchiveStatus.SOLVED.value,
                    ArchiveStatus.EXTRACTING.value,
                    EncryptionKind.NONE.value,
                ),
            ).fetchall()
            for prow in pending_rows:
                archive_id = str(prow["id"])
                self._transition_conn(
                    conn,
                    archive_id,
                    ArchiveStatus.READY,
                    reason="cleared solutions password records; reset to ready",
                    run_id=None,
                    now=now,
                )
                conn.execute("DELETE FROM stage_progress WHERE archive_id=?", (archive_id,))
                reset_to_ready += 1
            return {
                "deleted_rows": deleted_rows,
                "deleted_distinct_passwords": deleted_distinct,
                "reset_to_ready": reset_to_ready,
                "backup_path": str(backup_path) if backup_path is not None else None,
            }

        return dict(self._submit(op))

    def export_known_passwords(self) -> list[bytes]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT DISTINCT password FROM solutions WHERE verified=1 ORDER BY password"
            ).fetchall()
            return [bytes(row["password"]) for row in rows]

    def export_solved_passwords_by_star(self) -> list[tuple[bytes, int]]:
        """从 solutions 导出已验证密码，去重并按解开包数（明星序）降序排列。"""
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT s.password AS password, COUNT(DISTINCT h.archive_id) AS solved_count, "
                "MAX(s.found_at) AS last_found_at "
                "FROM solutions s JOIN hashes h ON h.id = s.hash_id "
                "WHERE s.verified=1 "
                "GROUP BY s.password "
                "ORDER BY solved_count DESC, last_found_at ASC, s.password ASC"
            ).fetchall()
            return [(bytes(row["password"]), int(row["solved_count"])) for row in rows]

    def list_backlog_archives(
        self,
        scan_root: Path | str | None,
        *,
        current_archive_ids: Sequence[str] | set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """列出旧积压：仅包含不属于本轮扫描范围的已解出未解压（SOLVED）或上轮中断解压（EXTRACTING）。

        无加密包（READY + NONE）绝不混入旧积压。
        """
        normalized_root: str | None = None
        if scan_root is not None and str(scan_root).strip():
            normalized_root = self._norm_path(scan_root)
        current_set = {str(item) for item in (current_archive_ids or ())}

        def _is_under_root(raw_path: str) -> bool:
            if normalized_root is None:
                return False
            norm_path = self._norm_path(raw_path)
            if norm_path == normalized_root:
                return True
            prefix = normalized_root if normalized_root.endswith(os.sep) else normalized_root + os.sep
            return norm_path.startswith(prefix)

        backlog: list[dict[str, Any]] = []
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archives "
                "WHERE status IN ('SOLVED', 'EXTRACTING') "
                "AND (quarantine_reason IS NULL OR quarantine_reason = '') "
                "ORDER BY first_seen_at ASC, id ASC"
            ).fetchall()
            for row in rows:
                data = dict(row)
                archive_id = str(data["id"])
                status = str(data["status"])
                path_rows = conn.execute(
                    "SELECT path, is_duplicate FROM archive_paths WHERE archive_id=? ORDER BY is_duplicate ASC, path ASC",
                    (archive_id,),
                ).fetchall()
                primary_paths = [str(p["path"]) for p in path_rows if int(p["is_duplicate"] or 0) == 0]
                if not primary_paths:
                    primary_paths = [str(p["path"]) for p in path_rows]
                in_current_ids = archive_id in current_set
                in_root = any(_is_under_root(p) for p in primary_paths) if primary_paths else False
                if in_current_ids or in_root:
                    continue
                data["primary_paths"] = primary_paths
                data["backlog_reason"] = (
                    "interrupted_extract"
                    if status == ArchiveStatus.EXTRACTING.value
                    else "outside_scan_root"
                )
                backlog.append(data)
        return backlog

    def list_unextracted_solved_in_scope(
        self,
        scan_root: Path | str | None,
        *,
        current_archive_ids: Sequence[str] | set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """列出本轮扫描范围内、已解出密码但尚未解压（SOLVED/EXTRACTING）的归档。"""
        normalized_root: str | None = None
        if scan_root is not None and str(scan_root).strip():
            normalized_root = self._norm_path(scan_root)
        current_set = {str(item) for item in (current_archive_ids or ())}

        def _is_under_root(raw_path: str) -> bool:
            if normalized_root is None:
                return False
            norm_path = self._norm_path(raw_path)
            if norm_path == normalized_root:
                return True
            prefix = normalized_root if normalized_root.endswith(os.sep) else normalized_root + os.sep
            return norm_path.startswith(prefix)

        pending: list[dict[str, Any]] = []
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archives "
                "WHERE status IN ('SOLVED', 'EXTRACTING') "
                "AND (quarantine_reason IS NULL OR quarantine_reason = '') "
                "ORDER BY first_seen_at ASC, id ASC"
            ).fetchall()
            for row in rows:
                data = dict(row)
                archive_id = str(data["id"])
                path_rows = conn.execute(
                    "SELECT path, is_duplicate FROM archive_paths WHERE archive_id=? ORDER BY is_duplicate ASC, path ASC",
                    (archive_id,),
                ).fetchall()
                primary_paths = [str(p["path"]) for p in path_rows if int(p["is_duplicate"] or 0) == 0]
                if not primary_paths:
                    primary_paths = [str(p["path"]) for p in path_rows]
                in_current_ids = archive_id in current_set
                in_root = any(_is_under_root(p) for p in primary_paths) if primary_paths else False
                if in_current_ids or in_root:
                    data["primary_paths"] = primary_paths
                    pending.append(data)
        return pending

    def mute_reextract(self, fingerprint: str, *, archive_id: str = "") -> None:
        fp = str(fingerprint or "").strip()
        if not fp:
            return

        def op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO reextract_muted(fingerprint, archive_id, muted_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(fingerprint) DO UPDATE SET "
                "archive_id=excluded.archive_id, muted_at=excluded.muted_at",
                (fp, str(archive_id or ""), _utc_now_iso()),
            )

        self._submit(op)

    def mute_reextract_many(self, items: Sequence[tuple[str, str]]) -> int:
        cleaned = [
            (str(fp).strip(), str(aid or ""))
            for fp, aid in items
            if str(fp or "").strip()
        ]
        if not cleaned:
            return 0

        def op(conn: sqlite3.Connection) -> int:
            now = _utc_now_iso()
            for fp, aid in cleaned:
                conn.execute(
                    "INSERT INTO reextract_muted(fingerprint, archive_id, muted_at) "
                    "VALUES (?, ?, ?) "
                    "ON CONFLICT(fingerprint) DO UPDATE SET "
                    "archive_id=excluded.archive_id, muted_at=excluded.muted_at",
                    (fp, aid, now),
                )
            return len(cleaned)

        return int(self._submit(op))

    def unmute_reextract(self, fingerprint: str) -> None:
        fp = str(fingerprint or "").strip()
        if not fp:
            return

        def op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "DELETE FROM reextract_muted WHERE fingerprint=?",
                (fp,),
            )

        self._submit(op)

    def list_muted_reextract_fingerprints(self) -> set[str]:
        with self._read_connection() as conn:
            rows = conn.execute("SELECT fingerprint FROM reextract_muted").fetchall()
            return {str(row["fingerprint"]) for row in rows if row["fingerprint"]}

    def list_done_in_scope(
        self,
        scan_root: Path | str | None,
        *,
        current_archive_ids: Sequence[str] | set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """列出本轮扫描范围内历史已解压校验成功（DONE）且源文件仍存在的归档。

        附加字段：
        - primary_paths: 主路径列表
        - output_missing: bool，历史解压输出路径已不存在或为空
        - muted: bool，当前文件指纹已在 reextract_muted 中（用户曾选“以后不再询问”）
        """
        normalized_root: str | None = None
        if scan_root is not None and str(scan_root).strip():
            normalized_root = self._norm_path(scan_root)
        current_set = {str(item) for item in (current_archive_ids or ())}

        def _is_under_root(raw_path: str) -> bool:
            if normalized_root is None:
                return False
            norm_path = self._norm_path(raw_path)
            if norm_path == normalized_root:
                return True
            prefix = normalized_root if normalized_root.endswith(os.sep) else normalized_root + os.sep
            return norm_path.startswith(prefix)

        muted_fps = self.list_muted_reextract_fingerprints()
        done_rows: list[dict[str, Any]] = []
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archives "
                "WHERE status = 'DONE' "
                "AND (quarantine_reason IS NULL OR quarantine_reason = '') "
                "ORDER BY first_seen_at ASC, id ASC"
            ).fetchall()
            for row in rows:
                data = dict(row)
                archive_id = str(data["id"])
                path_rows = conn.execute(
                    "SELECT path, is_duplicate FROM archive_paths WHERE archive_id=? ORDER BY is_duplicate ASC, path ASC",
                    (archive_id,),
                ).fetchall()
                primary_paths = [str(p["path"]) for p in path_rows if int(p["is_duplicate"] or 0) == 0]
                if not primary_paths:
                    primary_paths = [str(p["path"]) for p in path_rows]
                if not primary_paths or not any(Path(p).exists() for p in primary_paths):
                    continue
                in_current_ids = archive_id in current_set
                in_root = any(_is_under_root(p) for p in primary_paths)
                if not (in_current_ids or in_root):
                    continue
                extracted_to = str(data.get("extracted_to") or "").strip()
                output_exists = bool(extracted_to) and Path(extracted_to).exists()
                fp = str(data.get("fingerprint") or "")
                data["primary_paths"] = primary_paths
                data["output_missing"] = not output_exists
                data["muted"] = fp in muted_fps
                done_rows.append(data)
        return done_rows

    def abandon_archives(
        self,
        archive_ids: Sequence[str],
        *,
        reason: str = "abandoned by user",
        run_id: str | None = None,
    ) -> int:
        """将旧积压归档标记为 ABANDONED，今后不再续跑。"""
        ids = [str(item) for item in archive_ids if str(item)]
        if not ids:
            return 0

        def op(conn: sqlite3.Connection) -> int:
            changed = 0
            now = _utc_now_iso()
            for archive_id in ids:
                row = conn.execute(
                    "SELECT status FROM archives WHERE id=?", (archive_id,)
                ).fetchone()
                if row is None:
                    continue
                current = ArchiveStatus(row["status"])
                if current == ArchiveStatus.ABANDONED:
                    continue
                if current in (
                    ArchiveStatus.READY,
                    ArchiveStatus.CRACKING,
                    ArchiveStatus.SOLVED,
                    ArchiveStatus.EXTRACTING,
                    ArchiveStatus.SUSPENDED_SPACE,
                ):
                    self._transition_conn(
                        conn,
                        archive_id,
                        ArchiveStatus.ABANDONED,
                        reason=reason,
                        run_id=run_id,
                        now=now,
                    )
                    changed += 1
            return changed

        return int(self._submit(op))

    def star_passwords(
        self, *, run_id: str | None = None, limit: int = 20
    ) -> list[dict[str, Any]]:
        sql = (
            "SELECT s.password AS password, COUNT(DISTINCT h.archive_id) AS solved_count, "
            "MAX(s.found_at) AS last_found_at, "
            "GROUP_CONCAT(DISTINCT s.layer) AS layers, "
            "GROUP_CONCAT(DISTINCT s.source_name) AS sources "
            "FROM solutions s JOIN hashes h ON h.id = s.hash_id "
            "WHERE s.verified=1"
        )
        params: list[Any] = []
        if run_id is not None:
            sql += " AND s.run_id=?"
            params.append(run_id)
        sql += " GROUP BY s.password ORDER BY solved_count DESC, last_found_at ASC, s.password ASC LIMIT ?"
        params.append(int(limit))
        with self._read_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["password"] = bytes(item["password"])
                result.append(item)
            return result

    def layer_results(self, *, run_id: str | None = None) -> list[dict[str, Any]]:
        sql = (
            "SELECT s.layer AS layer, COUNT(DISTINCT h.archive_id) AS solved_archives, "
            "COUNT(DISTINCT s.password) AS distinct_passwords FROM solutions s "
            "JOIN hashes h ON h.id=s.hash_id WHERE s.verified=1"
        )
        params: list[Any] = []
        if run_id is not None:
            sql += " AND s.run_id=?"
            params.append(run_id)
        sql += " GROUP BY s.layer ORDER BY s.layer"
        with self._read_connection() as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    # ------------------------------------------------------------------
    # 阶段进度与阶段运行
    # ------------------------------------------------------------------

    def set_stage_progress(
        self,
        archive_id: str,
        layer: CandidateLayer | str,
        source_ref: str,
        status: str,
        *,
        completed_at: str | None = None,
    ) -> None:
        if status not in STAGE_STATUSES:
            raise StoreError(
                f"未知阶段状态：{status}",
                code="STORE_INVALID_STAGE_STATUS",
                details={"status": status},
            )
        layer_text = _layer_value(layer)
        timestamp = completed_at
        if status == "completed" and timestamp is None:
            timestamp = _utc_now_iso()

        def op(conn: sqlite3.Connection) -> None:
            self._require_archive(conn, archive_id)
            conn.execute(
                "INSERT INTO stage_progress(archive_id, layer, source_ref, status, completed_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(archive_id, layer, source_ref) DO UPDATE SET "
                "status=excluded.status, completed_at=excluded.completed_at",
                (archive_id, layer_text, source_ref, status, timestamp),
            )

        self._submit(op)

    def reset_layer_progress_for_unsolved(
        self,
        layer: CandidateLayer | str,
        *,
        statuses: Sequence[ArchiveStatus] = (
            ArchiveStatus.READY,
            ArchiveStatus.CRACKING,
        ),
    ) -> int:
        """候选源（如 pass 密码本）变更后，清除未解归档在该层的已完成进度以触发重扫。"""
        if self._readonly:
            raise StoreError("只读状态库不支持重置阶段进度", code="STORE_READONLY")
        layer_text = _layer_value(layer)
        status_values = [_status_value(item).value for item in statuses]
        if not status_values:
            return 0

        def op(conn: sqlite3.Connection) -> int:
            placeholders = ",".join("?" for _ in status_values)
            cursor = conn.execute(
                "DELETE FROM stage_progress WHERE layer=? AND archive_id IN "
                f"(SELECT id FROM archives WHERE status IN ({placeholders}))",
                (layer_text, *status_values),
            )
            return int(cursor.rowcount or 0)

        return int(self._submit(op))

    def get_stage_progress(self, archive_id: str) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM stage_progress WHERE archive_id=? ORDER BY layer, source_ref",
                (archive_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def completed_layers(self, archive_id: str) -> set[str]:
        """返回该归档已完整完成的层级（该层所有 source_ref 均为 completed）。"""
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT layer, status FROM stage_progress WHERE archive_id=?",
                (archive_id,),
            ).fetchall()
        seen: dict[str, bool] = {}
        for row in rows:
            layer = str(row["layer"])
            if layer not in seen:
                seen[layer] = True
            if row["status"] != "completed":
                seen[layer] = False
        return {layer for layer, done in seen.items() if done}

    def pending_archives_for_layer(self, layer: CandidateLayer | str) -> list[str]:
        layer_text = _layer_value(layer)
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT a.id FROM archives a WHERE ("
                "EXISTS (SELECT 1 FROM stage_progress sp WHERE sp.archive_id=a.id "
                "AND sp.layer=? AND sp.status!='completed') OR NOT EXISTS ("
                "SELECT 1 FROM stage_progress sp2 WHERE sp2.archive_id=a.id AND sp2.layer=?)"
                ") ORDER BY a.first_seen_at ASC",
                (layer_text, layer_text),
            ).fetchall()
            return [str(row["id"]) for row in rows]

    def start_stage_run(
        self,
        run_id: str,
        layer: CandidateLayer | str,
        format_group: str | Sequence[ArchiveFormat],
        *,
        candidate_count: int = 0,
        salt_count: int = 0,
        started_at: str | None = None,
    ) -> int:
        if isinstance(format_group, str):
            format_text = format_group
        else:
            format_text = ",".join(str(_enum_value(item)) for item in format_group)
        timestamp = started_at or _utc_now_iso()

        def op(conn: sqlite3.Connection) -> int:
            cursor = conn.execute(
                "INSERT INTO stage_runs(run_id, layer, format_group, candidate_count, salt_count, started_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    _layer_value(layer),
                    format_text,
                    int(candidate_count),
                    int(salt_count),
                    timestamp,
                ),
            )
            return int(cursor.lastrowid)

        return self._submit(op)

    def finish_stage_run(
        self,
        stage_run_id: int,
        *,
        solved_count: int = 0,
        stop_reason: str | None = None,
        finished_at: str | None = None,
    ) -> None:
        timestamp = finished_at or _utc_now_iso()

        def op(conn: sqlite3.Connection) -> None:
            cursor = conn.execute(
                "UPDATE stage_runs SET finished_at=?, solved_count=?, stop_reason=? WHERE id=?",
                (timestamp, int(solved_count), stop_reason, int(stage_run_id)),
            )
            if cursor.rowcount == 0:
                raise StoreError(
                    "阶段运行记录不存在",
                    code="STORE_STAGE_RUN_NOT_FOUND",
                    details={"stage_run_id": stage_run_id},
                )

        self._submit(op)

    # ------------------------------------------------------------------
    # 来源、分段、改名、重复查询
    # ------------------------------------------------------------------

    def upsert_source(
        self,
        kind: str,
        path: Path | str,
        *,
        size: int = 0,
        mtime_ns: int = 0,
        entry_count: int | None = None,
        weight: float = 1.0,
        checksum: str | None = None,
        ingested_at: str | None = None,
    ) -> int:
        if kind not in ("pass", "inbox"):
            raise StoreError(
                f"来源种类只能是 pass 或 inbox：{kind}",
                code="STORE_INVALID_SOURCE_KIND",
            )
        timestamp = ingested_at or _utc_now_iso()

        def op(conn: sqlite3.Connection) -> int:
            conn.execute(
                "INSERT INTO sources(kind, path, size, mtime_ns, entry_count, weight, ingested_at, checksum) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(kind, path) DO UPDATE SET size=excluded.size, mtime_ns=excluded.mtime_ns, "
                "entry_count=excluded.entry_count, weight=excluded.weight, "
                "ingested_at=excluded.ingested_at, checksum=excluded.checksum",
                (
                    kind,
                    str(path),
                    int(size),
                    int(mtime_ns),
                    entry_count,
                    float(weight),
                    timestamp,
                    checksum,
                ),
            )
            row = conn.execute(
                "SELECT id FROM sources WHERE kind=? AND path=?", (kind, str(path))
            ).fetchone()
            return int(row["id"])

        return self._submit(op)

    def list_sources(self, kind: str | None = None) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            if kind is None:
                rows = conn.execute("SELECT * FROM sources ORDER BY id ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM sources WHERE kind=? ORDER BY id ASC", (kind,)
                ).fetchall()
            return [dict(row) for row in rows]

    def add_segment(
        self,
        rank_start: int,
        rank_end: int,
        entry_count: int,
        file_name: str,
        *,
        checksum: str | None = None,
        created_at: str | None = None,
    ) -> int:
        timestamp = created_at or _utc_now_iso()

        def op(conn: sqlite3.Connection) -> int:
            cursor = conn.execute(
                "INSERT INTO segments(rank_start, rank_end, entry_count, file_name, checksum, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    int(rank_start),
                    int(rank_end),
                    int(entry_count),
                    file_name,
                    checksum,
                    timestamp,
                ),
            )
            return int(cursor.lastrowid)

        return self._submit(op)

    def list_segments(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute("SELECT * FROM segments ORDER BY rank_start ASC, id ASC").fetchall()
            return [dict(row) for row in rows]

    def clear_segments(self, *, backup: bool = True) -> dict[str, Any]:
        """清空 segments 表中的候选密码段元数据（清空前默认在线备份 state.db）。"""
        if self._readonly:
            raise StoreError("只读状态库不支持清空候选密码段记录", code="STORE_READONLY")
        with self._read_connection() as conn:
            before_count = int(conn.execute("SELECT COUNT(*) FROM segments").fetchone()[0])
        if before_count <= 0:
            return {"deleted_segments": 0, "backup_path": None}
        backup_path = self._backup_database() if backup else None

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            count = int(conn.execute("SELECT COUNT(*) FROM segments").fetchone()[0])
            conn.execute("DELETE FROM segments")
            return {
                "deleted_segments": count,
                "backup_path": str(backup_path) if backup_path is not None else None,
            }

        return dict(self._submit(op))

    # ------------------------------------------------------------------
    # pass 候选永久保存表（仅 [8] 清空可删；inbox 严禁写入）
    # ------------------------------------------------------------------

    def upsert_pass_candidates(
        self,
        changed_entries: Sequence[tuple[bytes, str]] = (),
        unchanged_entries: Sequence[tuple[bytes, str]] = (),
        *,
        now: str | None = None,
    ) -> dict[str, int]:
        """按字节去重 upsert pass 来源候选：
        - changed_entries（新增/变更文件）：插入或刷新 last_seen_at 并提升至本轮最前顺序；
        - unchanged_entries（未变更文件）：不存在时插入（如清空后重建），已存在时仅更新 last_seen_at。
        """
        if self._readonly:
            raise StoreError("只读状态库不支持写入 pass 候选", code="STORE_READONLY")
        timestamp = now or _utc_now_iso()

        def op(conn: sqlite3.Connection) -> dict[str, int]:
            max_seq = int(
                conn.execute("SELECT COALESCE(MAX(batch_seq), 0) FROM pass_candidates").fetchone()[0]
            )
            next_seq = max_seq + 1
            inserted = 0
            updated = 0
            pos = 0
            seen_in_changed: set[bytes] = set()

            for raw_pwd, source_file in changed_entries:
                pwd = bytes(raw_pwd)
                if not pwd or pwd in seen_in_changed:
                    continue
                seen_in_changed.add(pwd)
                row = conn.execute(
                    "SELECT 1 FROM pass_candidates WHERE password=?",
                    (pwd,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO pass_candidates("
                        "password, source, source_file, first_seen_at, last_seen_at, batch_seq, batch_pos"
                        ") VALUES (?, 'pass', ?, ?, ?, ?, ?)",
                        (pwd, str(source_file), timestamp, timestamp, next_seq, pos),
                    )
                    inserted += 1
                else:
                    conn.execute(
                        "UPDATE pass_candidates "
                        "SET source='pass', source_file=?, last_seen_at=?, batch_seq=?, batch_pos=? "
                        "WHERE password=?",
                        (str(source_file), timestamp, next_seq, pos, pwd),
                    )
                    updated += 1
                pos += 1

            seen_in_unchanged: set[bytes] = set()
            for raw_pwd, source_file in unchanged_entries:
                pwd = bytes(raw_pwd)
                if not pwd or pwd in seen_in_changed or pwd in seen_in_unchanged:
                    continue
                seen_in_unchanged.add(pwd)
                row = conn.execute(
                    "SELECT 1 FROM pass_candidates WHERE password=?",
                    (pwd,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO pass_candidates("
                        "password, source, source_file, first_seen_at, last_seen_at, batch_seq, batch_pos"
                        ") VALUES (?, 'pass', ?, ?, ?, ?, ?)",
                        (pwd, str(source_file), timestamp, timestamp, next_seq, pos),
                    )
                    inserted += 1
                    pos += 1
                else:
                    conn.execute(
                        "UPDATE pass_candidates SET last_seen_at=? WHERE password=?",
                        (timestamp, pwd),
                    )
                    updated += 1

            total = int(
                conn.execute("SELECT COUNT(*) FROM pass_candidates WHERE source='pass'").fetchone()[0]
            )
            return {
                "inserted": inserted,
                "updated": updated,
                "total": total,
                "batch_seq": next_seq,
            }

        return dict(self._submit(op))

    def count_pass_candidates(self) -> int:
        with self._read_connection() as conn:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pass_candidates'"
            ).fetchone()
            if table is None:
                return 0
            return int(
                conn.execute("SELECT COUNT(*) FROM pass_candidates WHERE source='pass'").fetchone()[0]
            )

    def iter_pass_candidates(self) -> list[bytes]:
        """按本轮新增/变更优先（batch_seq DESC, batch_pos ASC, first_seen_at ASC）返回全部 pass 候选。"""
        with self._read_connection() as conn:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pass_candidates'"
            ).fetchone()
            if table is None:
                return []
            rows = conn.execute(
                "SELECT password FROM pass_candidates WHERE source='pass' "
                "ORDER BY batch_seq DESC, batch_pos ASC, first_seen_at ASC"
            ).fetchall()
            return [bytes(row["password"]) for row in rows]

    def list_pass_candidates(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pass_candidates'"
            ).fetchone()
            if table is None:
                return []
            sql = (
                "SELECT password, source, source_file, first_seen_at, last_seen_at, batch_seq, batch_pos "
                "FROM pass_candidates WHERE source='pass' "
                "ORDER BY batch_seq DESC, batch_pos ASC, first_seen_at ASC"
            )
            params: list[Any] = []
            if limit is not None:
                sql += " LIMIT ?"
                params.append(int(limit))
            rows = conn.execute(sql, params).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                item["password"] = bytes(item["password"])
                out.append(item)
            return out

    def clear_pass_candidates(self, *, backup: bool = True) -> dict[str, Any]:
        """清空 pass_candidates 表及 pass 来源缓存元数据（清空前默认在线备份 state.db）。"""
        if self._readonly:
            raise StoreError("只读状态库不支持清空 pass 候选", code="STORE_READONLY")
        before_count = self.count_pass_candidates()
        if before_count <= 0:
            return {"deleted_pass": 0, "backup_path": None}
        backup_path = self._backup_database() if backup else None

        def op(conn: sqlite3.Connection) -> dict[str, Any]:
            count = int(
                conn.execute("SELECT COUNT(*) FROM pass_candidates WHERE source='pass'").fetchone()[0]
            )
            conn.execute("DELETE FROM pass_candidates WHERE source='pass'")
            conn.execute("DELETE FROM sources WHERE kind='pass'")
            return {
                "deleted_pass": count,
                "backup_path": str(backup_path) if backup_path is not None else None,
            }

        return dict(self._submit(op))

    def replace_segments(self, segments: Sequence[Mapping[str, Any]]) -> None:
        now = _utc_now_iso()

        def op(conn: sqlite3.Connection) -> None:
            conn.execute("DELETE FROM segments")
            for item in segments:
                conn.execute(
                    "INSERT INTO segments(rank_start, rank_end, entry_count, file_name, checksum, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        int(item["rank_start"]),
                        int(item["rank_end"]),
                        int(item["entry_count"]),
                        str(item["file_name"]),
                        item.get("checksum"),
                        str(item.get("created_at") or now),
                    ),
                )

        self._submit(op)

    def add_rename_map(
        self,
        archive_id: str,
        original_name: str,
        actual_name: str,
        reason: str = "",
    ) -> int:
        def op(conn: sqlite3.Connection) -> int:
            self._require_archive(conn, archive_id)
            cursor = conn.execute(
                "INSERT INTO rename_map(archive_id, original_name, actual_name, reason) "
                "VALUES (?, ?, ?, ?)",
                (archive_id, original_name, actual_name, reason),
            )
            return int(cursor.lastrowid)

        return self._submit(op)

    def set_archive_nesting(
        self,
        archive_id: str,
        depth: int,
        parent_archive_id: str | None = None,
    ) -> None:
        def op(conn: sqlite3.Connection) -> None:
            self._require_archive(conn, archive_id)
            conn.execute(
                "INSERT INTO archive_nesting(archive_id, depth, parent_archive_id) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(archive_id) DO UPDATE SET depth=excluded.depth, "
                "parent_archive_id=excluded.parent_archive_id",
                (archive_id, int(depth), parent_archive_id),
            )

        self._submit(op)

    def get_archive_nesting(self, archive_id: str) -> dict[str, Any] | None:
        with self._read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM archive_nesting WHERE archive_id=?", (archive_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def list_rename_map(self, archive_id: str | None = None) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            if archive_id is None:
                rows = conn.execute("SELECT * FROM rename_map ORDER BY id ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM rename_map WHERE archive_id=? ORDER BY id ASC",
                    (archive_id,),
                ).fetchall()
            return [dict(row) for row in rows]

    def list_quarantined(self) -> list[dict[str, Any]]:
        return self.list_archives(ArchiveStatus.QUARANTINED)

    def list_suspended(self) -> list[dict[str, Any]]:
        return self.list_archives(ArchiveStatus.SUSPENDED_SPACE)

    def list_duplicates(self) -> list[dict[str, Any]]:
        return self.list_archives(ArchiveStatus.DUPLICATE)

    def list_unresolved(self) -> list[dict[str, Any]]:
        with self._read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM archives WHERE status NOT IN (?, ?) ORDER BY first_seen_at ASC",
                (ArchiveStatus.DONE.value, ArchiveStatus.DUPLICATE.value),
            ).fetchall()
            return [self._archive_row(row) for row in rows]

    def mark_extracted(
        self,
        archive_id: str,
        extracted_to: str,
        *,
        deleted_at: str | None = None,
    ) -> None:
        def op(conn: sqlite3.Connection) -> None:
            self._require_archive(conn, archive_id)
            conn.execute(
                "UPDATE archives SET extracted_to=?, deleted_at=COALESCE(?, deleted_at) WHERE id=?",
                (extracted_to, deleted_at, archive_id),
            )
            conn.execute(
                "UPDATE solutions SET extracted_to=?, deleted_at=COALESCE(?, deleted_at) "
                "WHERE hash_id IN (SELECT id FROM hashes WHERE archive_id=?)",
                (extracted_to, deleted_at, archive_id),
            )

        self._submit(op)

    # ------------------------------------------------------------------
    # 生命周期
    # ------------------------------------------------------------------

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        if self._writer_thread is not None and self._writer_thread.is_alive():
            self._queue.put(_STOP)
            self._writer_thread.join(timeout=15.0)
            if self._writer_thread.is_alive():
                raise StoreError("状态库写线程未能按时退出", code="STORE_CLOSE_TIMEOUT")

    def __enter__(self) -> "StateStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


__all__ = [
    "StateStore",
    "SCHEMA_VERSION",
    "default_db_path",
]
