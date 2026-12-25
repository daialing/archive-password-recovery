"""调度器：唯一指挥官。

批次 04 实现默认 pass 流水线：
依赖自检 -> 配置目录校验 -> 扫描登记 -> John 提取哈希 -> 已破解直查
-> 只跑 pass/ 用户密码本 -> 7z 原工具复核命中 -> 登记 -> 总结。
本批不读取 inbox/、合并密码库、规则、掩码或线索；不执行解压删包。
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Sequence

from .adapters import (
    DirectCracker,
    HashcatAdapter,
    JohnAdapter,
    SevenZipAdapter,
    hashcat_mode_for,
    verify_toolchain,
)
from .candidates import PassBook, PassScanResult
from .deep import (
    DeepStageSpec,
    SpeedCalibrator,
    chinese_weak_candidates,
    clue_candidates,
    default_mask_stages,
    prince_candidates,
    rule_candidates,
)
from .inbox import InboxParser, file_checksum, iter_source_candidates
from .password_db import LibrarySourceSpec, PasswordLibrary
from .config import (
    AppConfig,
    check_script_dir_warning,
    validate_directories,
)
from .domain import (
    ArchiveFormat,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
    HardwareSnapshot,
    StageResult,
)
from .errors import (
    ArchRecoverError,
    CandidateSourceError,
    ConfigError,
    ExtractionError,
    StoreError,
    ToolMissingError,
)
from .hardware import build_tier_profile, mode_from_string
from .events import (
    BacklogUpdated,
    ErrorRaised,
    EventBus,
    HitFound,
    RunFinished,
    RunInfoUpdated,
    RunStarted,
    StageFinished,
    StageProgress,
    StageStarted,
    StationUpdated,
    VerifyFinished,
    WarningRaised,
)
from .probe import CombinedVolumeWorkspace, direct_only_codecs, is_direct_only_archive
from .runlog import RunLog, password_summary
from .scanner import scan_directory
from .store import StateStore, default_db_path
from .tool_manifest import HASHCAT_EXE, JOHN_EXE, JOHN_RUN_DIR, PROJECT_ROOT


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _basename(value: Any) -> str:
    if not value:
        return ""
    try:
        return Path(str(value)).name or str(value)
    except (OSError, ValueError):
        return str(value)


def _parse_hashcat_progress(value: Any, fallback_total: int | None) -> tuple[int, int | None]:
    text = str(value or "").strip()
    if not text:
        return 0, fallback_total
    match = re.search(r"(\d+)\s*/\s*(\d+)", text)
    if match:
        tested = int(match.group(1))
        total = int(match.group(2))
        if total <= 0:
            total = int(fallback_total or 0)
        return tested, total or fallback_total
    digits = re.search(r"(\d+)", text)
    tested = int(digits.group(1)) if digits else 0
    return tested, fallback_total


def _parse_hashcat_speed(value: Any) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    match = re.search(r"([\d.]+)\s*([kKmMgG]?)\s*H/s", text)
    if not match:
        return None
    try:
        number = float(match.group(1))
    except ValueError:
        return None
    unit = match.group(2).lower()
    if unit == "k":
        number *= 1000.0
    elif unit == "m":
        number *= 1000_000.0
    elif unit == "g":
        number *= 1000_000_000.0
    return number


def _parse_hashcat_eta(value: Any) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    match = re.search(r"\(([^)]*)\)", text)
    if not match:
        return None
    inner = match.group(1).lower()
    total = 0.0
    found = False
    for amount, unit in re.findall(r"(\d+(?:\.\d+)?)\s*(secs?|seconds?|mins?|minutes?|hours?|hrs?|days?)", inner):
        found = True
        number = float(amount)
        if unit.startswith("day"):
            total += number * 86400
        elif unit.startswith(("hour", "hr")):
            total += number * 3600
        elif unit.startswith(("min",)):
            total += number * 60
        else:
            total += number
    return total if found else None


def _stage_format_text(format_value: str, mode: int) -> str:
    return f"{format_value}/{mode}"


def _bytes_sequence_version(items: Sequence[bytes]) -> str:
    """候选/密码序列的稳定短摘要（用于深挖候选源版本化 source_ref）。"""
    digest = hashlib.sha256()
    for item in items:
        raw = bytes(item)
        digest.update(len(raw).to_bytes(4, "little"))
        digest.update(raw)
    return digest.hexdigest()[:12]


def _library_sources_version(records: Any) -> str:
    """密码库来源记录的稳定短摘要（pass/已破解内容变化则版本变化，重建压缩环境不变）。"""
    digest = hashlib.sha256()
    if isinstance(records, Mapping):
        records = records.get("sources", [])
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        payload = "|".join(
            str(record.get(key, ""))
            for key in ("key", "kind", "entry_count", "weight", "checksum")
        )
        digest.update(payload.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()[:12]


DEFAULT_DIRECT_TRY_SECONDS = 0.08
DEFAULT_HASHCAT_STARTUP_SECONDS = 4.0
DEFAULT_HASHCAT_GPU_SPEED = 1_000_000.0


@dataclass(frozen=True, slots=True)
class EnginePlan:
    engine: str
    direct_seconds: float
    hashcat_seconds: float
    crossover_candidates: float
    worker_count: int
    reason: str


def plan_engine(
    engine_mode: str | None,
    candidate_count: int,
    salt_count: int = 1,
    *,
    worker_count: int = 24,
    single_try_seconds: float = DEFAULT_DIRECT_TRY_SECONDS,
    hashcat_startup_seconds: float = DEFAULT_HASHCAT_STARTUP_SECONDS,
    hashcat_gpu_speed: float = DEFAULT_HASHCAT_GPU_SPEED,
) -> EnginePlan:
    """估算直试与 hashcat 耗时并选引擎；交叉点约 1000–2000 候选。"""
    mode = (engine_mode or "auto").strip().lower()
    if mode not in ("auto", "direct", "hashcat"):
        mode = "auto"
    candidates = max(0, int(candidate_count or 0))
    salts = max(1, int(salt_count or 1))
    workers = max(1, int(worker_count or 1))
    direct_seconds = candidates * salts * max(0.001, float(single_try_seconds)) / workers
    hashcat_seconds = float(hashcat_startup_seconds) + (
        candidates * salts / max(1.0, float(hashcat_gpu_speed))
    )
    denom = (float(single_try_seconds) / workers) - (1.0 / max(1.0, float(hashcat_gpu_speed)))
    if denom > 0:
        crossover = float(hashcat_startup_seconds) / denom
    else:
        crossover = float("inf")
    if mode == "direct":
        chosen = "direct"
        reason = "强制直接试"
    elif mode == "hashcat":
        chosen = "hashcat"
        reason = "强制 hashcat"
    elif direct_seconds <= hashcat_seconds:
        chosen = "direct"
        reason = "直试估算更小"
    else:
        chosen = "hashcat"
        reason = "hashcat 估算更小"
    return EnginePlan(
        engine=chosen,
        direct_seconds=direct_seconds,
        hashcat_seconds=hashcat_seconds,
        crossover_candidates=crossover,
        worker_count=workers,
        reason=reason,
    )


def _tier_worker_count(config: AppConfig, mode: Any | None = None) -> int:
    logical = max(1, int(os.cpu_count() or 1))
    try:
        resolved = (
            mode_from_string(mode)
            if mode is not None
            else mode_from_string(config.run.performance_tier)
        )
    except ValueError:
        resolved = mode_from_string("balanced")
    profile = build_tier_profile(
        resolved, HardwareSnapshot(cpu_logical_cores=logical)
    )
    return max(1, int(profile.max_workers or logical))


def _hashcat_workload(config: AppConfig, mode: Any | None = None) -> int:
    try:
        resolved = (
            mode_from_string(mode)
            if mode is not None
            else mode_from_string(config.run.performance_tier)
        )
    except ValueError:
        resolved = mode_from_string("balanced")
    profile = build_tier_profile(
        resolved,
        HardwareSnapshot(cpu_logical_cores=max(1, int(os.cpu_count() or 1))),
    )
    return max(1, int(profile.hashcat_workload))


def _make_direct_status_handler(
    event_bus: EventBus,
    *,
    stage_id: str,
    candidate_total: int,
    format_text: str,
    current_name: str,
) -> Any:
    def handler(payload: dict[str, Any]) -> None:
        worker_id = str(payload.get("worker_id") or "1")
        current_file = str(payload.get("current_file") or current_name)
        tested = payload.get("tested")
        global_tested = payload.get("global_tested", tested)
        total = payload.get("total") or candidate_total
        speed = payload.get("speed")
        try:
            event_bus.publish(
                StageProgress(
                    stage_id=stage_id,
                    tested=int(global_tested or 0),
                    total=int(total) if total is not None else None,
                    solved=0,
                    speed_per_second=float(speed) if speed else None,
                    current_file=current_file,
                    worker_id=worker_id,
                    eta_seconds=(
                        max(0.0, (int(total) - int(global_tested or 0)) / float(speed))
                        if speed and total and int(total) > int(global_tested or 0)
                        else None
                    ),
                    format_group=format_text,
                )
            )
            event_bus.publish(
                StationUpdated(
                    station="direct",
                    worker_id=worker_id,
                    status="running",
                    target=format_text,
                    current_file=current_file,
                    tested=int(global_tested or 0),
                    total=int(total) if total is not None else None,
                    speed=float(speed) if speed else None,
                    eta_seconds=None,
                    detail=f"直试 {current_file}",
                )
            )
        except Exception:
            pass

    return handler


@dataclass(frozen=True, slots=True)
class _CrackOutcome:
    matches: tuple[Any, ...]
    cancelled: bool
    timed_out: bool
    status: str
    speed: float | None
    temp_celsius: int | None
    elapsed_seconds: float
    found: tuple[bytes, ...]
    engine: str


def _make_hashcat_status_handler(
    event_bus: EventBus,
    *,
    stage_id: str,
    candidate_total: int,
    format_text: str,
    current_name: str,
    worker_id: str = "1",
) -> Any:
    emit_state = {"last_emit": 0.0, "init_stage": "", "started": time.monotonic()}

    def handler(payload: dict[str, Any]) -> None:
        now_mono = time.monotonic()
        init_stage = str(payload.get("init_stage") or "")
        if init_stage and not payload.get("progress"):
            phase_labels = {
                "设备探测": "hashcat 初始化·设备探测",
                "自检": "hashcat 初始化·自检",
                "autotune": "hashcat 初始化·Autotune",
            }
            phase = phase_labels.get(init_stage, f"hashcat 初始化·{init_stage}")
            if init_stage != emit_state["init_stage"]:
                emit_state["init_stage"] = init_stage
                try:
                    event_bus.publish(
                        StationUpdated(
                            station="gpu",
                            worker_id=worker_id,
                            status="running",
                            target=format_text,
                            current_file=current_name,
                            detail="hashcat 初始化中…",
                            phase=phase,
                            phase_elapsed_seconds=now_mono - float(emit_state["started"]),
                        )
                    )
                except Exception:
                    pass
            return
        if now_mono - float(emit_state["last_emit"]) < 0.25:
            return
        emit_state["last_emit"] = now_mono
        tested, total = _parse_hashcat_progress(
            payload.get("progress"), candidate_total
        )
        if total is None:
            total = candidate_total if candidate_total > 0 else None
        speed = _parse_hashcat_speed(payload.get("speed"))
        eta = _parse_hashcat_eta(payload.get("time_estimated"))
        if eta is None and speed and total and tested < total:
            eta = (total - tested) / speed
        temp = payload.get("temp_celsius")
        status_text = str(payload.get("status") or "")
        detail = (
            f"温度={temp}C"
            if temp is not None
            else (f"状态={status_text}" if status_text else "")
        )
        try:
            event_bus.publish(
                StageProgress(
                    stage_id=stage_id,
                    tested=tested,
                    total=total,
                    solved=0,
                    speed_per_second=speed,
                    current_file=current_name,
                    worker_id=worker_id,
                    eta_seconds=eta,
                    format_group=format_text,
                )
            )
            event_bus.publish(
                StationUpdated(
                    station="gpu",
                    worker_id=worker_id,
                    status="running",
                    target=format_text,
                    current_file=current_name,
                    tested=tested,
                    total=total,
                    speed=speed,
                    eta_seconds=eta,
                    detail=detail,
                    phase="",
                )
            )
        except Exception:
            pass

    return handler


@dataclass(frozen=True, slots=True)
class _PendingArchive:
    archive_id: str
    paths: tuple[Path, ...]
    archive_format: ArchiveFormat
    encryption: EncryptionKind
    header_encrypted: bool | None
    codec_ids: tuple[str, ...]
    fingerprint: str
    hash_id: str
    hash_text: str
    normalized_hash: bytes
    mode: int
    direct_only: bool = False


def _match_targets(
    match: Any,
    items: Sequence[_PendingArchive],
    id_map: Mapping[str, _PendingArchive],
    hash_map: Mapping[str, list[_PendingArchive]],
    hash_map_lower: Mapping[str, list[_PendingArchive]],
) -> list[_PendingArchive]:
    """解析引擎命中对应的目标归档。

    仅直试（direct_only）包的 hash_text 为空，必须优先用 DirectMatch.archive_id 精确复核，
    绝不能拿密码去复核同组全部包（否则产生伪 verified_failures 与假“复核未通过”日志）。
    """
    match_archive_id = str(getattr(match, "archive_id", "") or "")
    if match_archive_id and match_archive_id in id_map:
        return [id_map[match_archive_id]]
    hash_value = getattr(match, "hash_value", "") or ""
    if hash_value:
        targets = hash_map.get(hash_value)
        if targets is None:
            targets = hash_map_lower.get(hash_value.lower())
        if targets is not None:
            return list(targets)
    return list(items)


@dataclass(frozen=True, slots=True)
class RunSummary:
    run_id: str
    run_dir: Path
    target_dir: Path
    pass_dir: Path
    total_archives: int
    solved: int
    unsolved: int
    quarantined: int
    duplicates: int
    unencrypted: int
    suspended: int
    failed: int
    groups_processed: int
    groups_skipped_resumed: int
    known_hits: int
    pass_hits: int
    verified_failures: int
    pass_candidates: int
    pass_invalid_lines: int
    pass_files_changed: tuple[str, ...]
    pass_files_unchanged: tuple[str, ...]
    pass_files_removed: tuple[str, ...]
    pass_empty: bool
    deep_enabled: bool
    layers_used: tuple[str, ...]
    stopped_reason: str | None
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    started_at: str
    finished_at: str
    elapsed_seconds: float
    scan_summary: dict[str, Any]
    stages: tuple[dict[str, Any], ...]
    stars: tuple[dict[str, Any], ...]
    postprocess: dict[str, Any] | None = None
    resume_from: str | None = None
    layer_results: tuple[dict[str, Any], ...] = ()
    password_library: dict[str, Any] | None = None
    output_dir: str = ""
    engine: str = "auto"
    delete_report: dict[str, Any] | None = None
    third_party_skipped: int = 0
    third_party_note: str = ""
    # 本轮单独统计（与 total_archives/solved 等登记表累计口径明确分开）
    round_total: int = 0
    round_solved: int = 0
    round_unsolved: int = 0
    round_quarantined: int = 0
    round_duplicates: int = 0
    backlog_found: int = 0
    backlog_decision: str = ""
    pre_solved_found: int = 0
    pre_solved_decision: str = ""
    done_found: int = 0
    done_reextracted: int = 0
    done_skipped: int = 0
    done_decision: str = ""
    deep_sources_skipped: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "target_dir": str(self.target_dir),
            "pass_dir": str(self.pass_dir),
            "total_archives": self.total_archives,
            "solved": self.solved,
            "unsolved": self.unsolved,
            "quarantined": self.quarantined,
            "duplicates": self.duplicates,
            "unencrypted": self.unencrypted,
            "suspended": self.suspended,
            "failed": self.failed,
            "round_total": self.round_total,
            "round_solved": self.round_solved,
            "round_unsolved": self.round_unsolved,
            "round_quarantined": self.round_quarantined,
            "round_duplicates": self.round_duplicates,
            "backlog_found": self.backlog_found,
            "backlog_decision": self.backlog_decision,
            "pre_solved_found": self.pre_solved_found,
            "pre_solved_decision": self.pre_solved_decision,
            "done_found": self.done_found,
            "done_reextracted": self.done_reextracted,
            "done_skipped": self.done_skipped,
            "done_decision": self.done_decision,
            "groups_processed": self.groups_processed,
            "groups_skipped_resumed": self.groups_skipped_resumed,
            "known_hits": self.known_hits,
            "pass_hits": self.pass_hits,
            "verified_failures": self.verified_failures,
            "pass_candidates": self.pass_candidates,
            "pass_invalid_lines": self.pass_invalid_lines,
            "pass_files_changed": list(self.pass_files_changed),
            "pass_files_unchanged": list(self.pass_files_unchanged),
            "pass_files_removed": list(self.pass_files_removed),
            "pass_empty": self.pass_empty,
            "deep_enabled": self.deep_enabled,
            "layers_used": list(self.layers_used),
            "stopped_reason": self.stopped_reason,
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_seconds": self.elapsed_seconds,
            "scan_summary": self.scan_summary,
            "stages": list(self.stages),
            "stars": list(self.stars),
            "postprocess": self.postprocess,
            "resume_from": self.resume_from,
            "layer_results": list(self.layer_results),
            "password_library": self.password_library,
            "output_dir": self.output_dir,
            "engine": self.engine,
            "delete_report": self.delete_report,
            "third_party_skipped": self.third_party_skipped,
            "third_party_note": self.third_party_note,
            "deep_sources_skipped": self.deep_sources_skipped,
        }


def _status_counts(store: StateStore) -> dict[str, int]:
    rows = store.list_archives()
    counts = {
        "total": len(rows),
        "solved": 0,
        "unsolved": 0,
        "quarantined": 0,
        "duplicates": 0,
        "unencrypted": 0,
        "suspended": 0,
        "failed": 0,
    }
    for row in rows:
        status = row["status"]
        if status in (ArchiveStatus.SOLVED.value, ArchiveStatus.DONE.value):
            counts["solved"] += 1
        elif status == ArchiveStatus.QUARANTINED.value:
            counts["quarantined"] += 1
        elif status == ArchiveStatus.DUPLICATE.value:
            counts["duplicates"] += 1
        elif status == ArchiveStatus.SUSPENDED_SPACE.value:
            counts["suspended"] += 1
        elif status == ArchiveStatus.FAILED.value:
            counts["failed"] += 1
        if status in (
            ArchiveStatus.READY.value,
            ArchiveStatus.CRACKING.value,
        ) and row["encryption"] != EncryptionKind.NONE.value:
            counts["unsolved"] += 1
        if row["encryption"] == EncryptionKind.NONE.value and status in (
            ArchiveStatus.READY.value,
            ArchiveStatus.CRACKING.value,
            ArchiveStatus.SOLVED.value,
        ):
            counts["unencrypted"] += 1
    return counts


def _collect_pending_delete_nodes(postprocess_data: dict[str, Any]) -> list[dict[str, Any]]:
    """收集本轮（含嵌套运行）所有后处理节点的待决成功包。"""
    nodes: list[dict[str, Any]] = []
    stack: list[Any] = [postprocess_data]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        nodes.append(node)
        nested = node.get("nested_run")
        if isinstance(nested, dict):
            nested_post = nested.get("postprocess")
            if isinstance(nested_post, dict):
                stack.append(nested_post)
    return nodes


def _collect_pending_delete_items(
    postprocess_data: dict[str, Any],
    *,
    store: StateStore | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for node in _collect_pending_delete_nodes(postprocess_data):
        for item in node.get("pending_delete", []) or []:
            if isinstance(item, dict):
                aid = str(item.get("archive_id", ""))
                if aid:
                    seen_ids.add(aid)
                items.append(item)
        # 兜底：以本轮实际 done 列表为准，禁止 done>=1 却遗漏进删包清单
        for res in node.get("results", []) or []:
            if not isinstance(res, dict) or res.get("status") != "done":
                continue
            aid = str(res.get("archive_id", ""))
            if not aid or aid in seen_ids:
                continue
            paths = list(res.get("original_paths") or [])
            if not paths and store is not None:
                raw_rows = store.list_archive_paths(aid)
                prim = [
                    str(r["path"])
                    for r in raw_rows
                    if int(r.get("is_duplicate", 0)) == 0
                ]
                paths = prim or [str(r["path"]) for r in raw_rows]
            seen_ids.add(aid)
            items.append(
                {
                    "archive_id": aid,
                    "paths": paths,
                    "extracted_to": str(res.get("extracted_to") or ""),
                    "file_count": int(res.get("file_count") or 0),
                    "total_size": int(res.get("total_size") or 0),
                }
            )
    return items


def _normalize_delete_decision(value: Any) -> str:
    if isinstance(value, bool):
        return "recycle" if value else "keep"
    text = str(value or "").strip().lower()
    if text in ("recycle", "1", "回收站", "移入回收站"):
        return "recycle"
    if text in ("permanent", "3", "delete", "永久删除"):
        return "permanent"
    return "keep"


class Scheduler:
    def __init__(
        self,
        config: AppConfig,
        *,
        project_root: Path | str | None = None,
        target_dir: Path | str | None = None,
        pass_dir: Path | str | None = None,
        db_path: Path | str | None = None,
        logs_root: Path | str | None = None,
        store: StateStore | None = None,
        runlog: RunLog | None = None,
        sevenzip: SevenZipAdapter | None = None,
        john: JohnAdapter | None = None,
        hashcat: HashcatAdapter | None = None,
        event_bus: EventBus | None = None,
        run_id: str | None = None,
        enable_postprocess: bool = False,
        clues: Sequence[bytes | str] = (),
        password_library: PasswordLibrary | None = None,
        speed_calibrator: SpeedCalibrator | None = None,
        inbox_dir: Path | str | None = None,
        data_dir: Path | str | None = None,
        delete_ask_handler: Callable[[list[dict[str, Any]]], Any] | None = None,
        backlog_handler: Callable[[list[dict[str, Any]]], str] | None = None,
        pending_extract_handler: Callable[[list[dict[str, Any]]], str] | None = None,
        reextract_handler: Callable[[list[dict[str, Any]]], str] | None = None,
        temporary_fields: Sequence[str] = (),
        output_dir: Path | str | None = None,
        defer_delete_decision: bool = False,
        skip_scan: bool = False,
        allowed_archive_ids: set[str] | None = None,
        include_unencrypted_postprocess: bool = False,
        runtime_control: Any | None = None,
    ) -> None:
        self.config = config
        self.runtime_control = runtime_control
        self._runtime_log_lock = threading.Lock()
        self._last_logged_mode: str | None = None
        self._pause_logged = False
        self.delete_ask_handler = delete_ask_handler
        self.backlog_handler = backlog_handler
        self.pending_extract_handler = pending_extract_handler
        self.reextract_handler = reextract_handler
        self._defer_delete_decision = bool(defer_delete_decision)
        self._skip_scan = bool(skip_scan)
        self._provided_allowed_ids = allowed_archive_ids
        self.include_unencrypted_postprocess = bool(include_unencrypted_postprocess)
        self.temporary_fields = tuple(temporary_fields)
        self._explicit_output_dir = Path(output_dir) if output_dir is not None else None
        self.enable_postprocess = bool(enable_postprocess)
        self.clues = tuple(clues)
        self._provided_password_library = password_library
        self._provided_speed_calibrator = speed_calibrator
        self.project_root = Path(project_root) if project_root is not None else PROJECT_ROOT
        self.inbox_dir = (
            Path(inbox_dir)
            if inbox_dir is not None
            else self.project_root / "inbox"
        )
        self.data_dir = (
            Path(data_dir) if data_dir is not None else self.project_root / "data"
        )
        self.target_dir = (
            Path(target_dir)
            if target_dir is not None
            else Path(config.paths.target_dir)
        )
        self.pass_dir = (
            Path(pass_dir) if pass_dir is not None else self.project_root / "pass"
        )
        self.db_path = (
            Path(db_path) if db_path is not None else default_db_path(self.project_root)
        )
        self.logs_root = (
            Path(logs_root) if logs_root is not None else self.project_root / "logs"
        )
        self._provided_store = store
        self._provided_runlog = runlog
        self._provided_sevenzip = sevenzip
        self._provided_john = john
        self._provided_hashcat = hashcat
        self.event_bus = event_bus
        self.run_id = run_id

    def _current_tier_mode(self) -> Any:
        control = self.runtime_control
        if control is not None:
            try:
                return mode_from_string(control.effective_mode())
            except Exception:
                pass
        try:
            return mode_from_string(self.config.run.performance_tier)
        except ValueError:
            return mode_from_string("balanced")

    def _current_worker_count(self) -> int:
        return _tier_worker_count(self.config, self._current_tier_mode())

    def _current_hashcat_workload(self) -> int:
        return _hashcat_workload(self.config, self._current_tier_mode())

    def _log_tier_parameters(self, runlog: Any | None, *, stage: str | None = None) -> None:
        """在阶段安全点记录当前生效档位与实际参数；档位变化时输出切换日志。"""
        mode = self._current_tier_mode()
        with self._runtime_log_lock:
            if self._last_logged_mode == mode.value:
                return
        workers = self._current_worker_count()
        workload = self._current_hashcat_workload()
        with self._runtime_log_lock:
            previous = self._last_logged_mode
            if previous == mode.value:
                return
            self._last_logged_mode = mode.value
        changed = previous is None or previous != mode.value
        if runlog is None or not changed:
            return
        if previous is None:
            message = (
                f"运行档位：{mode.value}（worker={workers} hashcat_w={workload}）"
            )
        else:
            message = (
                f"运行档位切换：{previous}→{mode.value}，后续阶段生效参数 "
                f"worker={workers} hashcat_w={workload}"
            )
        runlog.log(
            "INFO",
            "scheduler",
            message,
            stage="runtime-tier",
            tier=mode.value,
            previous_tier=previous,
            worker_count=workers,
            hashcat_workload=workload,
        )

    def _pause_wait(
        self,
        cancel_event: threading.Event | None,
        runlog: Any | None = None,
        *,
        stage: str | None = None,
    ) -> bool:
        """安全点暂停闸门：暂停时阻塞等待恢复；等待中收到取消返回 False。"""
        if runlog is not None:
            # 直试候选间会频繁调用本闸门：档位变化（手动切档/自动降档）在此快速落日志
            self._log_tier_parameters(runlog, stage=stage)
        control = self.runtime_control
        if control is None:
            return not (cancel_event is not None and cancel_event.is_set())
        if not control.is_paused():
            return not (cancel_event is not None and cancel_event.is_set())
        with self._runtime_log_lock:
            should_log = not self._pause_logged
            self._pause_logged = True
        if should_log and runlog is not None:
            try:
                runlog.log(
                    "INFO",
                    "scheduler",
                    "用户暂停：已到安全点，进度已落盘，等待恢复",
                    stage=stage or "pause",
                )
            except Exception:
                pass
        ok = bool(control.wait_until_resumed(cancel_event))
        with self._runtime_log_lock:
            was_logged = self._pause_logged
            self._pause_logged = False
        if was_logged and runlog is not None:
            try:
                runlog.log(
                    "INFO",
                    "scheduler",
                    "用户恢复运行，继续执行" if ok else "暂停期间收到退出：中止并保存断点",
                    stage=stage or "pause",
                )
            except Exception:
                pass
        return ok

    def _guarded_candidate_stream(
        self,
        spec: DeepStageSpec,
        *,
        skipped: list[dict[str, Any]],
        warnings: list[str],
        bus: EventBus,
        runlog: Any | None,
        run_id: str,
    ) -> Any:
        """包裹深挖候选源：读取失败（CandidateSourceError）不静默截断、不拖死其他来源。"""
        def guarded() -> Any:
            try:
                iterator = iter(spec.factory())
                for item in iterator:
                    yield item
            except CandidateSourceError as exc:
                message = f"来源 {spec.source_name} 读取失败已跳过"
                record = {
                    "source_name": spec.source_name,
                    "source_ref": spec.source_ref,
                    "code": getattr(exc, "code", "CANDIDATE_SOURCE_FAILED"),
                    "message": exc.message if hasattr(exc, "message") else str(exc),
                }
                skipped.append(record)
                warnings.append(message + "：" + str(record["message"]))
                try:
                    runlog.log(
                        "WARNING",
                        "scheduler",
                        message,
                        stage="deep-candidates",
                        run_id=run_id,
                        source_ref=spec.source_ref,
                        source_name=spec.source_name,
                        error_code=record["code"],
                        error=record["message"],
                    )
                except Exception:
                    pass
                try:
                    bus.publish(
                        ErrorRaised(
                            code=str(record["code"]),
                            message=message,
                            detail=str(record["message"]),
                            error_type="CandidateSourceError",
                        )
                    )
                except Exception:
                    pass

        return guarded()

    def run(self, *, cancel_event: threading.Event | None = None) -> RunSummary:
        own_store = self._provided_store is None
        own_runlog = self._provided_runlog is None
        store = self._provided_store or StateStore(self.db_path)
        runlog = self._provided_runlog or RunLog(self.logs_root, config=self.config)
        bus = self.event_bus or EventBus()
        if runlog.handle_event not in bus.subscribers:
            bus.subscribe(runlog.handle_event)
        sevenzip = self._provided_sevenzip or SevenZipAdapter(runlog=runlog)
        john = self._provided_john or JohnAdapter(runlog=runlog)
        hashcat = self._provided_hashcat or HashcatAdapter(runlog=runlog)
        if self._provided_sevenzip is not None:
            sevenzip.runlog = runlog
        if self._provided_john is not None:
            john.runlog = runlog
        if self._provided_hashcat is not None:
            hashcat.runlog = runlog
        started_at = _utc_now_iso()
        start_clock = time.monotonic()
        run_id = self.run_id or (
            "run-"
            + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            + "-"
            + uuid.uuid4().hex[:6]
        )
        run_started_in_store = False
        warnings: list[str] = []
        errors: list[str] = []
        deep_skipped_sources: list[dict[str, Any]] = []
        output_path: Path | None = None
        try:
            from .postprocess import resolve_output_directory

            if self._explicit_output_dir is not None:
                output_path = self._explicit_output_dir
            elif self.config.paths.extract_dir:
                output_path, _output_created = resolve_output_directory(
                    self.config.paths.extract_dir, create=False
                )
            store.start_run(
                run_id,
                started_at=started_at,
                config_summary=self.config.safe_summary(),
            )
            run_started_in_store = True
            bus.publish(
                RunStarted(
                    run_id=run_id,
                    root=self.target_dir,
                    profile_mode=self.config.run.performance_tier,
                    engine=getattr(self.config.run, "engine", "auto"),
                    output_dir=str(output_path) if output_path is not None else "",
                    temporary_fields=self.temporary_fields,
                )
            )
            sevenzip_label = sevenzip.display_name
            seven_zip_ready = sevenzip.exe_path.is_file()
            hashcat_ready = hashcat.exe_path.is_file()
            john_ready = john.john_exe.is_file()
            bus.publish(
                RunInfoUpdated(
                    seven_zip_label=sevenzip_label,
                    hashcat_ready=hashcat_ready,
                    seven_zip_ready=seven_zip_ready,
                    john_ready=john_ready,
                )
            )
            runlog.log(
                "INFO",
                "scheduler",
                "运行开始",
                stage="startup",
                run_id=run_id,
                target_dir=str(self.target_dir),
                deep_enabled=self.config.run.deep_enabled,
            )
            self._log_tier_parameters(runlog, stage="startup")
            checks = verify_toolchain(runlog=runlog)
            failed_checks = [check for check in checks if not check.ok]
            if failed_checks:
                raise ToolMissingError(
                    "工具链自检失败：" + "；".join(check.message for check in failed_checks),
                    code="TOOLCHAIN_CHECK_FAILED",
                    details={"checks": [check.to_dict() for check in failed_checks]},
                )
            path_validation = validate_directories(self.config)
            if not path_validation.ok:
                raise ConfigError(
                    "目录校验失败：" + "；".join(path_validation.errors),
                    code="CONFIG_PATHS_INVALID",
                    details={"errors": list(path_validation.errors)},
                )
            for warning in path_validation.warnings:
                warnings.append(warning)
                runlog.log("WARNING", "config", warning, stage="startup")
                bus.publish(WarningRaised(code="CONFIG_PATH_WARNING", message=warning))
            script_warning = check_script_dir_warning(self.project_root)
            if script_warning:
                warnings.append(script_warning)
                runlog.log("WARNING", "config", script_warning, stage="startup")
                bus.publish(WarningRaised(code="SCRIPT_DIR_LONG", message=script_warning))

            # 迁移清理旧库中遗留的 inbox 来源 segments（inbox 候选永不入库）
            _startup_lib = self._provided_password_library or PasswordLibrary(
                self.data_dir,
                store=store,
                hot_cap=self.config.limits.password_db_hot_cap,
            )
            legacy_cleared = _startup_lib.migrate_legacy_inbox_segments(runlog=runlog)
            if legacy_cleared > 0:
                legacy_msg = (
                    f"已清除旧库中含 inbox 来源的 {legacy_cleared} 个密码段（inbox 候选永不入库）"
                )
                warnings.append(legacy_msg)
                bus.publish(WarningRaised(code="LEGACY_INBOX_SEGMENTS_CLEARED", message=legacy_msg))

            previous_meta = {
                str(row["path"]): {"size": row["size"], "mtime_ns": row["mtime_ns"]}
                for row in store.list_sources("pass")
            }
            pass_book = PassBook(self.pass_dir)
            pass_result = pass_book.sync(previous_meta)
            changed_set = set(pass_result.changed_files)
            changed_entries: list[tuple[bytes, str]] = []
            unchanged_entries: list[tuple[bytes, str]] = []
            for entry in pass_result.files:
                store.upsert_source(
                    "pass",
                    entry.path,
                    size=entry.size,
                    mtime_ns=entry.mtime_ns,
                    entry_count=entry.candidate_count,
                    weight=1.0,
                    checksum=entry.checksum,
                    ingested_at=_utc_now_iso(),
                )
                target_bucket = (
                    changed_entries if entry.relative_path in changed_set else unchanged_entries
                )
                for candidate in entry.candidates:
                    target_bucket.append((candidate, entry.relative_path))
            pass_import = store.upsert_pass_candidates(
                changed_entries,
                unchanged_entries,
                now=_utc_now_iso(),
            )
            db_pass_candidates = tuple(store.iter_pass_candidates())
            db_pass_count = len(db_pass_candidates)
            using_history_pass_only = bool(pass_result.is_empty and db_pass_count > 0)
            runlog.log(
                "INFO",
                "candidates",
                f"pass 用户密码本已导入数据库：新增 {pass_import['inserted']} 条，更新 {pass_import['updated']} 条，库内合计 {db_pass_count} 条",
                stage="pass-sync",
                file_count=len(pass_result.files),
                file_candidate_count=pass_result.candidate_count,
                inserted_count=pass_import["inserted"],
                updated_count=pass_import["updated"],
                candidate_count=db_pass_count,
                using_history_pass_only=using_history_pass_only,
                invalid_count=pass_result.invalid_count,
                changed_files=list(pass_result.changed_files),
                unchanged_files=list(pass_result.unchanged_files),
                removed_files=list(pass_result.removed_files),
            )
            if using_history_pass_only:
                history_note = (
                    f"pass/ 目录当前为空，本轮使用库内历史 pass 候选（{db_pass_count} 条）"
                )
                warnings.append(history_note)
                runlog.log(
                    "INFO",
                    "candidates",
                    history_note,
                    stage="pass-sync",
                    candidate_count=db_pass_count,
                )
                bus.publish(WarningRaised(code="PASS_HISTORY_ONLY", message=history_note))
            if pass_result.changed_files:
                # pass 密码本新增/变更文件：失效未解归档在 USER_BOOK 层的已完成进度，
                # 本轮用更新后的库内 pass 候选重扫；密码本未变化时不动进度，保留断点不重跑语义。
                reset_count = store.reset_layer_progress_for_unsolved(
                    CandidateLayer.USER_BOOK
                )
                runlog.log(
                    "INFO",
                    "scheduler",
                    f"pass 密码本有新增/变更文件 {len(pass_result.changed_files)} 个，"
                    f"已失效未解归档 USER_BOOK 进度 {reset_count} 条，本轮将用更新后的候选重扫",
                    stage="pass-sync",
                    changed_files=list(pass_result.changed_files),
                    reset_progress_rows=reset_count,
                )
            bus.publish(RunInfoUpdated(pass_count=db_pass_count))
            for report in pass_result.invalid_reports():
                warning = (
                    "pass 文件存在非法 UTF-8 行并已跳过："
                    + report["file"]
                    + " 行号 "
                    + ",".join(str(number) for number in report["invalid_lines"])
                )
                warnings.append(warning)
                runlog.log(
                    "WARNING",
                    "candidates",
                    warning,
                    stage="pass-sync",
                    file=report["file"],
                    invalid_count=report["invalid_count"],
                )
                bus.publish(
                    WarningRaised(
                        code="PASS_INVALID_UTF8",
                        message=warning,
                        detail=report["file"],
                    )
                )

            current_round_ids: set[str] = set()
            if self._provided_allowed_ids is not None:
                current_round_ids.update(self._provided_allowed_ids)
            if self._skip_scan:
                scan_summary = {
                    "total_files_seen": 0,
                    "archive_count": 0,
                    "quarantined_count": 0,
                    "skipped": True,
                }
            else:
                scan_supported_codecs = (
                    sevenzip.selection.supported_codecs
                    if sevenzip.selection is not None
                    else frozenset()
                )
                scan_result = scan_directory(
                    self.target_dir,
                    project_root=self.project_root,
                    store=store,
                    runlog=runlog,
                    run_id=run_id,
                    event_bus=bus,
                    exclude_dirs=(self.config.paths.extract_dir,),
                    worker_count=self._current_worker_count(),
                    supported_codecs=scan_supported_codecs,
                    cancel_event=cancel_event,
                )
                scan_summary = scan_result.summary()
                if getattr(scan_result, "registered_archive_ids", ()):
                    current_round_ids.update(scan_result.registered_archive_ids)
                else:
                    for finding in scan_result.findings:
                        if getattr(finding, "info", None) is not None:
                            current_round_ids.add(str(finding.info.archive_id))
                if getattr(scan_result, "cancelled", False) or (
                    cancel_event is not None and cancel_event.is_set()
                ):
                    bus.publish(
                        StationUpdated(
                            station="scan",
                            worker_id="1",
                            status="cancelled",
                            target=str(self.target_dir),
                            tested=scan_summary.get("total_files_seen"),
                            detail="用户取消扫描",
                        )
                    )
                    warning = "扫描被用户取消，立即中止，未进入后续阶段"
                    warnings.append(warning)
                    runlog.log("WARNING", "scheduler", warning, stage="scan")
                    finished_at = _utc_now_iso()
                    elapsed = time.monotonic() - start_clock
                    counts = _status_counts(store)
                    store.finish_run(
                        run_id,
                        status="cancelled",
                        finished_at=finished_at,
                        notes="cancelled_during_scan",
                    )
                    summary = RunSummary(
                        run_id=run_id,
                        run_dir=runlog.run_dir,
                        target_dir=self.target_dir,
                        pass_dir=self.pass_dir,
                        total_archives=counts["total"],
                        solved=counts["solved"],
                        unsolved=counts["unsolved"],
                        quarantined=counts["quarantined"],
                        duplicates=counts["duplicates"],
                        unencrypted=counts["unencrypted"],
                        suspended=counts["suspended"],
                        failed=counts["failed"],
                        groups_processed=0,
                        groups_skipped_resumed=0,
                        known_hits=0,
                        pass_hits=0,
                        verified_failures=0,
                        pass_candidates=db_pass_count,
                        pass_invalid_lines=pass_result.invalid_count,
                        pass_files_changed=pass_result.changed_files,
                        pass_files_unchanged=pass_result.unchanged_files,
                        pass_files_removed=pass_result.removed_files,
                        pass_empty=False,
                        deep_enabled=bool(self.config.run.deep_enabled),
                        layers_used=(),
                        stopped_reason="cancelled",
                        warnings=tuple(warnings),
                        errors=tuple(errors),
                        started_at=started_at,
                        finished_at=finished_at,
                        elapsed_seconds=elapsed,
                        scan_summary=scan_summary,
                        stages=(),
                        stars=(),
                        postprocess=None,
                        output_dir=str(output_path) if output_path is not None else "",
                        engine=getattr(self.config.run, "engine", "auto"),
                    )
                    bus.publish(
                        RunFinished(
                            run_id=run_id,
                            exit_code=2,
                            summary="cancelled",
                            elapsed_seconds=elapsed,
                        )
                    )
                    return summary
                bus.publish(
                    StationUpdated(
                        station="scan",
                        worker_id="1",
                        status="done",
                        target=str(self.target_dir),
                        tested=scan_summary.get("total_files_seen"),
                        discovered=scan_summary.get("archive_count", 0),
                        detail=(
                            f"扫描完成 文件={scan_summary.get('total_files_seen', 0)} "
                            f"归档={scan_summary.get('archive_count', 0)} "
                            f"隔离={scan_summary.get('quarantined_count', 0)}"
                        ),
                    )
                )

            if db_pass_count == 0:
                warning = "pass/ 用户密码本与库内 pass 候选均为空，默认轮次停止，不进入深挖层"
                warnings.append(warning)
                runlog.log("WARNING", "scheduler", warning, stage="pass-sync")
                bus.publish(WarningRaised(code="PASS_EMPTY", message=warning))
                finished_at = _utc_now_iso()
                elapsed = time.monotonic() - start_clock
                counts = _status_counts(store)
                store.finish_run(
                    run_id,
                    status="stopped_pass_empty",
                    finished_at=finished_at,
                    notes="pass_empty",
                )
                summary = RunSummary(
                    run_id=run_id,
                    run_dir=runlog.run_dir,
                    target_dir=self.target_dir,
                    pass_dir=self.pass_dir,
                    total_archives=counts["total"],
                    solved=counts["solved"],
                    unsolved=counts["unsolved"],
                    quarantined=counts["quarantined"],
                    duplicates=counts["duplicates"],
                    unencrypted=counts["unencrypted"],
                    suspended=counts["suspended"],
                    failed=counts["failed"],
                    groups_processed=0,
                    groups_skipped_resumed=0,
                    known_hits=0,
                    pass_hits=0,
                    verified_failures=0,
                    pass_candidates=0,
                    pass_invalid_lines=pass_result.invalid_count,
                    pass_files_changed=pass_result.changed_files,
                    pass_files_unchanged=pass_result.unchanged_files,
                    pass_files_removed=pass_result.removed_files,
                    pass_empty=True,
                    deep_enabled=bool(self.config.run.deep_enabled),
                    layers_used=(),
                    stopped_reason="pass_empty",
                    warnings=tuple(warnings),
                    errors=tuple(errors),
                    started_at=started_at,
                    finished_at=finished_at,
                    elapsed_seconds=elapsed,
                    scan_summary=scan_summary,
                    stages=(),
                    stars=(),
                    postprocess=None,
                    output_dir=str(output_path) if output_path is not None else "",
                    engine=getattr(self.config.run, "engine", "auto"),
                )
                bus.publish(
                    RunFinished(
                        run_id=run_id,
                        exit_code=2,
                        summary="stopped_pass_empty",
                        elapsed_seconds=elapsed,
                    )
                )
                return summary

            groups_processed = 0
            groups_skipped_resumed = 0
            known_hits = 0
            pass_hits = 0
            verified_failures = 0
            stopped_reason: str | None = None
            layers_used: list[str] = []
            stage_summaries: list[dict[str, Any]] = []

            # 启动阶段统一检查：
            # 1) 本轮扫描范围内已解出密码但尚未解压（SOLVED/EXTRACTING）
            # 2) 范围外旧积压（仅 SOLVED/EXTRACTING，绝不含无加密包）
            pre_solved_found = 0
            pre_solved_decision = ""
            skipped_pre_solved_ids: set[str] = set()
            done_found = 0
            done_reextracted = 0
            done_skipped = 0
            done_decision = ""
            reextract_ids: set[str] = set()
            backlog_found = 0
            backlog_decision = ""
            backlog_continue_ids: set[str] = set()
            if self.enable_postprocess and not self._skip_scan:
                pre_solved_rows = store.list_unextracted_solved_in_scope(
                    self.target_dir, current_archive_ids=current_round_ids
                )
                pre_solved_found = len(pre_solved_rows)
                if pre_solved_rows:
                    if self.pending_extract_handler is not None:
                        try:
                            raw_pe = str(
                                self.pending_extract_handler(pre_solved_rows) or "extract"
                            ).strip().lower()
                        except Exception:
                            raw_pe = "extract"
                    else:
                        raw_pe = "extract"
                    if raw_pe in ("2", "skip"):
                        pre_solved_decision = "skip"
                        skipped_pre_solved_ids.update(
                            str(item["id"]) for item in pre_solved_rows
                        )
                        runlog.log(
                            "INFO",
                            "scheduler",
                            f"本轮扫描范围内发现 {pre_solved_found} 个已解出未解压归档，用户选择本轮跳过",
                            stage="postprocess",
                            pre_solved_count=pre_solved_found,
                            decision="skip",
                        )
                    else:
                        pre_solved_decision = "extract"
                        current_round_ids.update(
                            str(item["id"]) for item in pre_solved_rows
                        )
                        runlog.log(
                            "INFO",
                            "scheduler",
                            f"本轮扫描范围内发现 {pre_solved_found} 个已解出未解压归档，纳入本轮后处理解压",
                            stage="postprocess",
                            pre_solved_count=pre_solved_found,
                            decision="extract",
                        )

                done_rows = store.list_done_in_scope(
                    self.target_dir, current_archive_ids=current_round_ids
                )
                done_found = len(done_rows)
                if done_rows:
                    prompt_done_rows = [
                        item for item in done_rows if not bool(item.get("muted"))
                    ]
                    muted_done_rows = [
                        item for item in done_rows if bool(item.get("muted"))
                    ]
                    if not prompt_done_rows:
                        done_decision = "muted_skip"
                        done_reextracted = 0
                        done_skipped = len(muted_done_rows)
                        runlog.log(
                            "INFO",
                            "scheduler",
                            f"本轮扫描范围内历史已解压 {done_found} 个，均已按文件指纹标记不再询问，自动跳过",
                            stage="postprocess",
                            done_found=done_found,
                            done_reextracted=done_reextracted,
                            done_skipped=done_skipped,
                            decision=done_decision,
                        )
                    else:
                        any_output_missing = any(
                            bool(item.get("output_missing")) for item in prompt_done_rows
                        )
                        default_reextract_action = (
                            "reextract" if any_output_missing else "skip"
                        )
                        if self.reextract_handler is not None:
                            try:
                                raw_re = str(
                                    self.reextract_handler(prompt_done_rows)
                                    or default_reextract_action
                                ).strip().lower()
                            except Exception:
                                raw_re = default_reextract_action
                        else:
                            raw_re = "skip"
                        if raw_re in ("1", "reextract"):
                            done_decision = "reextract"
                            reextract_ids.update(
                                str(item["id"]) for item in prompt_done_rows
                            )
                            current_round_ids.update(reextract_ids)
                            done_reextracted = len(prompt_done_rows)
                            done_skipped = len(muted_done_rows)
                            runlog.log(
                                "INFO",
                                "scheduler",
                                f"本轮扫描范围内历史已解压 {done_found} 个，用户选择重新解压 {done_reextracted} 个（跳过 {done_skipped} 个）",
                                stage="postprocess",
                                done_found=done_found,
                                done_reextracted=done_reextracted,
                                done_skipped=done_skipped,
                                output_missing_count=sum(
                                    1 for item in prompt_done_rows if item.get("output_missing")
                                ),
                                decision=done_decision,
                            )
                        elif raw_re in ("3", "mute"):
                            done_decision = "mute"
                            store.mute_reextract_many(
                                [
                                    (str(item.get("fingerprint") or ""), str(item["id"]))
                                    for item in prompt_done_rows
                                    if item.get("fingerprint")
                                ]
                            )
                            done_reextracted = 0
                            done_skipped = len(done_rows)
                            runlog.log(
                                "INFO",
                                "scheduler",
                                f"本轮扫描范围内历史已解压 {done_found} 个，用户选择跳过且以后不再询问（已按文件指纹记住 {len(prompt_done_rows)} 个）",
                                stage="postprocess",
                                done_found=done_found,
                                done_reextracted=done_reextracted,
                                done_skipped=done_skipped,
                                decision=done_decision,
                            )
                        else:
                            done_decision = "skip"
                            done_reextracted = 0
                            done_skipped = len(done_rows)
                            runlog.log(
                                "INFO",
                                "scheduler",
                                f"本轮扫描范围内历史已解压 {done_found} 个，用户选择跳过",
                                stage="postprocess",
                                done_found=done_found,
                                done_reextracted=done_reextracted,
                                done_skipped=done_skipped,
                                decision=done_decision,
                            )

                backlog_rows = store.list_backlog_archives(
                    self.target_dir, current_archive_ids=current_round_ids
                )
                backlog_found = len(backlog_rows)
                bus.publish(BacklogUpdated(backlog_count=backlog_found))
                if backlog_rows:
                    if self.backlog_handler is not None:
                        try:
                            raw_decision = str(
                                self.backlog_handler(backlog_rows) or "skip"
                            ).strip().lower()
                        except Exception:
                            raw_decision = "skip"
                    else:
                        raw_decision = "skip"
                    if raw_decision in ("1", "continue"):
                        backlog_decision = "continue"
                        backlog_continue_ids.update(
                            str(item["id"]) for item in backlog_rows
                        )
                        runlog.log(
                            "INFO",
                            "scheduler",
                            f"用户选择继续处理旧积压（共 {backlog_found} 个，本轮新解包优先）",
                            stage="postprocess",
                            backlog_count=backlog_found,
                            decision="continue",
                        )
                    elif raw_decision in ("3", "abandon"):
                        backlog_decision = "abandon"
                        abandoned_count = store.abandon_archives(
                            [str(item["id"]) for item in backlog_rows],
                            reason="user abandoned backlog",
                            run_id=run_id,
                        )
                        bus.publish(BacklogUpdated(backlog_count=0))
                        runlog.log(
                            "WARNING",
                            "scheduler",
                            f"用户放弃旧积压，已标记 {abandoned_count} 个为 ABANDONED（今后不再续跑）",
                            stage="postprocess",
                            backlog_count=backlog_found,
                            abandoned_count=abandoned_count,
                            decision="abandon",
                        )
                    else:
                        backlog_decision = "skip"
                        runlog.log(
                            "INFO",
                            "scheduler",
                            f"本轮跳过旧积压（共 {backlog_found} 个）",
                            stage="postprocess",
                            backlog_count=backlog_found,
                            decision="skip",
                        )

            rows = store.list_archives()
            to_process: list[dict[str, Any]] = []
            for row in rows:
                status = row["status"]
                if status not in (
                    ArchiveStatus.READY.value,
                    ArchiveStatus.CRACKING.value,
                ):
                    continue
                archive_id = str(row["id"])
                if row["encryption"] == EncryptionKind.NONE.value:
                    store.set_stage_progress(
                        archive_id,
                        CandidateLayer.USER_BOOK,
                        "pass:unencrypted",
                        "completed",
                    )
                    runlog.log(
                        "INFO",
                        "scheduler",
                        "未加密包不进入穷举队列",
                        archive_id=archive_id,
                        stage="pass",
                        reason="unencrypted",
                    )
                    continue
                if CandidateLayer.USER_BOOK.value in store.completed_layers(archive_id):
                    groups_skipped_resumed += 1
                    runlog.log(
                        "INFO",
                        "scheduler",
                        "断点恢复：跳过已完成层",
                        archive_id=archive_id,
                        stage="pass",
                        layer=CandidateLayer.USER_BOOK.value,
                    )
                    continue
                to_process.append(row)

            pending: list[_PendingArchive] = []
            extract_total = len(to_process)
            for extract_index, row in enumerate(to_process, start=1):
                archive_id = str(row["id"])
                path_rows = [
                    item
                    for item in store.list_archive_paths(archive_id)
                    if int(item.get("is_duplicate", 0)) == 0
                ] or store.list_archive_paths(archive_id)
                paths = tuple(Path(item["path"]) for item in path_rows)
                bus.publish(
                    StationUpdated(
                        station="hash_extract",
                        worker_id="1",
                        status="running",
                        target=str(row.get("format") or ""),
                        current_file=_basename(paths[0]) if paths else archive_id,
                        tested=extract_index - 1,
                        total=extract_total,
                        detail="提取哈希",
                    )
                )
                if not paths or not any(path.exists() for path in paths):
                    message = "归档路径缺失，跳过提取：" + archive_id
                    errors.append(message)
                    runlog.log_error(
                        "scheduler",
                        message,
                        archive_id=archive_id,
                        stage="extract-hash",
                    )
                    bus.publish(
                        ErrorRaised(
                            code="ARCHIVE_PATH_MISSING",
                            message=message,
                            error_type="SchedulerError",
                        )
                    )
                    continue
                try:
                    archive_format = ArchiveFormat(row["format"])
                except ValueError:
                    archive_format = ArchiveFormat.UNKNOWN
                try:
                    encryption = EncryptionKind(row["encryption"])
                except ValueError:
                    encryption = EncryptionKind.UNSUPPORTED
                codec_ids = tuple(row.get("codec_ids") or ())
                third_codecs = direct_only_codecs(codec_ids)
                direct_only = bool(third_codecs)
                header_encrypted = (
                    None
                    if row["header_encrypted"] is None
                    else bool(row["header_encrypted"])
                )
                if row["status"] == ArchiveStatus.READY.value:
                    try:
                        store.transition_archive(
                            archive_id,
                            ArchiveStatus.CRACKING,
                            reason="pass default pipeline",
                            run_id=run_id,
                        )
                    except ArchRecoverError as exc:
                        message = f"状态迁移失败 {archive_id}: {exc.message}"
                        errors.append(message)
                        runlog.log_error(
                            "scheduler",
                            message,
                            archive_id=archive_id,
                            stage="extract-hash",
                        )
                        continue
                hash_text = ""
                if not direct_only:
                    try:
                        hash_text = john.extract_hash(
                            paths,
                            cancel_event=cancel_event,
                        )
                    except ArchRecoverError as exc:
                        message = f"哈希提取失败 {archive_id}: {exc.message}"
                        errors.append(message)
                        runlog.log_error(
                            "scheduler",
                            message,
                            archive_id=archive_id,
                            stage="extract-hash",
                        )
                        bus.publish(
                            ErrorRaised(
                                code=exc.code,
                                message=exc.message,
                                detail=str(exc.details),
                                error_type=type(exc).__name__,
                            )
                        )
                        try:
                            store.transition_archive(
                                archive_id,
                                ArchiveStatus.FAILED,
                                reason=f"hash extraction failed: {exc.code}",
                                run_id=run_id,
                            )
                        except ArchRecoverError as transition_exc:
                            runlog.log_error(
                                "scheduler",
                                "标记提取失败状态失败：" + transition_exc.message,
                                archive_id=archive_id,
                                stage="extract-hash",
                            )
                        continue
                compressed = any(
                    codec not in ("stored", "copy", "aes") for codec in codec_ids
                )
                try:
                    mode = hashcat_mode_for(
                        archive_format,
                        encryption,
                        header_encrypted=header_encrypted,
                        compressed=compressed,
                    )
                except ArchRecoverError as exc:
                    message = f"hashcat 模式映射失败 {archive_id}: {exc.message}"
                    errors.append(message)
                    runlog.log_error(
                        "scheduler",
                        message,
                        archive_id=archive_id,
                        stage="extract-hash",
                    )
                    bus.publish(
                        ErrorRaised(
                            code=exc.code,
                            message=exc.message,
                            error_type=type(exc).__name__,
                        )
                    )
                    try:
                        store.transition_archive(
                            archive_id,
                            ArchiveStatus.FAILED,
                            reason=f"hashcat mode mapping failed: {exc.code}",
                            run_id=run_id,
                        )
                    except ArchRecoverError as transition_exc:
                        runlog.log_error(
                            "scheduler",
                            "标记模式映射失败状态失败：" + transition_exc.message,
                            archive_id=archive_id,
                            stage="extract-hash",
                        )
                    continue
                if direct_only:
                    normalized_hash = (
                        "archrecover-direct-only:" + str(row["fingerprint"])
                    ).encode("utf-8")
                    runlog.log(
                        "INFO",
                        "scheduler",
                        "第三方 codec/非标准加密：标记仅直试，跳过哈希提取",
                        archive_id=archive_id,
                        stage="extract-hash",
                        codecs=list(third_codecs),
                    )
                else:
                    normalized_hash = hash_text.encode("utf-8")
                try:
                    hash_id = store.add_hash(
                        archive_id,
                        mode,
                        normalized_hash,
                        "direct-only" if direct_only else "john",
                        "direct-only" if direct_only else str(runlog.tools_dir),
                    )
                except ArchRecoverError as exc:
                    message = f"登记哈希失败 {archive_id}: {exc.message}"
                    errors.append(message)
                    runlog.log_error(
                        "scheduler",
                        message,
                        archive_id=archive_id,
                        stage="extract-hash",
                    )
                    continue

                known = store.lookup_known_solution(normalized_hash)
                if known is not None:
                    known_password = known["password"]
                    if self._verify_and_record(
                        store=store,
                        sevenzip=sevenzip,
                        runlog=runlog,
                        bus=bus,
                        archive_id=archive_id,
                        hash_id=hash_id,
                        paths=paths,
                        password=known_password,
                        layer=CandidateLayer.KNOWN,
                        source_name=str(known.get("source_name") or "known"),
                        run_id=run_id,
                        cancel_event=cancel_event,
                    ):
                        known_hits += 1
                        store.set_stage_progress(
                            archive_id,
                            CandidateLayer.USER_BOOK,
                            "known",
                            "completed",
                        )
                        runlog.log(
                            "INFO",
                            "scheduler",
                            "已破解表直查命中并复核通过",
                            archive_id=archive_id,
                            stage="known-lookup",
                        )
                        continue
                    verified_failures += 1
                pending.append(
                    _PendingArchive(
                        archive_id=archive_id,
                        paths=paths,
                        archive_format=archive_format,
                        encryption=encryption,
                        header_encrypted=header_encrypted,
                        codec_ids=codec_ids,
                        fingerprint=str(row["fingerprint"]),
                        hash_id=hash_id,
                        hash_text=hash_text,
                        normalized_hash=normalized_hash,
                        mode=mode,
                        direct_only=direct_only,
                    )
                )

            bus.publish(
                StationUpdated(
                    station="hash_extract",
                    worker_id="1",
                    status="done",
                    tested=extract_total,
                    total=extract_total,
                    detail=f"哈希提取完成 {extract_total} 个",
                )
            )

            if pending:
                layers_used.append(CandidateLayer.USER_BOOK.value)
            configured_engine = str(getattr(self.config.run, "engine", "auto") or "auto").lower()
            third_party_skipped_count = 0
            third_party_note = ""
            if configured_engine == "hashcat":
                skipped_direct_only = [item for item in pending if item.direct_only]
                if skipped_direct_only:
                    third_party_skipped_count = len(skipped_direct_only)
                    third_party_note = (
                        f"第三方 codec，hashcat 不支持，已跳过 {third_party_skipped_count} 个"
                    )
                    warnings.append(third_party_note)
                    runlog.log(
                        "WARNING",
                        "scheduler",
                        third_party_note,
                        stage="pass",
                        archives=[item.archive_id for item in skipped_direct_only],
                    )
                    bus.publish(
                        WarningRaised(
                            code="THIRD_PARTY_CODEC_SKIPPED",
                            message=third_party_note,
                            detail=",".join(item.archive_id for item in skipped_direct_only),
                        )
                    )
            groups: dict[tuple[str, int, bool], list[_PendingArchive]] = {}
            for item in pending:
                if configured_engine == "hashcat" and item.direct_only:
                    continue
                key = (item.archive_format.value, item.mode, item.direct_only)
                groups.setdefault(key, []).append(item)

            for group_index, ((format_value, mode, group_direct_only), items) in enumerate(
                sorted(groups.items())
            ):
                if cancel_event is not None and cancel_event.is_set():
                    stopped_reason = "cancelled"
                    break
                if not self._pause_wait(cancel_event, runlog, stage=f"pass-{group_index}"):
                    stopped_reason = "cancelled"
                    break
                format_enum = items[0].archive_format
                stage_id = f"stage-{run_id}-{group_index}"
                stage_started_at = _utc_now_iso()
                stage_clock = time.monotonic()
                stage_run_id = store.start_stage_run(
                    run_id,
                    CandidateLayer.USER_BOOK,
                    (format_enum,),
                    candidate_count=db_pass_count,
                    salt_count=len(items),
                    started_at=stage_started_at,
                )
                pass_format_text = _stage_format_text(format_value, mode)
                if group_direct_only:
                    pass_format_text += " · 仅直试"
                pass_current_name = (
                    _basename(items[0].paths[0]) if items[0].paths else items[0].archive_id
                )
                pass_workers = self._current_worker_count()
                hashcat_workload = self._current_hashcat_workload()
                self._log_tier_parameters(runlog, stage=stage_id)
                if group_direct_only:
                    pass_plan = EnginePlan(
                        engine="direct",
                        direct_seconds=(
                            db_pass_count
                            * len(items)
                            * DEFAULT_DIRECT_TRY_SECONDS
                            / max(1, pass_workers)
                        ),
                        hashcat_seconds=0.0,
                        crossover_candidates=float("inf"),
                        worker_count=pass_workers,
                        reason="第三方 codec/非标准加密，仅直试",
                    )
                else:
                    pass_plan = plan_engine(
                        getattr(self.config.run, "engine", "auto"),
                        db_pass_count,
                        len(items),
                        worker_count=pass_workers,
                    )
                pass_estimate = (
                    f"引擎={pass_plan.engine} 直试估算={pass_plan.direct_seconds:.2f}s "
                    f"hashcat估算={pass_plan.hashcat_seconds:.2f}s 交叉点≈{pass_plan.crossover_candidates:.0f}"
                )
                bus.publish(
                    StageStarted(
                        stage_id=stage_id,
                        layer=CandidateLayer.USER_BOOK,
                        format_group=(format_enum,),
                        candidate_count=db_pass_count,
                        salt_count=len(items),
                        engine=pass_plan.engine,
                        estimate_text=pass_estimate,
                    )
                )
                bus.publish(
                    StationUpdated(
                        station="direct" if pass_plan.engine == "direct" else "gpu",
                        worker_id="1",
                        status="running",
                        target=pass_format_text,
                        current_file=pass_current_name,
                        tested=0,
                        total=db_pass_count,
                        detail=f"pass用户密码本 {pass_estimate}",
                    )
                )
                runlog.log(
                    "INFO",
                    "scheduler",
                    "阶段开始：pass 默认候选",
                    stage=stage_id,
                    layer=CandidateLayer.USER_BOOK.value,
                    format=format_value,
                    hashcat_mode=mode,
                    archive_count=len(items),
                    candidate_count=db_pass_count,
                    chosen_engine=pass_plan.engine,
                    estimated_direct_seconds=round(pass_plan.direct_seconds, 4),
                    estimated_hashcat_seconds=round(pass_plan.hashcat_seconds, 4),
                    engine_reason=pass_plan.reason,
                    performance_mode=self._current_tier_mode().value,
                    worker_count=pass_workers,
                    hashcat_workload=hashcat_workload,
                )
                hash_texts = [item.hash_text for item in items]
                if pass_plan.engine == "direct":
                    volume_workspace = CombinedVolumeWorkspace()
                    try:
                        direct_archives = [
                            {
                                "archive_id": item.archive_id,
                                # 旧式分卷 ZIP 按 .z01…zip 卷序拼接后交给 7z 直试
                                "path": str(volume_workspace.prepare(item.paths)),
                                "name": _basename(item.paths[0]) if item.paths else item.archive_id,
                                "hash_value": item.hash_text,
                            }
                            for item in items
                            if item.paths
                        ]
                        direct_result = DirectCracker(runlog=runlog).crack_wordlist(
                            direct_archives,
                            iter(db_pass_candidates),
                            candidate_count=db_pass_count,
                            cancel_event=cancel_event,
                            timeout_per_try=15.0,
                            worker_count=pass_workers,
                            worker_limit_fn=self._current_worker_count,
                            pause_wait=lambda: self._pause_wait(
                                cancel_event, runlog, stage=stage_id
                            ),
                            status_callback=_make_direct_status_handler(
                                bus,
                                stage_id=stage_id,
                                candidate_total=db_pass_count,
                                format_text=pass_format_text,
                                current_name=pass_current_name,
                            ),
                        )
                    finally:
                        volume_workspace.close()
                    for worker_id in range(1, pass_workers + 1):
                        bus.publish(
                            StationUpdated(
                                station="direct",
                                worker_id=str(worker_id),
                                status=(
                                    "cancelled"
                                    if direct_result.cancelled or direct_result.timed_out
                                    else ("done" if worker_id == 1 else "idle")
                                ),
                                target=pass_format_text,
                                current_file=pass_current_name,
                                tested=direct_result.tested,
                                total=direct_result.total,
                                speed=direct_result.speed or None,
                                detail=f"直试完成 命中={len(direct_result.matches)}",
                            )
                        )
                    if direct_result.suspected_corrupt:
                        warning_text = (
                            "直试疑似损坏（7z 错误码粗归因，未命中结论成立）："
                            + ",".join(direct_result.suspected_corrupt)
                        )
                        warnings.append(warning_text)
                        runlog.log(
                            "WARNING",
                            "scheduler",
                            warning_text,
                            stage=stage_id,
                            error_codes=list(direct_result.error_codes),
                        )
                    outcome = _CrackOutcome(
                        matches=tuple(direct_result.matches),
                        cancelled=direct_result.cancelled,
                        timed_out=direct_result.timed_out,
                        status=direct_result.status,
                        speed=direct_result.speed,
                        temp_celsius=None,
                        elapsed_seconds=direct_result.elapsed_seconds,
                        found=direct_result.found,
                        engine="direct",
                    )
                else:
                    bus.publish(
                        StationUpdated(
                            station="gpu",
                            worker_id="1",
                            status="running",
                            target=pass_format_text,
                            current_file=pass_current_name,
                            tested=0,
                            total=db_pass_count,
                            detail="hashcat 初始化中…",
                            phase="hashcat 初始化中…",
                            phase_elapsed_seconds=0.0,
                        )
                    )
                    hashcat_result = hashcat.crack_wordlist(
                        hash_texts,
                        mode,
                        iter(db_pass_candidates),
                        cancel_event=cancel_event,
                        extra_args=("-w", str(hashcat_workload)),
                        status_callback=_make_hashcat_status_handler(
                            bus,
                            stage_id=stage_id,
                            candidate_total=db_pass_count,
                            format_text=pass_format_text,
                            current_name=pass_current_name,
                        ),
                    )
                    outcome = _CrackOutcome(
                        matches=tuple(hashcat_result.matches),
                        cancelled=hashcat_result.cancelled,
                        timed_out=hashcat_result.timed_out,
                        status=hashcat_result.status,
                        # HashcatResult.speed 是 "12.3 MH/s" 文本，统一解析成 float 再写入事件/结果
                        speed=_parse_hashcat_speed(hashcat_result.speed),
                        temp_celsius=hashcat_result.temp_celsius,
                        elapsed_seconds=hashcat_result.elapsed_seconds,
                        found=hashcat_result.found,
                        engine="hashcat",
                    )
                hashcat_result = outcome
                if hashcat_result.cancelled or hashcat_result.timed_out:
                    stopped_reason = (
                        "cancelled" if hashcat_result.cancelled else "timeout"
                    )
                    store.finish_stage_run(
                        stage_run_id,
                        solved_count=0,
                        stop_reason=stopped_reason,
                        finished_at=_utc_now_iso(),
                    )
                    elapsed = time.monotonic() - stage_clock
                    result_obj = StageResult(
                        stage_id=stage_id,
                        layer=CandidateLayer.USER_BOOK,
                        format_group=(format_enum,),
                        candidate_count=db_pass_count,
                        salt_count=len(items),
                        elapsed_seconds=elapsed,
                        solved_count=0,
                        stop_reason=stopped_reason,
                    )
                    stage_summaries.append(
                        {
                            "stage_run_id": stage_run_id,
                            **result_obj.to_dict(),
                        }
                    )
                    bus.publish(
                        StageFinished(stage_id=stage_id, result=result_obj)
                    )
                    bus.publish(
                        StationUpdated(
                            station="direct" if hashcat_result.engine == "direct" else "gpu",
                            worker_id="1",
                            status="cancelled",
                            target=pass_format_text,
                            current_file=pass_current_name,
                            tested=0,
                            total=db_pass_count,
                            detail=f"阶段中止：{stopped_reason}",
                        )
                    )
                    runlog.log(
                        "WARNING",
                        "scheduler",
                        "阶段被中止：" + stopped_reason,
                        stage=stage_id,
                    )
                    warnings.append(f"阶段被中止：{stopped_reason}")
                    break

                hash_map: dict[str, list[_PendingArchive]] = {}
                hash_map_lower: dict[str, list[_PendingArchive]] = {}
                id_map: dict[str, _PendingArchive] = {}
                for item in items:
                    hash_map.setdefault(item.hash_text, []).append(item)
                    hash_map_lower.setdefault(item.hash_text.lower(), []).append(item)
                    id_map[item.archive_id] = item
                solved_ids: set[str] = set()
                for match in hashcat_result.matches:
                    targets = _match_targets(
                        match, items, id_map, hash_map, hash_map_lower
                    )
                    for item in targets:
                        if item.archive_id in solved_ids:
                            continue
                        try:
                            verified = self._verify_and_record(
                                store=store,
                                sevenzip=sevenzip,
                                runlog=runlog,
                                bus=bus,
                                archive_id=item.archive_id,
                                hash_id=item.hash_id,
                                paths=item.paths,
                                password=match.password,
                                layer=CandidateLayer.USER_BOOK,
                                source_name="pass",
                                run_id=run_id,
                                cancel_event=cancel_event,
                            )
                        except ArchRecoverError as exc:
                            verified = False
                            errors.append(
                                f"命中复核异常 {item.archive_id}: {exc.message}"
                            )
                            runlog.log_error(
                                "scheduler",
                                "命中复核异常：" + exc.message,
                                archive_id=item.archive_id,
                                stage=stage_id,
                            )
                        if verified:
                            pass_hits += 1
                            solved_ids.add(item.archive_id)
                            runlog.log(
                                "INFO",
                                "scheduler",
                                "pass 命中并复核通过，已登记（本批不删包）",
                                archive_id=item.archive_id,
                                stage=stage_id,
                                password=password_summary(match.password),
                            )
                        else:
                            verified_failures += 1

                elapsed = time.monotonic() - stage_clock
                solved_in_group = len(solved_ids)
                store.finish_stage_run(
                    stage_run_id,
                    solved_count=solved_in_group,
                    stop_reason="completed",
                    finished_at=_utc_now_iso(),
                )
                for item in items:
                    store.set_stage_progress(
                        item.archive_id,
                        CandidateLayer.USER_BOOK,
                        f"pass:{mode}",
                        "completed",
                    )
                result_obj = StageResult(
                    stage_id=stage_id,
                    layer=CandidateLayer.USER_BOOK,
                    format_group=(format_enum,),
                    candidate_count=db_pass_count,
                    salt_count=len(items),
                    elapsed_seconds=elapsed,
                    solved_count=solved_in_group,
                    stop_reason="completed",
                )
                stage_summaries.append(
                    {
                        "stage_run_id": stage_run_id,
                        **result_obj.to_dict(),
                    }
                )
                bus.publish(StageFinished(stage_id=stage_id, result=result_obj))
                bus.publish(
                    StationUpdated(
                        station="direct" if hashcat_result.engine == "direct" else "gpu",
                        worker_id="1",
                        status="done",
                        target=pass_format_text,
                        current_file=pass_current_name,
                        tested=db_pass_count,
                        total=db_pass_count,
                        speed=hashcat_result.speed,
                        eta_seconds=None,
                        detail=f"完成 解出={solved_in_group}",
                    )
                )
                runlog.log(
                    "INFO",
                    "scheduler",
                    "阶段完成",
                    stage=stage_id,
                    format=format_value,
                    hashcat_mode=mode,
                    solved=solved_in_group,
                    salt_count=len(items),
                    elapsed_seconds=round(elapsed, 3),
                    status=hashcat_result.status,
                    speed=hashcat_result.speed,
                    temp_celsius=hashcat_result.temp_celsius,
                )
                groups_processed += 1

            resume_from: str | None = None
            library_data: dict[str, Any] | None = None
            if self.config.run.deep_enabled and stopped_reason is None:
                try:
                    library = self._provided_password_library or PasswordLibrary(
                        self.data_dir,
                        store=store,
                        hot_cap=self.config.limits.password_db_hot_cap,
                    )
                    # 铁律：候选库 segments 只允许 pass（来自库内）与已破解（known）来源，禁止 inbox 入库
                    library_sources: list[LibrarySourceSpec] = []
                    if db_pass_candidates:
                        library_sources.append(
                            LibrarySourceSpec(
                                key="pass:store",
                                kind="pass",
                                entries=db_pass_candidates,
                                factory=lambda values=db_pass_candidates: iter(values),
                            )
                        )
                    inbox_parser = InboxParser(self.inbox_dir, sevenzip=sevenzip)
                    inbox_sources = inbox_parser.discover()
                    inbox_versions: dict[str, str] = {}
                    for source in inbox_sources:
                        size_value = int(getattr(source, "size", 0) or 0)
                        mtime_value = int(getattr(source, "mtime_ns", 0) or 0)
                        try:
                            stat = source.path.stat()
                            checksum = file_checksum(source.path)
                        except (OSError, ArchRecoverError) as exc:
                            inbox_versions[str(source.path)] = (
                                f"{size_value}:{mtime_value}:unavailable"
                            )
                            runlog.log_error(
                                "scheduler",
                                "读取 inbox 来源元数据失败：" + str(exc),
                                stage="deep-library",
                            )
                            continue
                        inbox_versions[str(source.path)] = (
                            f"{stat.st_size}:{stat.st_mtime_ns}:{checksum}"
                        )
                        try:
                            store.upsert_source(
                                "inbox",
                                source.path,
                                size=stat.st_size,
                                mtime_ns=stat.st_mtime_ns,
                                entry_count=None,
                                weight=1.0,
                                checksum=checksum,
                                ingested_at=_utc_now_iso(),
                            )
                        except (OSError, ArchRecoverError) as exc:
                            runlog.log_error(
                                "scheduler",
                                "登记 inbox 来源元数据失败：" + str(exc),
                                stage="deep-library",
                            )
                    known_passwords = tuple(store.export_known_passwords())
                    if known_passwords:
                        library_sources.append(
                            LibrarySourceSpec(
                                key="known:store",
                                kind="known",
                                entries=known_passwords,
                                factory=lambda values=known_passwords: iter(values),
                            )
                        )
                    build_result = library.build(
                        library_sources,
                        hot_cap=self.config.limits.password_db_hot_cap,
                    )
                    library_data = {
                        "hot_count": build_result.hot_count,
                        "cold_count": build_result.cold_count,
                        "total_count": build_result.total_count,
                        "segments": len(build_result.segments),
                        "sources_processed": build_result.sources_processed,
                        "sources_reused": build_result.sources_reused,
                        "elapsed_seconds": round(build_result.elapsed_seconds, 3),
                        "inbox_streamed": len(inbox_sources),
                    }
                    runlog.log(
                        "INFO",
                        "scheduler",
                        "合并密码库构建/同步完成（仅 pass 与已破解，inbox 流式直喂不入库）",
                        stage="deep-library",
                        hot_count=build_result.hot_count,
                        cold_count=build_result.cold_count,
                        segments=len(build_result.segments),
                        inbox_streamed=len(inbox_sources),
                        sources_processed=build_result.sources_processed,
                        sources_reused=build_result.sources_reused,
                        elapsed_seconds=round(build_result.elapsed_seconds, 3),
                    )
                    base_words: list[bytes] = list(db_pass_candidates[:2000])
                    library_version = _library_sources_version(
                        build_result.source_records
                    )
                    deep_specs = self._build_deep_specs(
                        library,
                        known_passwords,
                        base_words,
                        inbox_sources=inbox_sources,
                        sevenzip=sevenzip,
                        library_version=library_version,
                        inbox_versions=inbox_versions,
                    )
                    pending_deep = self._pending_deep_archives(store)
                    calibrator = self._provided_speed_calibrator or SpeedCalibrator(
                        self.data_dir / "calibration.json"
                    )
                    budget_seconds = int(self.config.run.budget_seconds)
                    deep_start = time.monotonic()
                    deep_stage_counter = 0
                    for spec in deep_specs:
                        if stopped_reason is not None:
                            break
                        if cancel_event is not None and cancel_event.is_set():
                            stopped_reason = "cancelled"
                            break
                        if not self._pause_wait(cancel_event, runlog, stage=spec.source_ref):
                            stopped_reason = "cancelled"
                            break
                        if not pending_deep:
                            break
                        if (
                            budget_seconds > 0
                            and time.monotonic() - deep_start >= budget_seconds
                        ):
                            stopped_reason = "budget_exhausted"
                            resume_from = spec.source_ref
                            message = (
                                "深挖预算耗尽，停在 "
                                + spec.source_ref
                                + "，下次从此层继续"
                            )
                            warnings.append(message)
                            runlog.log(
                                "WARNING",
                                "scheduler",
                                message,
                                stage="deep-budget",
                            )
                            break
                        eligible = [
                            item
                            for item in pending_deep
                            if not self._stage_source_completed(
                                store,
                                item.archive_id,
                                spec.layer,
                                spec.source_ref,
                            )
                        ]
                        if not eligible:
                            continue
                        if spec.layer.value not in layers_used:
                            layers_used.append(spec.layer.value)
                        deep_groups: dict[
                            tuple[str, int, bool], list[_PendingArchive]
                        ] = {}
                        for item in eligible:
                            if configured_engine == "hashcat" and item.direct_only:
                                continue
                            deep_groups.setdefault(
                                (item.archive_format.value, item.mode, item.direct_only), []
                            ).append(item)
                        stage_aborted = False
                        for (format_value, mode, group_direct_only), items in sorted(
                            deep_groups.items()
                        ):
                            remaining: float | None = None
                            if budget_seconds > 0:
                                remaining = budget_seconds - (
                                    time.monotonic() - deep_start
                                )
                                if remaining <= 0:
                                    stopped_reason = "budget_exhausted"
                                    resume_from = spec.source_ref
                                    message = (
                                        "深挖预算耗尽，停在 "
                                        + spec.source_ref
                                        + "，下次从此层继续"
                                    )
                                    warnings.append(message)
                                    runlog.log(
                                        "WARNING",
                                        "scheduler",
                                        message,
                                        stage="deep-budget",
                                    )
                                    stage_aborted = True
                                    break
                            format_enum = items[0].archive_format
                            stage_id = (
                                "deep-"
                                + run_id
                                + "-"
                                + str(deep_stage_counter)
                            )
                            deep_stage_counter += 1
                            stage_started_at = _utc_now_iso()
                            stage_clock = time.monotonic()
                            estimated = spec.estimated_count
                            eta = (
                                calibrator.estimate_seconds(
                                    mode, estimated, len(items)
                                )
                                if estimated is not None
                                else None
                            )
                            stage_run_id = store.start_stage_run(
                                run_id,
                                spec.layer,
                                (format_enum,),
                                candidate_count=estimated or 0,
                                salt_count=len(items),
                                started_at=stage_started_at,
                            )
                            deep_format_text = _stage_format_text(format_value, mode)
                            if group_direct_only:
                                deep_format_text += " · 仅直试"
                            deep_current_name = (
                                _basename(items[0].paths[0])
                                if items[0].paths
                                else items[0].archive_id
                            )
                            deep_workers = self._current_worker_count()
                            deep_hashcat_workload = self._current_hashcat_workload()
                            self._log_tier_parameters(runlog, stage=stage_id)
                            if group_direct_only:
                                deep_plan = EnginePlan(
                                    engine="direct",
                                    direct_seconds=0.0,
                                    hashcat_seconds=0.0,
                                    crossover_candidates=float("inf"),
                                    worker_count=deep_workers,
                                    reason="第三方 codec/非标准加密，仅直试",
                                )
                            else:
                                deep_plan = plan_engine(
                                    getattr(self.config.run, "engine", "auto"),
                                    estimated if estimated is not None else 1_000_000,
                                    len(items),
                                    worker_count=deep_workers,
                                )
                            deep_estimate = (
                                f"引擎={deep_plan.engine} 直试估算={deep_plan.direct_seconds:.2f}s "
                                f"hashcat估算={deep_plan.hashcat_seconds:.2f}s"
                            )
                            bus.publish(
                                StageStarted(
                                    stage_id=stage_id,
                                    layer=spec.layer,
                                    format_group=(format_enum,),
                                    candidate_count=estimated or 0,
                                    salt_count=len(items),
                                    engine=deep_plan.engine,
                                    estimate_text=deep_estimate,
                                )
                            )
                            bus.publish(
                                StationUpdated(
                                    station="direct" if deep_plan.engine == "direct" else "gpu",
                                    worker_id="1",
                                    status="running",
                                    target=deep_format_text,
                                    current_file=deep_current_name,
                                    tested=0,
                                    total=estimated or 0,
                                    detail=f"{spec.label} {deep_estimate}",
                                )
                            )
                            runlog.log(
                                "INFO",
                                "scheduler",
                                "阶段开始：深挖 " + spec.label,
                                stage=stage_id,
                                layer=spec.layer.value,
                                source_ref=spec.source_ref,
                                format=format_value,
                                hashcat_mode=mode,
                                archive_count=len(items),
                                estimated_candidates=estimated,
                                estimated_seconds=eta,
                                chosen_engine=deep_plan.engine,
                                estimated_direct_seconds=round(deep_plan.direct_seconds, 4),
                                estimated_hashcat_seconds=round(deep_plan.hashcat_seconds, 4),
                                budget_seconds=budget_seconds,
                                performance_mode=self._current_tier_mode().value,
                                worker_count=deep_workers,
                                hashcat_workload=deep_hashcat_workload,
                            )
                            stage_skip_before = len(deep_skipped_sources)
                            if deep_plan.engine == "direct":
                                deep_workspace = CombinedVolumeWorkspace()
                                try:
                                    deep_direct = DirectCracker(runlog=runlog).crack_wordlist(
                                        [
                                            {
                                                "archive_id": item.archive_id,
                                                "path": str(deep_workspace.prepare(item.paths)),
                                                "name": _basename(item.paths[0]) if item.paths else item.archive_id,
                                                "hash_value": item.hash_text,
                                            }
                                            for item in items
                                            if item.paths
                                        ],
                                        self._guarded_candidate_stream(
                                            spec,
                                            skipped=deep_skipped_sources,
                                            warnings=warnings,
                                            bus=bus,
                                            runlog=runlog,
                                            run_id=run_id,
                                        ),
                                        candidate_count=estimated,
                                        cancel_event=cancel_event,
                                        timeout_per_try=15.0,
                                        timeout=remaining,
                                        worker_count=deep_workers,
                                        worker_limit_fn=self._current_worker_count,
                                        pause_wait=lambda: self._pause_wait(
                                            cancel_event, runlog, stage=stage_id
                                        ),
                                        status_callback=_make_direct_status_handler(
                                            bus,
                                            stage_id=stage_id,
                                            candidate_total=estimated or 0,
                                            format_text=deep_format_text,
                                            current_name=deep_current_name,
                                        ),
                                    )
                                finally:
                                    deep_workspace.close()
                                for worker_id in range(1, deep_workers + 1):
                                    bus.publish(
                                        StationUpdated(
                                            station="direct",
                                            worker_id=str(worker_id),
                                            status=(
                                                "cancelled"
                                                if deep_direct.cancelled or deep_direct.timed_out
                                                else ("done" if worker_id == 1 else "idle")
                                            ),
                                            target=deep_format_text,
                                            current_file=deep_current_name,
                                            tested=deep_direct.tested,
                                            total=deep_direct.total,
                                            speed=deep_direct.speed or None,
                                            detail=f"直试完成 命中={len(deep_direct.matches)}",
                                        )
                                    )
                                hashcat_result = _CrackOutcome(
                                    matches=tuple(deep_direct.matches),
                                    cancelled=deep_direct.cancelled,
                                    timed_out=deep_direct.timed_out,
                                    status=deep_direct.status,
                                    speed=deep_direct.speed,
                                    temp_celsius=None,
                                    elapsed_seconds=deep_direct.elapsed_seconds,
                                    found=deep_direct.found,
                                    engine="direct",
                                )
                            else:
                                bus.publish(
                                    StationUpdated(
                                        station="gpu",
                                        worker_id="1",
                                        status="running",
                                        target=deep_format_text,
                                        current_file=deep_current_name,
                                        tested=0,
                                        total=estimated or 0,
                                        detail="hashcat 初始化中…",
                                        phase="hashcat 初始化中…",
                                        phase_elapsed_seconds=0.0,
                                    )
                                )
                                hc_result = hashcat.crack_wordlist(
                                    [item.hash_text for item in items],
                                    mode,
                                    self._guarded_candidate_stream(
                                        spec,
                                        skipped=deep_skipped_sources,
                                        warnings=warnings,
                                        bus=bus,
                                        runlog=runlog,
                                        run_id=run_id,
                                    ),
                                    timeout=remaining,
                                    cancel_event=cancel_event,
                                    extra_args=("-w", str(deep_hashcat_workload)),
                                    status_callback=_make_hashcat_status_handler(
                                        bus,
                                        stage_id=stage_id,
                                        candidate_total=estimated or 0,
                                        format_text=deep_format_text,
                                        current_name=deep_current_name,
                                    ),
                                )
                                hashcat_result = _CrackOutcome(
                                    matches=tuple(hc_result.matches),
                                    cancelled=hc_result.cancelled,
                                    timed_out=hc_result.timed_out,
                                    status=hc_result.status,
                                    speed=_parse_hashcat_speed(hc_result.speed),
                                    temp_celsius=hc_result.temp_celsius,
                                    elapsed_seconds=hc_result.elapsed_seconds,
                                    found=hc_result.found,
                                    engine="hashcat",
                                )
                            if hashcat_result.cancelled or hashcat_result.timed_out:
                                reason = (
                                    "cancelled"
                                    if hashcat_result.cancelled
                                    else "budget_exhausted"
                                )
                                stopped_reason = reason
                                resume_from = (
                                    spec.source_ref
                                    if hashcat_result.timed_out
                                    else None
                                )
                                store.finish_stage_run(
                                    stage_run_id,
                                    solved_count=0,
                                    stop_reason=reason,
                                    finished_at=_utc_now_iso(),
                                )
                                elapsed = time.monotonic() - stage_clock
                                result_obj = StageResult(
                                    stage_id=stage_id,
                                    layer=spec.layer,
                                    format_group=(format_enum,),
                                    candidate_count=estimated or 0,
                                    salt_count=len(items),
                                    elapsed_seconds=elapsed,
                                    solved_count=0,
                                    stop_reason=reason,
                                )
                                stage_summaries.append(
                                    {
                                        "stage_run_id": stage_run_id,
                                        "source_ref": spec.source_ref,
                                        **result_obj.to_dict(),
                                    }
                                )
                                bus.publish(
                                    StageFinished(
                                        stage_id=stage_id, result=result_obj
                                    )
                                )
                                bus.publish(
                                    StationUpdated(
                                        station="direct" if hashcat_result.engine == "direct" else "gpu",
                                        worker_id="1",
                                        status="cancelled",
                                        target=deep_format_text,
                                        current_file=deep_current_name,
                                        tested=0,
                                        total=estimated or 0,
                                        detail=f"阶段中止：{reason}",
                                    )
                                )
                                runlog.log(
                                    "WARNING",
                                    "scheduler",
                                    "深挖阶段被中止：" + reason,
                                    stage=stage_id,
                                    source_ref=spec.source_ref,
                                )
                                if reason == "budget_exhausted":
                                    warnings.append(
                                        "深挖预算耗尽，停在 "
                                        + spec.source_ref
                                        + "，阶段被中止"
                                    )
                                else:
                                    warnings.append(
                                        "深挖阶段被中止："
                                        + reason
                                        + " @ "
                                        + spec.source_ref
                                    )
                                stage_aborted = True
                                break
                            deep_hash_map: dict[str, list[_PendingArchive]] = {}
                            deep_hash_map_lower: dict[
                                str, list[_PendingArchive]
                            ] = {}
                            deep_id_map: dict[str, _PendingArchive] = {}
                            for item in items:
                                deep_hash_map.setdefault(
                                    item.hash_text, []
                                ).append(item)
                                deep_hash_map_lower.setdefault(
                                    item.hash_text.lower(), []
                                ).append(item)
                                deep_id_map[item.archive_id] = item
                            deep_solved_ids: set[str] = set()
                            for match in hashcat_result.matches:
                                targets = _match_targets(
                                    match,
                                    items,
                                    deep_id_map,
                                    deep_hash_map,
                                    deep_hash_map_lower,
                                )
                                for item in targets:
                                    if item.archive_id in deep_solved_ids:
                                        continue
                                    try:
                                        verified = self._verify_and_record(
                                            store=store,
                                            sevenzip=sevenzip,
                                            runlog=runlog,
                                            bus=bus,
                                            archive_id=item.archive_id,
                                            hash_id=item.hash_id,
                                            paths=item.paths,
                                            password=match.password,
                                            layer=spec.layer,
                                            source_name=spec.source_name,
                                            run_id=run_id,
                                            cancel_event=cancel_event,
                                        )
                                    except ArchRecoverError as exc:
                                        verified = False
                                        errors.append(
                                            "深挖命中复核异常 "
                                            + item.archive_id
                                            + ": "
                                            + exc.message
                                        )
                                        runlog.log_error(
                                            "scheduler",
                                            "深挖命中复核异常：" + exc.message,
                                            archive_id=item.archive_id,
                                            stage=stage_id,
                                        )
                                    if verified:
                                        deep_solved_ids.add(item.archive_id)
                                        runlog.log(
                                            "INFO",
                                            "scheduler",
                                            "深挖命中并复核通过",
                                            archive_id=item.archive_id,
                                            stage=stage_id,
                                            layer=spec.layer.value,
                                            source_ref=spec.source_ref,
                                            password=password_summary(
                                                match.password
                                            ),
                                        )
                                    else:
                                        verified_failures += 1
                            elapsed = time.monotonic() - stage_clock
                            stage_source_failed = len(deep_skipped_sources) > stage_skip_before
                            stage_stop_reason = (
                                "source_failed" if stage_source_failed else "completed"
                            )
                            store.finish_stage_run(
                                stage_run_id,
                                solved_count=len(deep_solved_ids),
                                stop_reason=stage_stop_reason,
                                finished_at=_utc_now_iso(),
                            )
                            if not stage_source_failed:
                                for item in items:
                                    store.set_stage_progress(
                                        item.archive_id,
                                        spec.layer,
                                        spec.source_ref,
                                        "completed",
                                    )
                            if deep_solved_ids:
                                pending_deep = [
                                    item
                                    for item in pending_deep
                                    if item.archive_id not in deep_solved_ids
                                ]
                            result_obj = StageResult(
                                stage_id=stage_id,
                                layer=spec.layer,
                                format_group=(format_enum,),
                                candidate_count=estimated or 0,
                                salt_count=len(items),
                                elapsed_seconds=elapsed,
                                solved_count=len(deep_solved_ids),
                                stop_reason=stage_stop_reason,
                            )
                            stage_summaries.append(
                                {
                                    "stage_run_id": stage_run_id,
                                    "source_ref": spec.source_ref,
                                    **result_obj.to_dict(),
                                }
                            )
                            bus.publish(
                                StageFinished(
                                    stage_id=stage_id, result=result_obj
                                )
                            )
                            bus.publish(
                                StationUpdated(
                                    station="direct" if hashcat_result.engine == "direct" else "gpu",
                                    worker_id="1",
                                    status="failed" if stage_source_failed else "done",
                                    target=deep_format_text,
                                    current_file=deep_current_name,
                                    tested=estimated or len(deep_solved_ids),
                                    total=estimated or len(deep_solved_ids),
                                    speed=_parse_hashcat_speed(hashcat_result.speed),
                                    eta_seconds=0.0,
                                    detail=(
                                        f"来源读取失败已跳过 解出={len(deep_solved_ids)}"
                                        if stage_source_failed
                                        else f"完成 解出={len(deep_solved_ids)}"
                                    ),
                                )
                            )
                            if estimated is not None and hashcat_result.elapsed_seconds > 0:
                                try:
                                    calibrator.record(
                                        mode,
                                        candidate_count=estimated,
                                        salt_count=len(items),
                                        elapsed_seconds=hashcat_result.elapsed_seconds,
                                    )
                                except OSError as exc:
                                    runlog.log_error(
                                        "scheduler",
                                        "保存速度校准失败：" + str(exc),
                                        stage="deep-calibrate",
                                    )
                            runlog.log(
                                "INFO" if not stage_source_failed else "WARNING",
                                "scheduler",
                                "深挖阶段完成" if not stage_source_failed else "深挖阶段部分失败：候选来源读取失败已跳过，未标记 completed",
                                stage=stage_id,
                                layer=spec.layer.value,
                                source_ref=spec.source_ref,
                                solved=len(deep_solved_ids),
                                salt_count=len(items),
                                elapsed_seconds=round(elapsed, 3),
                                status=hashcat_result.status,
                                speed=hashcat_result.speed,
                                temp_celsius=hashcat_result.temp_celsius,
                                estimated_seconds=eta,
                                source_failed=stage_source_failed,
                                deep_sources_skipped=len(deep_skipped_sources),
                            )
                            groups_processed += 1
                        if stage_aborted:
                            break
                except ArchRecoverError as exc:
                    errors.append("深挖阶段失败：" + exc.message)
                    runlog.log_error(
                        "scheduler",
                        "深挖阶段失败：" + exc.message,
                        stage="deep",
                        error_code=exc.code,
                    )
                    stopped_reason = "deep_error"
            postprocess_data: dict[str, Any] | None = None
            if self.enable_postprocess and stopped_reason not in ("cancelled",):
                if not self._pause_wait(cancel_event, runlog, stage="postprocess"):
                    stopped_reason = "cancelled"
            if self.enable_postprocess and stopped_reason not in ("cancelled",):
                from .postprocess import Postprocessor

                self._log_tier_parameters(runlog, stage="postprocess")

                allowed_ids: set[str] | None = None
                priority_ids: set[str] | None = None
                if not self._skip_scan:
                    in_scope_allowed = set(current_round_ids) - skipped_pre_solved_ids
                    allowed_ids = set(in_scope_allowed) | set(backlog_continue_ids)
                    priority_ids = in_scope_allowed if in_scope_allowed else None
                elif self._provided_allowed_ids is not None:
                    allowed_ids = set(self._provided_allowed_ids)
                    priority_ids = set(self._provided_allowed_ids)

                postprocessor = Postprocessor(
                    self.config,
                    store,
                    project_root=self.project_root,
                    runlog=runlog,
                    sevenzip=sevenzip,
                    event_bus=bus,
                    output_dir=output_path,
                )
                post_summary = postprocessor.process_all(
                    run_id,
                    cancel_event=cancel_event,
                    allowed_archive_ids=allowed_ids,
                    priority_archive_ids=priority_ids,
                    include_unencrypted=self.include_unencrypted_postprocess,
                    reextract_archive_ids=reextract_ids or None,
                    pause_wait=lambda: self._pause_wait(
                        cancel_event, runlog, stage="postprocess-archive"
                    ),
                )
                postprocess_data = post_summary.to_dict()
                if not self._skip_scan:
                    remaining_backlog = len(
                        store.list_backlog_archives(
                            self.target_dir, current_archive_ids=current_round_ids
                        )
                    )
                    bus.publish(BacklogUpdated(backlog_count=remaining_backlog))
                if post_summary.cancelled > 0 or (
                    cancel_event is not None and cancel_event.is_set()
                ):
                    stopped_reason = "cancelled"
                runlog.log(
                    "INFO",
                    "scheduler",
                    "后处理完成",
                    stage="postprocess",
                    processed=post_summary.processed,
                    done=post_summary.done,
                    suspended=post_summary.suspended,
                    failed=post_summary.failed,
                    cancelled=post_summary.cancelled,
                    recovered_staging=post_summary.recovered_staging,
                    nested_registered=post_summary.nested_registered,
                    output_dir=post_summary.output_dir,
                )
                new_ready = [
                    row
                    for row in store.list_archives(ArchiveStatus.READY)
                    if row["encryption"] != EncryptionKind.NONE.value
                    and not row.get("quarantine_reason")
                    and CandidateLayer.USER_BOOK.value
                    not in store.completed_layers(str(row["id"]))
                    and (allowed_ids is None or str(row["id"]) in allowed_ids)
                ]
                if stopped_reason != "cancelled" and (
                    (new_ready and cancel_event is None)
                    or (new_ready and cancel_event is not None and not cancel_event.is_set())
                ):
                    nested_scheduler = Scheduler(
                        self.config,
                        project_root=self.project_root,
                        target_dir=self.target_dir,
                        pass_dir=self.pass_dir,
                        db_path=self.db_path,
                        logs_root=self.logs_root,
                        store=store,
                        runlog=runlog,
                        sevenzip=sevenzip,
                        john=john,
                        hashcat=hashcat,
                        event_bus=bus,
                        run_id=run_id + "-nested",
                        enable_postprocess=True,
                        delete_ask_handler=self.delete_ask_handler,
                        temporary_fields=self.temporary_fields,
                        output_dir=output_path,
                        defer_delete_decision=True,
                        skip_scan=True,
                        allowed_archive_ids={str(row["id"]) for row in new_ready},
                        runtime_control=self.runtime_control,
                    )
                    nested_summary = nested_scheduler.run(cancel_event=cancel_event)
                    postprocess_data["nested_run"] = nested_summary.to_dict()
                    if nested_summary.stopped_reason == "cancelled":
                        stopped_reason = "cancelled"
                if self._defer_delete_decision:
                    postprocess_data["delete_decision"] = "deferred"
                elif stopped_reason == "cancelled":
                    postprocess_data["delete_decision"] = "skipped_cancelled"
                else:
                    report = self._apply_round_delete_decision(
                        postprocess_data,
                        store=store,
                        runlog=runlog,
                        bus=bus,
                        warnings=warnings,
                        processed_dir=postprocessor.processed_dir,
                    )
                    postprocess_data["delete_report"] = report
                    for node in _collect_pending_delete_nodes(postprocess_data):
                        node["delete_decision"] = report["decision"]
            finished_at = _utc_now_iso()
            elapsed = time.monotonic() - start_clock
            counts = _status_counts(store)
            stars_raw = store.star_passwords(run_id=run_id, limit=10)
            stars = tuple(
                {
                    "password_redacted": password_summary(item["password"]),
                    "solved_count": item["solved_count"],
                    "last_found_at": item.get("last_found_at"),
                    "layers": item.get("layers"),
                    "sources": item.get("sources"),
                }
                for item in stars_raw
            )
            store.finish_run(
                run_id,
                status="finished" if stopped_reason is None else stopped_reason,
                finished_at=finished_at,
                notes=stopped_reason or "",
            )
            round_solved_count = 0
            round_unsolved_count = 0
            round_quarantined_count = 0
            if current_round_ids:
                by_id = {str(r["id"]): r for r in store.list_archives()}
                for aid in current_round_ids:
                    row = by_id.get(aid)
                    if row is None:
                        continue
                    st = str(row["status"])
                    if st in (ArchiveStatus.SOLVED.value, ArchiveStatus.DONE.value):
                        round_solved_count += 1
                    elif st == ArchiveStatus.QUARANTINED.value:
                        round_quarantined_count += 1
                    elif (
                        st in (ArchiveStatus.READY.value, ArchiveStatus.CRACKING.value, ArchiveStatus.FAILED.value, ArchiveStatus.SUSPENDED_SPACE.value)
                        and str(row.get("encryption")) != EncryptionKind.NONE.value
                    ):
                        round_unsolved_count += 1
            else:
                round_solved_count = int(known_hits + pass_hits)
                round_quarantined_count = int(scan_summary.get("quarantined_count", 0) or 0)
            summary = RunSummary(
                run_id=run_id,
                run_dir=runlog.run_dir,
                target_dir=self.target_dir,
                pass_dir=self.pass_dir,
                total_archives=counts["total"],
                solved=counts["solved"],
                unsolved=counts["unsolved"],
                quarantined=counts["quarantined"],
                duplicates=counts["duplicates"],
                unencrypted=counts["unencrypted"],
                suspended=counts["suspended"],
                failed=counts["failed"],
                groups_processed=groups_processed,
                groups_skipped_resumed=groups_skipped_resumed,
                known_hits=known_hits,
                pass_hits=pass_hits,
                verified_failures=verified_failures,
                pass_candidates=db_pass_count,
                pass_invalid_lines=pass_result.invalid_count,
                pass_files_changed=pass_result.changed_files,
                pass_files_unchanged=pass_result.unchanged_files,
                pass_files_removed=pass_result.removed_files,
                pass_empty=False,
                deep_enabled=bool(self.config.run.deep_enabled),
                layers_used=tuple(layers_used),
                stopped_reason=stopped_reason,
                warnings=tuple(warnings),
                errors=tuple(errors),
                started_at=started_at,
                finished_at=finished_at,
                elapsed_seconds=elapsed,
                scan_summary=scan_summary,
                stages=tuple(stage_summaries),
                stars=stars,
                postprocess=postprocess_data,
                resume_from=resume_from,
                layer_results=tuple(store.layer_results(run_id=run_id)),
                password_library=library_data,
                output_dir=(
                    str((postprocess_data or {}).get("output_dir") or output_path or "")
                ),
                engine=getattr(self.config.run, "engine", "auto"),
                delete_report=(
                    (postprocess_data or {}).get("delete_report")
                    if isinstance(postprocess_data, dict)
                    else None
                ),
                third_party_skipped=third_party_skipped_count,
                third_party_note=third_party_note,
                round_total=int(scan_summary.get("archive_count", 0) or len(current_round_ids)),
                round_solved=round_solved_count,
                round_unsolved=round_unsolved_count,
                round_quarantined=round_quarantined_count,
                round_duplicates=int(scan_summary.get("duplicate_count", 0) or 0),
                backlog_found=backlog_found,
                backlog_decision=backlog_decision,
                pre_solved_found=pre_solved_found,
                pre_solved_decision=pre_solved_decision,
                done_found=done_found,
                done_reextracted=done_reextracted,
                done_skipped=done_skipped,
                done_decision=done_decision,
                deep_sources_skipped=len(deep_skipped_sources),
            )
            runlog.log(
                "INFO",
                "scheduler",
                "运行总结",
                stage="summary",
                total_archives=summary.total_archives,
                solved=summary.solved,
                unsolved=summary.unsolved,
                quarantined=summary.quarantined,
                duplicates=summary.duplicates,
                unencrypted=summary.unencrypted,
                suspended=summary.suspended,
                known_hits=summary.known_hits,
                pass_hits=summary.pass_hits,
                verified_failures=summary.verified_failures,
                done_found=summary.done_found,
                done_reextracted=summary.done_reextracted,
                done_skipped=summary.done_skipped,
                done_decision=summary.done_decision,
                deep_enabled=summary.deep_enabled,
                layers_used=list(summary.layers_used),
                log_dir=str(summary.run_dir),
                stopped_reason=summary.stopped_reason,
                resume_from=summary.resume_from,
                password_library=summary.password_library,
                deep_sources_skipped=summary.deep_sources_skipped,
            )
            bus.publish(
                RunFinished(
                    run_id=run_id,
                    exit_code=0 if stopped_reason is None else 2,
                    summary="completed" if stopped_reason is None else stopped_reason,
                    elapsed_seconds=elapsed,
                )
            )
            return summary
        except Exception as exc:
            message = f"调度运行失败：{exc}"
            try:
                runlog.log_error(
                    "scheduler",
                    message,
                    stage="fatal",
                    error_type=type(exc).__name__,
                    error_code=getattr(exc, "code", "SCHEDULER_ERROR"),
                )
            except OSError as log_exc:
                message += f"（日志写入失败：{log_exc}）"
            try:
                runlog.write_crash(exc, stage="fatal")
            except OSError as crash_exc:
                message += f"（崩溃现场写入失败：{crash_exc}）"
            bus.publish(
                ErrorRaised(
                    code=getattr(exc, "code", "SCHEDULER_ERROR"),
                    message=str(exc),
                    error_type=type(exc).__name__,
                )
            )
            if run_started_in_store:
                try:
                    store.finish_run(
                        run_id,
                        status="failed",
                        finished_at=_utc_now_iso(),
                        notes=str(exc),
                    )
                except ArchRecoverError as finish_exc:
                    try:
                        runlog.log_error(
                            "scheduler",
                            "标记运行失败状态失败：" + finish_exc.message,
                            stage="fatal",
                        )
                    except OSError as log_exc:
                        message += f"（失败状态日志写入失败：{log_exc}）"
            bus.publish(
                RunFinished(
                    run_id=run_id,
                    exit_code=1,
                    summary="failed",
                    elapsed_seconds=time.monotonic() - start_clock,
                )
            )
            raise
        finally:
            if own_runlog:
                runlog.close()
            if own_store:
                store.close()

    def _apply_round_delete_decision(
        self,
        postprocess_data: dict[str, Any],
        *,
        store: StateStore,
        runlog: RunLog,
        bus: EventBus,
        warnings: list[str],
        processed_dir: Path,
    ) -> dict[str, Any]:
        from .postprocess import delete_original_paths

        pending = _collect_pending_delete_items(postprocess_data, store=store)
        total = len(pending)
        if total == 0:
            runlog.log(
                "INFO",
                "scheduler",
                "本轮无成功解压并校验通过的包，不询问删包",
                stage="postprocess",
            )
            return {
                "decision": "none",
                "total": 0,
                "deleted_count": 0,
                "kept_count": 0,
                "degraded_count": 0,
                "deleted_archives": [],
                "kept_archives": [],
                "note": "",
                "summary_text": "删包: 本轮无成功解压并校验通过的包，未询问",
            }
        note = ""
        handler = self.delete_ask_handler
        if handler is None:
            decision = "keep"
            note = "非交互运行，原包默认保留"
        else:
            try:
                raw = handler([dict(item) for item in pending])
            except Exception as exc:
                runlog.log_error(
                    "scheduler",
                    "删包问询失败，保留原包：" + str(exc),
                    stage="postprocess",
                )
                raw = "keep"
                note = "删包问询失败，原包默认保留"
            else:
                note = ""
            decision = _normalize_delete_decision(raw)
            if decision == "keep" and not note:
                note = "用户选择保留原包"
        runlog.log(
            "INFO",
            "scheduler",
            "本轮成功包统一删包决策",
            stage="postprocess",
            pending=total,
            decision=decision,
            note=note,
        )
        deleted_ids: list[str] = []
        kept_ids: list[str] = []
        degraded_count = 0
        for item in pending:
            archive_id = str(item.get("archive_id") or "")
            paths = [Path(str(p)) for p in (item.get("paths") or [])]
            extracted_to = str(item.get("extracted_to") or "")
            if decision == "keep" or not paths:
                kept_ids.append(archive_id)
                runlog.log(
                    "INFO",
                    "postprocess",
                    "校验通过，原包保留",
                    archive_id=archive_id,
                    stage="postprocess",
                    extracted_to=extracted_to,
                    reason=note or "keep",
                    original_paths=[str(p) for p in paths],
                    time=_utc_now_iso(),
                )
                continue
            try:
                deleted_paths = delete_original_paths(
                    paths, decision, processed_dir=processed_dir
                )
            except ExtractionError as exc:
                if decision == "recycle" and exc.code in (
                    "RECYCLE_UNSUPPORTED",
                    "RECYCLE_FAILED",
                    "RECYCLE_INCOMPLETE",
                ):
                    degraded_count += 1
                    kept_ids.append(archive_id)
                    warning = (
                        "回收站不可用，已降级为保留原包（禁止自动改永久删除）："
                        + exc.message
                    )
                    warnings.append(warning)
                    runlog.log(
                        "WARNING",
                        "postprocess",
                        warning,
                        archive_id=archive_id,
                        stage="postprocess",
                        error_code=exc.code,
                    )
                    bus.publish(
                        WarningRaised(
                            code="DELETE_RECYCLE_UNAVAILABLE",
                            message=warning,
                            detail=archive_id,
                        )
                    )
                else:
                    kept_ids.append(archive_id)
                    warning = "删除失败，原包保留：" + exc.message
                    warnings.append(warning)
                    runlog.log_error(
                        "postprocess",
                        warning,
                        archive_id=archive_id,
                        stage="postprocess",
                        error_code=getattr(exc, "code", "DELETE_FAILED"),
                    )
                    bus.publish(
                        WarningRaised(
                            code="DELETE_FAILED",
                            message=warning,
                            detail=archive_id,
                        )
                    )
                continue
            deleted_ids.append(archive_id)
            deleted_at = _utc_now_iso()
            try:
                store.mark_extracted(
                    archive_id, extracted_to, deleted_at=deleted_at
                )
            except ArchRecoverError as exc:
                runlog.log_error(
                    "postprocess",
                    "登记删除时间失败：" + exc.message,
                    archive_id=archive_id,
                    stage="postprocess",
                )
            runlog.log_deletion(
                archive_id=archive_id,
                extracted_to=extracted_to,
                deleted_at=deleted_at,
                file_count=int(item.get("file_count") or 0),
                total_size=int(item.get("total_size") or 0),
                delete_mode=decision,
                deleted_paths=deleted_paths,
            )
        failed_kept = len(kept_ids) - degraded_count
        if decision == "recycle":
            if deleted_ids:
                summary_text = f"删包: 已移入回收站 {len(deleted_ids)} 包"
                if degraded_count:
                    summary_text += (
                        f"；另有 {degraded_count} 包回收站不可用，已降级保留"
                    )
                if failed_kept > 0:
                    summary_text += f"；{failed_kept} 包删除失败已保留"
            elif degraded_count:
                summary_text = (
                    f"删包: 回收站不可用，已降级保留原包（{degraded_count} 包，"
                    "未自动改永久删除）"
                )
            else:
                summary_text = "删包: 回收站删除失败，原包已保留"
                if failed_kept:
                    summary_text += f"（{failed_kept} 包）"
        elif decision == "permanent":
            if deleted_ids:
                summary_text = f"删包: 永久删除 {len(deleted_ids)} 包"
                if failed_kept > 0:
                    summary_text += f"；{failed_kept} 包删除失败已保留"
            else:
                summary_text = (
                    f"删包: 永久删除失败，原包已保留（{len(kept_ids)} 包）"
                )
        else:
            if note.startswith("非交互"):
                summary_text = f"删包: 非交互运行，原包默认保留（{total} 包）"
            elif note.startswith("删包问询失败"):
                summary_text = f"删包: {note}（{total} 包）"
            else:
                summary_text = f"删包: 用户选择保留原包（{total} 包）"
        return {
            "decision": decision,
            "total": total,
            "deleted_count": len(deleted_ids),
            "kept_count": len(kept_ids),
            "degraded_count": degraded_count,
            "deleted_archives": deleted_ids,
            "kept_archives": kept_ids,
            "note": note,
            "summary_text": summary_text,
        }

    @staticmethod
    def _stage_source_completed(
        store: StateStore,
        archive_id: str,
        layer: CandidateLayer,
        source_ref: str,
    ) -> bool:
        for row in store.get_stage_progress(archive_id):
            if (
                row["layer"] == layer.value
                and row["source_ref"] == source_ref
                and row["status"] == "completed"
            ):
                return True
        return False

    def _pending_deep_archives(self, store: StateStore) -> list[_PendingArchive]:
        pending: list[_PendingArchive] = []
        for row in store.list_archives():
            if row["status"] not in (
                ArchiveStatus.READY.value,
                ArchiveStatus.CRACKING.value,
            ):
                continue
            if row["encryption"] == EncryptionKind.NONE.value:
                continue
            if row.get("quarantine_reason"):
                continue
            archive_id = str(row["id"])
            hashes = store.list_hashes(archive_id)
            if not hashes:
                continue
            hash_row = hashes[0]
            path_rows = [
                item
                for item in store.list_archive_paths(archive_id)
                if int(item.get("is_duplicate", 0)) == 0
            ] or store.list_archive_paths(archive_id)
            paths = tuple(Path(item["path"]) for item in path_rows)
            if not paths:
                continue
            try:
                archive_format = ArchiveFormat(row["format"])
            except ValueError:
                archive_format = ArchiveFormat.UNKNOWN
            try:
                encryption = EncryptionKind(row["encryption"])
            except ValueError:
                encryption = EncryptionKind.UNSUPPORTED
            codec_ids = tuple(row.get("codec_ids") or ())
            pending.append(
                _PendingArchive(
                    archive_id=archive_id,
                    paths=paths,
                    archive_format=archive_format,
                    encryption=encryption,
                    header_encrypted=(
                        None
                        if row["header_encrypted"] is None
                        else bool(row["header_encrypted"])
                    ),
                    codec_ids=codec_ids,
                    fingerprint=str(row["fingerprint"]),
                    hash_id=str(hash_row["id"]),
                    hash_text=bytes(hash_row["normalized_hash"]).decode("utf-8"),
                    normalized_hash=bytes(hash_row["normalized_hash"]),
                    mode=int(hash_row["hashcat_mode"]),
                    direct_only=is_direct_only_archive(codec_ids),
                )
            )
        return pending

    def _build_deep_specs(
        self,
        library: PasswordLibrary,
        known_passwords: Sequence[bytes],
        base_words: Sequence[bytes],
        *,
        inbox_sources: Sequence[Any] = (),
        sevenzip: Any | None = None,
        library_version: str | None = None,
        inbox_versions: Mapping[str, str] | None = None,
    ) -> list[DeepStageSpec]:
        specs: list[DeepStageSpec] = []
        resolved_library_version = library_version or _library_sources_version(
            getattr(library, "_index", {}).get("sources", [])
        )
        if known_passwords:
            known_tuple = tuple(known_passwords)
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.KNOWN,
                    source_ref=f"deep:known:{_bytes_sequence_version(known_tuple)}",
                    label="已知密码集",
                    source_name="known",
                    factory=lambda values=known_tuple: iter(values),
                    estimated_count=len(known_tuple),
                )
            )
        hot = library.hot_count
        previous = 0
        for layer_name, limit in (
            ("top1000", 1000),
            ("top10000", 10000),
            ("top100000", 100000),
            ("top1m", 1000000),
        ):
            end = min(hot, limit)
            if end > previous:
                start = previous + 1
                specs.append(
                    DeepStageSpec(
                        layer=CandidateLayer.PASSWORD_DB,
                        source_ref=f"password_db:{layer_name}:{resolved_library_version}",
                        label=f"密码库 {layer_name}",
                        source_name=f"password_db:{layer_name}",
                        factory=lambda s=start, e=end, lib=library: lib.iter_ranks(s, e),
                        estimated_count=end - previous,
                    )
                )
                previous = end
        if hot > previous or library.cold_count > 0:
            start = previous + 1
            def full_factory(lib=library, start_rank=start):
                yield from lib.iter_ranks(start_rank, None)
                yield from lib.iter_cold()
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.PASSWORD_DB,
                    source_ref=f"password_db:full:{resolved_library_version}",
                    label="密码库 全量",
                    source_name="password_db:full",
                    factory=full_factory,
                    estimated_count=(hot - previous) + library.cold_count,
                )
            )
        # inbox 字典仅流式逐行喂给破解引擎，绝不写入数据库或 segments；
        # source_ref 带 大小:mtime_ns:checksum 版本，文件内容变化后自动补扫该来源
        for src in inbox_sources:
            src_path = Path(src.path)
            src_name = src_path.name
            version = ""
            if inbox_versions is not None:
                version = str(inbox_versions.get(str(src_path), "") or "")
            if not version:
                size_value = getattr(src, "size", None)
                mtime_value = getattr(src, "mtime_ns", None)
                try:
                    checksum = file_checksum(src_path)
                except (OSError, ArchRecoverError):
                    checksum = "unavailable"
                version = (
                    f"{size_value if size_value is not None else 'na'}:"
                    f"{mtime_value if mtime_value is not None else 'na'}:{checksum}"
                )
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.PASSWORD_DB,
                    source_ref=f"inbox:{src_name}:{version}",
                    label=f"inbox 字典 {src_name}（流式）",
                    source_name=f"inbox:{src_name}",
                    factory=lambda p=src_path, sz=sevenzip: iter_source_candidates(
                        p, sevenzip=sz
                    ),
                    estimated_count=None,
                )
            )
        words = list(base_words)
        if not words and hot > 0:
            words = list(library.iter_ranks(1, min(hot, 2000)))
        words_version = _bytes_sequence_version(words)
        if words:
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.RULES,
                    source_ref=f"rules:{words_version}",
                    label="规则变形",
                    source_name="rules",
                    factory=lambda base=tuple(words): rule_candidates(base),
                    estimated_count=None,
                )
            )
        if self.clues:
            clue_values = tuple(
                item if isinstance(item, bytes) else str(item).encode("utf-8")
                for item in self.clues
            )
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.CLUES,
                    source_ref=f"clues:{_bytes_sequence_version(clue_values)}",
                    label="线索生成",
                    source_name="clues",
                    factory=lambda: clue_candidates(self.clues),
                    estimated_count=None,
                )
            )
        specs.append(
            DeepStageSpec(
                layer=CandidateLayer.CLUES,
                source_ref="chinese_weak",
                label="中文弱口令模式",
                source_name="chinese_weak",
                factory=lambda: chinese_weak_candidates(),
                estimated_count=1000,
            )
        )
        for label, factory in default_mask_stages(max_per_mask=5000):
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.MASK,
                    source_ref=f"mask:{label}",
                    label=f"掩码 {label}",
                    source_name=f"mask:{label}",
                    factory=factory,
                    estimated_count=5000,
                )
            )
        if words:
            specs.append(
                DeepStageSpec(
                    layer=CandidateLayer.MASK,
                    source_ref=f"prince:{_bytes_sequence_version(words[:500])}",
                    label="PRINCE 短语组合",
                    source_name="prince",
                    factory=lambda base=tuple(words[:500]): prince_candidates(
                        base, max_words=500, max_total=20000
                    ),
                    estimated_count=20000,
                )
            )
        return specs

    def _verify_and_record(
        self,
        *,
        store: StateStore,
        sevenzip: SevenZipAdapter,
        runlog: RunLog,
        bus: EventBus,
        archive_id: str,
        hash_id: str,
        paths: tuple[Path, ...],
        password: bytes,
        layer: CandidateLayer,
        source_name: str,
        run_id: str,
        cancel_event: threading.Event | None,
    ) -> bool:
        try:
            verified = sevenzip.test(
                paths,
                password=password,
                cancel_event=cancel_event,
            )
        except ArchRecoverError as exc:
            runlog.log_error(
                "scheduler",
                "原工具复核异常：" + exc.message,
                archive_id=archive_id,
                stage="verify",
            )
            verified = False
        bus.publish(
            VerifyFinished(
                archive_id=archive_id,
                hash_id=hash_id,
                verified=verified,
                tool="7z",
                detail="ok" if verified else "original tool rejected password",
            )
        )
        if not verified:
            runlog.log(
                "WARNING",
                "scheduler",
                "原工具复核未通过，禁止登记为已解/删包",
                archive_id=archive_id,
                stage="verify",
                password=password_summary(password),
            )
            return False
        try:
            store.record_verified_hit(
                archive_id,
                hash_id,
                password,
                layer,
                source_name,
                run_id=run_id,
            )
        except ArchRecoverError as exc:
            runlog.log_error(
                "scheduler",
                "登记复核命中失败：" + exc.message,
                archive_id=archive_id,
                stage="verify",
            )
            return False
        bus.publish(
            HitFound(
                archive_id=archive_id,
                hash_id=hash_id,
                password=password,
                layer=layer,
                source_name=source_name,
            )
        )
        return True


__all__ = ["Scheduler", "RunSummary"]
