"""终端看板：只消费事件与硬件采样快照，不参与业务决策。

渲染线程只读结构化快照；工位更新时刷新心跳，不直接打印、不存 ANSI 字符串。
布局固定宽度，按东亚字符宽度对齐；支持盲文 spinner、心跳超时提示、
hashcat 初始化子阶段、总进度与层内进度分离、内存分项对账。
"""

from __future__ import annotations

import os
import queue
import shutil
import sys
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from .domain import CandidateLayer, HardwareSnapshot, PerformanceMode
from .events import (
    ArchiveDiscovered,
    ArchiveQuarantined,
    BacklogUpdated,
    ErrorRaised,
    Event,
    ExtractFinished,
    ExtractProgress,
    ExtractStarted,
    HardwareUpdated,
    HitFound,
    RunFinished,
    RunInfoUpdated,
    RunStarted,
    ScanProgress,
    StageFinished,
    StageProgress,
    StageStarted,
    StationUpdated,
    VerifyFinished,
    WarningRaised,
)
from .hardware import HardwareSample, MODE_LABELS, mode_from_string
from .runlog import password_summary

DEEP_LAYERS = {
    CandidateLayer.PASSWORD_DB.value,
    CandidateLayer.RULES.value,
    CandidateLayer.CLUES.value,
    CandidateLayer.MASK.value,
}

LAYER_LABELS = {
    CandidateLayer.KNOWN.value: "已破解表直查",
    CandidateLayer.USER_BOOK.value: "pass用户密码本",
    CandidateLayer.PASSWORD_DB.value: "密码库",
    CandidateLayer.RULES.value: "规则",
    CandidateLayer.CLUES.value: "线索",
    CandidateLayer.MASK.value: "掩码",
}

ENGINE_LABELS = {
    "auto": "自动",
    "direct": "直接试",
    "hashcat": "hashcat",
}

STATION_ORDER = (
    ("scan", "扫描"),
    ("direct", "直试"),
    ("hash_extract", "哈希提取"),
    ("gpu", "GPU"),
    ("postprocess", "后处理"),
)
_STATION_ALIASES = {
    "scan": "scan",
    "scanner": "scan",
    "direct": "direct",
    "hash_extract": "hash_extract",
    "hash-extract": "hash_extract",
    "extract_hash": "hash_extract",
    "hash": "hash_extract",
    "gpu": "gpu",
    "hashcat": "gpu",
    "postprocess": "postprocess",
    "post": "postprocess",
}
_QUARANTINE_REASON_LABELS = {
    "UNSUPPORTED_FORMAT": "不支持的格式",
    "UNSUPPORTED_ENCRYPTION": "不支持的加密",
    "CORRUPTED": "损坏",
    "MISSING_VOLUME": "缺卷",
    "FALSE_NEGATIVE_RISK": "假阴性风险",
    "UNSUPPORTED_CODEC": "不支持的 codec",
    "OTHER": "其他",
}
_STATION_ICONS = {
    "running": "▶",
    "done": "✓",
    "failed": "✗",
    "cancelled": "■",
    "idle": "○",
}
_BLOCK_CHARS = "▁▂▃▄▅▆▇█"
_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_LEVEL_LABELS = {
    "INFO": "信息",
    "WARN": "警告",
    "WARNING": "警告",
    "ERROR": "错误",
    "HIT": "命中",
}
_REASON_LABELS = {
    "completed": "完成",
    "finished": "完成",
    "": "完成",
    "cancelled": "已取消",
    "timeout": "超时",
    "budget_exhausted": "预算耗尽",
    "pass_empty": "pass密码本为空",
}
_CRITICAL_EVENTS = (
    HitFound,
    WarningRaised,
    ErrorRaised,
    ExtractFinished,
    RunFinished,
    StageFinished,
    VerifyFinished,
)
MAX_CANVAS_WIDTH = 100
MAX_WORKER_ROWS = 10

_ESC = "\x1b["


# ---------------------------------------------------------------------------
# 文本宽度与格式化
# ---------------------------------------------------------------------------

def _char_width(char: str) -> int:
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def _ansi_tokens(text: str) -> list[tuple[bool, str]]:
    """拆成 (是否 ANSI 转义, 文本片段)；转义序列宽度为 0。"""
    tokens: list[tuple[bool, str]] = []
    index = 0
    length = len(text)
    while index < length:
        if text[index] == "\x1b" and index + 1 < length and text[index + 1] == "[":
            end = index + 2
            while end < length and not ("@" <= text[end] <= "~"):
                end += 1
            if end < length:
                end += 1
            tokens.append((True, text[index:end]))
            index = end
            continue
        tokens.append((False, text[index]))
        index += 1
    return tokens


def display_width(text: str) -> int:
    """按终端东亚字符宽度计算显示宽度（忽略 ANSI 转义序列）。"""
    width = 0
    for is_escape, piece in _ansi_tokens(str(text)):
        if is_escape:
            continue
        width += _char_width(piece)
    return width


def fit_display_width(text: str, width: int, *, pad: bool = True) -> str:
    """截断/补齐到固定显示宽度；保留 ANSI 转义序列不计宽度。"""
    clean = str(text).replace("\r", " ").replace("\n", " ")
    if width <= 0:
        return ""
    tokens = _ansi_tokens(clean)
    had_ansi = any(is_escape for is_escape, _piece in tokens)
    current_width = sum(
        0 if is_escape else _char_width(piece) for is_escape, piece in tokens
    )
    if current_width > width:
        if width == 1:
            return "…"
        limit = width - 1
        out: list[str] = []
        used = 0
        for is_escape, piece in tokens:
            if is_escape:
                out.append(piece)
                continue
            char_width = _char_width(piece)
            if used + char_width > limit:
                break
            out.append(piece)
            used += char_width
        clean = "".join(out) + "…" + (_ESC + "0m" if had_ansi else "")
        current_width = used + 1
    if pad and current_width < width:
        clean += " " * (width - current_width)
    return clean


def truncate_filename(name: str, max_width: int) -> str:
    """文件名截断保留扩展名。"""
    text = str(name or "")
    if max_width <= 0:
        return ""
    if display_width(text) <= max_width:
        return text
    path = Path(text)
    suffix = path.suffix
    if not suffix or suffix == text:
        return fit_display_width(text, max_width, pad=False)
    if display_width(suffix) >= max_width:
        return fit_display_width(suffix, max_width, pad=False)
    stem_budget = max_width - display_width(suffix)
    if stem_budget <= 1:
        return fit_display_width(suffix, max_width, pad=False)
    stem = text[: len(text) - len(suffix)]
    out: list[str] = []
    used = 0
    limit = stem_budget - 1  # 预留省略号
    for char in stem:
        char_width = 0 if unicodedata.combining(char) else (
            2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        )
        if used + char_width > limit:
            break
        out.append(char)
        used += char_width
    return "".join(out) + "…" + suffix


def middle_truncate_filename(name: str, max_width: int) -> str:
    """文件名中间截断：保留头尾并尽量保留扩展名，使用 ... 连接。"""
    text = str(name or "")
    if max_width <= 0:
        return ""
    if display_width(text) <= max_width:
        return text
    path = Path(text)
    suffix = path.suffix
    if not suffix or suffix == text:
        return middle_truncate(text, max_width)
    suffix_width = display_width(suffix)
    stem = text[: len(text) - len(suffix)]
    budget = max_width - suffix_width - 3
    if budget < 2:
        return middle_truncate(text, max_width)
    head_budget = (budget + 1) // 2
    tail_budget = budget - head_budget

    head_chars: list[str] = []
    used = 0
    for char in stem:
        width = _char_width(char)
        if used + width > head_budget:
            break
        head_chars.append(char)
        used += width
    tail_chars: list[str] = []
    used = 0
    for char in reversed(stem):
        width = _char_width(char)
        if used + width > tail_budget:
            break
        tail_chars.append(char)
        used += width
    tail_chars.reverse()
    out = "".join(head_chars) + "..." + "".join(tail_chars) + suffix
    if display_width(out) > max_width:
        return middle_truncate(text, max_width)
    return out


def middle_truncate(text: str, max_width: int) -> str:
    """中间截断保留头尾，使用 ... 连接。"""
    value = str(text or "")
    if max_width <= 0:
        return ""
    if display_width(value) <= max_width:
        return value
    if max_width <= 3:
        return "." * max_width
    remaining = max_width - 3
    head_budget = (remaining + 1) // 2
    tail_budget = remaining - head_budget
    head_chars: list[str] = []
    used = 0
    for char in value:
        width = _char_width(char)
        if used + width > head_budget:
            break
        head_chars.append(char)
        used += width
    tail_chars: list[str] = []
    used = 0
    for char in reversed(value):
        width = _char_width(char)
        if used + width > tail_budget:
            break
        tail_chars.append(char)
        used += width
    tail_chars.reverse()
    return "".join(head_chars) + "..." + "".join(tail_chars)


def human_bytes(value: int | None) -> str:
    if value is None:
        return "—"
    amount = float(value)
    units = ["B", "KB", "MB", "GB", "TB"]
    index = 0
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024.0
        index += 1
    if index == 0:
        return f"{int(amount)} B"
    return f"{amount:.1f} {units[index]}"


def format_duration(seconds: float | int | None) -> str:
    if seconds is None:
        return "--:--:--"
    total = max(0, int(seconds))
    hours = total // 3600
    minutes = (total % 3600) // 60
    secs = total % 60
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def format_speed(value: float | None) -> str:
    if value is None or value <= 0:
        return "—"
    if value >= 1_000_000_000:
        return f"{value / 1_000_000_000:.1f}G/s"
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}M/s"
    if value >= 1000:
        return f"{value / 1000.0:.1f}k/s"
    return f"{value:.1f}/s"


def _sanitize_state_text(value: Any) -> str:
    import re

    return re.sub(
        r"\x1b\[[0-9;?]*[A-Za-z]", "", str(value or "")
    )


def _colorize(text: str, color_code: str, *, ansi: bool) -> str:
    if not ansi:
        return text
    return _ESC + color_code + "m" + text + _ESC + "0m"


def _display_password(password: bytes | str) -> str:
    if isinstance(password, bytes):
        text = password.decode("utf-8", "backslashreplace")
    else:
        text = str(password)
    out = []
    for char in text:
        if ord(char) < 32:
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def _local_time_text(moment: datetime | None) -> str:
    if moment is None:
        local_dt = datetime.now()
    elif moment.tzinfo is not None:
        local_dt = moment.astimezone()
    else:
        local_dt = moment
    return local_dt.strftime("%H:%M:%S")


def _basename(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    try:
        return Path(text).name or text
    except (OSError, ValueError):
        return text


def _terminal_width(default: int = 100) -> int:
    try:
        return shutil.get_terminal_size((default, 30)).columns or default
    except OSError:
        return default


def _terminal_height(default: int = 30) -> int:
    try:
        return shutil.get_terminal_size((default, 30)).lines or default
    except OSError:
        return default


def _compact_hw_bytes(value: int | None) -> str:
    if value is None:
        return "—"
    amount = float(value)
    units = ["B", "KB", "MB", "GB", "TB"]
    index = 0
    while amount >= 1024 and index < len(units) - 1:
        amount /= 1024.0
        index += 1
    if index == 0:
        return f"{int(amount)}B"
    return f"{amount:.1f}{units[index]}"


def render_hardware_line(sample: HardwareSample | None, width: int, ansi: bool) -> str:
    """硬件固定一行：CPU → 内存 → 显卡；采不到显示 —，禁止假 0。"""
    if sample is None:
        return _colorize("🖥 CPU — │ 🧠 内存 — │ 🎮 显卡 —", "36", ansi=ansi)
    cpu_available = bool(sample.cpu_available) and sample.cpu_total_percent is not None
    bars = ""
    if cpu_available:
        bar_chars = []
        for value in sample.cpu_per_core:
            if value is None:
                bar_chars.append("·")
            else:
                level = max(
                    0,
                    min(7, int((max(0.0, min(100.0, float(value))) / 100.0) * 8)),
                )
                bar_chars.append(_BLOCK_CHARS[level])
        bars = "".join(bar_chars)
        cpu_text = f"CPU {sample.cpu_total_percent:.1f}%"
    else:
        reason = sample.cpu_reason or "采样不可用"
        cpu_text = f"CPU —（{reason}）"
    if sample.memory_available and sample.memory_total_bytes:
        total = sample.memory_total_bytes
        used = sample.memory_used_bytes
        pct = f"{used / total * 100:.1f}%"
        pm = sample.process_memory
        if pm is not None:
            component_sum = (
                pm.main_bytes + pm.worker_bytes + pm.hashcat_bytes + pm.sevenzip_bytes
            )
            if pm.total_bytes >= component_sum:
                reported_total = (
                    pm.total_bytes if pm.total_bytes > 0 else component_sum + pm.other_bytes
                )
            else:
                reported_total = component_sum + max(0, pm.other_bytes)
            task_text = _compact_hw_bytes(reported_total)
        else:
            task_text = "—"
        mem_text = (
            f"内存 {_compact_hw_bytes(used)}/{_compact_hw_bytes(total)}"
            f" {pct} 任务 {task_text}"
        )
    else:
        reason = sample.memory_reason or "采样不可用"
        mem_text = f"内存 —（{reason}）"
    gpu = sample.gpu
    gpu_name = ""
    if gpu is not None and gpu.available:
        util = (
            f"{gpu.utilization_percent:.0f}%"
            if gpu.utilization_percent is not None
            else "—"
        )
        temp = (
            f"{gpu.temperature_celsius:.0f}C"
            if gpu.temperature_celsius is not None
            else "—"
        )
        if gpu.memory_total_bytes is not None:
            memory = (
                f"{_compact_hw_bytes(gpu.memory_used_bytes)}/"
                f"{_compact_hw_bytes(gpu.memory_total_bytes)}"
            )
        else:
            memory = "—"
        gpu_name = gpu.name or "GPU"
        gpu_text = f"显卡 {gpu_name} {util} {temp} {memory}"
    else:
        reason = gpu.reason if gpu is not None else "尚无硬件采样"
        gpu_text = f"显卡 —（{reason}）"

    def compose(c_text: str, m_text: str, g_text: str) -> str:
        return _colorize(
            f"🖥 {c_text} │ 🧠 {m_text} │ 🎮 {g_text}", "36", ansi=ansi
        )

    def plain(c_text: str, m_text: str, g_text: str) -> str:
        return f"🖥 {c_text} │ 🧠 {m_text} │ 🎮 {g_text}"

    cpu_final = cpu_text + (" " + bars if bars else "")
    gpu_final = gpu_text
    if display_width(plain(cpu_final, mem_text, gpu_final)) > width and bars:
        base_len = display_width(plain(cpu_text + " ", mem_text, gpu_final))
        room = max(0, width - base_len)
        keep = max(0, min(len(bars), room))
        short_bars = bars[:keep] + ("…" if keep < len(bars) else "")
        if short_bars:
            cpu_final = cpu_text + " " + short_bars
    if display_width(plain(cpu_final, mem_text, gpu_final)) > width and gpu_name:
        gpu_no_name = gpu_text.replace(gpu_name, "", 1).replace("显卡  ", "显卡 ")
        if display_width(plain(cpu_final, mem_text, gpu_no_name)) <= width:
            gpu_final = gpu_no_name
        else:
            over = display_width(plain(cpu_final, mem_text, gpu_final)) - width
            name_budget = max(3, display_width(gpu_name) - over)
            short_name = middle_truncate(gpu_name, name_budget)
            gpu_final = gpu_text.replace(gpu_name, short_name, 1)
    candidate = compose(cpu_final, mem_text, gpu_final)
    if display_width(candidate) > width:
        cpu_pct = f"{sample.cpu_total_percent:.1f}%" if cpu_available else "—"
        mem_pct = (
            f"{sample.memory_used_bytes / sample.memory_total_bytes * 100:.1f}%"
            if sample.memory_available and sample.memory_total_bytes
            else "—"
        )
        gpu_util = (
            f"{gpu.utilization_percent:.0f}%"
            if gpu is not None and gpu.available and gpu.utilization_percent is not None
            else "—"
        )
        gpu_temp = (
            f" {gpu.temperature_celsius:.0f}C"
            if gpu is not None and gpu.available and gpu.temperature_celsius is not None
            else ""
        )
        short = compose(
            f"CPU {cpu_pct}",
            f"内存 {mem_pct}",
            f"显卡 {gpu_util}{gpu_temp}",
        )
        if display_width(short) <= width:
            return short
        tiny = _colorize(
            f"🖥 CPU {cpu_pct}│🧠 内存 {mem_pct}│🎮 显卡 {gpu_util}",
            "36",
            ansi=ansi,
        )
        if display_width(tiny) <= width:
            return tiny
        return fit_display_width(tiny, width, pad=False)
    return candidate



@dataclass(frozen=True, slots=True)
class StarEntry:
    password: bytes
    solved_count: int
    source_label: str
    layer: str = ""


@dataclass(slots=True)
class StationSlot:
    station: str
    worker_id: str = "1"
    status: str = "idle"
    target: str = ""
    current_file: str = ""
    tested: int | None = None
    total: int | None = None
    speed: float | None = None
    eta_seconds: float | None = None
    detail: str = ""
    phase: str = ""
    phase_started_mono: float | None = None
    phase_elapsed_seconds: float | None = None
    started_mono: float | None = None
    finished_mono: float | None = None
    heartbeat_mono: float | None = None
    heartbeat_at: datetime | None = None
    discovered: int | None = None


def _star_source_label(entry: Mapping[str, Any]) -> str:
    layers = str(entry.get("layers") or "")
    source = str(entry.get("source") or entry.get("source_name") or "")
    layer_value = entry.get("layer")
    if layer_value is not None:
        layer_text = getattr(layer_value, "value", layer_value)
        layers = layers + "," + str(layer_text)
    if "USER_BOOK" in layers or source == "pass" or "pass/" in source:
        return "用户密码本"
    return "其他"


def build_star_entries(entries: Iterable[Mapping[str, Any]]) -> tuple[StarEntry, ...]:
    result: list[StarEntry] = []
    for entry in entries:
        password = entry.get("password")
        if password is None:
            continue
        raw = (
            bytes(password)
            if isinstance(password, (bytes, bytearray, memoryview))
            else str(password).encode("utf-8")
        )
        result.append(
            StarEntry(
                password=raw,
                solved_count=int(entry.get("solved_count", 0)),
                source_label=_star_source_label(entry),
                layer=str(entry.get("layers") or ""),
            )
        )
    result.sort(key=lambda item: (-item.solved_count, item.password))
    return tuple(result)


class TerminalState:
    def __init__(
        self,
        *,
        performance_mode: PerformanceMode | str = PerformanceMode.BALANCED,
        budget_seconds: int = 0,
        deep_enabled: bool = False,
        log_scroll_lines: int = 8,
    ) -> None:
        self._lock = threading.RLock()
        self.performance_mode = mode_from_string(performance_mode)
        self.budget_seconds = int(budget_seconds)
        self.deep_enabled = bool(deep_enabled)
        self.run_id = ""
        self.target_dir = ""
        self.extract_dir = ""
        self.run_output_dir = ""
        self.engine = "auto"
        self.temporary_fields: tuple[str, ...] = ()
        self.engine_note = ""
        self.pass_count: int | None = None
        self.seven_zip_label = ""
        self.engine_ready: dict[str, bool | None] = {}
        self.third_party_note = ""
        self.stage_engine = "auto"
        self.started_at: datetime | None = None
        self.finished_at: datetime | None = None
        self.elapsed_seconds: float | None = None
        self.run_summary = ""
        self.scanned = 0
        self.discovered = 0
        self.total_archives = 0
        self.known_archive_ids: set[str] = set()
        self.paused: bool = False
        self.solved_archives: set[str] = set()
        self.quarantined_archives: set[str] = set()
        self.suspended_archives: set[str] = set()
        self.duplicate_archives: set[str] = set()
        self.unsolved_archives: set[str] = set()
        self.current_layer: str | None = None
        self.stage_id: str | None = None
        self.seen_stage_ids: set[str] = set()
        self.stage_total: int | None = None
        self.stage_tested: int = 0
        self.stage_solved: int = 0
        self.stage_speed: float | None = None
        self.stage_status: str | None = None
        self.stage_eta_seconds: float | None = None
        self.all_eta_seconds: float | None = None
        self.stage_current_file: str = ""
        self.stage_format_group: str = ""
        self.postprocess_archive: str | None = None
        self.postprocess_files_done: int = 0
        self.postprocess_bytes_done: int = 0
        self.postprocess_total_bytes: int | None = None
        self.postprocess_speed: float | None = None
        self.postprocess_detail: str = ""
        self._postprocess_last_time: float | None = None
        self._postprocess_last_bytes: int = 0
        self.hardware_snapshot: HardwareSnapshot | None = None
        self.hardware_sample: HardwareSample | None = None
        self.downgrade_notice: str = ""
        self.star_current: tuple[StarEntry, ...] = ()
        self.star_cumulative: tuple[StarEntry, ...] = ()
        self._current_star_counts: dict[bytes, int] = {}
        self.log_lines: deque[str] = deque(maxlen=max(1, int(log_scroll_lines)))
        self.latest_event: str = ""
        self.warning_count = 0
        self.error_count = 0
        self.backlog_count = 0
        self.station_slots: dict[str, dict[str, StationSlot]] = {}
        self._idle_workers: dict[str, set[str]] = {}
        self.frame_index = 0

    # ------------------------------------------------------------------
    # 日志与工位
    # ------------------------------------------------------------------
    def add_log(
        self,
        level: str,
        message: str,
        *,
        occurred_at: datetime | None = None,
    ) -> None:
        timestamp = _local_time_text(occurred_at)
        clean_message = str(message).replace("\r", " ").replace("\n", " ")
        # 日志只存纯文本；禁止把 ANSI 控制字符串当状态存储
        if "\x1b" in clean_message:
            import re

            clean_message = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", clean_message)
        raw_level = str(level or "INFO").upper()
        level_label = _LEVEL_LABELS.get(raw_level, raw_level)
        line = f"[{timestamp}] [{level_label}] {clean_message}"
        with self._lock:
            self.latest_event = line
            self.log_lines.append(line)

    def _normalize_station(self, station: str) -> str:
        key = str(station or "").strip().lower()
        return _STATION_ALIASES.get(key, key or "scan")

    def update_station(
        self,
        station: str,
        worker_id: str = "1",
        *,
        status: str | None = None,
        target: str | None = None,
        current_file: str | None = None,
        tested: int | None = None,
        total: int | None = None,
        speed: float | None = None,
        eta_seconds: float | None = None,
        detail: str | None = None,
        phase: str | None = None,
        phase_elapsed_seconds: float | None = None,
        now_mono: float | None = None,
        discovered: int | None = None,
    ) -> StationSlot:
        station_key = self._normalize_station(station)
        worker = str(worker_id or "1")
        if station_key in ("gpu", "postprocess", "hash_extract"):
            worker = "1"
        now_mono = time.monotonic() if now_mono is None else float(now_mono)
        with self._lock:
            slots = self.station_slots.setdefault(station_key, {})
            if status == "idle":
                slots.pop(worker, None)
                self._idle_workers.setdefault(station_key, set()).add(worker)
                return StationSlot(station=station_key, worker_id=worker, status="idle")
            self._idle_workers.setdefault(station_key, set()).discard(worker)
            slot = slots.get(worker)
            if slot is None:
                slot = StationSlot(station=station_key, worker_id=worker)
                slots[worker] = slot
            previous_status = slot.status
            new_status = status if status is not None else slot.status
            if new_status == "running" and previous_status != "running":
                slot.started_mono = now_mono
                slot.finished_mono = None
            elif slot.started_mono is None:
                slot.started_mono = now_mono
            slot.status = new_status
            if new_status in ("done", "failed", "cancelled"):
                if slot.finished_mono is None or previous_status not in ("done", "failed", "cancelled"):
                    slot.finished_mono = now_mono
            slot.heartbeat_mono = now_mono
            slot.heartbeat_at = datetime.now()
            if discovered is not None:
                slot.discovered = int(discovered)
            if target:
                slot.target = _sanitize_state_text(target)
            if current_file:
                slot.current_file = _sanitize_state_text(current_file)
            if tested is not None:
                slot.tested = int(tested)
            if total is not None:
                slot.total = int(total) if int(total) > 0 else None
            if speed is not None:
                slot.speed = float(speed) if float(speed) > 0 else None
            if eta_seconds is not None:
                slot.eta_seconds = float(eta_seconds) if float(eta_seconds) > 0 else None
            if detail is not None:
                slot.detail = _sanitize_state_text(detail)
            if phase is not None:
                phase = _sanitize_state_text(phase)
                if phase != slot.phase:
                    slot.phase_started_mono = now_mono
                    slot.phase_elapsed_seconds = None
                slot.phase = phase
                if not slot.phase:
                    slot.phase_started_mono = None
                    slot.phase_elapsed_seconds = None
            if phase_elapsed_seconds is not None and slot.phase:
                slot.phase_started_mono = now_mono - max(0.0, float(phase_elapsed_seconds))
                slot.phase_elapsed_seconds = None
            return slot

    def clear_stations(self) -> None:
        with self._lock:
            self.station_slots = {}
            self._idle_workers = {}

    def scan_worker_totals(self) -> tuple[int, int]:
        """当前扫描工位各 worker 行计数之和：(已扫文件数, 已发现包数)。"""
        with self._lock:
            slots = self.station_slots.get("scan") or {}
            scanned = sum(int(slot.tested or 0) for slot in slots.values())
            discovered = sum(int(slot.discovered or 0) for slot in slots.values())
        return scanned, discovered

    def refresh_solved_from_store(self, rows: Sequence[Mapping[str, Any]]) -> None:
        with self._lock:
            self.solved_archives = {
                str(row["id"])
                for row in rows
                if row.get("status") in ("SOLVED", "DONE")
            }
            self.quarantined_archives = {
                str(row["id"])
                for row in rows
                if row.get("status") == "QUARANTINED"
            }
            self.suspended_archives = {
                str(row["id"])
                for row in rows
                if row.get("status") == "SUSPENDED_SPACE"
            }
            self.duplicate_archives = {
                str(row["id"])
                for row in rows
                if row.get("status") == "DUPLICATE"
            }
            self.unsolved_archives = {
                str(row["id"])
                for row in rows
                if row.get("status") in ("READY", "CRACKING")
            }
            self.total_archives = len(rows)

    def set_stars(
        self,
        *,
        current: Iterable[Mapping[str, Any]] | None = None,
        cumulative: Iterable[Mapping[str, Any]] | None = None,
    ) -> None:
        with self._lock:
            if current is not None:
                self.star_current = build_star_entries(current)
            if cumulative is not None:
                self.star_cumulative = build_star_entries(cumulative)

    def set_directories(self, target_dir: str, extract_dir: str) -> None:
        self.target_dir = str(target_dir)
        self.extract_dir = str(extract_dir)

    def update_hardware_snapshot(self, snapshot: HardwareSnapshot) -> None:
        self.hardware_snapshot = snapshot

    def update_hardware_sample(self, sample: HardwareSample) -> None:
        self.hardware_sample = sample

    def _layer_label(self) -> str:
        if not self.current_layer:
            return "未开始"
        value = getattr(self.current_layer, "value", self.current_layer)
        return LAYER_LABELS.get(str(value), str(value))

    def counts(self) -> dict[str, int]:
        total = max(
            self.total_archives,
            len(self.solved_archives)
            + len(self.unsolved_archives)
            + len(self.quarantined_archives)
            + len(self.suspended_archives)
            + len(self.duplicate_archives),
        )
        solved = len(self.solved_archives)
        unsolved = len(self.unsolved_archives)
        quarantined = len(self.quarantined_archives)
        suspended = len(self.suspended_archives)
        duplicates = len(self.duplicate_archives)
        remaining = max(0, total - solved - unsolved - quarantined - suspended - duplicates)
        return {
            "total": total,
            "solved": solved,
            "unsolved": unsolved,
            "quarantined": quarantined,
            "suspended": suspended,
            "duplicates": duplicates,
            "remaining": remaining,
        }


class TerminalDashboard:
    def __init__(
        self,
        *,
        state: TerminalState | None = None,
        queue_size: int = 128,
        hardware_sample: HardwareSample | None = None,
    ) -> None:
        self.state = state or TerminalState()
        if hardware_sample is not None:
            self.state.update_hardware_sample(hardware_sample)
        self._queue: queue.Queue[Event] = queue.Queue(maxsize=max(1, int(queue_size)))
        self.dropped_progress_events = 0
        self._priority_backlog: deque[Event] = deque()

    @property
    def pending_events(self) -> int:
        return self._queue.qsize() + len(self._priority_backlog)

    def update_hardware_sample(self, sample: HardwareSample) -> None:
        self.state.update_hardware_sample(sample)

    def update_hardware_snapshot(self, snapshot: HardwareSnapshot) -> None:
        self.state.update_hardware_snapshot(snapshot)

    def set_stars(
        self,
        *,
        current: Iterable[Mapping[str, Any]] | None = None,
        cumulative: Iterable[Mapping[str, Any]] | None = None,
    ) -> None:
        self.state.set_stars(current=current, cumulative=cumulative)

    def handle_event(self, event: Event) -> None:
        queued = True
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            queued = False
        if queued:
            return
        if isinstance(event, _CRITICAL_EVENTS):
            while True:
                try:
                    dropped = self._queue.get_nowait()
                except queue.Empty:
                    break
                self.dropped_progress_events += 1
                if isinstance(dropped, _CRITICAL_EVENTS):
                    self._priority_backlog.append(dropped)
            self._queue.put_nowait(event)
        else:
            self.dropped_progress_events += 1

    def drain_events(self, limit: int | None = None) -> int:
        applied = 0
        while limit is None or applied < limit:
            while self._priority_backlog:
                self.apply_event(self._priority_backlog.popleft())
                applied += 1
                if limit is not None and applied >= limit:
                    return applied
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            self.apply_event(event)
            applied += 1
        return applied

    def apply_event(self, event: Event) -> None:
        state = self.state
        occurred_at = getattr(event, "occurred_at", None)
        if isinstance(event, RunStarted):
            state.run_id = event.run_id
            state.target_dir = str(event.root)
            try:
                state.performance_mode = mode_from_string(event.profile_mode)
            except ValueError:
                pass
            state.engine = getattr(event, "engine", "auto") or "auto"
            state.run_output_dir = getattr(event, "output_dir", "") or ""
            state.temporary_fields = tuple(getattr(event, "temporary_fields", ()) or ())
            state.started_at = event.occurred_at
            state.pass_count = 0
            state.third_party_note = ""
            state.stage_engine = state.engine
            state.seen_stage_ids = set()
            state.solved_archives.clear()
            state.quarantined_archives.clear()
            state.suspended_archives.clear()
            state.duplicate_archives.clear()
            state.unsolved_archives.clear()
            state.known_archive_ids.clear()
            state.total_archives = 0
            state.scanned = 0
            state.discovered = 0
            state.downgrade_notice = ""
            state.paused = False
            state.clear_stations()
            state.add_log("INFO", f"运行开始 {event.run_id}", occurred_at=occurred_at)
            return
        if isinstance(event, RunInfoUpdated):
            if event.pass_count is not None:
                state.pass_count = int(event.pass_count)
            if event.seven_zip_label:
                state.seven_zip_label = event.seven_zip_label
            if event.seven_zip_ready is not None:
                state.engine_ready["7zip"] = bool(event.seven_zip_ready)
            if event.hashcat_ready is not None:
                state.engine_ready["hashcat"] = bool(event.hashcat_ready)
            if event.john_ready is not None:
                state.engine_ready["john"] = bool(event.john_ready)
            if event.third_party_note:
                state.third_party_note = event.third_party_note
            return
        if isinstance(event, ScanProgress):
            state.scanned = event.scanned
            state.discovered = event.discovered
            state.total_archives = max(state.total_archives, event.discovered)
            current = _basename(event.current_path) if event.current_path else ""
            worker = getattr(event, "worker_id", "1") or "1"
            w_scanned = getattr(event, "worker_scanned", None)
            w_discovered = getattr(event, "worker_discovered", None)
            if w_scanned is None and w_discovered is None:
                # 兼容旧式全局事件：把全局值记到该 worker
                w_scanned = event.scanned
                w_discovered = event.discovered
            state.update_station(
                "scan",
                worker,
                status="running",
                current_file=current or None,
                tested=int(w_scanned or 0),
                total=None,
                detail=f"已扫描 {int(w_scanned or 0)} 文件 发现 {int(w_discovered or 0)} 包",
                discovered=int(w_discovered or 0),
            )
            return
        if isinstance(event, StationUpdated):
            status = str(event.status or "running")
            if status == "idle":
                state.update_station(event.station, event.worker_id, status="idle")
                return
            normalized_station = state._normalize_station(event.station)
            if normalized_station == "scan" and status in ("done", "cancelled", "failed"):
                for existing_worker in list(state.station_slots.get("scan", {}).keys()):
                    if str(existing_worker) != str(event.worker_id):
                        state.station_slots["scan"].pop(existing_worker, None)
                state._idle_workers.pop("scan", None)
            state.update_station(
                event.station,
                event.worker_id,
                status=status,
                target=event.target,
                current_file=event.current_file,
                tested=event.tested,
                total=event.total,
                speed=event.speed,
                eta_seconds=event.eta_seconds,
                detail=event.detail,
                phase=getattr(event, "phase", ""),
                phase_elapsed_seconds=getattr(event, "phase_elapsed_seconds", None),
                discovered=getattr(event, "discovered", None),
            )
            if status == "failed":
                state.error_count += 1
                reason = event.detail or "未知原因"
                state.add_log(
                    "ERROR",
                    f"工位失败 {event.station}: {reason}",
                    occurred_at=occurred_at,
                )
            elif status == "cancelled":
                state.add_log(
                    "WARN",
                    f"工位已取消 {event.station}: {event.detail or '用户中止'}",
                    occurred_at=occurred_at,
                )
            return
        if isinstance(event, ArchiveDiscovered):
            first_seen = event.archive_id not in state.known_archive_ids
            state.known_archive_ids.add(event.archive_id)
            state.total_archives = max(state.total_archives, len(state.known_archive_ids))
            # 重扫解封（QUARANTINED → READY）时从隔离集合移回未解集合；已解归档不重回未解
            state.quarantined_archives.discard(event.archive_id)
            if event.archive_id not in state.solved_archives:
                state.unsolved_archives.add(event.archive_id)
            name = _basename(event.paths[0]) if event.paths else event.archive_id
            fmt = getattr(event.format, "value", event.format)
            state.add_log(
                "INFO",
                f"发现归档 {name} [{fmt}]" if first_seen else f"重扫归档 {name} [{fmt}]，回到待破解队列",
                occurred_at=occurred_at,
            )
            return
        if isinstance(event, ArchiveQuarantined):
            state.known_archive_ids.add(event.archive_id)
            state.total_archives = max(state.total_archives, len(state.known_archive_ids))
            state.quarantined_archives.add(event.archive_id)
            state.unsolved_archives.discard(event.archive_id)
            reason = getattr(event.reason, "value", event.reason)
            reason_label = _QUARANTINE_REASON_LABELS.get(str(reason), str(reason))
            name = _basename(event.paths[0]) if event.paths else event.archive_id
            state.add_log(
                "WARN",
                f"隔离 {name}：{reason_label}（{reason}） {event.detail}".rstrip(),
                occurred_at=occurred_at,
            )
            return
        if isinstance(event, StageStarted):
            if event.stage_id in state.seen_stage_ids:
                return
            state.seen_stage_ids.add(event.stage_id)
            state.stage_id = event.stage_id
            state.current_layer = getattr(event.layer, "value", event.layer)
            if str(state.current_layer) in DEEP_LAYERS:
                state.deep_enabled = True
            state.stage_total = event.candidate_count if event.candidate_count and event.candidate_count > 0 else None
            state.stage_tested = 0
            state.stage_solved = 0
            state.stage_speed = None
            state.stage_status = "running"
            state.stage_eta_seconds = None
            group_text = "/".join(
                getattr(item, "value", str(item)) for item in event.format_group
            )
            state.stage_format_group = group_text
            state.stage_current_file = ""
            engine = getattr(event, "engine", "") or ""
            estimate_text = getattr(event, "estimate_text", "") or ""
            state.stage_engine = engine or state.engine
            if engine:
                state.engine_note = f"引擎={ENGINE_LABELS.get(engine, engine)} {estimate_text}".strip()
            detail_bits = [state._layer_label()]
            if estimate_text:
                detail_bits.append(estimate_text)
            station_key = "direct" if state.stage_engine == "direct" else "gpu"
            state.station_slots.pop(station_key, None)
            state._idle_workers.pop(station_key, None)
            state.update_station(
                station_key,
                "1",
                status="running",
                target=group_text,
                tested=0,
                total=state.stage_total,
                detail=" ".join(detail_bits),
            )
            log_extra = f" 候选={event.candidate_count} 盐={event.salt_count}"
            if estimate_text:
                log_extra += f" {estimate_text}"
            elif engine:
                log_extra += f" 引擎={ENGINE_LABELS.get(engine, engine)}"
            state.add_log(
                "INFO",
                f"阶段开始 {state._layer_label()}{log_extra}",
                occurred_at=occurred_at,
            )
            return
        if isinstance(event, StageProgress):
            state.stage_tested = event.tested
            if event.total is not None:
                state.stage_total = event.total if event.total > 0 else None
            state.stage_solved = event.solved
            state.stage_speed = event.speed_per_second if event.speed_per_second and event.speed_per_second > 0 else None
            current_file = getattr(event, "current_file", "") or ""
            if current_file:
                state.stage_current_file = current_file
            format_group = getattr(event, "format_group", "") or ""
            if format_group:
                state.stage_format_group = format_group
            eta = getattr(event, "eta_seconds", None)
            if eta is None and (
                state.stage_speed
                and state.stage_speed > 0
                and state.stage_total is not None
                and event.tested < state.stage_total
            ):
                eta = (state.stage_total - event.tested) / state.stage_speed
            if eta is not None and eta > 0:
                state.stage_eta_seconds = eta
            elif event.total is not None and event.tested >= event.total:
                state.stage_eta_seconds = None
            worker = getattr(event, "worker_id", "1") or "1"
            state.update_station(
                "direct" if state.stage_engine == "direct" else "gpu",
                worker,
                status="running",
                target=format_group or None,
                current_file=current_file or None,
                tested=event.tested,
                total=event.total,
                speed=state.stage_speed,
                eta_seconds=eta,
                phase="",
            )
            return
        if isinstance(event, StageFinished):
            result = event.result
            state.stage_status = result.stop_reason or "finished"
            state.stage_tested = result.candidate_count
            state.stage_total = result.candidate_count if result.candidate_count > 0 else None
            state.stage_solved = result.solved_count
            state.stage_eta_seconds = None
            reason = result.stop_reason or "completed"
            reason_label = _REASON_LABELS.get(reason, reason)
            status = "done" if reason in ("completed", "finished", "") else (
                "cancelled" if reason in ("cancelled", "timeout", "budget_exhausted") else "failed"
            )
            station_key = "direct" if state.stage_engine == "direct" else "gpu"
            target_slots = list(state.station_slots.get(station_key, {}).keys()) or ["1"]
            for worker_id in target_slots:
                state.update_station(
                    station_key,
                    worker_id,
                    status=status,
                    tested=result.candidate_count,
                    total=result.candidate_count,
                    eta_seconds=None,
                    phase="",
                    detail=f"{reason_label} 解出={result.solved_count}",
                )
            if status == "done" and result.solved_count == 0:
                log_text = (
                    f"阶段完成 {state._layer_label()}：未命中"
                    f"（候选 {result.candidate_count}，解出 0）"
                )
            else:
                log_text = (
                    f"阶段完成 {state._layer_label()} 解出={result.solved_count} 原因={reason_label}"
                )
            state.add_log("INFO", log_text, occurred_at=occurred_at)
            return
        if isinstance(event, HitFound):
            state.solved_archives.add(event.archive_id)
            state.unsolved_archives.discard(event.archive_id)
            state._current_star_counts[event.password] = (
                state._current_star_counts.get(event.password, 0) + 1
            )
            layer_value = getattr(event.layer, "value", event.layer)
            state.star_current = build_star_entries(
                [
                    {
                        "password": password,
                        "solved_count": count,
                        "layer": layer_value,
                        "source": event.source_name,
                    }
                    for password, count in state._current_star_counts.items()
                ]
            )
            state.add_log(
                "HIT",
                f"命中 {event.archive_id} 密码脱敏={password_summary(event.password)} 来源={event.source_name}",
                occurred_at=occurred_at,
            )
            return
        if isinstance(event, VerifyFinished):
            if not event.verified:
                state.add_log(
                    "WARN",
                    f"复核失败 {event.archive_id}：{event.detail or '原工具拒绝'}",
                    occurred_at=occurred_at,
                )
            return
        if isinstance(event, ExtractStarted):
            state.postprocess_archive = event.archive_id
            if event.destination:
                state.run_output_dir = str(event.destination)
            state.postprocess_files_done = 0
            state.postprocess_bytes_done = 0
            state.postprocess_total_bytes = None
            state.postprocess_speed = None
            state._postprocess_last_time = time.monotonic()
            state._postprocess_last_bytes = 0
            state.postprocess_detail = "解压中"
            name = _basename(event.paths[0]) if event.paths else event.archive_id
            state.update_station(
                "postprocess",
                "1",
                status="running",
                target=event.archive_id,
                current_file=name,
                tested=0,
                total=None,
                detail="解压中",
            )
            state.add_log("INFO", f"开始解压 {name}", occurred_at=occurred_at)
            return
        if isinstance(event, BacklogUpdated):
            state.backlog_count = max(0, int(event.backlog_count))
            return
        if isinstance(event, ExtractProgress):
            state.postprocess_archive = event.archive_id
            state.postprocess_files_done = event.files_done
            state.postprocess_bytes_done = event.bytes_done
            state.postprocess_total_bytes = event.total_bytes
            state.postprocess_detail = "解压中"
            now_mono = time.monotonic()
            speed: float | None = None
            if event.bytes_done > 0:
                if getattr(event, "speed_bps", None) is not None and float(event.speed_bps) > 0:
                    speed = float(event.speed_bps)
                    state.postprocess_speed = speed
                elif state._postprocess_last_time is not None:
                    delta_t = now_mono - state._postprocess_last_time
                    delta_b = event.bytes_done - state._postprocess_last_bytes
                    if delta_t > 0.05 and delta_b > 0:
                        speed = delta_b / delta_t
                        state.postprocess_speed = speed
            else:
                state.postprocess_speed = None
            state._postprocess_last_time = now_mono
            state._postprocess_last_bytes = event.bytes_done
            eta = None
            if (
                speed
                and speed > 0
                and event.total_bytes is not None
                and event.bytes_done < event.total_bytes
            ):
                eta = (event.total_bytes - event.bytes_done) / speed
            if event.total_bytes and event.total_bytes > 0:
                pct = min(100.0, (event.bytes_done / event.total_bytes) * 100.0)
                detail_text = f"{pct:.0f}% {human_bytes(event.bytes_done)}/{human_bytes(event.total_bytes)} 文件={event.files_done}"
            else:
                detail_text = f"{human_bytes(event.bytes_done)} 文件={event.files_done}"
            state.update_station(
                "postprocess",
                "1",
                status="running",
                target=event.archive_id,
                current_file=_basename(event.current_path) if event.current_path else None,
                tested=event.bytes_done,
                total=event.total_bytes,
                speed=speed,
                eta_seconds=eta,
                detail=detail_text,
            )
            return
        if isinstance(event, ExtractFinished):
            state.postprocess_archive = event.archive_id
            if event.success:
                state.solved_archives.add(event.archive_id)
                state.unsolved_archives.discard(event.archive_id)
                state.postprocess_detail = "完成"
                state.update_station(
                    "postprocess",
                    "1",
                    status="done",
                    tested=state.postprocess_bytes_done,
                    total=state.postprocess_total_bytes,
                    eta_seconds=None,
                    detail=f"完成 已删原包={event.deleted}",
                )
                state.add_log(
                    "INFO",
                    f"解压完成 {event.archive_id} 已删原包={event.deleted}",
                    occurred_at=occurred_at,
                )
            else:
                state.postprocess_detail = "失败"
                state.update_station(
                    "postprocess",
                    "1",
                    status="failed",
                    detail=event.detail or "解压失败",
                )
                state.add_log(
                    "ERROR",
                    f"解压失败 {event.archive_id}：{event.detail or '未知原因'}",
                    occurred_at=occurred_at,
                )
            return
        if isinstance(event, HardwareUpdated):
            state.update_hardware_snapshot(event.snapshot)
            return
        if isinstance(event, WarningRaised):
            state.warning_count += 1
            if event.code == "THIRD_PARTY_CODEC_SKIPPED":
                state.third_party_note = event.message
            if event.code in ("TEMP_DOWNGRADE", "AUTO_DOWNGRADE") or getattr(
                event, "auto_downgraded", False
            ):
                message = event.message
                state.downgrade_notice = (
                    message if message.startswith("已自动降档") else "已自动降档：" + message
                )
            if event.code == "SPACE_INSUFFICIENT":
                if event.detail:
                    state.suspended_archives.add(str(event.detail))
                    state.unsolved_archives.discard(str(event.detail))
                state.add_log(
                    "WARN",
                    f"空间不足挂起：{event.message}",
                    occurred_at=occurred_at,
                )
            else:
                detail = f"（{event.detail}）" if event.detail else ""
                state.add_log(
                    "WARN",
                    f"{event.code}: {event.message}{detail}",
                    occurred_at=occurred_at,
                )
            return
        if isinstance(event, ErrorRaised):
            state.error_count += 1
            detail = str(event.detail or "")
            if len(detail) > 120:
                detail = detail[:119] + "…"
            suffix = f"（{detail}）" if detail else ""
            state.add_log(
                "ERROR",
                f"{event.code}: {event.message}{suffix}",
                occurred_at=occurred_at,
            )
            return
        if isinstance(event, RunFinished):
            state.finished_at = event.occurred_at
            state.elapsed_seconds = event.elapsed_seconds
            state.run_summary = event.summary
            state.add_log(
                "INFO",
                f"运行结束 {event.summary} 退出码={event.exit_code}",
                occurred_at=occurred_at,
            )
            return

    # ------------------------------------------------------------------
    # 渲染
    # ------------------------------------------------------------------
    def _spinner(self) -> str:
        return _SPINNER_FRAMES[self.state.frame_index % len(_SPINNER_FRAMES)]

    def _overall_progress(self) -> tuple[int, int, float, bool]:
        state = self.state
        counts = state.counts()
        total = counts["total"]
        processed = (
            counts["solved"]
            + counts["quarantined"]
            + counts["suspended"]
            + counts["duplicates"]
        )
        if total > 0:
            return processed, total, max(0.0, min(1.0, processed / total)), True
        return 0, 0, 0.0, False

    def _layer_progress(self) -> tuple[int, int, float, bool]:
        state = self.state
        if state.stage_total and state.stage_total > 0:
            total = int(state.stage_total)
            tested = max(0, min(int(state.stage_tested), total))
            return tested, total, tested / total, True
        return 0, 0, 0.0, False

    def _progress_values(self) -> tuple[int, int, float, bool]:
        return self._overall_progress()

    def _double_sep(self, width: int, ansi: bool) -> str:
        return _colorize("═" * width, "2;36", ansi=ansi)

    def _top_star_text(self) -> str:
        state = self.state
        entries = state.star_current or state.star_cumulative
        if not entries:
            return "无"
        top = entries[0]
        return f"{password_summary(top.password)}({top.solved_count})"

    def _title_line(self, elapsed: float, ansi: bool, width: int) -> str:
        state = self.state
        tier = MODE_LABELS.get(state.performance_mode, state.performance_mode.value)
        engine = ENGINE_LABELS.get(state.engine, state.engine)
        deep_text = "开" if state.deep_enabled else "关"
        star_text = self._top_star_text()
        duration = format_duration(elapsed)
        base_title = "神经病暴力穷举密码-支持显卡加速"
        candidates = [
            f"{base_title} 档位:{tier} 引擎:{engine} 深挖:{deep_text} 明星密码:{star_text} {duration}",
            f"{base_title} 档位:{tier} 引擎:{engine} 深挖:{deep_text} 明星密码:{star_text}",
            f"{base_title} 档位:{tier} 引擎:{engine} 深挖:{deep_text} 明星:{star_text}",
            f"{base_title} 档位:{tier} 引擎:{engine} 深挖:{deep_text}",
            f"{base_title} 档位:{tier} 引擎:{engine}",
            f"{base_title} 档位:{tier}",
            base_title,
        ]
        chosen = candidates[-1]
        for candidate in candidates:
            if display_width(candidate) <= width:
                chosen = candidate
                break
        else:
            chosen = fit_display_width(candidates[-1], width, pad=False)
        if state.paused:
            chosen = fit_display_width(chosen + " ⏸已暂停", width, pad=False)
        return _colorize(chosen, "1;36", ansi=ansi)

    def _pass_lines(self, ansi: bool, width: int) -> list[str]:
        state = self.state
        count = int(state.pass_count or 0)
        lines = [
            "🔑 pass 密码本 "
            + _colorize(f"{count} 条", "36", ansi=ansi)
        ]
        entries = state.star_current or state.star_cumulative
        if entries:
            source = "本次" if state.star_current else "历史累计"
            parts: list[str] = []
            for entry in entries[:3]:
                parts.append(
                    f"{password_summary(entry.password)} 解包={entry.solved_count}"
                    f" [{entry.source_label}]"
                )
            line = "🔑 明星密码（" + source + "） " + " · ".join(parts)
            if len(entries) > 3:
                line += f" · 另有 {len(entries) - 3} 条"
            lines.append(_colorize(line, "33", ansi=ansi))
        return lines

    def _engine_status_line(self, ansi: bool, width: int) -> str:
        state = self.state
        ready = state.engine_ready

        def piece(name: str, value: bool | None) -> str:
            if value is None:
                return _colorize(f"{name} —", "2", ansi=ansi)
            return _colorize(
                f"{name}{'✓' if value else '✗'}",
                "32" if value else "31",
                ansi=ansi,
            )

        hashcat_piece = piece("hashcat", ready.get("hashcat"))
        john_piece = piece("John", ready.get("john"))
        label = state.seven_zip_label or "7-Zip"
        seven_ready = ready.get("7zip")
        if seven_ready is None:
            seven_piece = _colorize(f"{label} —", "2", ansi=ansi)
        elif seven_ready:
            seven_piece = _colorize(f"{label}✓", "32", ansi=ansi)
        else:
            seven_piece = _colorize(f"{label}✗", "31", ansi=ansi)
        notes = ""
        if state.third_party_note:
            notes += " · " + _colorize("⚠ " + state.third_party_note, "33", ansi=ansi)
        if state.downgrade_notice:
            notice = (
                state.downgrade_notice
                if state.downgrade_notice.startswith("已自动降档")
                else "已自动降档：" + state.downgrade_notice
            )
            notes += " · " + _colorize(notice, "33", ansi=ansi)
        full = "⚙ 引擎 " + " · ".join([hashcat_piece, seven_piece, john_piece]) + notes
        if display_width(full) <= width:
            return full
        without_notes = "⚙ 引擎 " + " · ".join([hashcat_piece, seven_piece, john_piece])
        if display_width(without_notes) <= width:
            return without_notes
        compact = "⚙ " + " · ".join([hashcat_piece, seven_piece, john_piece])
        if display_width(compact) <= width:
            return compact
        short_label = label.replace("7-Zip ", "7z ").replace("7-Zip", "7z")
        if seven_ready is None:
            short_zip = _colorize(f"{short_label} —", "2", ansi=ansi)
        else:
            short_zip = _colorize(
                f"{short_label}{'✓' if seven_ready else '✗'}",
                "32" if seven_ready else "31",
                ansi=ansi,
            )
        compact2 = "⚙ " + " ".join([hashcat_piece, short_zip, john_piece])
        if display_width(compact2) <= width:
            return compact2
        return fit_display_width(compact2, width, pad=False)

    def _paths_line(self, width: int, ansi: bool) -> str:
        state = self.state
        target = state.target_dir or "未设置"
        output = state.run_output_dir or state.extract_dir or "未设置"
        prefix_scan = "📂 扫描 "
        prefix_out = "  📦 输出 "
        temp_suffix = " [临时]" if state.temporary_fields else ""
        available = width - display_width(prefix_scan) - display_width(prefix_out) - display_width(temp_suffix)
        if available >= 12:
            half = available // 2
            scan_text = middle_truncate(target, half)
            out_budget = max(4, available - display_width(scan_text))
            out_text = middle_truncate(output, out_budget)
            line = prefix_scan + scan_text + prefix_out + out_text + temp_suffix
        else:
            line = middle_truncate(prefix_scan + target + prefix_out + output + temp_suffix, width)
        return line

    def _overall_eta(self, processed: int, total: int, elapsed: float) -> float | None:
        state = self.state
        if state.all_eta_seconds is not None and state.all_eta_seconds > 0:
            return float(state.all_eta_seconds)
        # 样本不足或时间过短时禁止硬外推（如 1/276），返回 None 显示 --:--:--
        if total <= 0 or processed <= 0 or processed >= total:
            return None
        if processed < 3 or (processed / total) < 0.05 or elapsed < 2.0:
            return None
        return elapsed * (total - processed) / processed

    def _progress_line(
        self, width: int, ansi: bool, elapsed: float, backlog: int
    ) -> str:
        state = self.state
        spinner = self._spinner()
        processed, total, ratio, known = self._overall_progress()
        layer_tested, layer_total, _layer_ratio, layer_known = self._layer_progress()
        layer_speed = None
        if layer_known:
            layer_speed = (
                state.stage_speed
                if layer_total > 1 and state.stage_speed and state.stage_speed > 0
                else None
            )

        def render_line(bar_width: int, include_layer: bool = True, include_layer_speed: bool = True) -> str:
            active_phase = self._active_phase()
            if active_phase == "scan" and state.current_layer is None and (state.scanned > 0 or state.discovered > 0):
                bar = "░" * bar_width
                return (
                    f"{spinner} [{bar}] 扫描中 已扫 {state.scanned} 发现 {state.discovered} 包"
                    f" · 已用 {int(elapsed)}s · ETA --:--:--"
                )
            if known:
                filled = int(round(ratio * bar_width))
                bar = "█" * filled + "░" * (bar_width - filled)
                percent = f"{ratio * 100:5.1f}%"
                eta = self._overall_eta(processed, total, elapsed)
                line = (
                    f"{spinner} 进度 [{bar}] {percent} {processed}/{total}"
                    f" · ETA {format_duration(eta)}"
                )
            else:
                bar = "░" * bar_width
                desc = state._layer_label() if state.current_layer else "扫描中"
                line = (
                    f"{spinner} [{bar}] --.-% 已扫 {state.scanned} 发现 {state.discovered} 包"
                    f" · 已用 {int(elapsed)}s · ETA --:--:--"
                )
                if state.current_layer:
                    line += f" {desc}"
            if layer_known and include_layer:
                line += f" · {state._layer_label()} {layer_tested}/{layer_total}"
                if include_layer_speed and layer_speed is not None:
                    line += f" {format_speed(layer_speed)}"
            return line

        bar_width = 20 if width >= 90 else max(8, min(16, width // 5))
        line = render_line(bar_width)
        while display_width(line) > width and bar_width > 8:
            bar_width -= 1
            line = render_line(bar_width)
        if display_width(line) > width:
            line = render_line(bar_width, include_layer_speed=False)
        if display_width(line) > width:
            line = render_line(bar_width, include_layer=False)
        if display_width(line) > width:
            if known:
                percent = f"{ratio * 100:.0f}%"
                eta = self._overall_eta(processed, total, elapsed)
                candidates = [
                    f"{spinner} 进度 {percent} {processed}/{total} ETA {format_duration(eta)}",
                    f"{spinner} 进度 {percent} {processed}/{total}",
                    f"{spinner} 进度 {percent}",
                ]
            else:
                candidates = [
                    f"{spinner} 已扫 {state.scanned} 发现 {state.discovered} 包 {int(elapsed)}s ETA --:--:--",
                    f"{spinner} 已扫 {state.scanned} 发现 {state.discovered} 包 {int(elapsed)}s",
                    f"{spinner} 已扫 {state.scanned} 发现 {state.discovered} 包",
                ]
            line = candidates[0]
            for candidate in candidates:
                if display_width(candidate) <= width:
                    line = candidate
                    break
            else:
                line = fit_display_width(candidates[-1], width, pad=False)
        return line

    def _counts_line(self, ansi: bool, width: int) -> str:
        counts = self.state.counts()
        backlog = max(0, int(self.state.backlog_count))
        if ansi:
            full_segments = [
                _colorize(f"成功 {counts['solved']}", "32", ansi=True),
                _colorize(f"未解 {counts['unsolved']}", "31", ansi=True),
                _colorize(f"剩余 {counts['remaining']}", "36", ansi=True),
                _colorize(f"隔离 {counts['quarantined']}", "33", ansi=True),
                _colorize(f"挂起 {counts['suspended']}", "35", ansi=True),
                _colorize(f"重复 {counts['duplicates']}", "2", ansi=True),
                _colorize(f"积压 {backlog}", "33" if backlog > 0 else "2", ansi=True),
            ]
            compact_segments = [
                _colorize(f"✓{counts['solved']}", "32", ansi=True),
                _colorize(f"✗{counts['unsolved']}", "31", ansi=True),
                _colorize(f"剩{counts['remaining']}", "36", ansi=True),
                _colorize(f"隔{counts['quarantined']}", "33", ansi=True),
                _colorize(f"挂{counts['suspended']}", "35", ansi=True),
                _colorize(f"重{counts['duplicates']}", "2", ansi=True),
                _colorize(f"积{backlog}", "33" if backlog > 0 else "2", ansi=True),
            ]
            full = "  ".join(full_segments)
            if display_width(full) <= width:
                return full
            compact = " ".join(compact_segments)
            if display_width(compact) <= width:
                return compact
            return fit_display_width(compact, width, pad=False)
        full = (
            f"成功 {counts['solved']}  未解 {counts['unsolved']}  "
            f"剩余 {counts['remaining']}  隔离 {counts['quarantined']}  "
            f"挂起 {counts['suspended']}  重复 {counts['duplicates']}  积压 {backlog}"
        )
        if display_width(full) <= width:
            return full
        compact = (
            f"成功{counts['solved']} 未解{counts['unsolved']} 剩余{counts['remaining']} "
            f"隔离{counts['quarantined']} 挂起{counts['suspended']} 重复{counts['duplicates']} 积压{backlog}"
        )
        if display_width(compact) <= width:
            return compact
        tiny = (
            f"✓{counts['solved']} ✗{counts['unsolved']} 剩{counts['remaining']} "
            f"隔{counts['quarantined']} 挂{counts['suspended']} 重{counts['duplicates']} 积{backlog}"
        )
        if display_width(tiny) <= width:
            return tiny
        return fit_display_width(tiny, width, pad=False)

    @staticmethod
    def _compact_bytes(value: int | None) -> str:
        if value is None:
            return "—"
        amount = float(value)
        units = ["B", "KB", "MB", "GB", "TB"]
        index = 0
        while amount >= 1024 and index < len(units) - 1:
            amount /= 1024.0
            index += 1
        if index == 0:
            return f"{int(amount)}B"
        return f"{amount:.1f}{units[index]}"

    def _hardware_line(self, width: int, ansi: bool) -> str:
        return render_hardware_line(self.state.hardware_sample, width, ansi)

    def _station_tag(self, station_key: str, worker_id: str) -> str:
        if station_key == "scan":
            return f"[扫描-{worker_id}]"
        if station_key == "direct":
            return f"[直试-{worker_id}]"
        if station_key == "hash_extract":
            return "[哈希提取]"
        if station_key == "gpu":
            return "[GPU]"
        if station_key == "postprocess":
            return "[后处理]"
        return f"[{station_key}]"

    @staticmethod
    def _slot_progress_pct(slot: StationSlot) -> float | None:
        if slot.tested is None or slot.total is None or slot.total <= 0:
            return None
        return max(0.0, min(100.0, slot.tested / slot.total * 100))

    def _slot_state_text(self, station_key: str, slot: StationSlot) -> str:
        if slot.status == "done":
            return "完成"
        if slot.status == "cancelled":
            return "已取消"
        if slot.status == "failed":
            return "失败"
        if station_key == "scan":
            return "扫描中"
        if station_key == "hash_extract":
            return "哈希提取中"
        if station_key == "postprocess":
            pct = self._slot_progress_pct(slot)
            return f"解压中 {pct:.0f}%" if pct is not None else "解压中"
        if station_key in ("direct", "gpu"):
            if slot.phase:
                return slot.phase
            if slot.total is not None and slot.total <= 1:
                return "爆破 —"
            pct = self._slot_progress_pct(slot)
            if pct is not None:
                return f"爆破 {pct:.0f}%"
            return "爆破中"
        return slot.status

    def _slot_cells(
        self,
        station_key: str,
        slot: StationSlot,
        *,
        now_mono: float,
        ansi: bool,
        compact: bool,
    ) -> tuple[str, str, str, str, str, str, str]:
        icon = _STATION_ICONS.get(slot.status, "○")
        tag = self._station_tag(station_key, slot.worker_id)
        icon_colored = _colorize(
            icon,
            {
                "running": "36",
                "done": "32",
                "failed": "31",
                "cancelled": "33",
                "idle": "2",
            }.get(slot.status, "36"),
            ansi=ansi,
        )
        worker_cell = f"{icon_colored} {tag}"
        state_text = self._slot_state_text(station_key, slot)
        if compact:
            if slot.status == "done":
                state_text = "完"
            elif slot.status == "failed":
                state_text = "败"
            elif slot.status == "cancelled":
                state_text = "停"
            elif station_key == "scan":
                state_text = "扫"
            elif station_key == "hash_extract":
                state_text = "提"
            elif station_key == "postprocess":
                pct = self._slot_progress_pct(slot)
                state_text = f"{pct:.0f}%" if pct is not None else "解"
            elif slot.phase:
                state_text = state_text
            else:
                pct = self._slot_progress_pct(slot)
                if slot.total is not None and slot.total <= 1:
                    state_text = "—"
                elif pct is not None:
                    state_text = f"{pct:.0f}%"
                else:
                    state_text = "爆"
        detail = ""
        if (
            slot.status in ("done", "cancelled", "failed")
            and slot.detail
            and station_key != "scan"
        ):
            detail = slot.detail
            if slot.current_file and slot.current_file in detail:
                detail = detail.replace(slot.current_file, "").strip()
            detail = detail.strip(" ：:")
            if detail.startswith(state_text):
                detail = detail[len(state_text) :].lstrip(" ：:")
            if slot.current_file and detail == slot.current_file:
                detail = ""
        status_text = (state_text + (" " + detail if detail and not compact else "")).strip()
        status_color = {"done": "32", "failed": "31", "cancelled": "33"}.get(slot.status)
        if status_color:
            status_text = _colorize(status_text, status_color, ansi=ansi)
        file_cell = slot.current_file or ""

        real_speed = None
        eta_value = None
        if station_key in ("direct", "gpu", "postprocess"):
            if slot.total is None or slot.total > 1:
                if slot.speed is not None and slot.speed > 0:
                    real_speed = slot.speed
            if real_speed is not None and slot.eta_seconds is not None and slot.eta_seconds > 0:
                eta_value = slot.eta_seconds
        eta_suffix = f" ETA {format_duration(eta_value)}" if eta_value is not None else ""

        if station_key == "scan":
            tested = int(slot.tested or 0)
            discovered = int(slot.discovered or 0)
            if compact:
                progress_cell = f"{tested}/{discovered}包"
            else:
                progress_cell = f"扫{tested} 发现{discovered}包"
            speed_cell = ""
        elif station_key in ("direct", "gpu", "hash_extract"):
            label = "候选" if station_key in ("direct", "gpu") else "进度"
            if slot.tested is not None and slot.total is not None:
                base_progress = f"{label} {slot.tested}/{slot.total}"
            elif slot.tested is not None:
                base_progress = f"{label} {slot.tested}" if not compact else f"{slot.tested}"
            else:
                base_progress = ""
            if station_key in ("direct", "gpu"):
                progress_cell = (
                    base_progress.replace("候选 ", "")
                    if compact
                    else f"{base_progress}{eta_suffix}".strip()
                )
            else:
                progress_cell = (
                    base_progress.replace("进度 ", "") if compact else base_progress
                )
            speed_cell = (
                (self._compact_speed(real_speed) if real_speed is not None else "")
                if compact
                else (format_speed(real_speed) if real_speed is not None else "")
            )
        else:  # postprocess
            if compact:
                if slot.tested is not None and slot.total is not None:
                    progress_cell = (
                        f"{self._compact_bytes_short(slot.tested)}/"
                        f"{self._compact_bytes_short(slot.total)}"
                    )
                elif slot.tested is not None:
                    progress_cell = self._compact_bytes_short(slot.tested)
                else:
                    progress_cell = ""
            else:
                if slot.tested is not None and slot.total is not None:
                    base_progress = f"{human_bytes(slot.tested)}/{human_bytes(slot.total)}"
                elif slot.tested is not None:
                    base_progress = f"{human_bytes(slot.tested)}"
                else:
                    base_progress = ""
                progress_cell = f"{base_progress}{eta_suffix}".strip()
            speed_cell = (
                (self._compact_speed(real_speed) if real_speed is not None else "")
                if compact
                else (format_speed(real_speed) if real_speed is not None else "")
            )

        if slot.started_mono is None:
            elapsed_slot = 0.0
        elif slot.finished_mono is not None:
            elapsed_slot = max(0.0, slot.finished_mono - slot.started_mono)
        else:
            elapsed_slot = max(0.0, now_mono - slot.started_mono)
        elapsed_cell = f"{int(elapsed_slot)}s" if compact else f"已用 {int(elapsed_slot)}s"

        heartbeat_age = (
            max(0.0, now_mono - slot.heartbeat_mono)
            if slot.heartbeat_mono is not None
            else 0.0
        )
        heartbeat_cell = ""
        if slot.status == "running":
            if heartbeat_age > 60.0:
                heartbeat_cell = (
                    f"⚠{int(heartbeat_age)}s" if compact else f"⚠{int(heartbeat_age)}s无响应"
                )
            elif heartbeat_age > 10.0:
                heartbeat_cell = (
                    f"等{int(heartbeat_age)}s" if compact else f"等待{int(heartbeat_age)}s"
                )
            else:
                heartbeat_cell = (
                    f"{int(heartbeat_age)}s前" if compact else f"心跳 {int(heartbeat_age)}s前"
                )
        return (
            worker_cell,
            status_text,
            file_cell,
            progress_cell,
            speed_cell,
            elapsed_cell,
            heartbeat_cell,
        )

    @staticmethod
    def _compact_speed(value: float | None) -> str:
        if value is None or value <= 0:
            return "—"
        if value >= 1_000_000_000:
            return f"{value / 1_000_000_000:.0f}G/s"
        if value >= 1_000_000:
            return f"{value / 1_000_000:.0f}M/s"
        if value >= 1000:
            return f"{value / 1000:.0f}k/s"
        return f"{value:.0f}/s"

    @staticmethod
    def _compact_bytes_short(value: int | None) -> str:
        if value is None:
            return "—"
        amount = float(value)
        units = ["B", "K", "M", "G", "T"]
        index = 0
        while amount >= 1024 and index < len(units) - 1:
            amount /= 1024.0
            index += 1
        if index == 0:
            return f"{int(amount)}B"
        if amount >= 10 or amount == int(amount):
            return f"{amount:.0f}{units[index]}"
        return f"{amount:.1f}{units[index]}"

    @staticmethod
    def _align_cell(text: str, width: int, align: str) -> str:
        if width <= 0:
            return ""
        current = display_width(text)
        if current > width:
            text = fit_display_width(text, width, pad=False)
            current = display_width(text)
        pad = max(0, width - current)
        if align == "right":
            return " " * pad + text
        return text + " " * pad

    @staticmethod
    def _compute_worker_layout(
        rows: Sequence[Sequence[str]], width: int, *, compact: bool
    ) -> list[int]:
        if not rows:
            return [0] * 7
        natural = [max(display_width(row[i]) for row in rows) for i in range(7)]
        if compact:
            caps = [14, 16, 16, 18, 9, 7, 10]
            minspec = [10, 3, 4, 4, 3, 2, 4]
        else:
            caps = [14, 18, 34, 30, 12, 9, 14]
            minspec = [11, 4, 6, 4, 4, 4, 6]
        natural = [min(natural[i], caps[i]) if natural[i] > 0 else 0 for i in range(7)]
        active_cols = [i for i in range(7) if natural[i] > 0 or i == 2]
        gaps = max(0, len(active_cols) - 1)
        available = max(7, int(width) - gaps)
        if sum(natural) <= available:
            widths = list(natural)
            widths[2] += available - sum(widths)
            return widths
        # 非文件名列优先保留自然宽度，文件名列吸收剩余宽度并可中间截断
        nonfile_indexes = [i for i in active_cols if i != 2]
        nonfile_natural = sum(natural[i] for i in nonfile_indexes)
        file_min = 6 if not compact else 4
        if nonfile_natural + file_min <= available:
            widths = list(natural)
            widths[2] = available - nonfile_natural
            return widths
        # 仍不够宽：非文件名列按自然宽度比例压缩，但为文件名保留最小列
        target_nonfile = max(len(nonfile_indexes), available - file_min)
        base = {i: min(natural[i], minspec[i]) for i in nonfile_indexes}
        total_base = sum(base.values())
        if total_base > target_nonfile:
            scale = target_nonfile / total_base if total_base else 0.0
            widths = [0] * 7
            for i in nonfile_indexes:
                widths[i] = max(1, int(base[i] * scale))
        else:
            widths = [0] * 7
            for i in nonfile_indexes:
                widths[i] = base[i]
            remaining = target_nonfile - total_base
            excess = {i: max(0, natural[i] - base[i]) for i in nonfile_indexes}
            total_excess = sum(excess.values())
            if total_excess > 0:
                for i in nonfile_indexes:
                    widths[i] += int(remaining * excess[i] / total_excess)
        used_nonfile = sum(widths[i] for i in nonfile_indexes)
        while used_nonfile > target_nonfile:
            candidates = [i for i in nonfile_indexes if widths[i] > 1]
            if not candidates:
                break
            index = max(candidates, key=lambda i: widths[i])
            widths[index] -= 1
            used_nonfile -= 1
        widths[2] = max(1, available - used_nonfile)
        while sum(widths) > available:
            index = max((i for i in range(7) if widths[i] > 1), key=lambda i: widths[i], default=None)
            if index is None:
                break
            widths[index] -= 1
        if sum(widths) < available:
            widths[2] += available - sum(widths)
        return widths

    def _entry_cells(
        self,
        entry: Mapping[str, Any],
        *,
        now_mono: float,
        ansi: bool,
        compact: bool,
    ) -> tuple[str, str, str, str, str, str, str]:
        slot = entry.get("slot")
        if slot is None:
            tag = self._station_tag(str(entry.get("station") or ""), str(entry.get("worker_id") or "1"))
            icon = _colorize("○", "2", ansi=ansi)
            return (f"{icon} {tag}", "空闲", "", "", "", "", "")
        return self._slot_cells(
            str(entry.get("station") or "scan"),
            slot,
            now_mono=now_mono,
            ansi=ansi,
            compact=compact,
        )

    def _station_has_running(self, station_key: str) -> bool:
        slots = self.state.station_slots.get(station_key) or {}
        return any(slot.status == "running" for slot in slots.values())

    def _station_has_finished(self, station_key: str) -> bool:
        slots = self.state.station_slots.get(station_key) or {}
        return bool(slots) and all(
            slot.status in ("done", "failed", "cancelled") for slot in slots.values()
        )

    def _active_phase(self) -> str:
        """按当前流水线状态判定唯一主显示阶段。"""
        state = self.state
        if self._station_has_running("postprocess"):
            return "postprocess"
        if self._station_has_running("direct") or self._station_has_running("gpu"):
            return "crack"
        if self._station_has_running("hash_extract"):
            return "hash_extract"
        if self._station_has_running("scan"):
            return "scan"
        if state.current_layer is not None and state.stage_status == "running":
            return "crack"
        if self._station_has_finished("postprocess") or state.postprocess_archive:
            return "postprocess"
        if self._station_has_finished("direct") or self._station_has_finished("gpu"):
            return "crack"
        if self._station_has_finished("hash_extract"):
            return "hash_extract"
        if self._station_has_finished("scan") or state.scanned > 0 or state.discovered > 0:
            return "scan"
        return "scan"

    def _phase_summary_lines(self, phase: str, *, ansi: bool, width: int) -> list[str]:
        """已完成阶段压缩成一行 ✓ 汇总，不再展开 worker 行。"""
        state = self.state
        summaries: list[str] = []
        ok_mark = _colorize("✓", "32", ansi=ansi)
        phase_rank = {"scan": 0, "hash_extract": 1, "crack": 2, "postprocess": 3}
        cur_rank = phase_rank.get(phase, 0)

        if cur_rank > 0 and (
            self._station_has_finished("scan")
            or state.scanned > 0
            or state.discovered > 0
        ):
            summaries.append(
                f"{ok_mark} 扫描完成  已扫 {state.scanned} · 发现 {state.discovered} 包"
            )
        if cur_rank > 1 and self._station_has_finished("hash_extract"):
            h_slots = list((state.station_slots.get("hash_extract") or {}).values())
            detail = ""
            if h_slots and h_slots[0].detail:
                detail = "  " + h_slots[0].detail
            summaries.append(f"{ok_mark} 哈希提取完成{detail}")
        if cur_rank > 2 and (
            self._station_has_finished("direct")
            or self._station_has_finished("gpu")
            or (state.stage_status in ("completed", "finished") and state.current_layer is not None)
        ):
            label = "直试" if self._station_has_finished("direct") and not self._station_has_finished("gpu") else "GPU/直试"
            summaries.append(
                f"{ok_mark} {label}完成  解出 {state.stage_solved} · 候选 {state.stage_tested}"
            )
        return [fit_display_width(line, width, pad=False) for line in summaries]

    def _phase_station_keys(self, phase: str) -> tuple[str, ...]:
        if phase == "scan":
            return ("scan",)
        if phase == "hash_extract":
            return ("hash_extract",)
        if phase == "crack":
            has_direct = bool(
                self.state.station_slots.get("direct")
                or self.state._idle_workers.get("direct")
            )
            has_gpu = bool(
                self.state.station_slots.get("gpu")
                or self.state._idle_workers.get("gpu")
            )
            if has_direct and has_gpu:
                return ("direct", "gpu")
            if has_direct:
                return ("direct",)
            if has_gpu:
                return ("gpu",)
            engine_now = self.state.stage_engine or self.state.engine
            return ("direct",) if engine_now == "direct" else ("gpu",)
        if phase == "postprocess":
            return ("postprocess",)
        return ("scan",)

    def _collect_worker_entries(
        self,
        *,
        now_mono: float,
        ansi: bool,
        width: int,
        station_keys: Sequence[str] | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        active: list[dict[str, Any]] = []
        idle: list[dict[str, Any]] = []
        station_order = {key: index for index, (key, _label) in enumerate(STATION_ORDER)}
        allowed = (
            set(station_keys)
            if station_keys is not None
            else {key for key, _ in STATION_ORDER}
        )
        for station_key, _label in STATION_ORDER:
            if station_key not in allowed:
                continue
            slots = self.state.station_slots.get(station_key) or {}
            idle_ids = set(self.state._idle_workers.get(station_key) or set())
            for slot in slots.values():
                active.append(
                    {
                        "is_idle": False,
                        "count": 1,
                        "station": station_key,
                        "worker_id": slot.worker_id,
                        "status": slot.status,
                        "slot": slot,
                    }
                )
            for worker_id in sorted(idle_ids):
                idle.append(
                    {
                        "is_idle": True,
                        "count": 1,
                        "station": station_key,
                        "worker_id": worker_id,
                        "status": "idle",
                        "slot": None,
                    }
                )
        active.sort(
            key=lambda item: (
                station_order.get(item["station"], 99),
                (len(str(item["worker_id"])), str(item["worker_id"])),
            )
        )
        idle.sort(
            key=lambda item: (
                station_order.get(item["station"], 99),
                (len(str(item["worker_id"])), str(item["worker_id"])),
            )
        )
        return active, idle

    def _format_worker_entries(
        self,
        active: list[dict[str, Any]],
        idle: list[dict[str, Any]],
        *,
        ansi: bool,
        limit: int | None,
        width: int,
        now_mono: float,
    ) -> list[str]:
        total_workers = len(active) + len(idle)
        entries = list(active)
        if len(idle) > 2:
            merged_text = _colorize("○", "2", ansi=ansi) + f" 其余 {len(idle)} 个空闲"
            entries.append(
                {
                    "is_idle": True,
                    "count": len(idle),
                    "merged": True,
                    "text": merged_text,
                }
            )
        else:
            entries.extend(idle)
        if limit is not None and len(entries) > limit:
            if len(idle) > 0 and any(entry.get("is_idle") for entry in entries):
                active_only = [entry for entry in entries if not entry.get("is_idle")]
                entries = active_only + [
                    {
                        "is_idle": True,
                        "count": len(idle),
                        "merged": True,
                        "text": _colorize("○", "2", ansi=ansi)
                        + f" 其余 {len(idle)} 个空闲",
                    }
                ]
            if len(entries) > limit:
                if limit <= 0:
                    return []
                if limit == 1:
                    return [f"… 其余 {total_workers} 个工位"]
                keep_entries = entries[: limit - 1]
                dropped = total_workers - sum(
                    int(entry.get("count", 1)) for entry in keep_entries
                )
                if dropped < 0:
                    dropped = 0
                entries = keep_entries + [
                    {"merged": True, "text": f"… 其余 {dropped} 个工位"}
                ]

        row_entries = [entry for entry in entries if not entry.get("merged")]
        if not row_entries:
            return [
                fit_display_width(str(entry.get("text") or ""), width, pad=False)
                for entry in entries
            ]
        full_rows = [
            self._entry_cells(entry, now_mono=now_mono, ansi=ansi, compact=False)
            for entry in row_entries
        ]
        full_widths = self._compute_worker_layout(full_rows, width, compact=False)
        compact = full_widths[2] < 12
        rows = (
            [
                self._entry_cells(entry, now_mono=now_mono, ansi=ansi, compact=True)
                for entry in row_entries
            ]
            if compact
            else full_rows
        )
        widths = self._compute_worker_layout(rows, width, compact=compact)
        aligns = ("left", "left", "left", "right", "right", "right", "right")
        rendered_rows: list[str] = []
        row_index = 0
        for entry in entries:
            if entry.get("merged"):
                rendered_rows.append(
                    fit_display_width(str(entry.get("text") or ""), width, pad=False)
                )
                continue
            cells = rows[row_index]
            row_index += 1
            parts: list[str] = []
            for index, cell in enumerate(cells):
                col_width = widths[index]
                if col_width <= 0:
                    continue
                if index == 2:
                    text = (
                        cell
                        if display_width(cell) <= col_width
                        else middle_truncate_filename(cell, col_width)
                    )
                    parts.append(self._align_cell(text, col_width, "left"))
                else:
                    parts.append(self._align_cell(cell, col_width, aligns[index]))
            line = " ".join(parts).rstrip()
            slot = entry.get("slot")
            if slot is not None and slot.status == "running" and slot.heartbeat_mono is not None:
                age = max(0.0, now_mono - slot.heartbeat_mono)
                if age > 60.0:
                    line = _colorize(line, "31", ansi=ansi)
                elif age > 10.0:
                    line = _colorize(line, "33", ansi=ansi)
            rendered_rows.append(line)
        return rendered_rows

    def _assemble_frame(
        self,
        *,
        width: int,
        ansi: bool,
        elapsed: float,
        current_time: datetime,
        now_mono: float,
        max_lines: int,
        backlog: int,
    ) -> list[str]:
        state = self.state
        sep = self._double_sep(width, ansi)
        title = self._title_line(elapsed, ansi, width)
        hardware_line = self._hardware_line(width, ansi)
        path_line = self._paths_line(width, ansi)
        progress_line = self._progress_line(width, ansi, elapsed, backlog)
        counts_line = self._counts_line(ansi, width)
        event_text = state.latest_event or "暂无"
        dynamic_line = "[动态] " + middle_truncate(event_text, max(8, width - 8))

        # 固定 7 行头部 + 2 行底部，运行中不增减行
        head_lines = [
            title,
            hardware_line,
            path_line,
            sep,
            progress_line,
            counts_line,
            sep,
        ]
        tail_lines = [
            sep,
            dynamic_line,
        ]

        fixed_count = len(head_lines) + len(tail_lines)
        if max_lines < fixed_count:
            # 极矮终端兜底：保留标题、进度、动态
            compact = [title, progress_line, counts_line, dynamic_line]
            return compact[:max_lines]

        # 工位区行数按本阶段实际工位数封顶（上限 10），小任务不垫大片空行，阶段内不减行
        cap = min(MAX_WORKER_ROWS, max_lines - fixed_count)
        phase = self._active_phase()
        summaries = self._phase_summary_lines(phase, ansi=ansi, width=width)
        max_summaries = max(0, cap - 1)
        if len(summaries) > max_summaries:
            summaries = summaries[-max_summaries:] if max_summaries > 0 else []

        station_keys = self._phase_station_keys(phase)
        active, idle = self._collect_worker_entries(
            now_mono=now_mono,
            ansi=ansi,
            width=width,
            station_keys=station_keys,
        )
        idle_rows = 1 if len(idle) > 2 else len(idle)
        actual_worker_rows = max(1, len(active) + idle_rows)
        needed = min(cap, max(1, len(summaries) + actual_worker_rows))
        phase_heights = getattr(state, "_phase_worker_rows", None)
        if phase_heights is None:
            phase_heights = {}
            state._phase_worker_rows = phase_heights
        prev = phase_heights.get(phase, 0)
        worker_area_height = min(cap, max(prev, needed))
        phase_heights[phase] = worker_area_height

        slot_budget = max(0, worker_area_height - len(summaries))
        worker_lines = self._format_worker_entries(
            active,
            idle,
            ansi=ansi,
            limit=slot_budget,
            width=width,
            now_mono=now_mono,
        )
        if not worker_lines and slot_budget > 0:
            worker_lines = [_colorize("○ 等待任务…", "2", ansi=ansi)]

        area_lines = summaries + worker_lines
        if len(area_lines) > worker_area_height:
            area_lines = area_lines[:worker_area_height]
        # 仅按本阶段当前封顶行数补齐，阶段内不增减行
        while len(area_lines) < worker_area_height:
            area_lines.append("")

        return head_lines + area_lines + tail_lines

    def render(
        self,
        *,
        width: int | None = None,
        ansi: bool | None = None,
        now: datetime | None = None,
        now_monotonic: float | None = None,
        height: int | None = None,
    ) -> str:
        state = self.state
        now_mono = time.monotonic() if now_monotonic is None else float(now_monotonic)
        if width is None:
            width = _terminal_width()
        canvas_width = max(20, min(MAX_CANVAS_WIDTH, int(width)))
        if ansi is None:
            ansi = sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"
        if height is None:
            height = _terminal_height()
        height = max(8, int(height))
        max_lines = max(6, height - 2)
        current_time = now or state.finished_at or datetime.now(timezone.utc)
        if state.started_at is not None:
            elapsed = (
                state.elapsed_seconds
                if state.elapsed_seconds is not None
                else max(0.0, (current_time - state.started_at).total_seconds())
            )
        else:
            elapsed = state.elapsed_seconds or 0.0
        backlog = state.backlog_count
        lines = self._assemble_frame(
            width=canvas_width,
            ansi=ansi,
            elapsed=elapsed,
            current_time=current_time,
            now_mono=now_mono,
            max_lines=max_lines,
            backlog=backlog,
        )
        state.frame_index += 1
        fitted = [fit_display_width(line, canvas_width, pad=True) for line in lines]
        return "\n".join(fitted)

    def render_frame(
        self,
        *,
        width: int | None = None,
        ansi: bool = True,
        now: datetime | None = None,
        now_monotonic: float | None = None,
        height: int | None = None,
    ) -> str:
        """ANSI 原地重绘帧：隐藏光标、回原点、逐行清行、清除余屏；不超终端高度-2。"""
        text = self.render(
            width=width,
            ansi=ansi,
            now=now,
            now_monotonic=now_monotonic,
            height=height,
        )
        if not ansi:
            return text
        body = "\n".join(line + f"{_ESC}K" for line in text.splitlines())
        return f"{_ESC}H{_ESC}?25l{body}{_ESC}J"

    def render_one_line(self, *, now: datetime | None = None) -> str:
        state = self.state
        tested, total, ratio, known = self._overall_progress()
        stations: list[str] = []
        for station_key, label in STATION_ORDER:
            slots = state.station_slots.get(station_key) or {}
            active = [slot for slot in slots.values() if slot.status != "idle"]
            if not active:
                continue
            slot = active[0]
            tag = self._station_tag(station_key, slot.worker_id)
            piece = f"{tag}={slot.current_file or slot.target or slot.detail or slot.status}"
            if slot.tested is not None:
                if slot.total is not None:
                    piece += f" {slot.tested}/{slot.total}"
                else:
                    piece += f" {slot.tested}"
            if slot.speed and (slot.total is None or slot.total > 1):
                piece += f" {format_speed(slot.speed)}"
            stations.append(piece)
        timestamp = _local_time_text(now or datetime.now())
        if known:
            progress_text = f"进度 {ratio * 100:.1f}% ({tested}/{total})"
        else:
            progress_text = (
                f"已扫描 {state.scanned} 已发现 {state.discovered}（总进度待定）"
            )
        temp_text = " [临时]" if state.temporary_fields else ""
        station_text = "; ".join(stations) if stations else "空闲"
        return (
            f"[{timestamp}] 运行中{temp_text} {progress_text} 工位: " + station_text
        )


def format_run_summary(summary: Any, state: TerminalState | None = None) -> str:
    def get(name: str, default: Any = None) -> Any:
        return getattr(summary, name, default)

    total = get("total_archives", 0)
    solved = get("solved", 0)
    unsolved = get("unsolved", 0)
    quarantined = get("quarantined", 0)
    duplicates = get("duplicates", 0)
    suspended = get("suspended", 0)
    unencrypted = get("unencrypted", 0)
    failed = get("failed", 0)
    stopped = get("stopped_reason", None)
    deep = bool(get("deep_enabled", False))
    elapsed = get("elapsed_seconds", 0.0) or 0.0
    run_dir = get("run_dir", "")
    known_hits = get("known_hits", 0)
    pass_hits = get("pass_hits", 0)
    verified_failures = get("verified_failures", 0)
    output_dir = get("output_dir", "") or (
        (get("postprocess", None) or {}).get("output_dir", "") if isinstance(get("postprocess", None), Mapping) else ""
    )
    engine = get("engine", "") or (state.engine if state is not None else "auto")
    delete_report = get("delete_report", None)
    if not isinstance(delete_report, Mapping):
        post_data = get("postprocess", None)
        if isinstance(post_data, Mapping) and isinstance(
            post_data.get("delete_report"), Mapping
        ):
            delete_report = post_data.get("delete_report")
        else:
            delete_report = None
    if stopped == "cancelled":
        result_text = "已取消（cancelled，用户中断，已保存断点）"
    elif stopped == "pass_empty":
        result_text = "已停止（pass 密码本为空）"
    elif stopped == "budget_exhausted":
        result_text = "已停止（深挖预算耗尽）"
    elif stopped == "timeout":
        result_text = "已停止（超时）"
    elif stopped:
        result_text = f"已停止（{stopped}）"
    else:
        result_text = "完成"
    round_total = get("round_total", None)
    round_solved = get("round_solved", None)
    round_unsolved = get("round_unsolved", None)
    round_quarantined = get("round_quarantined", None)
    round_duplicates = get("round_duplicates", None)
    lines = [
        "运行总结",
        "结果: " + result_text,
    ]
    if round_total is not None and (round_total > 0 or total > 0):
        lines.append(
            f"本轮: 总={round_total} 成功={round_solved} 未解={round_unsolved} "
            f"隔离={round_quarantined} 重复={round_duplicates}"
        )
        lines.append(
            f"登记表累计: 总={total} 成功={solved} 未解={unsolved} 隔离={quarantined} "
            f"挂起={suspended} 重复={duplicates} 未加密={unencrypted} 失败={failed}"
        )
    else:
        lines.append(
            f"登记表累计: 总={total} 成功={solved} 未解={unsolved} 隔离={quarantined} "
            f"挂起={suspended} 重复={duplicates} 未加密={unencrypted} 失败={failed}"
        )
    backlog_found = int(get("backlog_found", 0) or 0)
    backlog_decision = str(get("backlog_decision", "") or "")
    if backlog_found > 0:
        decision_label = {
            "continue": "已继续处理",
            "skip": "本轮跳过",
            "abandon": "已标记放弃",
        }.get(backlog_decision, backlog_decision or "未处理")
        lines.append(f"旧积压: 发现 {backlog_found} 个（{decision_label}）")
    done_found = int(get("done_found", 0) or 0)
    done_reextracted = int(get("done_reextracted", 0) or 0)
    done_skipped = int(get("done_skipped", 0) or 0)
    if done_found > 0:
        lines.append(
            f"历史已解压 {done_found} 个（重新解压 {done_reextracted} / 跳过 {done_skipped}）"
        )
    lines.extend([
        f"命中: 已知表={known_hits} 默认层={pass_hits} 复核失败={verified_failures}",
        f"耗时={format_duration(elapsed)} 深挖={'开启' if deep else '未开启'} "
        f"引擎={ENGINE_LABELS.get(str(engine), str(engine))}",
    ])
    deep_sources_skipped = int(get("deep_sources_skipped", 0) or 0)
    if deep_sources_skipped > 0:
        lines.append(f"深挖跳过来源: {deep_sources_skipped} 个（读取失败已跳过）")
    if isinstance(delete_report, Mapping) and delete_report.get("summary_text"):
        lines.append(str(delete_report["summary_text"]))
    third_party_note = str(get("third_party_note", "") or "")
    third_party_skipped = int(get("third_party_skipped", 0) or 0)
    if not third_party_note and third_party_skipped > 0:
        third_party_note = f"第三方 codec，hashcat 不支持，已跳过 {third_party_skipped} 个"
    if third_party_note:
        lines.append(f"说明: {third_party_note}")
    if output_dir:
        lines.append(f"本轮输出路径: {output_dir}")
    if state is not None and state.temporary_fields:
        lines.append("临时覆盖: " + ", ".join(state.temporary_fields) + "（只影响本次运行，未写回配置）")
    if run_dir:
        lines.append(f"日志目录: {run_dir}")
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class ControlAction:
    action: str
    message: str
    paused: bool | None = None
    requested_mode: PerformanceMode | None = None
    quit_requested: bool = False


class KeyboardController:
    """键盘控制：p 暂停/继续，q 安全退出；allow_tier_switch=True 时 1/2/3 可切档（cli 运行主循环启用）。"""

    def __init__(
        self,
        *,
        on_pause: Callable[[bool], None] | None = None,
        on_mode_change: Callable[[PerformanceMode], None] | None = None,
        on_quit: Callable[[], None] | None = None,
        cancel_event: Any | None = None,
        allow_tier_switch: bool = False,
    ) -> None:
        self.paused = False
        self.quit_requested = False
        self.requested_mode: PerformanceMode | None = None
        self.on_pause = on_pause
        self.on_mode_change = on_mode_change
        self.on_quit = on_quit
        self.cancel_event = cancel_event
        self.allow_tier_switch = bool(allow_tier_switch)

    def handle_key(self, key: str) -> ControlAction | None:
        raw = (key or "")[:1].lower()
        if raw == "p":
            self.paused = not self.paused
            if self.on_pause is not None:
                self.on_pause(self.paused)
            return ControlAction(
                "pause" if self.paused else "resume",
                "已暂停" if self.paused else "已继续",
                paused=self.paused,
            )
        if raw in ("1", "2", "3"):
            if not self.allow_tier_switch:
                return ControlAction("tier_locked", "运行中禁止切档")
            mode = {
                "1": PerformanceMode.MAX,
                "2": PerformanceMode.BALANCED,
                "3": PerformanceMode.ECO,
            }[raw]
            self.requested_mode = mode
            if self.on_mode_change is not None:
                self.on_mode_change(mode)
            return ControlAction(
                "switch_tier",
                f"切换性能档位：{MODE_LABELS[mode]}（安全点生效，不断点）",
                requested_mode=mode,
            )
        if raw == "q":
            self.quit_requested = True
            if self.cancel_event is not None:
                self.cancel_event.set()
            if self.on_quit is not None:
                self.on_quit()
            return ControlAction(
                "quit",
                "安全退出：落盘断点并终止子进程树",
                quit_requested=True,
            )
        return None

    def poll_windows_key(self) -> ControlAction | None:
        if os.name != "nt" or not sys.stdin.isatty():
            return None
        try:
            import msvcrt

            if not msvcrt.kbhit():
                return None
            key = msvcrt.getwch()
        except (OSError, ImportError):
            return None
        return self.handle_key(key)


def detect_sync_output_support() -> bool:
    """探测当前终端是否支持 DECSET 2026 同步输出（未知时默认降级关闭或按常见终端放行）。"""
    if os.environ.get("ARCHRECOVER_NO_SYNC_OUTPUT", "") == "1":
        return False
    term_program = os.environ.get("TERM_PROGRAM", "").lower()
    term = os.environ.get("TERM", "").lower()
    if term == "dumb":
        return False
    if os.environ.get("WT_SESSION"):
        return True
    if any(name in term_program for name in ("iterm", "wezterm", "alacritty", "kitty", "vscode", "ghostty")):
        return True
    if any(name in term for name in ("kitty", "alacritty", "wezterm", "ghostty", "xterm-256color")):
        return True
    return sys.platform == "win32"


class DiffRenderer:
    """零依赖终端差异渲染器：备用屏 + 隐藏光标 + 逐行比对 + DECSET 2026 同步输出。

    - 稳态绝不发送清屏序列（\\x1b[2J）。
    - 仅启动或窗口尺寸变化时整帧重画。
    - 未变化的行零输出，整帧合并成一次字符串返回/写出。
    """

    def __init__(
        self,
        *,
        use_alt_screen: bool = True,
        use_sync_output: bool | None = None,
    ) -> None:
        self.use_alt_screen = bool(use_alt_screen)
        self.use_sync_output = (
            detect_sync_output_support() if use_sync_output is None else bool(use_sync_output)
        )
        self._entered = False
        self._prev_lines: list[str] = []
        self._prev_size: tuple[int, int] | None = None

    def reset(self) -> None:
        """丢弃缓存帧，下次渲染执行整帧绘制（不发清屏，逐行覆写并清除多余行）。"""
        self._prev_lines = []
        self._prev_size = None

    def enter(self) -> str:
        if self._entered:
            return ""
        self._entered = True
        self._prev_lines = []
        self._prev_size = None
        seq = f"{_ESC}?25l"
        if self.use_alt_screen:
            seq = f"{_ESC}?1049h" + seq
        return seq

    def exit(self) -> str:
        if not self._entered:
            return ""
        self._entered = False
        self._prev_lines = []
        self._prev_size = None
        seq = f"{_ESC}?25h"
        if self.use_alt_screen:
            seq += f"{_ESC}?1049l"
        return seq

    def render_diff(
        self,
        text: str,
        *,
        width: int | None = None,
        height: int | None = None,
    ) -> str:
        """计算相对上一帧的差异 ANSI 序列；若完全无变化返回空字符串。"""
        cur_w = _terminal_width() if width is None else int(width)
        cur_h = _terminal_height() if height is None else int(height)
        size = (cur_w, cur_h)
        new_lines = text.splitlines()
        if not new_lines and text == "":
            new_lines = []

        full_redraw = (not self._prev_lines) or (self._prev_size != size)
        chunks: list[str] = []
        if full_redraw:
            for idx, line in enumerate(new_lines, start=1):
                chunks.append(f"{_ESC}{idx};1H{line}{_ESC}K")
            if self._prev_lines and len(self._prev_lines) > len(new_lines):
                for idx in range(len(new_lines) + 1, len(self._prev_lines) + 1):
                    chunks.append(f"{_ESC}{idx};1H{_ESC}K")
            # 首次进入或尺寸变化时清除下方残留
            last_row = len(new_lines) + 1
            chunks.append(f"{_ESC}{last_row};1H{_ESC}J")
        else:
            max_len = max(len(self._prev_lines), len(new_lines))
            for idx in range(max_len):
                old_line = self._prev_lines[idx] if idx < len(self._prev_lines) else None
                new_line = new_lines[idx] if idx < len(new_lines) else ""
                if old_line != new_line:
                    chunks.append(f"{_ESC}{idx + 1};1H{new_line}{_ESC}K")

        self._prev_lines = list(new_lines)
        self._prev_size = size
        if not chunks:
            return ""
        payload = "".join(chunks)
        if self.use_sync_output:
            return f"{_ESC}?2026h{payload}{_ESC}?2026l"
        return payload

    def write_frame(
        self,
        text: str,
        *,
        stream: Any | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> int:
        """写出差异帧到指定流（默认 sys.stdout），返回实际写入字节数（UTF-8）。"""
        payload = self.render_diff(text, width=width, height=height)
        if not payload:
            return 0
        target = sys.stdout if stream is None else stream
        target.write(payload)
        if hasattr(target, "flush"):
            target.flush()
        return len(payload.encode("utf-8"))


def format_prompt_block(
    question: str,
    details: Sequence[str],
    options: str,
    *,
    width: int | None = None,
    height: int | None = None,
    reserve_input_lines: int = 1,
    ansi: bool = False,
) -> list[str]:
    """构建统一底部询问区文本行（不含输入行本身）。

    - 所有行统一 fit 到 canvas_width = min(100, 终端宽度)
    - 问题 + 明细 + 选项连续排布，中间不插空行/看板行/动态日志
    - 窗口高度不足时优先保留问题 + 选项 + 输入行，自动裁剪明细列表
    """
    term_w = _terminal_width() if width is None else int(width)
    canvas_w = max(20, min(MAX_CANVAS_WIDTH, term_w))
    term_h = _terminal_height() if height is None else int(height)
    term_h = max(4, term_h)

    sep = _colorize("─" * canvas_w, "2;36", ansi=ansi)
    q_line = _colorize(question, "1;33", ansi=ansi) if ansi else str(question)
    opt_line = str(options)

    # 固定行数：分隔线 + 问题 + 选项 + 输入行预留
    fixed_rows = 3 + max(1, int(reserve_input_lines))
    detail_budget = max(0, term_h - fixed_rows)
    raw_details = [str(line) for line in details if str(line).strip() != ""]
    if len(raw_details) > detail_budget:
        if detail_budget <= 0:
            trimmed_details: list[str] = []
        elif detail_budget == 1:
            trimmed_details = [f"  … 其余 {len(raw_details)} 项"]
        else:
            keep = detail_budget - 1
            trimmed_details = raw_details[:keep] + [
                f"  … 其余 {len(raw_details) - keep} 项"
            ]
    else:
        trimmed_details = raw_details

    block = [sep, q_line] + trimmed_details + [opt_line]
    return [fit_display_width(line, canvas_w, pad=False) for line in block]


__all__ = [
    "StarEntry",
    "StationSlot",
    "TerminalState",
    "TerminalDashboard",
    "DiffRenderer",
    "detect_sync_output_support",
    "ControlAction",
    "KeyboardController",
    "format_run_summary",
    "format_prompt_block",
    "MAX_CANVAS_WIDTH",
    "MAX_WORKER_ROWS",
    "human_bytes",
    "format_duration",
    "format_speed",
    "build_star_entries",
    "display_width",
    "fit_display_width",
    "truncate_filename",
    "middle_truncate",
    "middle_truncate_filename",
    "render_hardware_line",
    "LAYER_LABELS",
    "DEEP_LAYERS",
    "STATION_ORDER",
]
