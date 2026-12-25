"""主界面：单屏设置面板（不再有独立设置子菜单页）。

- Unicode 边框 + 分色，与运行看板同一套视觉与版式宽度；无 ANSI 时降级为纯文本边框。
- 标题行左侧显示 archrecover 主界面，右侧右对齐显示当前状态摘要
  （档位:X 引擎:X 深挖:关/开）；窄终端优先保留档位，依次截断引擎/深挖，不撑破边框。
- 状态区显示扫描目录、解压目录（未设置标红且只显示一次）、pass 条数、三引擎就绪状态与实际选用的 7-Zip 版本。
- 设置区每行一项 [数字] 名称 当前值（全部可选值，当前值高亮）；编号 0-7 顺位连续无空缺。
- 性能档位按 榨干 / 均衡 / 节能 顺序显示与轮换；不再显示档位代价说明与配置文件路径行。
- 目录项按数字后在主界面下方出现输入行，支持拖放引号清理、回车保持、0 取消、
  最近 5 目录编号选择、存在/可写/空间校验、同目录/嵌套重复扫描确认。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from .config import (
    AppConfig,
    PathsConfig,
    default_config,
    load_config,
    save_config,
    validate_directories,
)
from .diagnostics import build_diagnose_zip
from .errors import ArchRecoverError
from .hardware import MODE_LABELS, mode_from_string
from .runlog import password_summary
from .selfcheck import run_self_check
from .terminal import (
    DiffRenderer,
    ENGINE_LABELS,
    display_width,
    fit_display_width,
    human_bytes,
    middle_truncate,
    render_hardware_line,
)
from .tool_manifest import HASHCAT_EXE, JOHN_EXE, JOHN_RUN_DIR, SEVEN_ZIP_EXE

_RUN_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$")
_RED = "\x1b[31m"
_GREEN = "\x1b[32m"
_YELLOW = "\x1b[33m"
_CYAN = "\x1b[36m"
_BOLD = "\x1b[1m"
_BOLD_GREEN = "\x1b[1;32m"
_BOLD_CYAN = "\x1b[1;36m"
_BOLD_YELLOW = "\x1b[1;33m"
_DIM = "\x1b[2m"
_RESET = "\x1b[0m"

TIER_VALUES = ("max", "balanced", "eco")
ENGINE_VALUES = ("auto", "direct", "hashcat")
DEEP_VALUES = (False, True)

TIER_LABELS = {"eco": "节能", "balanced": "均衡", "max": "榨干"}
DEEP_LABELS = {False: "未开启", True: "已开启"}


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _ansi_default() -> bool:
    try:
        return bool(sys.stdout.isatty()) and os.environ.get("TERM", "") != "dumb"
    except (OSError, ValueError):
        return False


def _term_width(default: int = 100) -> int:
    try:
        return shutil.get_terminal_size((default, 30)).columns or default
    except OSError:
        return default


def _red(text: str, ansi: bool) -> str:
    return _RED + text + _RESET if ansi else text


def _yellow(text: str, ansi: bool) -> str:
    return _YELLOW + text + _RESET if ansi else text


def _cyan(text: str, ansi: bool) -> str:
    return _CYAN + text + _RESET if ansi else text


def _bold(text: str, ansi: bool) -> str:
    return _BOLD + text + _RESET if ansi else text


def _highlight(text: str, ansi: bool) -> str:
    if ansi:
        return _BOLD_GREEN + text + _RESET
    return f"【{text}】"


def _top_star_label(db_path: Path | str | None = None) -> str:
    """读取累计解开包数最高的明星密码，脱敏格式与运行看板一致；无记录返回 '无'。"""
    target = Path(db_path) if db_path is not None else (_project_root() / "data" / "state.db")
    if not target.is_file():
        return "无"
    try:
        from .store import StateStore

        with StateStore(target, readonly=True) as store:
            stars = store.star_passwords(limit=1)
        if not stars:
            return "无"
        top = stars[0]
        pwd_text = password_summary(top["password"])
        count = int(top.get("solved_count", 0) or 0)
        return f"{pwd_text} 解包={count}"
    except Exception:
        return "无"


def _pass_count_info(
    pass_dir: Path | str,
    *,
    db_path: Path | str | None = None,
) -> tuple[int, bool]:
    """返回 (pass 候选计数, 是否来自库内历史且 pass/ 文件为空)。

    计数优先读库内 count_pass_candidates，不重读 pass/ 文件内容；仅当库内尚无
    pass 来源记录（首次运行前/旧库无表）时才退回文件计数。
    """
    target_db = Path(db_path) if db_path is not None else (_project_root() / "data" / "state.db")
    db_count = 0
    if target_db.is_file():
        try:
            from .store import StateStore

            with StateStore(target_db, readonly=True) as store:
                db_count = int(store.count_pass_candidates())
        except Exception:
            db_count = 0
    path = Path(pass_dir)
    if db_count <= 0:
        return 0, False
    # 计数以库内 count_pass_candidates 为准，绝不重读 pass/ 文件；
    # 仅按目录项/大小判断是否为空，用于“（库内历史）”标注。
    has_candidate_file = False
    if path.is_dir():
        try:
            for child in path.rglob("*.txt"):
                if child.is_symlink() or not child.is_file():
                    continue
                try:
                    if child.stat().st_size > 0:
                        has_candidate_file = True
                        break
                except OSError:
                    continue
        except OSError:
            has_candidate_file = True
    return db_count, not has_candidate_file


class _MainScreenCache:
    """主界面静置重绘缓存：工具状态/明星密码/pass 计数仅在失效后重算。"""

    def __init__(self) -> None:
        self.valid = False
        self.tool_status: dict[str, Any] = {}
        self.star_text: str = "无"
        self.pass_count: int = 0
        self.pass_history_only: bool = False

    def invalidate(self) -> None:
        self.valid = False

    def ensure(
        self,
        status_fn: Callable[[], Mapping[str, Any]],
        pass_dir: Path,
        db_path: Path | str | None = None,
    ) -> None:
        if self.valid:
            return
        self.tool_status = dict(status_fn())
        self.pass_count, self.pass_history_only = _pass_count_info(
            pass_dir, db_path=db_path
        )
        self.star_text = _top_star_label(db_path)
        self.valid = True


def count_pass_candidates(
    pass_dir: Path | str,
    *,
    db_path: Path | str | None = None,
) -> int:
    """界面 pass 候选数以库内 pass 来源计数为准。"""
    db_count, _ = _pass_count_info(pass_dir, db_path=db_path)
    return db_count


def tool_statuses() -> dict[str, Any]:
    from .adapters import detect_seven_zip_selection

    selection = detect_seven_zip_selection()
    sevenzip = selection.present
    hashcat = HASHCAT_EXE.is_file()
    john = JOHN_EXE.is_file() and (
        (JOHN_RUN_DIR / "zip2john.exe").is_file()
        or (JOHN_RUN_DIR / "rar2john.exe").is_file()
        or (JOHN_RUN_DIR / "7z2john.pl").is_file()
        or (JOHN_RUN_DIR / "7z2john.py").is_file()
    )
    return {
        "hashcat": hashcat,
        "7zip": sevenzip,
        "john": john,
        "sevenzip_label": selection.display_name,
    }


def _ready_label(ready: bool) -> str:
    return "就绪" if ready else "缺失"


def _display_dir(value: str) -> str:
    return value if value else "未设置"


def validate_directory_input(value: str, label: str) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if not value:
        errors.append(f"{label} 未设置")
        return errors, warnings
    path = Path(value)
    if len(str(path)) >= 240:
        errors.append(f"{label} 路径过长（{len(str(path))} 字符）")
    elif len(str(path)) >= 200:
        warnings.append(f"{label} 路径较长，建议改用短路径")
    if not path.exists():
        errors.append(f"{label} 不存在：{value}")
        return errors, warnings
    if not path.is_dir():
        errors.append(f"{label} 不是目录：{value}")
        return errors, warnings
    probe = path / f".archrecover_write_test_{os.getpid()}"
    try:
        probe.write_bytes(b"ok")
        probe.unlink()
    except OSError as exc:
        errors.append(f"{label} 不可写：{value}（{exc}）")
    try:
        usage = shutil.disk_usage(path)
        if usage.free <= 0:
            errors.append(f"{label} 所在磁盘无剩余空间：{value}")
    except OSError as exc:
        errors.append(f"{label} 剩余空间无法读取：{value}（{exc}）")
    return errors, warnings


def _inside_or_same(child: str, parent: str) -> bool:
    if not child or not parent:
        return False
    try:
        child_path = Path(os.path.abspath(os.path.expanduser(child)))
        parent_path = Path(os.path.abspath(os.path.expanduser(parent)))
        child_norm = os.path.normcase(str(child_path))
        parent_norm = os.path.normcase(str(parent_path))
        if child_norm == parent_norm:
            return True
        return child_norm.startswith(parent_norm + os.sep)
    except OSError:
        return child == parent


def _strip_quotes(value: str) -> str:
    text = (value or "").strip()
    changed = True
    while changed and len(text) >= 2:
        changed = False
        if text[0] == text[-1] and text[0] in ("'", '"'):
            text = text[1:-1].strip()
            changed = True
    return text.strip()


def _find_latest_run_dir(logs_root: Path) -> Path | None:
    if not logs_root.is_dir():
        return None
    candidates = sorted(
        (
            item
            for item in logs_root.iterdir()
            if item.is_dir() and _RUN_DIR_RE.match(item.name)
        ),
        key=lambda item: item.name,
    )
    return candidates[-1] if candidates else None


def _read_tool_versions() -> dict[str, Any]:
    manifest = _project_root() / "tools" / "manifest.json"
    if not manifest.is_file():
        return {}
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _load_menu_config(
    config_path: Path, print_fn: Callable[[str], None]
) -> tuple[AppConfig, str | None]:
    if not config_path.exists():
        return default_config(), None
    try:
        return load_config(config_path), None
    except ArchRecoverError as exc:
        message = f"配置文件损坏/无效（[{exc.code}] {exc.message}），已使用默认设置且未覆盖原文件"
        print_fn("警告：" + message)
        return default_config(), message


def _remember(recent: tuple[str, ...], value: str) -> tuple[str, ...]:
    if not value:
        return recent
    items = [value] + [item for item in recent if item and item != value]
    return tuple(items[:5])


def _option_text(
    values: tuple[Any, ...],
    labels: Mapping[Any, str],
    current: Any,
    *,
    ansi: bool,
) -> str:
    parts: list[str] = []
    for value in values:
        label = labels.get(value, str(value))
        if value == current:
            parts.append(_highlight(label, ansi))
        else:
            parts.append(label)
    return " / ".join(parts)


def _title_line(
    config: AppConfig,
    *,
    inner_width: int,
    ansi: bool,
    star_text: str | None = None,
) -> str:
    """标题行：标题紧挨右侧小间隔接状态摘要，再接明星密码（不再顶到最右边）。"""
    left = "神经病暴力穷举密码-支持显卡加速"
    tier = TIER_LABELS.get(config.run.performance_tier, config.run.performance_tier)
    engine_value = getattr(config.run, "engine", "auto")
    engine = ENGINE_LABELS.get(engine_value, str(engine_value))
    deep = "开" if bool(config.run.deep_enabled) else "关"
    star = star_text if star_text is not None else "无"
    candidates = (
        f"档位:{tier} 引擎:{engine} 深挖:{deep} - 明星密码：{star}",
        f"档位:{tier} 引擎:{engine} 深挖:{deep}",
        f"档位:{tier} 引擎:{engine}",
        f"档位:{tier}",
    )
    left_width = display_width(left)
    right = ""
    for candidate in candidates:
        if left_width + 2 + display_width(candidate) <= inner_width:
            right = candidate
            break
    if not right:
        return _bold_cyan(left, ansi)
    return _bold_cyan(left, ansi) + "  " + right


def _box_lines(
    contents: list[tuple[str, str]],
    *,
    width: int,
    ansi: bool,
) -> list[str]:
    """contents: (kind, text), kind in line/sep/title."""
    if ansi:
        border_color = _CYAN
        reset = _RESET
    else:
        border_color = ""
        reset = ""
    horizontal = "─" * (width - 2)
    lines: list[str] = [f"{border_color}╭{horizontal}╮{reset}"]
    inner_width = max(1, width - 4)
    for kind, text in contents:
        if kind == "sep":
            lines.append(f"{border_color}├{horizontal}┤{reset}")
            continue
        fitted = fit_display_width(text, inner_width, pad=True)
        lines.append(f"{border_color}│{reset} {fitted} {border_color}│{reset}")
    lines.append(f"{border_color}╰{horizontal}╯{reset}")
    return lines


def _directories_status_line(
    scan_value: str,
    extract_value: str,
    *,
    scan_invalid: bool,
    extract_invalid: bool,
    width: int,
    ansi: bool,
) -> str:
    prefix_scan = "扫描: "
    prefix_extract = " → 解压: "
    raw_scan = scan_value or "未设置"
    raw_extract = extract_value or "未设置"
    available = width - display_width(prefix_scan) - display_width(prefix_extract)
    scan_unset = not scan_value
    extract_unset = not extract_value

    def colorize(raw: str, text: str, *, unset: bool, invalid: bool) -> str:
        if unset or invalid:
            return _red(text, ansi)
        return text

    if available < 6:
        combined = prefix_scan + raw_scan + prefix_extract + raw_extract
        plain = fit_display_width(combined, width, pad=False)
        return _red(plain, ansi) if (scan_unset or scan_invalid or extract_unset or extract_invalid) else plain
    if display_width(raw_scan) + display_width(raw_extract) <= available:
        text_scan = raw_scan
        text_extract = raw_extract
    else:
        budget_scan = max(3, available // 2)
        text_scan = (
            middle_truncate(raw_scan, budget_scan)
            if display_width(raw_scan) > budget_scan
            else raw_scan
        )
        budget_extract = max(3, available - display_width(text_scan))
        text_extract = (
            middle_truncate(raw_extract, budget_extract)
            if display_width(raw_extract) > budget_extract
            else raw_extract
        )
    line = (
        prefix_scan
        + colorize(raw_scan, text_scan, unset=scan_unset, invalid=scan_invalid)
        + prefix_extract
        + colorize(raw_extract, text_extract, unset=extract_unset, invalid=extract_invalid)
    )
    if display_width(line) > width:
        line = fit_display_width(
            prefix_scan + text_scan + prefix_extract + text_extract, width, pad=False
        )
    return line


def _engine_and_pass_line(
    status: Mapping[str, Any],
    pass_count: int,
    *,
    ansi: bool,
    width: int = 100,
    pass_history_only: bool = False,
) -> str:
    def engine_piece(name: str, ready: bool) -> str:
        text = f"{name} {_ready_label(ready)}"
        if ansi:
            return (_CYAN if ready else _RED) + text + _RESET
        return text

    def engine_icon(name: str, ready: bool) -> str:
        text = f"{name}{'✓' if ready else '✗'}"
        if ansi:
            return (_CYAN if ready else _RED) + text + _RESET
        return text

    sevenzip_label = str(status.get("sevenzip_label") or "").strip()
    sevenzip_ready = bool(status.get("7zip"))
    if sevenzip_label:
        sevenzip_text = sevenzip_label + ("✓" if sevenzip_ready else "✗")
        if ansi:
            sevenzip_text = (_CYAN if sevenzip_ready else _RED) + sevenzip_text + _RESET
    else:
        sevenzip_text = engine_piece("7-Zip", sevenzip_ready)
    hashcat_text = engine_piece("hashcat", bool(status.get("hashcat")))
    john_text = engine_piece("John", bool(status.get("john")))
    pass_label = f"pass密码本条数: {pass_count}" + ("（库内历史）" if pass_history_only else "")
    full = (
        "引擎状态: "
        + hashcat_text
        + "  "
        + sevenzip_text
        + "  "
        + john_text
        + f"    {pass_label}"
    )
    if display_width(full) <= width:
        return full
    hashcat_icon = engine_icon("hashcat", bool(status.get("hashcat")))
    john_icon = engine_icon("John", bool(status.get("john")))
    if not sevenzip_label:
        zip_icon = engine_icon("7-Zip", sevenzip_ready)
    else:
        zip_icon = sevenzip_label + ("✓" if sevenzip_ready else "✗")
        if ansi:
            zip_icon = (_CYAN if sevenzip_ready else _RED) + zip_icon + _RESET
    candidates = [
        "引擎: " + hashcat_text + "  " + sevenzip_text + "  " + john_text + f"  pass: {pass_count}",
        "引擎: " + hashcat_icon + "  " + zip_icon + "  " + john_icon + f"  pass: {pass_count}",
        "引擎: " + hashcat_icon + " " + zip_icon + " " + john_icon + f" pass:{pass_count}",
    ]
    for candidate in candidates:
        if display_width(candidate) <= width:
            return candidate
    return fit_display_width(candidates[-1], width, pad=False)


def render_main_screen(
    config: AppConfig,
    *,
    pass_dir: Path | str | None = None,
    db_path: Path | str | None = None,
    tool_status: Mapping[str, bool] | None = None,
    config_path: Path | str | None = None,
    config_error: str | None = None,
    validation_errors: tuple[str, ...] = (),
    notice: str | None = None,
    ansi: bool | None = None,
    width: int | None = None,
    hardware_sample: Any | None = None,
    star_text: str | None = None,
    pass_count: int | None = None,
    pass_history_only: bool | None = None,
) -> str:
    status = dict(tool_status) if tool_status is not None else tool_statuses()
    if pass_count is None or pass_history_only is None:
        computed_pass_count, computed_history_only = _pass_count_info(
            pass_dir or (_project_root() / "pass"), db_path=db_path
        )
        if pass_count is None:
            pass_count = computed_pass_count
        if pass_history_only is None:
            pass_history_only = computed_history_only
    if ansi is None:
        ansi = _ansi_default()
    if width is None:
        width = _term_width()
    width = max(24, int(width))

    target_value = config.paths.target_dir
    extract_value = config.paths.extract_dir
    target_invalid = any(
        item.startswith(("目标目录", "扫描目录")) for item in validation_errors
    )
    extract_invalid = any(item.startswith("解压目录") for item in validation_errors)

    inner_width = max(1, width - 4)
    effective_star = star_text if star_text is not None else _top_star_label(db_path)
    contents: list[tuple[str, str]] = []
    contents.append(
        (
            "line",
            _title_line(config, inner_width=inner_width, ansi=ansi, star_text=effective_star),
        )
    )
    contents.append(("line", render_hardware_line(hardware_sample, inner_width, ansi)))
    contents.append(("sep", ""))
    contents.append(
        (
            "line",
            _directories_status_line(
                target_value,
                extract_value,
                scan_invalid=target_invalid,
                extract_invalid=extract_invalid,
                width=inner_width,
                ansi=ansi,
            ),
        )
    )
    contents.append(
        (
            "line",
            _engine_and_pass_line(
                status,
                pass_count,
                ansi=ansi,
                width=inner_width,
                pass_history_only=pass_history_only,
            ),
        )
    )

    display_validation_errors = [
        error for error in validation_errors if "未设置" not in error
    ]
    if config_error or display_validation_errors:
        contents.append(
            (
                "line",
                _red("⚠ 配置/目录异常，请按 [2]/[3] 重新设置目录", ansi),
            )
        )
    if config_error:
        contents.append(("line", _red(f"  {config_error}", ansi)))
    for error in display_validation_errors:
        contents.append(("line", _red(f"  {error}", ansi)))

    contents.append(("sep", ""))
    contents.append(("line", _bold("设置（按数字直接轮换/修改，自动保存）", ansi)))
    tier = config.run.performance_tier
    engine = getattr(config.run, "engine", "auto")
    deep = bool(config.run.deep_enabled)

    def dir_value(value: str) -> str:
        if not value:
            return "—"
        return value

    contents.append(
        (
            "line",
            f"[2] 扫描目录  当前: {_highlight(dir_value(target_value), ansi)}  （按 2 输入新路径；支持拖放/粘贴）",
        )
    )
    contents.append(
        (
            "line",
            f"[3] 解压目录  当前: {_highlight(dir_value(extract_value), ansi)}  （按 3 输入新路径；支持拖放/粘贴）",
        )
    )
    contents.append(
        (
            "line",
            f"[4] 性能档位  当前: {_highlight(TIER_LABELS.get(tier, tier), ansi)}  "
            f"（{_option_text(TIER_VALUES, TIER_LABELS, tier, ansi=ansi)}）",
        )
    )
    contents.append(
        (
            "line",
            f"[5] 引擎选择  当前: {_highlight(ENGINE_LABELS.get(engine, engine), ansi)}  "
            f"（{_option_text(ENGINE_VALUES, ENGINE_LABELS, engine, ansi=ansi)}）",
        )
    )
    contents.append(
        (
            "line",
            f"[6] 深挖      当前: {_highlight(DEEP_LABELS[deep], ansi)}  "
            f"（{_option_text(DEEP_VALUES, DEEP_LABELS, deep, ansi=ansi)}）",
        )
    )
    if notice:
        contents.append(("sep", ""))
        contents.append(("line", _yellow(notice, ansi)))
    contents.append(("sep", ""))
    contents.append(("line", "[7] 工具自检与诊断包"))
    contents.append(("line", "[8] 导出密码库 / 清空库内密码"))
    contents.append(("line", "[0] 退出"))
    contents.append(("sep", ""))
    contents.append(("line", _bold("[1] 开始运行（默认只跑pass）", ansi)))
    return "\n".join(_box_lines(contents, width=width, ansi=ansi))


def run_export_flow(
    *,
    project_root: Path | None = None,
    exports_dir: Path | None = None,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
    ansi: bool = False,
) -> str:
    """交互式密码库操作（选项 [8]）：导出候选库/已破解密码，或清空数据库内密码。"""
    root = project_root or _project_root()
    out_dir = exports_dir or (root / "exports")
    data_dir = root / "data"
    db_path = data_dir / "state.db"

    print_fn("请选择密码库操作：")
    print_fn("  [1] 导出整个候选密码库（segments + cold，流式原始字节保真）")
    print_fn("  [2] 导出已破解密码（solutions 去重，按明星序）")
    print_fn("  [3] 清空候选密码库（segments + cold，不影响 pass/ 原文件）")
    print_fn("  [4] 清空已破解密码（state.db solutions 表，不影响 pass/ 原文件）")
    print_fn("  [5] 清空全部库内密码（候选密码库 + 已破解密码，不影响 pass/ 原文件）")
    print_fn("  [0] 返回")
    choice = _strip_quotes(input_fn("请选择操作 [0-5]: "))
    if choice == "0" or not choice:
        return "已取消操作。"
    if choice not in ("1", "2", "3", "4", "5"):
        msg = "无效选择，已返回主界面。"
        print_fn(msg)
        return msg

    from .password_db import (
        PasswordLibrary,
        clear_candidate_library,
        export_candidate_library,
        export_solved_passwords,
        inspect_candidate_library,
    )
    from .store import StateStore

    if choice == "1":
        if not data_dir.is_dir():
            msg = "提示：候选密码库为空（data/ 不存在），未写入空文件。"
            print_fn(msg)
            return msg
        store = StateStore(db_path, readonly=True) if db_path.is_file() else None
        try:
            library = PasswordLibrary(data_dir=data_dir, store=store)

            def _progress(done: int, total: int) -> None:
                if total > 0:
                    print_fn(f"导出进度：{done}/{total} ({done * 100 // total}%)")
                else:
                    print_fn(f"导出进度：{done} 条")

            result = export_candidate_library(
                library,
                out_dir,
                progress_cb=_progress,
            )
        finally:
            if store is not None:
                store.close()
        if result.empty:
            msg = "警告：候选密码库为空，未写入空文件。"
            print_fn(msg)
            return msg
        if result.error:
            msg = f"导出中止：{result.error}"
            print_fn(msg)
            return msg
        msg = (
            f"导出完成：{result.count} 条，"
            f"{human_bytes(result.size_bytes)}（{result.size_bytes} 字节），"
            f"路径：{result.path}"
        )
        print_fn(msg)
        return msg

    if choice == "2":
        if not db_path.is_file():
            msg = "警告：尚无状态库（state.db），已破解密码为空，未写入空文件。"
            print_fn(msg)
            return msg
        with StateStore(db_path, readonly=True) as store:
            result = export_solved_passwords(store, out_dir)
        if result.empty:
            msg = "警告：已破解密码为空，未写入空文件。"
            print_fn(msg)
            return msg
        if result.error:
            msg = f"导出中止：{result.error}"
            print_fn(msg)
            return msg
        msg = (
            f"导出完成（已破解）：{result.count} 条，"
            f"{human_bytes(result.size_bytes)}（{result.size_bytes} 字节），"
            f"路径：{result.path}"
        )
        print_fn(msg)
        return msg

    if choice == "3":
        cand_stats = {"entries": 0, "files": 0, "db_segments": 0}
        if data_dir.is_dir() or db_path.is_file():
            ro_store = StateStore(db_path, readonly=True) if db_path.is_file() else None
            try:
                cand_stats = inspect_candidate_library(
                    PasswordLibrary(data_dir=data_dir, store=ro_store)
                )
            finally:
                if ro_store is not None:
                    ro_store.close()
        if cand_stats["files"] <= 0 and cand_stats["db_segments"] <= 0 and cand_stats.get("pass_count", 0) <= 0:
            msg = "提示：候选密码库已为空，无需清空。"
            print_fn(msg)
            return msg
        print_fn(
            _red(
                "警告：此操作将清空数据库内的候选密码库（含库内 pass 候选、segments / cold / 索引），"
                "不影响 pass/ 与 inbox/ 原文件；清空后下次运行将从 pass/ 文件重新导入。",
                ansi,
            )
        )
        print_fn(
            f"  待清空：库内 pass {cand_stats.get('pass_count', 0)} 条，"
            f"约 {cand_stats['entries']} 条候选，"
            f"{cand_stats['files']} 个数据文件，"
            f"{cand_stats['db_segments']} 条 segments 表记录。"
        )
        confirm = _strip_quotes(input_fn("确认清空候选密码库? [y/N]: ")).lower()
        if confirm not in ("y", "yes", "是"):
            msg = "已取消清空候选密码库。"
            print_fn(msg)
            return msg
        rw_store = StateStore(db_path) if db_path.is_file() else None
        try:
            res = clear_candidate_library(
                PasswordLibrary(data_dir=data_dir, store=rw_store),
                backup_store=True,
            )
        finally:
            if rw_store is not None:
                rw_store.close()
        if res.error:
            msg = res.error
            print_fn(msg)
            return msg
        parts = [
            f"已清空候选密码库：移除 {res.removed_files} 个数据文件（约 {res.removed_entries} 条）"
        ]
        if res.removed_db_rows > 0:
            parts.append(f"清理 segments 表 {res.removed_db_rows} 条")
        if res.backup_path is not None:
            parts.append(f"备份：{res.backup_path.name}")
        msg = "，".join(parts) + "。"
        print_fn(msg)
        return msg

    if choice == "4":
        if not db_path.is_file():
            msg = "提示：尚无状态库（state.db），已破解密码为空，无需清空。"
            print_fn(msg)
            return msg
        with StateStore(db_path, readonly=True) as ro_store:
            sol_counts = ro_store.count_solutions()
        if sol_counts["rows"] <= 0:
            msg = "提示：数据库内已破解密码为空，无需清空。"
            print_fn(msg)
            return msg
        print_fn(
            _red(
                "警告：此操作将清空 state.db 中的全部已破解密码（solutions 表），"
                "明星密码榜与已破解直查缓存将归零；不影响 pass/ 原文件与已解压文件。",
                ansi,
            )
        )
        print_fn(
            f"  待清空：{sol_counts['rows']} 条已破解记录"
            f"（去重 {sol_counts['distinct_passwords']} 个密码）；清空前将自动备份 state.db。"
        )
        confirm = _strip_quotes(input_fn("确认清空已破解密码? [y/N]: ")).lower()
        if confirm not in ("y", "yes", "是"):
            msg = "已取消清空已破解密码。"
            print_fn(msg)
            return msg
        with StateStore(db_path) as rw_store:
            res = rw_store.clear_solutions(backup=True)
        parts = [
            f"已清空已破解密码：{res['deleted_rows']} 条记录"
            f"（去重 {res['deleted_distinct_passwords']} 个）"
        ]
        if int(res.get("reset_to_ready", 0) or 0) > 0:
            parts.append(f"未解压加密包已退回待破解 {res['reset_to_ready']} 个")
        if res.get("backup_path"):
            parts.append(f"备份：{Path(str(res['backup_path'])).name}")
        msg = "，".join(parts) + "。"
        print_fn(msg)
        return msg

    # choice == "5": 清空全部库内密码（候选密码库 + 已破解密码）
    cand_stats = {"entries": 0, "files": 0, "db_segments": 0}
    sol_counts = {"rows": 0, "distinct_passwords": 0}
    if data_dir.is_dir() or db_path.is_file():
        ro_store = StateStore(db_path, readonly=True) if db_path.is_file() else None
        try:
            cand_stats = inspect_candidate_library(
                PasswordLibrary(data_dir=data_dir, store=ro_store)
            )
            if ro_store is not None:
                sol_counts = ro_store.count_solutions()
        finally:
            if ro_store is not None:
                ro_store.close()
    cand_empty = (
        cand_stats["files"] <= 0
        and cand_stats["db_segments"] <= 0
        and cand_stats.get("pass_count", 0) <= 0
    )
    sol_empty = sol_counts["rows"] <= 0
    if cand_empty and sol_empty:
        msg = "提示：候选密码库与已破解密码均为空，无需清空。"
        print_fn(msg)
        return msg
    print_fn(
        _red(
            "警告：此操作将清空数据库内的全部密码（含库内 pass 候选、候选密码库与 state.db solutions 表），"
            "不影响 pass/、inbox/ 原文件与已解压文件；清空后下次运行将从 pass/ 文件重新导入。",
            ansi,
        )
    )
    print_fn(
        f"  候选密码库：库内 pass {cand_stats.get('pass_count', 0)} 条，"
        f"约 {cand_stats['entries']} 条（{cand_stats['files']} 个数据文件，"
        f"{cand_stats['db_segments']} 条 segments 记录）"
    )
    print_fn(
        f"  已破解密码：{sol_counts['rows']} 条记录（去重 {sol_counts['distinct_passwords']} 个密码）"
    )
    confirm = _strip_quotes(input_fn("确认清空全部库内密码? [y/N]: ")).lower()
    if confirm not in ("y", "yes", "是"):
        msg = "已取消清空全部库内密码。"
        print_fn(msg)
        return msg

    backup_name: str | None = None
    sol_res: dict[str, Any] = {
        "deleted_rows": 0,
        "deleted_distinct_passwords": 0,
        "reset_to_ready": 0,
        "backup_path": None,
    }
    rw_store = StateStore(db_path) if db_path.is_file() else None
    try:
        if rw_store is not None and not sol_empty:
            sol_res = rw_store.clear_solutions(backup=True)
            if sol_res.get("backup_path"):
                backup_name = Path(str(sol_res["backup_path"])).name
        cand_res = clear_candidate_library(
            PasswordLibrary(data_dir=data_dir, store=rw_store),
            backup_store=(backup_name is None),
        )
        if backup_name is None and cand_res.backup_path is not None:
            backup_name = cand_res.backup_path.name
    finally:
        if rw_store is not None:
            rw_store.close()
    if cand_res.error:
        msg = cand_res.error
        print_fn(msg)
        return msg
    parts = [
        f"已清空全部库内密码：已破解 {sol_res['deleted_rows']} 条"
        f"（去重 {sol_res['deleted_distinct_passwords']} 个）",
        f"候选库文件 {cand_res.removed_files} 个（约 {cand_res.removed_entries} 条）",
    ]
    if cand_res.removed_db_rows > 0:
        parts.append(f"segments 表 {cand_res.removed_db_rows} 条")
    if int(sol_res.get("reset_to_ready", 0) or 0) > 0:
        parts.append(f"未解压加密包已退回待破解 {sol_res['reset_to_ready']} 个")
    if backup_name:
        parts.append(f"备份：{backup_name}")
    msg = "，".join(parts) + "。"
    print_fn(msg)
    return msg


def _is_dir_writable(path: Path) -> bool:
    try:
        probe = path / ".archrecover_write_probe"
        probe.write_bytes(b"ok")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _dim(text: str, ansi: bool) -> str:
    return _DIM + text + _RESET if ansi else text


def _bold_cyan(text: str, ansi: bool) -> str:
    return _BOLD_CYAN + text + _RESET if ansi else text


def _next_value(current: Any, values: tuple[Any, ...]) -> Any:
    try:
        index = values.index(current)
    except ValueError:
        return values[0]
    return values[(index + 1) % len(values)]


def _save_config(
    new_config: AppConfig,
    config_path: Path,
    print_fn: Callable[[str], None],
) -> AppConfig | None:
    try:
        save_config(new_config, config_path)
    except ArchRecoverError as exc:
        print_fn(f"保存失败 [{exc.code}]：{exc.message}")
        return None
    return new_config


def _cycle_setting(
    config: AppConfig,
    config_path: Path,
    choice: str,
    *,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
    ansi: bool,
) -> tuple[AppConfig, str | None]:
    if choice == "4":
        current = config.run.performance_tier
        value = _next_value(current, TIER_VALUES)
        new_config = replace(config, run=replace(config.run, performance_tier=value))
        saved = _save_config(new_config, config_path, print_fn)
        if saved is None:
            return config, "保存失败，档位保持原值"
        notice = "性能档位已保存：" + TIER_LABELS.get(value, value) + "档"
        print_fn(notice)
        return saved, notice
    if choice == "5":
        current = getattr(config.run, "engine", "auto")
        value = _next_value(current, ENGINE_VALUES)
        new_config = replace(config, run=replace(config.run, engine=value))
        saved = _save_config(new_config, config_path, print_fn)
        if saved is None:
            return config, "保存失败，引擎保持原值"
        notice = "引擎选择已保存：" + ENGINE_LABELS.get(value, value) + f"({value})"
        print_fn(notice)
        return saved, notice
    if choice == "6":
        value = not bool(config.run.deep_enabled)
        new_config = replace(config, run=replace(config.run, deep_enabled=value))
        saved = _save_config(new_config, config_path, print_fn)
        if saved is None:
            return config, "保存失败，深挖保持原值"
        notice = "深挖设置已保存：" + ("已开启" if value else "未开启")
        print_fn(notice)
        return saved, notice
    return config, None


def _show_recent(label: str, recent: tuple[str, ...], print_fn: Callable[[str], None]) -> None:
    if not recent:
        return
    print_fn(f"{label}最近目录（输入编号可直接选择）:")
    for index, item in enumerate(recent, start=1):
        print_fn(f"  {index}. {item}")


def _edit_directory_inline(
    field_name: str,
    config: AppConfig,
    config_path: Path,
    *,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
    ansi: bool,
) -> tuple[AppConfig, str | None]:
    is_scan = field_name == "scan"
    label = "扫描目录" if is_scan else "解压目录"
    current = config.paths.target_dir if is_scan else config.paths.extract_dir
    recent = (
        config.paths.recent_target_dirs
        if is_scan
        else config.paths.recent_extract_dirs
    )
    print_fn(
        f"{label}输入（回车保持当前，0 取消返回；支持拖放/粘贴，自动去掉首尾引号与空格"
        + (f"；输入 1-{len(recent)} 选择最近目录" if recent else "")
        + "）"
    )
    _show_recent(label, recent, print_fn)
    while True:
        raw = input_fn(f"{label} > ")
        value = _strip_quotes(raw)
        if not value:
            notice = f"{label}保持不变。"
            print_fn(notice)
            return config, notice
        if value == "0":
            notice = f"已取消修改{label}。"
            print_fn(notice)
            return config, notice
        if value.isdigit() and recent:
            number = int(value)
            if 1 <= number <= len(recent):
                value = recent[number - 1]
        path = Path(value)
        if not is_scan and not path.exists():
            answer = _strip_quotes(
                input_fn(f"解压目录不存在：{value}，是否创建? [y/N]: ")
            ).lower()
            if answer not in ("y", "yes", "是"):
                notice = "未创建目录，未修改解压目录。"
                print_fn(notice)
                return config, notice
            try:
                path.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                print_fn(_red(f"创建目录失败：{exc}", ansi))
                continue
        errors, warnings = validate_directory_input(value, label)
        for warning in warnings:
            print_fn(_yellow("警告：" + warning, ansi))
        if errors:
            for error in errors:
                print_fn(_red("错误：" + error, ansi))
            print_fn("未保存，请重新输入（回车保持，0 取消）。")
            continue
        try:
            usage = shutil.disk_usage(Path(value))
            print_fn(
                f"{label}校验通过：可写，剩余空间={human_bytes(usage.free)}"
            )
        except OSError:
            pass
        other = config.paths.extract_dir if is_scan else config.paths.target_dir
        candidate_target = value if is_scan else other
        candidate_extract = other if is_scan else value
        if candidate_target and candidate_extract:
            same = _inside_or_same(candidate_extract, candidate_target) and _inside_or_same(
                candidate_target, candidate_extract
            )
            nested = _inside_or_same(candidate_extract, candidate_target)
            if same or nested:
                if same:
                    reason = "扫描目录与解压目录相同（存在重复扫描风险）"
                else:
                    reason = "解压目录位于扫描目录内部（存在重复扫描风险）"
                print_fn(
                    _yellow(
                        f"警告：{reason}：扫描={candidate_target} 解压={candidate_extract}。",
                        ansi,
                    )
                )
                answer = _strip_quotes(input_fn("仍要继续保存? [y/N]: ")).lower()
                if answer not in ("y", "yes", "是"):
                    notice = "已取消保存，目录保持不变。"
                    print_fn(notice)
                    return config, notice
        new_paths = replace(
            config.paths,
            target_dir=value if is_scan else config.paths.target_dir,
            extract_dir=config.paths.extract_dir if is_scan else value,
            recent_target_dirs=(
                _remember(config.paths.recent_target_dirs, value)
                if is_scan
                else config.paths.recent_target_dirs
            ),
            recent_extract_dirs=(
                config.paths.recent_extract_dirs
                if is_scan
                else _remember(config.paths.recent_extract_dirs, value)
            ),
        )
        new_config = replace(config, paths=new_paths)
        saved = _save_config(new_config, config_path, print_fn)
        if saved is None:
            return config, "目录保存失败，保持原值"
        notice = "目录设置已保存（原子写入 config.toml）。"
        print_fn(notice)
        return saved, notice


SELFCHECK_ANIMATION_SECONDS = 0.15
SELFCHECK_LINE_SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def _render_selfcheck_screen(
    items: list[dict[str, Any]],
    *,
    width: int,
    ansi: bool,
    spinner_index: int,
    footer: str = "",
) -> str:
    sep = _CYAN + "═" * width + _RESET if ansi else "═" * width
    title = _bold_cyan("工具自检与诊断包", ansi)
    lines = [fit_display_width(title, width, pad=True), sep]
    spinner = SELFCHECK_LINE_SPINNER[spinner_index % len(SELFCHECK_LINE_SPINNER)]
    dots = "." * (1 + (spinner_index % 5))
    for item in items:
        name = str(item.get("name") or "")
        status = str(item.get("status") or "pending")
        detail = str(item.get("detail") or "")
        if status == "pending":
            text = _dim(f"· {name}  等待检查", ansi)
        elif status == "running":
            text = _cyan(f"{spinner} {name}  正在检查{dots}", ansi)
        else:
            marker = "✓" if status == "ok" else "✗"
            prefix = f"{marker} {name}  "
            available = max(4, width - display_width(prefix))
            shown = middle_truncate(detail, available) if display_width(detail) > available else detail
            plain = (prefix + shown).rstrip()
            if status == "ok":
                text = ("\x1b[32m" + plain + _RESET) if ansi else plain
            else:
                text = _red(plain, ansi)
        lines.append(fit_display_width(text, width, pad=True))
    lines.append(sep)
    if footer:
        lines.append(fit_display_width(_bold(footer, ansi), width, pad=True))
    return "\n".join(lines)


def _selfcheck_fixture(project_root: Path) -> tuple[bool, str]:
    try:
        result = run_self_check(
            project_root / "fixtures",
            project_root / "data",
            force=False,
        )
    except (ArchRecoverError, OSError) as exc:
        return False, f"自检异常：{exc}"
    if result.ok:
        mode = "缓存命中" if result.cached else "实测"
        return True, f"通过（{mode}）耗时 {result.elapsed_seconds:.1f}s 共 {len(result.checks)} 步"
    return False, f"失败：{result.failed_step or '未知步骤'}"


def _selfcheck_diagnose(
    config: AppConfig, project_root: Path, output_dir: Path
) -> tuple[bool, str]:
    logs_root = project_root / "logs"
    run_dir = _find_latest_run_dir(logs_root)
    if run_dir is None:
        return False, f"尚无运行日志（{logs_root}），未生成诊断包"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output = output_dir / f"archrecover-diagnose-{stamp}.zip"
    try:
        result = build_diagnose_zip(
            run_dir,
            output,
            config=config,
            tool_versions=_read_tool_versions(),
        )
    except (OSError, ArchRecoverError) as exc:
        return False, f"生成失败：{exc}"
    return True, f"已生成 {result}"


def run_selfcheck_screen(
    config: AppConfig,
    *,
    project_root: Path | str | None = None,
    output_dir: Path | str | None = None,
    print_fn: Callable[[str], None] = print,
    wait_key_fn: Callable[[], None] | None = None,
    ansi: bool | None = None,
    width_fn: Callable[[], int] | None = None,
    on_frame: Callable[[str], None] | None = None,
    min_animation_seconds: float = SELFCHECK_ANIMATION_SECONDS,
) -> dict[str, Any]:
    """自检逐项检查屏：spinner 省略号动画、逐项点亮、失败标红、按键返回。"""
    root = Path(project_root) if project_root is not None else _project_root()
    out_dir = Path(output_dir) if output_dir is not None else Path.cwd()
    use_ansi = _ansi_default() if ansi is None else bool(ansi)
    read_width = width_fn or _term_width

    def check_hashcat() -> tuple[bool, str]:
        from .adapters import HashcatAdapter
        from .tool_manifest import HASHCAT_EXE

        if not HASHCAT_EXE.is_file():
            return False, f"未找到 {HASHCAT_EXE}"
        try:
            version = HashcatAdapter().version()
        except (ArchRecoverError, OSError) as exc:
            return False, f"版本读取失败：{exc}"
        return True, f"{version}  {HASHCAT_EXE}"

    def check_sevenzip() -> tuple[bool, str]:
        from .adapters import detect_seven_zip_selection

        try:
            selection = detect_seven_zip_selection()
        except (ArchRecoverError, OSError) as exc:
            return False, f"检测失败：{exc}"
        if not selection.present:
            reason = selection.reason or "原版与 ZS 均缺失"
            return False, f"未找到可用的 7z.exe：{reason}"
        return True, f"{selection.display_name}  {selection.exe_path}"

    def check_john() -> tuple[bool, str]:
        from .adapters import JohnAdapter
        from .tool_manifest import JOHN_EXE

        if not JOHN_EXE.is_file():
            return False, f"未找到 {JOHN_EXE}"
        try:
            version = JohnAdapter().version()
        except (ArchRecoverError, OSError) as exc:
            return False, f"版本读取失败：{exc}"
        return True, f"{version}  {JOHN_EXE}"

    checks: list[tuple[str, Callable[[], tuple[bool, str]]]] = [
        ("hashcat", check_hashcat),
        ("7-Zip", check_sevenzip),
        ("John", check_john),
        ("fixture 自检", lambda: _selfcheck_fixture(root)),
        ("诊断包", lambda: _selfcheck_diagnose(config, root, out_dir)),
    ]
    items: list[dict[str, Any]] = [
        {"name": name, "status": "pending", "detail": ""} for name, _fn in checks
    ]
    frame_index = {"value": 0}

    def draw(footer: str = "") -> str:
        width = max(24, int(read_width()))
        frame = _render_selfcheck_screen(
            items,
            width=width,
            ansi=use_ansi,
            spinner_index=frame_index["value"],
            footer=footer,
        )
        frame_index["value"] += 1
        if on_frame is not None:
            on_frame(frame)
        if use_ansi:
            print_fn("\x1b[H\x1b[2J" + frame)
        return frame

    def animate_current() -> None:
        if use_ansi:
            draw()

    for index, (name, check_fn) in enumerate(checks):
        item = items[index]
        item["status"] = "running"
        result_box: dict[str, Any] = {}

        def runner(fn: Callable[[], tuple[bool, str]] = check_fn, box: dict[str, Any] = result_box) -> None:
            try:
                box["result"] = fn()
            except Exception as exc:  # 单项异常也要落成失败项而不是崩溃
                box["result"] = (False, f"{type(exc).__name__}: {exc}")

        thread = threading.Thread(
            target=runner, name=f"selfcheck-{name}", daemon=True
        )
        thread.start()
        started = time.monotonic()
        while thread.is_alive() or (time.monotonic() - started) < float(min_animation_seconds):
            animate_current()
            if use_ansi:
                time.sleep(0.05)
            else:
                time.sleep(0.01)
        thread.join(timeout=1.0)
        ok, detail = result_box.get("result", (False, "检查线程未返回结果"))
        item["status"] = "ok" if ok else "fail"
        item["detail"] = str(detail)
        if use_ansi:
            draw()
        else:
            marker = "✓" if ok else "✗"
            print_fn(f"{marker} {name}  {detail}".rstrip())

    final_frame = draw(footer="按任意键返回主界面")
    if wait_key_fn is None:
        _wait_any_key()
    else:
        wait_key_fn()
    return {"ok": all(item["status"] == "ok" for item in items), "items": items, "frame": final_frame}


def _run_selfcheck_and_diagnose(
    config: AppConfig,
    *,
    print_fn: Callable[[str], None],
) -> None:
    """兼容旧入口：走新的逐项检查屏。"""
    run_selfcheck_screen(
        config,
        project_root=_project_root(),
        output_dir=Path.cwd(),
        print_fn=print_fn,
    )


def _draw_panel(screen: str, *, ansi: bool, print_fn: Callable[[str], None]) -> None:
    if ansi:
        print_fn("\x1b[H\x1b[2J" + screen)
    else:
        print_fn(screen)


class _MenuHardwareThread(threading.Thread):
    """主界面等输入时的独立硬件采样线程；渲染只读最新缓存。"""

    def __init__(
        self,
        holder: dict[str, Any],
        stop_event: threading.Event,
        *,
        interval: float = 1.0,
    ) -> None:
        super().__init__(name="archrecover-menu-hw", daemon=True)
        self.holder = holder
        self.stop_event = stop_event
        self.interval = float(interval)

    def run(self) -> None:
        from .hardware import HardwareSampler

        sampler = HardwareSampler()
        try:
            while not self.stop_event.is_set():
                try:
                    self.holder["sample"] = sampler.sample()
                except Exception:
                    pass
                self.stop_event.wait(self.interval)
        finally:
            try:
                sampler.close()
            except Exception:
                pass


def _console_interactive(input_fn: Any) -> bool:
    if input_fn is not input:
        return False
    if os.name != "nt":
        return False
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (OSError, ValueError):
        return False


def _poll_console_key() -> str | None:
    try:
        import msvcrt

        if not msvcrt.kbhit():
            return None
        return msvcrt.getwch()
    except (OSError, ImportError):
        return None


def _wait_any_key() -> None:
    if os.name == "nt":
        try:
            if sys.stdin.isatty():
                import msvcrt

                msvcrt.getwch()
                return
        except (OSError, ImportError):
            pass
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass


def _console_choice_loop(
    render_fn: Callable[[], None],
    *,
    poll_fn: Callable[[], str | None] = _poll_console_key,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    redraw_interval: float = 1.0,
) -> str:
    """等主界面按键：非阻塞轮询、定时重绘，按键立即返回不迟滞。"""
    last_redraw = monotonic_fn()
    render_fn()
    while True:
        key = poll_fn()
        if key is not None:
            if key == "\x03":
                raise KeyboardInterrupt
            if key in ("\r", "\n", "\x00", "\x08"):
                continue
            if key.isprintable():
                return key
            continue
        now = monotonic_fn()
        if now - last_redraw >= redraw_interval:
            render_fn()
            last_redraw = now
        sleep_fn(0.02)


def run_menu(
    config_path: Path | str | None = None,
    *,
    pass_dir: Path | str | None = None,
    db_path: Path | str | None = None,
    run_callback: Callable[[AppConfig, threading.Event], Any] | None = None,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
    tool_status_fn: Callable[[], Mapping[str, bool]] | None = None,
    ansi: bool | None = None,
    poll_key_fn: Callable[[], str | None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    monotonic_fn: Callable[[], float] | None = None,
    redraw_interval: float = 1.0,
) -> int:
    path = Path(config_path) if config_path is not None else _project_root() / "config.toml"
    pass_path = Path(pass_dir) if pass_dir is not None else _project_root() / "pass"
    if run_callback is None:
        from .cli import menu_run_callback

        def default_run(config: AppConfig, cancel_event: threading.Event) -> Any:
            return menu_run_callback(
                config,
                cancel_event,
                input_fn=input_fn,
                print_fn=print_fn,
            )

        effective_run = default_run
    else:
        effective_run = run_callback
    config, config_error = _load_menu_config(path, print_fn)
    status_fn = tool_status_fn or tool_statuses
    use_ansi = _ansi_default() if ansi is None else bool(ansi)
    notice: str | None = None
    console_mode = _console_interactive(input_fn) or poll_key_fn is not None
    screen_cache = _MainScreenCache()
    hw_holder: dict[str, Any] = {"sample": None}
    hw_stop = threading.Event()
    hw_thread: threading.Thread | None = None
    if console_mode:
        hw_thread = _MenuHardwareThread(hw_holder, hw_stop, interval=1.0)
        hw_thread.start()

    renderer = DiffRenderer(use_alt_screen=True) if (use_ansi and console_mode) else None
    if renderer is not None:
        print_fn(renderer.enter())
    try:
        while True:
            try:
                validation_errors: tuple[str, ...] = ()
                if config.paths.target_dir or config.paths.extract_dir:
                    validation = validate_directories(config)
                    validation_errors = validation.errors

                def draw_main() -> None:
                    screen_cache.ensure(status_fn, pass_path, db_path)
                    screen = render_main_screen(
                        config,
                        pass_dir=pass_path,
                        db_path=db_path,
                        tool_status=screen_cache.tool_status,
                        config_path=path,
                        config_error=config_error,
                        validation_errors=validation_errors,
                        notice=notice,
                        ansi=use_ansi,
                        width=_term_width(),
                        hardware_sample=hw_holder.get("sample"),
                        star_text=screen_cache.star_text,
                        pass_count=screen_cache.pass_count,
                        pass_history_only=screen_cache.pass_history_only,
                    )
                    if renderer is not None:
                        diff_seq = renderer.render_diff(screen, width=_term_width())
                        if diff_seq:
                            print_fn(diff_seq)
                    else:
                        _draw_panel(screen, ansi=use_ansi, print_fn=print_fn)

                if console_mode:
                    def draw_main_with_prompt() -> None:
                        draw_main()
                        if renderer is None:
                            print_fn("请选择 [0-8]: ")

                    choice_raw = _console_choice_loop(
                        draw_main_with_prompt,
                        poll_fn=poll_key_fn or _poll_console_key,
                        sleep_fn=sleep_fn or time.sleep,
                        monotonic_fn=monotonic_fn or time.monotonic,
                        redraw_interval=redraw_interval,
                    )
                else:
                    draw_main()
                    choice_raw = input_fn("请选择 [0-8]: ")
            except EOFError:
                if renderer is not None:
                    print_fn(renderer.exit())
                print_fn("输入已结束，退出。")
                return 0
            except KeyboardInterrupt:
                if renderer is not None:
                    print_fn(renderer.exit())
                print_fn("\n已退出。")
                return 0
            notice = None
            choice = _strip_quotes(choice_raw)
            # 按键操作完成后缓存失效：配置变更/子菜单返回/运行结束返回都会重算；
            # 等待按键期间的定时重绘只重画，不重跑工具探测/pass 读取/查库。
            screen_cache.invalidate()
            if choice == "0":
                if renderer is not None:
                    print_fn(renderer.exit())
                print_fn("已退出。")
                return 0
            if choice == "1":
                if not config.paths.target_dir or not config.paths.extract_dir:
                    message = (
                        "提示：尚未设置扫描目录或解压目录，请先选择 [2] 修改目录"
                        "（[3] 修改解压目录），再开始运行。"
                    )
                    print_fn(message)
                    notice = message
                    continue
                target_path = Path(config.paths.target_dir)
                extract_path = Path(config.paths.extract_dir)
                if not target_path.is_dir():
                    message = f"提示：扫描目录不存在或不可访问：{target_path}，请先按 [2] 重新设置。"
                    print_fn(message)
                    notice = message
                    continue
                if not extract_path.exists():
                    if renderer is not None:
                        print_fn(renderer.exit())
                    ans = _strip_quotes(
                        input_fn(f"解压目录不存在：{extract_path}，是否立即创建？[y/N]: ")
                    ).lower()
                    if ans in ("y", "yes", "1"):
                        try:
                            extract_path.mkdir(parents=True, exist_ok=True)
                        except OSError as exc:
                            message = f"提示：创建解压目录失败（{exc}），请按 [3] 重新设置。"
                            print_fn(message)
                            notice = message
                            if renderer is not None:
                                print_fn(renderer.enter())
                            continue
                    else:
                        message = "提示：解压目录不存在，已取消启动。请按 [3] 重新设置或同意创建。"
                        print_fn(message)
                        notice = message
                        if renderer is not None:
                            print_fn(renderer.enter())
                        continue
                    if renderer is not None:
                        print_fn(renderer.enter())
                if not extract_path.is_dir() or not _is_dir_writable(extract_path):
                    message = f"提示：解压目录不可写：{extract_path}，请按 [3] 重新设置。"
                    print_fn(message)
                    notice = message
                    continue
                # 重新校验（可能刚创建了解压目录）
                validation_errors = validate_directories(config).errors
                if validation_errors:
                    message = "提示：当前扫描/解压目录校验失败，请先按 [2]/[3] 重新设置目录。"
                    print_fn(message)
                    notice = message
                    continue
                if not bool(config.run.deep_enabled):
                    _db_pass_n = count_pass_candidates(pass_path)
                    _file_pass_n = 0
                    if pass_path.is_dir():
                        try:
                            from .candidates import PassBook

                            _file_pass_n = int(PassBook(pass_path).sync().candidate_count)
                        except (OSError, ValueError):
                            _file_pass_n = 0
                    if _db_pass_n == 0 and _file_pass_n == 0:
                        message = (
                            f"提示：深挖未开启且 pass 密码本为空且库内无 pass 候选（{pass_path}），"
                            "请先向 pass/ 添加密码或开启 [6] 深挖后再开始运行。"
                        )
                        print_fn(message)
                        notice = message
                        continue
                if renderer is not None:
                    print_fn(renderer.exit())
                cancel_event = threading.Event()
                try:
                    effective_run(config, cancel_event)
                except KeyboardInterrupt:
                    cancel_event.set()
                    print_fn("已中断本轮运行，返回主界面。")
                except (ArchRecoverError, OSError) as exc:
                    print_fn("运行失败：" + str(exc))
                except Exception as exc:
                    print_fn(f"运行异常：{type(exc).__name__}: {exc}")
                else:
                    print_fn("本轮结束，返回主界面。")
                if renderer is not None:
                    print_fn(renderer.enter())
                continue
            if choice == "2":
                try:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    config, notice = _edit_directory_inline(
                        "scan",
                        config,
                        path,
                        input_fn=input_fn,
                        print_fn=print_fn,
                        ansi=use_ansi,
                    )
                    config_error = None if notice and "已保存" in notice else config_error
                    if renderer is not None:
                        print_fn(renderer.enter())
                except KeyboardInterrupt:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("\n已退出。")
                    return 0
                except EOFError:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("输入已结束，退出。")
                    return 0
                continue
            if choice == "3":
                try:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    config, notice = _edit_directory_inline(
                        "extract",
                        config,
                        path,
                        input_fn=input_fn,
                        print_fn=print_fn,
                        ansi=use_ansi,
                    )
                    config_error = None if notice and "已保存" in notice else config_error
                    if renderer is not None:
                        print_fn(renderer.enter())
                except KeyboardInterrupt:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("\n已退出。")
                    return 0
                except EOFError:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("输入已结束，退出。")
                    return 0
                continue
            if choice in ("4", "5", "6"):
                try:
                    config, notice = _cycle_setting(
                        config,
                        path,
                        choice,
                        input_fn=input_fn,
                        print_fn=print_fn,
                        ansi=use_ansi,
                    )
                except KeyboardInterrupt:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("\n已退出。")
                    return 0
                except EOFError:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("输入已结束，退出。")
                    return 0
                continue
            if choice == "7":
                try:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    run_selfcheck_screen(
                        config,
                        project_root=_project_root(),
                        output_dir=Path.cwd(),
                        print_fn=print_fn,
                        ansi=use_ansi,
                    )
                    if renderer is not None:
                        print_fn(renderer.enter())
                except KeyboardInterrupt:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("\n已退出。")
                    return 0
                except EOFError:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("输入已结束，退出。")
                    return 0
                continue
            if choice == "8":
                try:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    notice = run_export_flow(
                        project_root=_project_root(),
                        input_fn=input_fn,
                        print_fn=print_fn,
                        ansi=use_ansi,
                    )
                    if renderer is not None:
                        print_fn(renderer.enter())
                except KeyboardInterrupt:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("\n已退出。")
                    return 0
                except EOFError:
                    if renderer is not None:
                        print_fn(renderer.exit())
                    print_fn("输入已结束，退出。")
                    return 0
                continue
            print_fn("无效选择，请输入 0-8。")
    finally:
        if renderer is not None:
            print_fn(renderer.exit())
        if hw_thread is not None:
            hw_stop.set()
            hw_thread.join(timeout=2.0)


__all__ = [
    "count_pass_candidates",
    "tool_statuses",
    "render_main_screen",
    "validate_directory_input",
    "run_menu",
    "run_export_flow",
    "run_selfcheck_screen",
]
