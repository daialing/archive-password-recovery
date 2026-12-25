"""archrecover CLI：主界面菜单、默认/深挖运行、诊断包与帮助。

无命令行参数启动进入主界面（不询问目录）；带参数启动跳过菜单直接运行。
运行期间 worker / 渲染 / 硬件采样三线程分离：渲染线程固定 10fps（0.1s/帧）原地重绘，
只读结构化快照；硬件采样独立线程；工位不直接 print、不存 ANSI 字符串。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Sequence

from . import __version__
from .config import (
    AppConfig,
    apply_cli_overrides,
    default_config,
    default_config_path,
    first_run_setup,
    load_config,
    load_or_create_config,
)
from .diagnostics import build_diagnose_zip
from .errors import ArchRecoverError
from .events import EventBus, WarningRaised
from .hardware import (
    AutoDowngradeController,
    HardwareSampler,
    MODE_LABELS,
    RuntimeControl,
    tier_parameters_for,
)
from .runlog import RunLog
from .scheduler import Scheduler
from .selfcheck import run_self_check
from .store import StateStore, default_db_path
from .terminal import (
    DiffRenderer,
    KeyboardController,
    TerminalDashboard,
    TerminalState,
    _terminal_height,
    _terminal_width,
    format_prompt_block,
    format_run_summary,
    human_bytes,
)

_RUN_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}(?:-\d+)?$")
RENDER_INTERVAL_SECONDS = 0.1  # 固定 10fps，写死，不做菜单或配置项


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="archrecover",
        description="批量压缩包密码恢复编排器（默认只跑 pass/ 用户密码本，深挖需 --deep 显式开启）",
    )
    parser.add_argument("--version", action="version", version="archrecover " + __version__)
    parser.add_argument("--config", type=Path, default=None, help="指定 config.toml 路径")
    parser.add_argument("--target", type=Path, default=None, help="本次运行目标目录（覆盖配置，不回写）")
    parser.add_argument("--extract", type=Path, default=None, help="本次运行解压目录（覆盖配置，不回写）")
    parser.add_argument("--tier", choices=("eco", "balanced", "max"), default=None, help="本次运行性能档位")
    parser.add_argument("--deep", action="store_true", default=None, help="本次运行显式开启深挖层（不写回配置）")
    parser.add_argument("--budget", type=int, default=None, help="深挖层时间预算秒（0 为不限）")
    parser.add_argument(
        "--nested-policy",
        choices=("strip_same_root", "keep", "flatten"),
        default=None,
        help="目录整理策略",
    )
    parser.add_argument(
        "--engine",
        choices=("auto", "direct", "hashcat"),
        default=None,
        help="密码恢复引擎（默认 auto）",
    )
    parser.add_argument("--clue", action="append", default=[], help="深挖线索碎片（可重复）")
    parser.add_argument("--skip-selfcheck", action="store_true", help="本次跳过启动自检")
    parser.add_argument("--save-config", action="store_true", help="已废弃：命令行覆盖只影响本次运行，不写回持久配置")
    parser.add_argument("--logs-dir", type=Path, default=None, help="日志根目录")
    parser.add_argument("--run-dir", type=Path, default=None, help="指定要诊断的运行日志目录")
    parser.add_argument("--diagnose", action="store_true", help="生成脱敏诊断 zip")
    parser.add_argument("--cleanup-duplicates", action="store_true", help="一次性合并清理 state.db 中的历史重复登记行（清理前自动备份）")
    parser.add_argument("--output", type=Path, default=None, help="诊断 zip 输出路径")
    return parser


def _project_root() -> Path:
    return default_config_path().parent


def _load_cli_config(path: Path | None) -> AppConfig:
    if path is None:
        default_path = default_config_path()
        if default_path.exists():
            return load_config(default_path)
        return default_config()
    return load_config(path)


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


def _run_diagnose(args: argparse.Namespace, config: AppConfig) -> int:
    logs_root = args.logs_dir if args.logs_dir is not None else _project_root() / "logs"
    run_dir = args.run_dir if args.run_dir is not None else _find_latest_run_dir(logs_root)
    if run_dir is None or not run_dir.is_dir():
        print("无法生成诊断包：未找到运行日志目录（可用 --run-dir 指定）", file=sys.stderr)
        return 1
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output = (
        args.output
        if args.output is not None
        else Path.cwd() / ("archrecover-diagnose-" + stamp + ".zip")
    )
    try:
        result = build_diagnose_zip(
            run_dir,
            output,
            config=config,
            tool_versions=_read_tool_versions(),
        )
    except (OSError, ArchRecoverError) as exc:
        print("诊断包生成失败：" + str(exc), file=sys.stderr)
        return 1
    print(str(result))
    return 0


def _prepare_run_config(args: argparse.Namespace) -> AppConfig:
    explicit = args.config is not None
    config_path = args.config if explicit else default_config_path()
    if not config_path.exists():
        if explicit:
            raise ArchRecoverError(
                "配置文件不存在：" + str(config_path),
                code="CONFIG_NOT_FOUND",
            )
        if args.target is not None and args.extract is not None:
            config = load_or_create_config(
                config_path,
                target_dir=str(args.target),
                extract_dir=str(args.extract),
            )
        elif sys.stdin.isatty():
            config = first_run_setup(
                config_path,
                target_dir=str(args.target) if args.target is not None else None,
                extract_dir=str(args.extract) if args.extract is not None else None,
            )
        else:
            raise ArchRecoverError(
                "首次运行需要配置：请使用 --target 目标目录 --extract 解压目录，或先运行主界面完成设置",
                code="CONFIG_FIRST_RUN_REQUIRED",
            )
    else:
        config = load_config(config_path)
    overrides = {
        "target_dir": str(args.target) if args.target is not None else None,
        "extract_dir": str(args.extract) if args.extract is not None else None,
        "performance_tier": args.tier,
        "deep_enabled": True if args.deep else None,
        "budget_seconds": args.budget,
        "nested_policy": args.nested_policy,
        "engine": getattr(args, "engine", None),
        "self_check": False if args.skip_selfcheck else None,
    }
    # 命令行覆盖只影响本次运行，绝不写回持久配置（即使传入 --save-config）。
    return apply_cli_overrides(config, overrides)


def _temporary_fields_from_args(args: argparse.Namespace) -> tuple[str, ...]:
    fields: list[str] = []
    if args.target is not None:
        fields.append("target_dir")
    if args.extract is not None:
        fields.append("extract_dir")
    if args.tier is not None:
        fields.append("performance_tier")
    if args.deep:
        fields.append("deep_enabled")
    if args.budget is not None:
        fields.append("budget_seconds")
    if args.nested_policy is not None:
        fields.append("nested_policy")
    if getattr(args, "engine", None) is not None:
        fields.append("engine")
    if args.skip_selfcheck:
        fields.append("self_check")
    return tuple(fields)


def _ansi_capable() -> bool:
    try:
        return bool(sys.stdout.isatty()) and os.environ.get("TERM", "") != "dumb"
    except (OSError, ValueError):
        return False


def _drain_dashboard_events(dashboard: Any) -> int:
    """安全消费终端事件队列：单条异常事件不得拖死渲染/收尾流程。"""
    try:
        return int(dashboard.drain_events() or 0)
    except Exception:
        return 0


class _HardwareSamplingThread(threading.Thread):
    """独立硬件指标采样线程；渲染线程只读缓存快照。"""

    def __init__(
        self,
        dashboard: TerminalDashboard,
        event_bus: EventBus,
        tier: str,
        stop_event: threading.Event,
        *,
        interval: float = 1.0,
        runtime_control: RuntimeControl | None = None,
        sampler_factory: Callable[[], Any] | None = None,
        controller_factory: Callable[[str], AutoDowngradeController] | None = None,
    ) -> None:
        super().__init__(name="archrecover-hw", daemon=True)
        self.dashboard = dashboard
        self.event_bus = event_bus
        self.tier = tier
        self.stop_event = stop_event
        self.interval = float(interval)
        self.runtime_control = runtime_control
        self.sampler_factory = sampler_factory
        self.controller_factory = controller_factory

    @staticmethod
    def _mode_label(mode: Any) -> str:
        return MODE_LABELS.get(mode, str(getattr(mode, "value", mode)))

    def run(self) -> None:
        sampler = self.sampler_factory() if self.sampler_factory is not None else HardwareSampler()
        controller = (
            self.controller_factory(self.tier)
            if self.controller_factory is not None
            else AutoDowngradeController(self.tier)
        )
        try:
            while not self.stop_event.is_set():
                try:
                    sample = sampler.sample()
                    self.dashboard.update_hardware_sample(sample)
                    control = self.runtime_control
                    if control is not None:
                        # 用户手动切档后同步控制器当前档位（不触发报警）
                        controller.sync_mode(control.effective_mode())
                    gpu_temp = (
                        sample.gpu.temperature_celsius
                        if sample.gpu.available and sample.gpu.temperature_celsius is not None
                        else None
                    )
                    mem_available = (
                        sample.memory_available_bytes if sample.memory_available else None
                    )
                    mem_total = sample.memory_total_bytes if sample.memory_available else None
                    decision = controller.evaluate(
                        gpu_temp_celsius=gpu_temp,
                        memory_available_bytes=mem_available,
                        memory_total_bytes=mem_total,
                    )
                    if decision.action in ("downgrade", "upgrade"):
                        reason = "；".join(decision.reasons) or "状态变化"
                        old_params = tier_parameters_for(decision.from_mode)
                        new_params = tier_parameters_for(decision.to_mode)
                        label = "已自动降档" if decision.action == "downgrade" else "自动回升"
                        message = (
                            f"{label}：{self._mode_label(decision.from_mode)}→"
                            f"{self._mode_label(decision.to_mode)}（{reason}）；"
                            f"worker 数 {old_params['worker_count']}→{new_params['worker_count']}，"
                            f"hashcat -w {old_params['hashcat_workload']}→{new_params['hashcat_workload']}，"
                            "后续阶段生效"
                        )
                        if control is not None:
                            control.apply_auto_mode(decision.to_mode, message)
                        if decision.action == "downgrade":
                            self.dashboard.state.downgrade_notice = message
                        else:
                            # 恢复后清除降档提示
                            self.dashboard.state.downgrade_notice = ""
                        self.event_bus.publish(
                            WarningRaised(
                                code=(
                                    "AUTO_DOWNGRADE"
                                    if decision.action == "downgrade"
                                    else "AUTO_UPGRADE"
                                ),
                                message=message,
                                auto_downgraded=decision.action == "downgrade",
                            )
                        )
                except Exception:
                    pass
                self.stop_event.wait(self.interval)
        finally:
            try:
                sampler.close()
            except Exception:
                pass


def run_pipeline_live(
    config: AppConfig,
    *,
    clues: Sequence[bytes | str] = (),
    logs_dir: Path | None = None,
    db_path: Path | None = None,
    skip_selfcheck: bool = False,
    cancel_event: threading.Event | None = None,
    interactive: bool | None = None,
    print_fn: Callable[[str], None] = print,
    input_fn: Callable[[str], str] = input,
    scheduler_factory: Callable[..., Any] | None = None,
    on_frame: Callable[[], None] | None = None,
    temporary_fields: Sequence[str] = (),
    project_root: Path | str | None = None,
    pass_dir: Path | str | None = None,
    allow_delete_prompt: bool | None = None,
    hardware_interval: float = 1.0,
    hardware_sampler_factory: Callable[[], Any] | None = None,
    downgrade_controller_factory: Callable[[str], AutoDowngradeController] | None = None,
    key_poll_fn: Callable[[], str | None] | None = None,
) -> Any:
    """运行一轮流水线并实时刷新看板；结束总结只打印一次。"""
    project_root = Path(project_root) if project_root is not None else _project_root()
    if config.run.self_check and not skip_selfcheck:
        check = run_self_check(
            project_root / "fixtures",
            project_root / "data",
            force=False,
        )
        if not check.ok:
            details = []
            for step in check.checks:
                if not step.ok:
                    details.append(f"{step.sample}/{step.step}: {step.detail}")
            message = "启动自检失败，停止正式运行：" + str(check.failed_step or "")
            if details:
                message += "；" + "；".join(details)
            raise ArchRecoverError(message, code="SELFCHECK_FAILED")
    logs_root = Path(logs_dir) if logs_dir is not None else project_root / "logs"
    db_file = Path(db_path) if db_path is not None else default_db_path(project_root)
    state = TerminalState(
        performance_mode=config.run.performance_tier,
        budget_seconds=int(config.run.budget_seconds),
        deep_enabled=bool(config.run.deep_enabled),
    )
    state.engine = getattr(config.run, "engine", "auto")
    state.temporary_fields = tuple(temporary_fields)
    state.set_directories(config.paths.target_dir, config.paths.extract_dir)
    try:
        from .adapters import detect_seven_zip_selection
        from .tool_manifest import HASHCAT_EXE, JOHN_EXE

        selection = detect_seven_zip_selection()
        state.seven_zip_label = selection.display_name
        state.engine_ready = {
            "hashcat": HASHCAT_EXE.is_file(),
            "7zip": selection.present,
            "john": JOHN_EXE.is_file(),
        }
    except Exception:
        pass
    dashboard = TerminalDashboard(state=state)
    bus = EventBus()
    bus.subscribe(dashboard.handle_event)
    cancel = cancel_event or threading.Event()
    runtime_control = RuntimeControl(config.run.performance_tier, cancel_event=cancel)

    def _on_pause(paused: bool) -> None:
        runtime_control.set_paused(bool(paused))
        dashboard.state.paused = bool(paused)
        dashboard.state.add_log(
            "INFO",
            "已暂停：安全点挂起（按 p 继续，按 q 退出）" if paused else "已继续运行",
        )

    def _on_mode_change(mode: Any) -> None:
        old_mode, new_mode = runtime_control.set_selected_mode(mode)
        dashboard.state.performance_mode = new_mode
        dashboard.state.downgrade_notice = ""
        old_label = MODE_LABELS.get(old_mode, getattr(old_mode, "value", str(old_mode)))
        new_label = MODE_LABELS.get(new_mode, getattr(new_mode, "value", str(new_mode)))
        dashboard.state.add_log(
            "INFO",
            f"性能档位切换：{old_label}→{new_label}（后续阶段按新档位参数生效）",
        )

    def _on_quit() -> None:
        dashboard.state.add_log("WARN", "收到 q：安全退出（落盘断点并终止子进程树）")

    controller = KeyboardController(
        on_pause=_on_pause,
        on_mode_change=_on_mode_change,
        on_quit=_on_quit,
        cancel_event=cancel,
        allow_tier_switch=True,
    )

    def _pump_control_keys() -> None:
        if key_poll_fn is not None:
            for _ in range(32):
                raw = key_poll_fn()
                if raw is None:
                    break
                controller.handle_key(raw)
            return
        controller.poll_windows_key()

    holder: dict[str, Any] = {}
    clues_bytes = [
        item if isinstance(item, bytes) else str(item).encode("utf-8")
        for item in clues
    ]
    use_ansi = _ansi_capable() if interactive is None else bool(interactive)
    if allow_delete_prompt is None:
        allow_delete_prompt = use_ansi
    print_lock = threading.RLock()
    render_pause = threading.Event()

    def safe_print(text: str) -> None:
        with print_lock:
            print_fn(text)

    def _red_warning(text: str) -> str:
        return ("\x1b[31m" + text + "\x1b[0m") if use_ansi else text

    renderer_ref: list[DiffRenderer | None] = [None]

    def _emit_bottom_block(block_lines: list[str], *, reserve_input_lines: int = 1) -> int | None:
        """在窗口底部连续输出询问块；返回 ANSI 起始行号（非 ANSI 返回 None）。"""
        if use_ansi:
            term_h = _terminal_height()
            total_rows = len(block_lines) + max(1, int(reserve_input_lines))
            start_row = max(1, term_h - total_rows + 1)
            input_row = min(term_h, start_row + len(block_lines))
            payload_lines = "".join(
                f"\x1b[{start_row + idx};1H{line}\x1b[K"
                for idx, line in enumerate(block_lines)
            )
            payload = (
                f"\x1b[{start_row};1H\x1b[J"
                + payload_lines
                + f"\x1b[{input_row};1H\x1b[K\x1b[?25h"
            )
            print_fn(payload)
            return start_row
        for line in block_lines:
            print_fn(line)
        return None

    def _clear_bottom_block(start_row: int | None) -> None:
        if use_ansi and start_row is not None:
            print_fn(f"\x1b[{start_row};1H\x1b[J\x1b[?25l")
            active_renderer = renderer_ref[0]
            if active_renderer is not None:
                active_renderer.reset()

    def _record_prompt_result(message: str) -> None:
        state.add_log("INFO", message)
        active_renderer = renderer_ref[0]
        if use_ansi and active_renderer is not None:
            try:
                frame_text = dashboard.render(ansi=True)
                diff_seq = active_renderer.render_diff(frame_text)
                if diff_seq:
                    print_fn(diff_seq)
            except Exception:
                pass

    def _run_bottom_prompt(
        question: str,
        details: list[str],
        options: str,
        prompt_text: str,
        *,
        reserve_input_lines: int = 1,
    ) -> tuple[str, int | None]:
        """在底部询问区展示问题+选项并读取用户输入（调用方须已持有 render_pause 与 print_lock）。"""
        block_lines = format_prompt_block(
            question,
            details,
            options,
            width=_terminal_width(),
            height=_terminal_height(),
            reserve_input_lines=reserve_input_lines,
            ansi=use_ansi,
        )
        start_row = _emit_bottom_block(block_lines, reserve_input_lines=reserve_input_lines)
        try:
            answer = input_fn(prompt_text)
        except (EOFError, KeyboardInterrupt):
            answer = ""
        return str(answer or ""), start_row

    def ask_delete_handler(pending: list[dict[str, Any]]) -> str:
        render_pause.set()
        time.sleep(0.05)
        choice = "keep"
        start_row: int | None = None
        try:
            with print_lock:
                details = [
                    (
                        f"  {index}. 包={item.get('archive_id')} "
                        f"路径={' ; '.join(str(p) for p in item.get('paths', []))} "
                        f"解压到={item.get('extracted_to')}"
                    )
                    for index, item in enumerate(pending, start=1)
                ]
                answer, start_row = _run_bottom_prompt(
                    "本轮成功解压并校验通过的压缩包：",
                    details,
                    "请选择原包处理方式：[1] 移入回收站 [2] 保留原包 [3] 永久删除",
                    "请输入 1/2/3（直接回车默认 [2] 保留原包）: ",
                )
                answer = answer.strip()
                if answer == "1" or answer.lower() in ("recycle", "回收站"):
                    choice = "recycle"
                    _record_prompt_result(f"删包决策：移入回收站（{len(pending)} 个）")
                elif answer == "3" or answer.lower() in ("permanent", "delete", "永久删除"):
                    _clear_bottom_block(start_row)
                    confirm_raw, start_row = _run_bottom_prompt(
                        _red_warning("警告：永久删除不可恢复！分卷整组同进退，校验不过绝不删。"),
                        [f"  待永久删除：{len(pending)} 个成功包"],
                        "再次确认：是否永久删除以上成功包？",
                        "再次确认：永久删除以上成功包且不可恢复? [y/N]: ",
                    )
                    if confirm_raw.strip().lower() in ("y", "yes", "是"):
                        choice = "permanent"
                        _record_prompt_result(f"删包决策：永久删除（{len(pending)} 个）")
                    else:
                        choice = "keep"
                        _record_prompt_result("删包决策：已取消永久删除，原包保留")
                else:
                    choice = "keep"
                    if answer not in ("", "2", "keep", "保留", "保留原包"):
                        _record_prompt_result("删包决策：无效选择，按保留原包处理")
                    else:
                        _record_prompt_result(f"删包决策：保留原包（{len(pending)} 个）")
                _clear_bottom_block(start_row)
        finally:
            render_pause.clear()
        return choice

    def ask_pending_extract_handler(pending_rows: list[dict[str, Any]]) -> str:
        render_pause.set()
        start_row: int | None = None
        try:
            with print_lock:
                details = []
                for idx, item in enumerate(pending_rows[:10], start=1):
                    paths = item.get("primary_paths") or []
                    path_text = paths[0] if paths else str(item.get("id", ""))
                    details.append(f"  {idx}. {path_text}")
                if len(pending_rows) > 10:
                    details.append(f"  … 其余 {len(pending_rows) - 10} 个")
                raw, start_row = _run_bottom_prompt(
                    f"本轮扫描范围内发现 {len(pending_rows)} 个已解出密码但尚未解压的压缩包：",
                    details,
                    "请选择处理方式：[1] 解压（默认）  [2] 本轮跳过",
                    "请输入 [1-2]（直接回车默认 1 解压）: ",
                )
                raw = raw.strip()
                _clear_bottom_block(start_row)
                if raw == "2":
                    _record_prompt_result(f"已解出未解压：本轮跳过 {len(pending_rows)} 个")
                    return "skip"
                _record_prompt_result(f"已解出未解压：开始解压 {len(pending_rows)} 个")
                return "extract"
        finally:
            render_pause.clear()

    def ask_reextract_handler(done_rows: list[dict[str, Any]]) -> str:
        render_pause.set()
        start_row: int | None = None
        try:
            with print_lock:
                missing_count = sum(
                    1 for item in done_rows if bool(item.get("output_missing"))
                )
                any_missing = missing_count > 0
                default_choice = "reextract" if any_missing else "skip"
                header = (
                    f"本轮扫描范围内发现 {len(done_rows)} 个历史已解压校验成功的压缩包"
                )
                if any_missing:
                    header += f"（其中 {missing_count} 个输出已丢失）"
                details = []
                for idx, item in enumerate(done_rows[:10], start=1):
                    paths = item.get("primary_paths") or []
                    path_text = paths[0] if paths else str(item.get("id", ""))
                    if bool(item.get("output_missing")):
                        details.append(f"  {idx}. [输出已丢失] {path_text}")
                    else:
                        details.append(f"  {idx}. {path_text}")
                if len(done_rows) > 10:
                    details.append(f"  … 其余 {len(done_rows) - 10} 个")
                if any_missing:
                    options = "请选择处理方式：[1] 重新解压（默认）  [2] 跳过  [3] 跳过且以后不再询问"
                    prompt_text = "请输入 [1-3]（直接回车默认 1 重新解压）: "
                else:
                    options = "请选择处理方式：[1] 重新解压  [2] 跳过（默认）  [3] 跳过且以后不再询问"
                    prompt_text = "请输入 [1-3]（直接回车默认 2 跳过）: "
                raw, start_row = _run_bottom_prompt(
                    header + "：",
                    details,
                    options,
                    prompt_text,
                )
                raw = raw.strip().lower()
                _clear_bottom_block(start_row)
                if raw in ("1", "reextract", "重新解压"):
                    _record_prompt_result(f"历史已解压：重新解压 {len(done_rows)} 个")
                    return "reextract"
                if raw in ("2", "skip", "跳过"):
                    _record_prompt_result(f"历史已解压：跳过 {len(done_rows)} 个")
                    return "skip"
                if raw in ("3", "mute", "不再询问", "以后不再询问"):
                    _record_prompt_result(f"历史已解压：跳过且不再询问 {len(done_rows)} 个")
                    return "mute"
                label = "重新解压" if default_choice == "reextract" else "跳过"
                _record_prompt_result(f"历史已解压：{label} {len(done_rows)} 个（默认）")
                return default_choice
        finally:
            render_pause.clear()

    def ask_backlog_handler(backlog_rows: list[dict[str, Any]]) -> str:
        render_pause.set()
        start_row: int | None = None
        try:
            with print_lock:
                total_size = sum(int(item.get("total_size") or 0) for item in backlog_rows)
                details = []
                for idx, item in enumerate(backlog_rows[:10], start=1):
                    paths = item.get("primary_paths") or []
                    path_text = paths[0] if paths else str(item.get("id", ""))
                    reason_text = (
                        "上轮中断解压"
                        if item.get("backlog_reason") == "interrupted_extract"
                        else "非本轮扫描根"
                    )
                    details.append(f"  {idx}. [{reason_text}] {path_text}")
                if len(backlog_rows) > 10:
                    details.append(f"  … 其余 {len(backlog_rows) - 10} 个")
                raw, start_row = _run_bottom_prompt(
                    (
                        f"检测到旧积压任务：{len(backlog_rows)} 个，"
                        f"总大小约 {human_bytes(total_size)}（不属于本轮扫描范围或上轮未完成解压）"
                    ),
                    details,
                    "请选择旧积压处理方式：[1] 继续处理  [2] 本轮跳过  [3] 放弃（今后不再续跑）",
                    "请输入 [1-3]（默认 2 跳过）: ",
                )
                raw = raw.strip()
                _clear_bottom_block(start_row)
                if raw == "1":
                    _record_prompt_result(f"旧积压：继续处理 {len(backlog_rows)} 个")
                    return "continue"
                if raw == "3":
                    _record_prompt_result(f"旧积压：放弃 {len(backlog_rows)} 个")
                    return "abandon"
                _record_prompt_result(f"旧积压：本轮跳过 {len(backlog_rows)} 个")
                return "skip"
        finally:
            render_pause.clear()

    delete_handler = ask_delete_handler if allow_delete_prompt else None
    backlog_handler = ask_backlog_handler if allow_delete_prompt else None
    pending_extract_handler = ask_pending_extract_handler if allow_delete_prompt else None
    reextract_handler = ask_reextract_handler if allow_delete_prompt else None

    def worker() -> None:
        try:
            with StateStore(db_file) as store:
                with RunLog(logs_root, config=config) as runlog:
                    if scheduler_factory is not None:
                        scheduler = scheduler_factory(
                            config=config,
                            store=store,
                            runlog=runlog,
                            event_bus=bus,
                            delete_ask_handler=delete_handler,
                            temporary_fields=tuple(temporary_fields),
                            runtime_control=runtime_control,
                        )
                    else:
                        scheduler = Scheduler(
                            config,
                            project_root=project_root,
                            pass_dir=(
                                Path(pass_dir)
                                if pass_dir is not None
                                else project_root / "pass"
                            ),
                            store=store,
                            runlog=runlog,
                            event_bus=bus,
                            clues=clues_bytes,
                            enable_postprocess=True,
                            delete_ask_handler=delete_handler,
                            backlog_handler=backlog_handler,
                            pending_extract_handler=pending_extract_handler,
                            reextract_handler=reextract_handler,
                            temporary_fields=tuple(temporary_fields),
                            runtime_control=runtime_control,
                        )
                    summary = scheduler.run(cancel_event=cancel)
                    holder["summary"] = summary
                    holder["rows"] = store.list_archives()
                    run_id = getattr(summary, "run_id", None)
                    holder["current_stars"] = store.star_passwords(
                        run_id=run_id, limit=10
                    )
                    holder["cumulative_stars"] = store.star_passwords(limit=10)
        except BaseException as exc:  # 包含 KeyboardInterrupt，绝不能留下线程堆栈
            holder["error"] = exc

    render_stop = threading.Event()
    hw_stop = threading.Event()
    render_interval = RENDER_INTERVAL_SECONDS  # 固定 10fps
    first_frame = True
    last_line_time = 0.0
    diff_renderer = DiffRenderer(use_alt_screen=True) if use_ansi else None
    renderer_ref[0] = diff_renderer

    def render_loop() -> None:
        nonlocal first_frame, last_line_time
        while not render_stop.is_set():
            if render_pause.is_set():
                render_stop.wait(0.05)
                continue
            try:
                _drain_dashboard_events(dashboard)
                if use_ansi and diff_renderer is not None:
                    frame_text = dashboard.render(ansi=True)
                    diff_seq = diff_renderer.render_diff(frame_text)
                    if diff_seq:
                        with print_lock:
                            print_fn(diff_seq)
                else:
                    now_mono = time.monotonic()
                    if first_frame or now_mono - last_line_time >= 1.0:
                        line = dashboard.render_one_line()
                        with print_lock:
                            print_fn(line)
                        last_line_time = now_mono
                first_frame = False
            except Exception:
                pass
            render_stop.wait(render_interval)

    hw_thread = _HardwareSamplingThread(
        dashboard,
        bus,
        config.run.performance_tier,
        hw_stop,
        interval=hardware_interval,
        runtime_control=runtime_control,
        sampler_factory=hardware_sampler_factory,
        controller_factory=downgrade_controller_factory,
    )
    worker_thread = threading.Thread(
        target=worker, name="archrecover-worker", daemon=True
    )
    render_thread = threading.Thread(
        target=render_loop, name="archrecover-render", daemon=True
    )
    if diff_renderer is not None:
        safe_print(diff_renderer.enter())
    hw_thread.start()
    render_thread.start()
    worker_thread.start()
    try:
        while worker_thread.is_alive():
            _pump_control_keys()
            if on_frame is not None:
                on_frame()
            worker_thread.join(timeout=0.1)
        worker_thread.join(timeout=0)
    except KeyboardInterrupt:
        cancel.set()
        safe_print("")
        safe_print("正在停止本轮（保存断点并终止子进程）…")
        while worker_thread.is_alive():
            _pump_control_keys()
            _drain_dashboard_events(dashboard)
            try:
                worker_thread.join(timeout=0.2)
            except KeyboardInterrupt:
                cancel.set()
                continue
    finally:
        hw_stop.set()
        render_stop.set()
        render_thread.join(timeout=2.0)
        hw_thread.join(timeout=2.0)
        if diff_renderer is not None:
            safe_print(diff_renderer.exit())

    _drain_dashboard_events(dashboard)
    rows = holder.get("rows")
    if rows is not None:
        state.refresh_solved_from_store(rows)
    if holder.get("current_stars") is not None:
        state.set_stars(
            current=holder.get("current_stars"),
            cumulative=holder.get("cumulative_stars"),
        )
    _drain_dashboard_events(dashboard)
    error = holder.get("error")
    if error is not None:
        if isinstance(error, KeyboardInterrupt):
            safe_print("已中断本轮运行，返回主界面。")
            return None
        raise error
    summary = holder.get("summary")
    if summary is not None:
        safe_print(format_run_summary(summary, state))
    return summary


def menu_run_callback(
    config: AppConfig,
    cancel_event: threading.Event,
    *,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
) -> Any:
    return run_pipeline_live(
        config,
        cancel_event=cancel_event,
        input_fn=input_fn,
        print_fn=print_fn,
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    config_path: Path | str | None = None,
    input_fn: Callable[[str], str] | None = None,
    print_fn: Callable[[str], None] | None = None,
    run_callback: Callable[[AppConfig, threading.Event], Any] | None = None,
    tool_status_fn: Callable[[], Any] | None = None,
) -> int:
    raw_args = list(sys.argv[1:]) if argv is None else list(argv)
    if not raw_args:
        from .menu import run_menu

        menu_path = (
            Path(config_path)
            if config_path is not None
            else default_config_path()
        )
        return run_menu(
            menu_path,
            pass_dir=_project_root() / "pass",
            run_callback=run_callback,
            input_fn=input_fn or input,
            print_fn=print_fn or print,
            tool_status_fn=tool_status_fn,
        )

    parser = build_parser()
    try:
        args = parser.parse_args(raw_args)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else (0 if code is None else 1)

    if args.cleanup_duplicates:
        runtime_root = (
            Path(args.config).resolve().parent
            if args.config is not None
            else _project_root()
        )
        db_file = default_db_path(runtime_root)
        out = print_fn or print
        if not db_file.is_file():
            out(f"未找到状态库：{db_file}，无需清理。")
            return 0
        try:
            with StateStore(db_file) as store:
                report = store.cleanup_historical_duplicates(backup=True)
        except (ArchRecoverError, OSError) as exc:
            print("清理历史重复行失败：" + str(exc), file=sys.stderr)
            return 1
        out(f"已备份状态库：{report['backup_path']}")
        out(
            f"历史重复行清理完成：合并 {report['merged_groups']} 组，移除 {report['removed_rows']} 条冗余行，"
            f"自愈主路径 {report['healed_primary_paths']} 条"
        )
        out(
            f"合并前: total={report['before_total']} duplicates={report['before_duplicates']} -> "
            f"合并后: total={report['after_total']} duplicates={report['after_duplicates']}"
        )
        return 0

    if args.diagnose:
        try:
            config = _load_cli_config(args.config)
        except ArchRecoverError as exc:
            print("配置错误 [" + exc.code + "]：" + exc.message, file=sys.stderr)
            return 1
        return _run_diagnose(args, config)

    try:
        config = _prepare_run_config(args)
    except ArchRecoverError as exc:
        print("配置错误 [" + exc.code + "]：" + exc.message, file=sys.stderr)
        return 1
    except OSError as exc:
        print("配置读取失败：" + str(exc), file=sys.stderr)
        return 1

    runtime_root = (
        Path(args.config).resolve().parent
        if args.config is not None
        else _project_root()
    )
    try:
        summary = run_pipeline_live(
            config,
            clues=args.clue or (),
            logs_dir=args.logs_dir if args.logs_dir is not None else runtime_root / "logs",
            db_path=default_db_path(runtime_root),
            skip_selfcheck=bool(args.skip_selfcheck),
            print_fn=print_fn or print,
            input_fn=input_fn or input,
            temporary_fields=_temporary_fields_from_args(args),
            project_root=runtime_root,
            allow_delete_prompt=False,
        )
    except ArchRecoverError as exc:
        print("运行失败 [" + exc.code + "]：" + exc.message, file=sys.stderr)
        return 1
    except OSError as exc:
        print("运行失败：" + str(exc), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已中断运行。")
        return 130
    if summary is None:
        return 130
    stopped = getattr(summary, "stopped_reason", None)
    if stopped in ("pass_empty", "budget_exhausted"):
        return 2
    if stopped == "cancelled":
        return 130
    return 0


__all__ = [
    "build_parser",
    "main",
    "run_pipeline_live",
    "menu_run_callback",
    "RENDER_INTERVAL_SECONDS",
]
