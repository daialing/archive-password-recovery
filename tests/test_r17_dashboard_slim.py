"""补丁四验收测试：运行看板瘦身 + 统一底部询问区。"""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import run_pipeline_live
from archrecover.config import default_config
from archrecover.domain import ArchiveFormat, CandidateLayer
from archrecover.events import (
    ExtractProgress,
    ExtractStarted,
    ScanProgress,
    StageProgress,
    StageStarted,
    StationUpdated,
)
from archrecover.terminal import (
    MAX_CANVAS_WIDTH,
    MAX_WORKER_ROWS,
    TerminalDashboard,
    TerminalState,
    display_width,
    format_prompt_block,
)


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)


class TestDashboardSlimPatch4(unittest.TestCase):
    def _assert_frame_invariants(self, frame: str, term_width: int, expected_lines: int) -> None:
        canvas_w = min(MAX_CANVAS_WIDTH, term_width)
        lines = frame.splitlines()
        self.assertEqual(len(lines), expected_lines, f"行数不恒定: {len(lines)} != {expected_lines}")
        for idx, line in enumerate(lines):
            self.assertLessEqual(
                display_width(line),
                canvas_w,
                f"第 {idx+1} 行超画布宽 {canvas_w}: {display_width(line)} -> {line!r}",
            )
        plain = _strip_ansi(frame)
        # 进度行和计数行只能在顶部出现一次
        self.assertEqual(plain.count("成功 "), 1, plain)
        self.assertEqual(plain.count("积压 "), 1, plain)
        # ETA 未知最多只在顶部出现一次
        self.assertLessEqual(plain.count("--:--:--"), 1, plain)
        # 禁止速度占位符
        self.assertNotIn("速度 —", plain)
        # 禁止截断时间戳心跳（如 心跳 10:30:2）
        self.assertIsNone(re.search(r"心跳\s+\d{2}:\d{2}:\d\b", plain), plain)
        # 底部动态固定一行
        self.assertTrue(lines[-1].startswith("[动态]"), lines[-1])

    def test_fixed_canvas_and_constant_worker_area_across_phases(self):
        state = TerminalState(performance_mode="balanced", deep_enabled=False)
        state.engine = "auto"
        state.set_directories(r"D:\Samples\Batch2", r"D:\Output\2026-12-19_103000")
        dash = TerminalDashboard(state=state)

        # 阶段 1：扫描
        dash.apply_event(ScanProgress(root=Path(r"D:\Samples\Batch2"), scanned=24, discovered=2, worker_id="1", worker_scanned=10, worker_discovered=1))
        dash.apply_event(ScanProgress(root=Path(r"D:\Samples\Batch2"), scanned=24, discovered=2, worker_id="2", worker_scanned=14, worker_discovered=1))
        scan_120 = dash.render(width=120, height=24, ansi=False, now_monotonic=103.0)
        scan_80 = dash.render(width=80, height=24, ansi=False, now_monotonic=103.0)

        # 扫描阶段 2 个 worker：按本阶段实际工位数封顶（不垫大片空行），总行数 = 7 + 2 + 2 = 11
        scan_expected = 7 + 2 + 2
        self._assert_frame_invariants(scan_120, 120, scan_expected)
        self._assert_frame_invariants(scan_80, 80, scan_expected)
        self.assertIn("神经病暴力穷举密码-支持显卡加速", scan_120)
        self.assertIn("已扫 24 发现 2 包", scan_120)
        self.assertIn("[扫描-1]", scan_120)
        self.assertIn("[扫描-2]", scan_120)

        # 阶段 2：大批量直试（30 个 worker 封顶恒定）
        state.update_station("scan", "1", status="done", now_mono=105.0)
        dash.apply_event(
            StageStarted(
                stage_id="s-direct",
                layer=CandidateLayer.USER_BOOK,
                format_group=(ArchiveFormat.ZIP,),
                candidate_count=1200,
                salt_count=30,
                engine="direct",
            )
        )
        for i in range(1, 31):
            dash.apply_event(
                StageProgress(
                    stage_id="s-direct",
                    tested=i * 10,
                    total=1200,
                    solved=0,
                    speed_per_second=12.5 + i,
                    current_file=f"非常长的测试压缩包名称_第{i:02d}卷_备份资料.7z",
                    worker_id=str(i),
                )
            )
        crack_120 = dash.render(width=120, height=24, ansi=False, now_monotonic=113.0)
        crack_80 = dash.render(width=80, height=24, ansi=False, now_monotonic=113.0)
        crack_expected = 7 + MAX_WORKER_ROWS + 2
        self._assert_frame_invariants(crack_120, 120, crack_expected)
        self._assert_frame_invariants(crack_80, 80, crack_expected)
        # 扫描已完成，压缩成 ✓ 汇总，不再展开 [扫描-1]/[扫描-2]
        self.assertIn("✓ 扫描完成", crack_120)
        self.assertNotIn("[扫描-1]", crack_120)
        self.assertNotIn("[扫描-2]", crack_120)
        self.assertIn("… 其余", crack_120)
        self.assertIn("心跳", crack_120)

        # 阶段 3：后处理
        for i in range(1, 31):
            state.update_station("direct", str(i), status="done", now_mono=120.0)
        dash.apply_event(ExtractStarted(archive_id="a1", paths=(Path(r"D:\Samples\Batch2\a.7z"),), destination=Path(r"D:\Output\2026-12-19_103000")))
        dash.apply_event(ExtractProgress(archive_id="a1", files_done=3, bytes_done=512 * 1024, total_bytes=1024 * 1024, current_path=Path(r"D:\Samples\Batch2\a.7z"), speed_bps=256 * 1024))
        post_120 = dash.render(width=120, height=24, ansi=False, now_monotonic=125.0)
        # 后处理阶段：2 条已完成汇总（扫描/直试）+ 1 个后处理工位 = 3 行，总行数 = 7 + 3 + 2 = 12
        post_expected = 7 + 3 + 2
        self._assert_frame_invariants(post_120, 120, post_expected)
        self.assertIn("✓ 扫描完成", post_120)
        self.assertIn("[后处理]", post_120)
        self.assertNotIn("[直试-1]", post_120)

    def test_bottom_prompt_consecutive_and_height_priority(self):
        # 极矮终端：高度只有 6 行，仍优先完整保留分隔线+问题+选项+输入行
        details = [f"  {i}. D:\\very\\long\\path\\pkg_{i}.7z" for i in range(1, 15)]
        block = format_prompt_block(
            "本轮扫描范围内发现 14 个历史已解压校验成功的压缩包：",
            details,
            "请选择处理方式：[1] 重新解压  [2] 跳过（默认）  [3] 跳过且以后不再询问",
            width=80,
            height=6,
            ansi=False,
        )
        # 含输入行预留 1 行，总高 <= 6
        self.assertLessEqual(len(block) + 1, 6)
        self.assertIn("历史已解压", block[1])
        self.assertIn("[1] 重新解压", block[-1])
        for line in block:
            self.assertLessEqual(display_width(line), 80)
            self.assertNotEqual(line.strip(), "")

    def test_cli_reextract_and_delete_prompts_consecutive_at_bottom(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            from dataclasses import replace

            base_cfg = default_config()
            cfg = replace(
                base_cfg,
                paths=replace(
                    base_cfg.paths,
                    target_dir=str(root / "target"),
                    extract_dir=str(root / "out"),
                ),
            )
            (root / "target").mkdir()
            (root / "out").mkdir()
            output_lines: list[str] = []
            answers = iter(["2"])

            class PromptScheduler:
                def __init__(self, delete_ask_handler, reextract_handler=None):
                    self.delete_ask_handler = delete_ask_handler
                    self.reextract_handler = reextract_handler

                def run(self, *, cancel_event=None):
                    choice2 = self.delete_ask_handler(
                        [{"archive_id": "h1", "paths": [str(root / "target" / "a.7z")], "extracted_to": str(root / "out" / "a")}]
                    )
                    assert choice2 == "keep"
                    return SimpleNamespace(
                        run_id="r-p4",
                        run_dir=str(root / "logs"),
                        total_archives=1,
                        solved=1,
                        unsolved=0,
                        quarantined=0,
                        duplicates=0,
                        suspended=0,
                        unencrypted=0,
                        failed=0,
                        stopped_reason=None,
                        deep_enabled=False,
                        elapsed_seconds=0.1,
                        known_hits=0,
                        pass_hits=0,
                        verified_failures=0,
                        output_dir=str(root / "out"),
                        engine="auto",
                    )

            run_pipeline_live(
                cfg,
                logs_dir=root / "logs",
                db_path=root / "state.db",
                skip_selfcheck=True,
                interactive=False,
                allow_delete_prompt=True,
                print_fn=output_lines.append,
                input_fn=lambda prompt: next(answers),
                scheduler_factory=lambda **kw: PromptScheduler(
                    kw["delete_ask_handler"],
                    kw.get("reextract_handler"),
                ),
            )
            joined = "\n".join(output_lines)
            self.assertIn("本轮成功解压并校验通过的压缩包：", joined)
            # 询问块内部无空行
            del_idx = next(i for i, l in enumerate(output_lines) if "本轮成功解压并校验通过的压缩包" in l)
            opt_idx = next(i for i, l in enumerate(output_lines[del_idx:], start=del_idx) if "请选择原包处理方式" in l)
            for mid in output_lines[del_idx : opt_idx + 1]:
                self.assertNotEqual(mid.strip(), "", "询问三件套中间出现空行")
                self.assertNotIn("[动态]", mid)


if __name__ == "__main__":
    unittest.main()
