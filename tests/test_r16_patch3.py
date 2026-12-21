"""补丁三验收测试：历史已解压包询问是否重新解压（全走生产路径）。"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import run_pipeline_live
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.domain import ArchiveStatus
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore
from archrecover.terminal import format_run_summary


def _find_7z() -> Path | None:
    for p in (
        Path(r"C:\Program Files\7-Zip-Zstandard\7z.exe"),
        Path(r"C:\Program Files\7-Zip\7z.exe"),
    ):
        if p.is_file():
            return p
    return None


def _make_encrypted(exe: Path, out: Path, fmt: str, pwd: str, files: dict[str, bytes]) -> None:
    with tempfile.TemporaryDirectory() as stage:
        st = Path(stage)
        for rel, data in files.items():
            f = st / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        args = [str(exe), "a", f"-t{fmt}"]
        if fmt == "zip":
            args.append("-mem=AES256")
        args += [f"-p{pwd}", str(out), "."]
        proc = subprocess.run(args, cwd=str(st), capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)


def _make_config(target: Path, extract: Path) -> AppConfig:
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(engine="direct", deep_enabled=False, self_check=False),
    )


class TestR16Patch3(unittest.TestCase):
    def test_reextract_skip_mute_and_fingerprint_change(self) -> None:
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            pass_dir = root / "pass"
            data_dir = root / "data"
            logs_dir = root / "logs"
            target.mkdir()
            extract.mkdir()
            pass_dir.mkdir()
            data_dir.mkdir()
            logs_dir.mkdir()

            sample = target / "sample.7z"
            _make_encrypted(exe, sample, "7z", "Pass2026", {"dir/hello.txt": b"patch3-payload-v1"})
            (pass_dir / "book.txt").write_text("Pass2026\n", encoding="utf-8")
            config = _make_config(target, extract)
            db_path = data_dir / "state.db"

            # 第 0 轮：首次解压并校验成功（选保留原包）
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s0 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r0-initial",
                        enable_postprocess=True,
                        delete_ask_handler=lambda pending: "keep",
                    ).run()
            self.assertEqual(s0.postprocess["done"], 1)
            self.assertEqual(s0.done_found, 0)
            out0 = Path(s0.output_dir)
            self.assertTrue((out0 / "sample" / "dir" / "hello.txt").is_file())
            self.assertTrue(sample.is_file())

            # 第 1 轮：选 [1] 重新解压 -> 新 datetime 目录、不覆盖旧输出、触发删包询问
            time.sleep(1.1)
            re_calls_1: list[list[dict]] = []
            del_calls_1: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s1 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r1-reextract",
                        enable_postprocess=True,
                        reextract_handler=lambda rows: (re_calls_1.append(rows) or "1"),
                        delete_ask_handler=lambda pending: (del_calls_1.append(pending) or "keep"),
                    ).run()
                    log1 = (rl.run_dir / "main.log").read_text(encoding="utf-8")
            self.assertEqual(len(re_calls_1), 1)
            self.assertFalse(bool(re_calls_1[0][0]["output_missing"]))
            self.assertEqual(s1.postprocess["done"], 1)
            self.assertEqual(len(del_calls_1), 1)
            self.assertEqual(len(del_calls_1[0]), 1)
            self.assertEqual(s1.done_found, 1)
            self.assertEqual(s1.done_reextracted, 1)
            self.assertEqual(s1.done_skipped, 0)
            out1 = Path(s1.output_dir)
            self.assertNotEqual(out0.resolve(), out1.resolve())
            self.assertTrue((out0 / "sample" / "dir" / "hello.txt").is_file())
            self.assertTrue((out1 / "sample" / "dir" / "hello.txt").is_file())
            self.assertEqual(
                (out1 / "sample" / "dir" / "hello.txt").read_bytes(),
                b"patch3-payload-v1",
            )
            self.assertIn("重新解压 1 个", log1)
            self.assertIn("历史已解压 1 个（重新解压 1 / 跳过 0）", format_run_summary(s1))

            # 第 2 轮：选 [2] 跳过（默认） -> processed=0，无删包询问，总结明确交代
            re_calls_2: list[list[dict]] = []
            del_calls_2: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s2 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r2-skip",
                        enable_postprocess=True,
                        reextract_handler=lambda rows: (re_calls_2.append(rows) or ""),
                        delete_ask_handler=lambda pending: (del_calls_2.append(pending) or "keep"),
                    ).run()
                    log2 = (rl.run_dir / "main.log").read_text(encoding="utf-8")
            self.assertEqual(len(re_calls_2), 1)
            self.assertEqual(s2.postprocess["processed"], 0)
            self.assertEqual(len(del_calls_2), 0)
            self.assertEqual(s2.done_found, 1)
            self.assertEqual(s2.done_reextracted, 0)
            self.assertEqual(s2.done_skipped, 1)
            self.assertIn("用户选择跳过", log2)
            self.assertIn("历史已解压 1 个（重新解压 0 / 跳过 1）", format_run_summary(s2))

            # 第 3 轮：选 [3] 跳过且以后不再询问 -> 按指纹记住
            re_calls_3: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s3 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r3-mute",
                        enable_postprocess=True,
                        reextract_handler=lambda rows: (re_calls_3.append(rows) or "3"),
                        delete_ask_handler=lambda pending: "keep",
                    ).run()
                    log3 = (rl.run_dir / "main.log").read_text(encoding="utf-8")
                    muted_fps = store.list_muted_reextract_fingerprints()
            self.assertEqual(len(re_calls_3), 1)
            self.assertEqual(len(muted_fps), 1)
            self.assertEqual(s3.postprocess["processed"], 0)
            self.assertEqual(s3.done_found, 1)
            self.assertEqual(s3.done_reextracted, 0)
            self.assertEqual(s3.done_skipped, 1)
            self.assertIn("不再询问", log3)
            self.assertIn("历史已解压 1 个（重新解压 0 / 跳过 1）", format_run_summary(s3))

            # 第 4 轮：文件未变更 -> 不再弹出询问，总结仍交代 历史已解压 1 个（重新解压 0 / 跳过 1）
            re_calls_4: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s4 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r4-muted-unchanged",
                        enable_postprocess=True,
                        reextract_handler=lambda rows: (re_calls_4.append(rows) or "1"),
                        delete_ask_handler=lambda pending: "keep",
                    ).run()
                    log4 = (rl.run_dir / "main.log").read_text(encoding="utf-8")
            self.assertEqual(len(re_calls_4), 0)
            self.assertEqual(s4.postprocess["processed"], 0)
            self.assertEqual(s4.done_found, 1)
            self.assertEqual(s4.done_reextracted, 0)
            self.assertEqual(s4.done_skipped, 1)
            self.assertIn("已按文件指纹标记不再询问", log4)
            self.assertIn("历史已解压 1 个（重新解压 0 / 跳过 1）", format_run_summary(s4))

            # 第 5 轮：变更文件内容（新指纹） -> 重新作为新包处理，不再受旧指纹 mute 影响
            _make_encrypted(exe, sample, "7z", "Pass2026", {"dir/hello.txt": b"patch3-payload-v2-changed"})
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s5 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r5-changed-file",
                        enable_postprocess=True,
                        reextract_handler=lambda rows: "2",
                        delete_ask_handler=lambda pending: "keep",
                    ).run()
            self.assertEqual(s5.postprocess["done"], 1)
            self.assertEqual(
                (Path(s5.output_dir) / "sample" / "dir" / "hello.txt").read_bytes(),
                b"patch3-payload-v2-changed",
            )

    def test_output_missing_prompt_and_default_reextract_via_cli(self) -> None:
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            pass_dir = root / "pass"
            data_dir = root / "data"
            logs_dir = root / "logs"
            target.mkdir()
            extract.mkdir()
            pass_dir.mkdir()
            data_dir.mkdir()
            logs_dir.mkdir()

            sample = target / "lost.7z"
            _make_encrypted(exe, sample, "7z", "Pass2026", {"x/data.txt": b"lost-output-payload"})
            (pass_dir / "book.txt").write_text("Pass2026\n", encoding="utf-8")
            config = _make_config(target, extract)
            db_path = data_dir / "state.db"

            # R0: 首次解压并保留原包
            with StateStore(db_path) as store:
                with RunLog(logs_dir, config=config) as rl:
                    s0 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="r0-lost-init",
                        enable_postprocess=True,
                        delete_ask_handler=lambda pending: "keep",
                    ).run()
            self.assertEqual(s0.postprocess["done"], 1)
            old_out = Path(s0.output_dir)
            shutil.rmtree(old_out)
            self.assertFalse(old_out.exists())

            # R1: 经 cli.run_once 走完整交互路径，直接回车接受默认（应为 [1] 重新解压）
            captured: list[str] = []
            prompts: list[str] = []

            def fake_input(prompt: str = "") -> str:
                prompts.append(prompt)
                if "请输入 [1-3]" in prompt:
                    return ""  # 直接回车 -> 必须默认 [1] 重新解压
                if "移入回收站" in prompt or "选择" in prompt:
                    return "2"  # 保留原包
                return "2"

            time.sleep(1.1)
            summary = run_pipeline_live(
                config,
                project_root=root,
                pass_dir=pass_dir,
                db_path=db_path,
                logs_dir=logs_dir,
                skip_selfcheck=True,
                print_fn=captured.append,
                input_fn=fake_input,
                interactive=False,
                allow_delete_prompt=True,
            )
            full_output = "\n".join(captured)
            self.assertIn("输出已丢失", full_output)
            self.assertIn("[1] 重新解压（默认）", full_output)
            self.assertIn("历史已解压 1 个（重新解压 1 / 跳过 0）", full_output)
            self.assertEqual(summary.done_found, 1)
            self.assertEqual(summary.done_reextracted, 1)
            self.assertEqual(summary.done_skipped, 0)
            self.assertEqual(summary.postprocess["done"], 1)
            new_out = Path(summary.output_dir)
            self.assertNotEqual(old_out.resolve(), new_out.resolve())
            self.assertEqual(
                (new_out / "lost" / "x" / "data.txt").read_bytes(),
                b"lost-output-payload",
            )
            self.assertTrue(sample.is_file())


if __name__ == "__main__":
    unittest.main()
