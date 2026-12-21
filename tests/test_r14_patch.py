"""后处理漏包 + 登记去重 + 无加密包不混入旧积压 补丁验收测试（全走生产路径，零 mock）。"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    EncryptionKind,
)
from archrecover.events import EventBus
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore
from archrecover.terminal import TerminalDashboard, TerminalState


def _find_7z() -> Path | None:
    for p in (
        Path(r"C:\Program Files\7-Zip-Zstandard\7z.exe"),
        Path(r"C:\Program Files\7-Zip\7z.exe"),
    ):
        if p.is_file():
            return p
    return None


def _make_encrypted_archive(exe: Path, out_path: Path, fmt: str, password: str, files: dict[str, bytes]) -> None:
    with tempfile.TemporaryDirectory() as stage:
        stage_root = Path(stage)
        for rel, data in files.items():
            f = stage_root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(data)
        proc = subprocess.run(
            [str(exe), "a", f"-t{fmt}", f"-p{password}", str(out_path), "."],
            cwd=str(stage_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"7z create failed: {proc.stderr or proc.stdout}")


def _make_plain_zip(path: Path, name: str, data: bytes) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, data)


def _make_config(target: Path, extract: Path) -> AppConfig:
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(engine="direct", deep_enabled=False, self_check=False),
    )


class TestR14Patch(unittest.TestCase):
    def test_solved_unextracted_prompts_and_extracts_on_second_round(self):
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            pass_dir = root / "pass"
            target.mkdir()
            extract.mkdir()
            pass_dir.mkdir()
            _make_encrypted_archive(exe, target / "one.7z", "7z", "Pass2026", {"sub/hello.txt": b"payload-one"})
            _make_encrypted_archive(exe, target / "two.zip", "zip", "Pass2026", {"dir/world.txt": b"payload-two"})
            (pass_dir / "book.txt").write_text("WrongPass\nPass2026\n", encoding="utf-8")
            config = _make_config(target, extract)
            db_path = root / "state.db"

            # 第一轮：只解出密码，不后处理（模拟上轮中断后处理）
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as runlog:
                    s1 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="r1-crack-only",
                        enable_postprocess=False,
                    ).run()
                    self.assertEqual(s1.solved, 2)
                    statuses_after_r1 = {row["status"] for row in store.list_archives()}
                    self.assertEqual(statuses_after_r1, {ArchiveStatus.SOLVED.value})

            # 第二轮（分支A：选 2 跳过）—— 不应解压，仍保持 SOLVED
            skip_prompts: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as runlog:
                    s2_skip = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="r2-skip",
                        enable_postprocess=True,
                        pending_extract_handler=lambda rows: skip_prompts.append(rows) or "2",
                        delete_ask_handler=lambda pending: "keep",
                    ).run()
                    self.assertEqual(len(skip_prompts), 1)
                    self.assertEqual(len(skip_prompts[0]), 2)
                    self.assertEqual(s2_skip.postprocess["processed"], 0)
                    self.assertEqual(s2_skip.pre_solved_found, 2)
                    self.assertEqual(s2_skip.pre_solved_decision, "skip")

            # 第二轮（分支B：回车默认 [1] 解压）—— 无新命中也必须进入后处理解压+校验并询问删包
            extract_prompts: list[list[dict]] = []
            delete_prompts: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as runlog:
                    s2 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        run_id="r2-extract",
                        enable_postprocess=True,
                        pending_extract_handler=lambda rows: extract_prompts.append(rows) or "",
                        delete_ask_handler=lambda pending: delete_prompts.append(pending) or "keep",
                    ).run()
                    log_text = (runlog.run_dir / "main.log").read_text(encoding="utf-8")
                    self.assertEqual(len(extract_prompts), 1)
                    self.assertEqual(len(extract_prompts[0]), 2)
                    self.assertEqual(s2.known_hits, 0)
                    self.assertEqual(s2.pass_hits, 0)
                    self.assertEqual(s2.pre_solved_found, 2)
                    self.assertEqual(s2.pre_solved_decision, "extract")
                    self.assertGreaterEqual(s2.postprocess["processed"], 2)
                    self.assertEqual(s2.postprocess["done"], 2)
                    self.assertEqual(s2.postprocess["failed"], 0)
                    self.assertEqual(len(delete_prompts), 1)
                    self.assertEqual(len(delete_prompts[0]), 2)
                    out_dir = Path(s2.output_dir)
                    self.assertTrue((out_dir / "one" / "sub" / "hello.txt").read_bytes() == b"payload-one")
                    self.assertTrue((out_dir / "two" / "dir" / "world.txt").read_bytes() == b"payload-two")
                    self.assertIn("已解出未解压归档，纳入本轮后处理解压", log_text)
                    self.assertIn("后处理完成", log_text)
                    for row in store.list_archives():
                        self.assertEqual(row["status"], ArchiveStatus.DONE.value)

    def test_rescan_same_path_same_fingerprint_idempotent_no_duplicate_growth(self):
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            pass_dir = root / "pass"
            target.mkdir()
            extract.mkdir()
            pass_dir.mkdir()
            _make_encrypted_archive(exe, target / "a.7z", "7z", "Pass2026", {"a.txt": b"aaa"})
            _make_encrypted_archive(exe, target / "b.zip", "zip", "Pass2026", {"b.txt": b"bbb"})
            # 额外构造一个异路径真实重复副本
            (target / "a_copy.7z").write_bytes((target / "a.7z").read_bytes())
            (pass_dir / "book.txt").write_text("Pass2026\n", encoding="utf-8")
            config = _make_config(target, extract)
            db_path = root / "state.db"

            totals: list[int] = []
            dups: list[int] = []
            for idx in range(3):
                with StateStore(db_path) as store:
                    with RunLog(root / "logs", config=config) as runlog:
                        summary = Scheduler(
                            config,
                            project_root=root,
                            pass_dir=pass_dir,
                            store=store,
                            runlog=runlog,
                            run_id=f"dedup-r{idx}",
                            enable_postprocess=False,
                        ).run()
                        totals.append(summary.total_archives)
                        dups.append(summary.duplicates)
            # 第 1 轮：2 个原包 + 1 个异路径重复副本 => total=3, duplicates=1
            # 第 2、3 轮重复扫描同目录：绝不虚增！
            self.assertEqual(totals, [3, 3, 3])
            self.assertEqual(dups, [1, 1, 1])

    def test_unencrypted_not_in_backlog_not_batch_extracted_and_dashboard_backlog_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old_dir = root / "old_dir"
            new_dir = root / "new_dir"
            extract = root / "extract"
            pass_dir = root / "pass"
            old_dir.mkdir()
            new_dir.mkdir()
            extract.mkdir()
            pass_dir.mkdir()
            (pass_dir / "book.txt").write_text("Pass2026\n", encoding="utf-8")
            # 新扫描目录里有 2 个无加密包
            _make_plain_zip(new_dir / "plain1.zip", "p1.txt", b"plain1")
            _make_plain_zip(new_dir / "plain2.zip", "p2.txt", b"plain2")

            db_path = root / "state.db"
            with StateStore(db_path) as store:
                store.start_run(run_id="r-old")
                # 旧目录里有 3 个无加密包（READY + NONE）和 1 个已解出未解压加密包（SOLVED）
                for i in range(3):
                    aid = f"old-plain-{i}"
                    p = old_dir / f"old_plain_{i}.zip"
                    _make_plain_zip(p, f"f{i}.txt", b"x" * 100)
                    store.register_archive(
                        ArchiveInfo(
                            archive_id=aid,
                            paths=(p,),
                            format=ArchiveFormat.ZIP,
                            encryption=EncryptionKind.NONE,
                            total_size=100 * 1024 * 1024,
                            unpacked_size=200 * 1024 * 1024,
                            file_count=1,
                            fingerprint=f"fp-plain-{i}",
                        ),
                        run_id="r-old",
                    )
                    store.transition_archive(aid, ArchiveStatus.READY, run_id="r-old")
                store.register_archive(
                    ArchiveInfo(
                        archive_id="old-solved-1",
                        paths=(old_dir / "old_secret.7z",),
                        format=ArchiveFormat.SEVEN_ZIP,
                        encryption=EncryptionKind.SEVEN_ZIP_AES,
                        total_size=4096,
                        unpacked_size=8192,
                        file_count=1,
                        fingerprint="fp-old-solved",
                    ),
                    run_id="r-old",
                )
                store.transition_archive("old-solved-1", ArchiveStatus.READY, run_id="r-old")
                store.transition_archive("old-solved-1", ArchiveStatus.CRACKING, run_id="r-old")
                store.transition_archive("old-solved-1", ArchiveStatus.SOLVED, run_id="r-old")

                # 直接查旧积压：只能有 1 个 SOLVED，3 个无加密包绝不混入
                backlog = store.list_backlog_archives(new_dir, current_archive_ids=set())
                self.assertEqual(len(backlog), 1)
                self.assertEqual(backlog[0]["id"], "old-solved-1")

            # 运行新目录：检查询问数量与看板“积压”数字一致，且无加密包默认不批量解压
            config = _make_config(new_dir, extract)
            bus = EventBus()
            state = TerminalState()
            dashboard = TerminalDashboard(state=state)
            bus.subscribe(dashboard.handle_event)
            seen_backlog_counts: list[int] = []
            seen_board_backlog: list[int] = []

            def on_backlog(rows):
                dashboard.drain_events()
                seen_backlog_counts.append(len(rows))
                seen_board_backlog.append(state.backlog_count)
                return "skip"

            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=runlog,
                        event_bus=bus,
                        run_id="r-new",
                        enable_postprocess=True,
                        backlog_handler=on_backlog,
                    ).run()
            dashboard.drain_events()
            self.assertEqual(seen_backlog_counts, [1])
            self.assertEqual(seen_board_backlog, [1])
            self.assertEqual(summary.backlog_found, 1)
            self.assertEqual(summary.postprocess["processed"], 0)
            frame = dashboard.render(width=110, ansi=False)
            self.assertIn("积压 1", frame)


if __name__ == "__main__":
    unittest.main()
