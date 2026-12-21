"""补丁二验收测试：已解出续跑删包询问不漏触发 + 历史重复行止血与一次性备份清理（全走生产路径）。"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import main as cli_main
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.domain import ArchiveStatus
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore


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


class TestR15Patch2(unittest.TestCase):
    def _run_resume_delete_case(self, delete_choice: str) -> None:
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
            _make_encrypted(exe, target / "1.7z", "7z", "Pass2026", {"a/f1.txt": b"data-one"})
            _make_encrypted(exe, target / "2.zip", "zip", "Pass2026", {"b/f2.txt": b"data-two"})
            (pass_dir / "book.txt").write_text("Pass2026\n", encoding="utf-8")
            config = _make_config(target, extract)
            db_path = root / "state.db"

            # R1: 只解出密码不解压
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as rl:
                    s1 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id=f"r1-{delete_choice}",
                        enable_postprocess=False,
                    ).run()
                    self.assertEqual(s1.solved, 2)

            # 复现 09:52 真实库污染：把全部 archive_paths.is_duplicate 误标为 1
            conn = sqlite3.connect(str(db_path))
            conn.execute("UPDATE archive_paths SET is_duplicate=1")
            conn.commit()
            conn.close()

            # R2: 续跑解压并校验，断言必然触发删包询问且 original_paths 非空
            delete_calls: list[list[dict]] = []

            def on_delete(pending):
                delete_calls.append(pending)
                return delete_choice

            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as rl:
                    s2 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id=f"r2-{delete_choice}",
                        enable_postprocess=True,
                        pending_extract_handler=lambda rows: "",
                        delete_ask_handler=on_delete,
                    ).run()
                    main_log = (rl.run_dir / "main.log").read_text(encoding="utf-8")

            self.assertEqual(s2.postprocess["done"], 2)
            self.assertEqual(len(delete_calls), 1)
            self.assertEqual(len(delete_calls[0]), 2)
            for item in delete_calls[0]:
                self.assertTrue(item["paths"], item)
            self.assertNotIn("无成功解压并校验通过的包", main_log)
            self.assertIn("本轮成功包统一删包决策", main_log)
            out_dir = Path(s2.output_dir)
            self.assertEqual((out_dir / "1" / "a" / "f1.txt").read_bytes(), b"data-one")
            self.assertEqual((out_dir / "2" / "b" / "f2.txt").read_bytes(), b"data-two")
            if delete_choice == "permanent":
                self.assertFalse((target / "1.7z").exists())
                self.assertFalse((target / "2.zip").exists())
                self.assertEqual(s2.delete_report["deleted_count"], 2)
            else:
                self.assertTrue((target / "1.7z").is_file())
                self.assertTrue((target / "2.zip").is_file())
                self.assertEqual(s2.delete_report["kept_count"], 2)

    def test_solved_resume_triggers_delete_prompt_keep(self):
        self._run_resume_delete_case("keep")

    def test_solved_resume_triggers_delete_prompt_permanent(self):
        self._run_resume_delete_case("permanent")

    def test_historical_duplicate_rows_zero_growth_and_cleanup_backup(self):
        exe = _find_7z()
        if exe is None:
            self.skipTest("7-Zip unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            pass_dir = root / "pass"
            data_dir = root / "data"
            target.mkdir()
            extract.mkdir()
            pass_dir.mkdir()
            data_dir.mkdir()
            _make_encrypted(exe, target / "1.7z", "7z", "Pass2026", {"a/f1.txt": b"hist-one"})
            _make_encrypted(exe, target / "2.zip", "zip", "Pass2026", {"b/f2.txt": b"hist-two"})
            (pass_dir / "book.txt").write_text("Pass2026\n", encoding="utf-8")
            config = _make_config(target, extract)
            db_path = data_dir / "state.db"

            # R1: 正常破解成 SOLVED（不解压）
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as rl:
                    s1 = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="hist-r1",
                        enable_postprocess=False,
                    ).run()
                    self.assertEqual(s1.solved, 2)
                    solved_rows = store.list_archives()

            # 注入历史重复污染：同路径同指纹增加 1 条更早的 READY 行 + 4 条 DUPLICATE 行，且把 SOLVED 行路径标 is_duplicate=1
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            for idx, srow in enumerate(solved_rows):
                aid = str(srow["id"])
                p_row = conn.execute(
                    "SELECT path, size, mtime_ns FROM archive_paths WHERE archive_id=? LIMIT 1",
                    (aid,),
                ).fetchone()
                # 把原 SOLVED 行路径污染成 is_duplicate=1
                conn.execute("UPDATE archive_paths SET is_duplicate=1 WHERE archive_id=?", (aid,))
                if idx == 0:
                    # 注入一条更早 first_seen_at 的 READY 行（验证规范行仍优先选 SOLVED！）
                    ready_id = "hist-older-ready"
                    conn.execute(
                        "INSERT INTO archives(id, fingerprint, format, encryption, header_encrypted, "
                        "codec_ids_json, total_size, unpacked_size, file_count, status, quarantine_reason, "
                        "priority, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            ready_id,
                            srow["fingerprint"],
                            srow["format"],
                            srow["encryption"],
                            srow["header_encrypted"],
                            "[]",
                            srow["total_size"],
                            srow["unpacked_size"],
                            srow["file_count"],
                            ArchiveStatus.READY.value,
                            None,
                            0,
                            "2020-01-01T00:00:00+00:00",
                            "2020-01-01T00:00:00+00:00",
                        ),
                    )
                    conn.execute(
                        "INSERT INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                        "VALUES (?, ?, 0, ?, ?, 0)",
                        (ready_id, p_row["path"], p_row["size"], p_row["mtime_ns"]),
                    )
                for dup_i in range(2):
                    dup_id = f"hist-dup-{idx}-{dup_i}"
                    conn.execute(
                        "INSERT INTO archives(id, fingerprint, format, encryption, header_encrypted, "
                        "codec_ids_json, total_size, unpacked_size, file_count, status, quarantine_reason, "
                        "priority, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            dup_id,
                            srow["fingerprint"],
                            srow["format"],
                            srow["encryption"],
                            srow["header_encrypted"],
                            "[]",
                            srow["total_size"],
                            srow["unpacked_size"],
                            srow["file_count"],
                            ArchiveStatus.DUPLICATE.value,
                            None,
                            0,
                            "2026-01-01T00:00:00+00:00",
                            "2026-01-01T00:00:00+00:00",
                        ),
                    )
                    conn.execute(
                        "INSERT INTO archive_paths(archive_id, path, volume_index, size, mtime_ns, is_duplicate) "
                        "VALUES (?, ?, 0, ?, ?, 0)",
                        (dup_id, p_row["path"], p_row["size"], p_row["mtime_ns"]),
                    )
            conn.commit()
            conn.close()

            # 清理前连跑两轮同目录（不解压先测登记去重）：total=7、duplicates=4 必须零增长！
            totals: list[int] = []
            dups: list[int] = []
            for r_i in (1, 2):
                with StateStore(db_path) as store:
                    with RunLog(root / "logs", config=config) as rl:
                        s = Scheduler(
                            config,
                            project_root=root,
                            pass_dir=pass_dir,
                            store=store,
                            runlog=rl,
                            run_id=f"hist-rescan-{r_i}",
                            enable_postprocess=False,
                        ).run()
                        totals.append(s.total_archives)
                        dups.append(s.duplicates)
            self.assertEqual(totals, [7, 7])
            self.assertEqual(dups, [4, 4])

            # 一次性清理历史重复行（通过 CLI --cleanup-duplicates 验证备份+合并前后汇报）
            cfg_path = root / "config.toml"
            cfg_path.write_text("", encoding="utf-8")
            cli_out: list[str] = []
            code = cli_main(
                ["--config", str(cfg_path), "--cleanup-duplicates"],
                print_fn=cli_out.append,
            )
            self.assertEqual(code, 0, cli_out)
            joined = "\n".join(cli_out)
            self.assertIn("已备份状态库", joined)
            self.assertIn("合并前: total=7 duplicates=4 -> 合并后: total=2 duplicates=0", joined)
            backups = list(data_dir.glob("state.db.bak-*"))
            self.assertEqual(len(backups), 1)

            # 清理后再跑一轮带后处理：2 个 SOLVED 全部解压校验成功且触发删包询问，total/duplicates 仍保持 2/0
            del_calls: list[list[dict]] = []
            with StateStore(db_path) as store:
                with RunLog(root / "logs", config=config) as rl:
                    s_final = Scheduler(
                        config,
                        project_root=root,
                        pass_dir=pass_dir,
                        store=store,
                        runlog=rl,
                        run_id="hist-final-extract",
                        enable_postprocess=True,
                        pending_extract_handler=lambda rows: "",
                        delete_ask_handler=lambda pending: del_calls.append(pending) or "keep",
                    ).run()
            self.assertEqual(s_final.total_archives, 2)
            self.assertEqual(s_final.duplicates, 0)
            self.assertEqual(s_final.postprocess["done"], 2)
            self.assertEqual(len(del_calls), 1)
            self.assertEqual(len(del_calls[0]), 2)


if __name__ == "__main__":
    unittest.main()
