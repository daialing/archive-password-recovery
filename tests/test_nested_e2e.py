import zipfile
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import detect_seven_zip_selection, run_process
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.events import EventBus, WarningRaised
from archrecover.runlog import RunLog
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore
from archrecover.tool_manifest import SEVEN_ZIP_EXE, SEVEN_ZIP_ZS_EXE

RAR_EXE = Path(r"C:\Program Files\WinRAR\Rar.exe")


def _seven_zip_exe() -> Path:
    if SEVEN_ZIP_ZS_EXE.is_file():
        return SEVEN_ZIP_ZS_EXE
    return SEVEN_ZIP_EXE


def _make_config(root: Path) -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(parents=True, exist_ok=True)
    extract.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(engine="auto", self_check=False),
    )


def _run_scheduler(
    root: Path,
    config: AppConfig,
    pass_lines,
    events=None,
    *,
    include_unencrypted_postprocess: bool = False,
):
    pass_dir = root / "pass"
    pass_dir.mkdir(exist_ok=True)
    (pass_dir / "book.txt").write_text("\n".join(pass_lines) + "\n", encoding="utf-8")
    calls = []

    def handler(pending):
        calls.append(pending)
        return "keep"

    bus = EventBus()
    if events is not None:
        bus.subscribe(events.append)
    with StateStore(root / "state.db") as store:
        with RunLog(root / "logs", config=config) as runlog:
            summary = Scheduler(
                config,
                project_root=root,
                pass_dir=pass_dir,
                store=store,
                runlog=runlog,
                event_bus=bus,
                run_id="nested-e2e",
                enable_postprocess=True,
                include_unencrypted_postprocess=include_unencrypted_postprocess,
                delete_ask_handler=handler,
            ).run()
            rows = store.list_archives()
            paths_by_id = {}
            nesting_by_id = {}
            for row in rows:
                archive_id = str(row["id"])
                paths_by_id[archive_id] = store.list_archive_paths(archive_id)
                nesting_by_id[archive_id] = store.get_archive_nesting(archive_id)
    return summary, calls, rows, paths_by_id, nesting_by_id, runlog.run_dir


@unittest.skipUnless(SEVEN_ZIP_ZS_EXE.is_file() or SEVEN_ZIP_EXE.is_file(), "缺少 7z")
@unittest.skipUnless(RAR_EXE.is_file(), "缺少 WinRAR Rar.exe")
class TestNestedThreeLayerEndToEnd(unittest.TestCase):
    def _make_chain(self, root: Path):
        work = root / "work"
        work.mkdir()
        payload = work / "payload.txt"
        payload.write_text("top secret payload\r\n", encoding="utf-8")
        seven = _seven_zip_exe()
        zip_pass = "ZipPass123"
        rar_pass = "RarPass456"
        seven_pass = "7zPass789"
        inner = work / "inner.zip"
        result = run_process(
            [
                str(seven),
                "a",
                "-tzip",
                "-mem=ZipCrypto",
                f"-p{zip_pass}",
                "inner.zip",
                "payload.txt",
            ],
            timeout=60,
            cwd=work,
            tool_name="7z",
            secrets=[zip_pass],
        )
        self.assertEqual(result.exit_code, 0, result.stderr_text)
        middle = work / "middle.rar"
        result = run_process(
            [
                str(RAR_EXE),
                "a",
                "-ma5",
                f"-p{rar_pass}",
                "-y",
                "middle.rar",
                "inner.zip",
            ],
            timeout=60,
            cwd=work,
            tool_name="rar",
            secrets=[rar_pass],
        )
        self.assertEqual(result.exit_code, 0, result.stderr_text)
        outer = work / "outer.7z"
        result = run_process(
            [
                str(seven),
                "a",
                "-t7z",
                f"-p{seven_pass}",
                "-mhe=off",
                "outer.7z",
                "middle.rar",
            ],
            timeout=60,
            cwd=work,
            tool_name="7z",
            secrets=[seven_pass],
        )
        self.assertEqual(result.exit_code, 0, result.stderr_text)
        # 第二个套娃：外层密码在本里，内层密码不在本里
        inner2_txt = work / "inner2.txt"
        inner2_txt.write_text("zip-only-payload\r\n", encoding="utf-8")
        inner2 = work / "inner2.zip"
        result = run_process(
            [
                str(seven),
                "a",
                "-tzip",
                "-mem=ZipCrypto",
                "-pNotInPass999",
                "inner2.zip",
                "inner2.txt",
            ],
            timeout=60,
            cwd=work,
            tool_name="7z",
            secrets=["NotInPass999"],
        )
        self.assertEqual(result.exit_code, 0, result.stderr_text)
        outer2 = work / "outer2.7z"
        result = run_process(
            [
                str(seven),
                "a",
                "-t7z",
                "-pOuter2Pass321",
                "-mhe=off",
                "outer2.7z",
                "inner2.zip",
            ],
            timeout=60,
            cwd=work,
            tool_name="7z",
            secrets=["Outer2Pass321"],
        )
        self.assertEqual(result.exit_code, 0, result.stderr_text)
        return outer, outer2, payload.read_bytes(), (zip_pass, rar_pass, seven_pass)

    def test_three_layer_extract_register_delete_prompt_once_and_unresolved_inner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root)
            outer, outer2, payload_bytes, (zip_pass, rar_pass, seven_pass) = self._make_chain(root)
            target = Path(config.paths.target_dir)
            target.joinpath(outer.name).write_bytes(outer.read_bytes())
            target.joinpath(outer2.name).write_bytes(outer2.read_bytes())
            events = []
            summary, calls, rows, paths_by_id, nesting_by_id, run_dir = _run_scheduler(
                root,
                config,
                [zip_pass, rar_pass, seven_pass, "Outer2Pass321", "WrongOne"],
                events=events,
            )
            self.assertEqual(summary.errors, ())
            self.assertIsNone(summary.stopped_reason)
            self.assertEqual(summary.solved, 4)
            self.assertEqual(summary.unsolved, 1)
            self.assertEqual(summary.quarantined, 0)
            # 删包询问全轮只问一次，各层合并
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(calls[0]), 4)
            self.assertEqual(summary.delete_report["decision"], "keep")
            self.assertEqual(summary.delete_report["kept_count"], 4)
            self.assertIn("保留原包（4 包）", summary.delete_report["summary_text"])

            # 内容正确：三层解出的 payload 一字不差；未解内层文件原样保留
            output_dir = Path(summary.output_dir)
            payloads = list(output_dir.rglob("payload.txt"))
            self.assertEqual(len(payloads), 1)
            self.assertEqual(payloads[0].read_bytes(), payload_bytes)
            self.assertEqual(len(list(output_dir.rglob("inner2.zip"))), 1)
            # 原包 keep，全部仍在
            self.assertTrue((target / "outer.7z").is_file())
            self.assertTrue((target / "outer2.7z").is_file())

            by_name = {}
            for row in rows:
                archive_id = str(row["id"])
                plist = paths_by_id[archive_id]
                name = Path(plist[0]["path"]).name if plist else archive_id
                by_name.setdefault(name, []).append((row, nesting_by_id[archive_id]))
            self.assertEqual(by_name["outer.7z"][0][0]["status"], "DONE")
            self.assertEqual(by_name["middle.rar"][0][0]["status"], "DONE")
            self.assertEqual(by_name["inner.zip"][0][0]["status"], "DONE")
            self.assertEqual(by_name["outer2.7z"][0][0]["status"], "DONE")
            self.assertIn(by_name["inner2.zip"][0][0]["status"], ("READY", "CRACKING"))
            self.assertEqual(by_name["middle.rar"][0][1]["depth"], 1)
            self.assertEqual(by_name["inner.zip"][0][1]["depth"], 2)
            self.assertEqual(by_name["inner2.zip"][0][1]["depth"], 1)
            # 登记日志与层级日志
            main_log = (Path(run_dir) / "main.log").read_text(encoding="utf-8")
            self.assertIn("嵌套包已登记进队列", main_log)
            self.assertIn('"depth":1', main_log)
            self.assertIn('"depth":2', main_log)
            self.assertEqual(main_log.count("本轮成功包统一删包决策"), 1)

    def test_nesting_depth_limit_quarantines_and_logs_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root)
            target = Path(config.paths.target_dir)
            # 构造 7 层嵌套 ZIP：depth 6 > 上限 5
            name = "payload.txt"
            data = b"deep payload\n"
            for level in range(6, 0, -1):
                zpath = root / f"layer{level}.zip"
                with zipfile.ZipFile(zpath, "w", zipfile.ZIP_STORED) as archive:
                    archive.writestr(name, data)
                name = f"layer{level}.zip"
                data = zpath.read_bytes()
            with zipfile.ZipFile(target / "layer0.zip", "w", zipfile.ZIP_STORED) as archive:
                archive.writestr(name, data)
            events = []
            summary, _calls, rows, paths_by_id, nesting_by_id, run_dir = _run_scheduler(
                root,
                config,
                ["WrongOnly"],
                events=events,
                include_unencrypted_postprocess=True,
            )
            self.assertEqual(summary.errors, ())
            self.assertEqual(summary.solved, 6)
            self.assertEqual(summary.quarantined, 1)
            warnings = [event for event in events if isinstance(event, WarningRaised)]
            self.assertTrue(
                any(event.code == "NEST_DEPTH_EXCEEDED" for event in warnings),
                [event.code for event in warnings],
            )
            deepest = None
            for row in rows:
                archive_id = str(row["id"])
                names = [Path(item["path"]).name for item in paths_by_id[archive_id]]
                if "layer6.zip" in names:
                    deepest = (row, nesting_by_id[archive_id])
            self.assertIsNotNone(deepest)
            self.assertEqual(deepest[0]["status"], "QUARANTINED")
            self.assertEqual(deepest[1]["depth"], 6)
            main_log = (Path(run_dir) / "main.log").read_text(encoding="utf-8")
            self.assertIn("嵌套深度超限", main_log)
            # 没有解出最深层的 payload（未越限）
            output_dir = Path(summary.output_dir)
            self.assertEqual(list(output_dir.rglob("payload.txt")), [])

    def test_zero_hit_leaves_no_empty_datetime_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root)
            work = root / "work"
            work.mkdir()
            payload = work / "p.txt"
            payload.write_text("x", encoding="utf-8")
            seven = _seven_zip_exe()
            archive = work / "plain.zip"
            result = run_process(
                [str(seven), "a", "-tzip", "-pRightPass", "plain.zip", "p.txt"],
                timeout=60,
                cwd=work,
                tool_name="7z",
                secrets=["RightPass"],
            )
            self.assertEqual(result.exit_code, 0, result.stderr_text)
            target = Path(config.paths.target_dir)
            target.joinpath("plain.zip").write_bytes(archive.read_bytes())
            summary, calls, _rows, _paths, _nest, _run_dir = _run_scheduler(
                root, config, ["WrongPassOnly"]
            )
            self.assertEqual(summary.solved, 0)
            self.assertEqual(calls, [])
            extract_dir = Path(config.paths.extract_dir)
            remaining = [
                item
                for item in extract_dir.iterdir()
                if item.name != ".archrecover_staging"
            ]
            self.assertEqual(remaining, [])


if __name__ == "__main__":
    unittest.main()
