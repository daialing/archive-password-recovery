import contextlib
import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.cli import main
from archrecover.config import AppConfig, PathsConfig, save_config
from archrecover.runlog import RunLog


class TestCliSkeleton(unittest.TestCase):
    def test_help_returns_zero_and_lists_options(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["--help"])
        self.assertEqual(code, 0)
        text = stdout.getvalue()
        self.assertIn("--help", text)
        self.assertIn("--config", text)
        self.assertIn("--diagnose", text)
        self.assertNotIn("--delete-mode", text)
        self.assertNotIn("--extract-layout", text)

    def test_main_without_config_enters_main_screen_without_asking_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            prompts = []
            output = []

            def fake_input(prompt):
                prompts.append(prompt)
                return "0"

            code = main(
                [],
                config_path=config_path,
                input_fn=fake_input,
                print_fn=output.append,
            )
            self.assertEqual(code, 0)
            text = "\n".join(output)
            self.assertIn("神经病暴力穷举密码-支持显卡加速", text)
            self.assertIn("扫描: 未设置 → 解压: 未设置", text)
            self.assertIn("pass密码本条数", text)
            self.assertIn("hashcat", text)
            self.assertIn("7-Zip", text)
            self.assertIn("John", text)
            self.assertIn("[1] 开始运行", text)
            self.assertIn("[0] 退出", text)
            self.assertNotIn("首次运行配置", text)
            self.assertEqual(len(prompts), 1)
            self.assertIn("[0-8]", prompts[0])
            self.assertFalse(config_path.exists())

    def test_missing_explicit_config_returns_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(["--config", str(Path(tmp) / "missing.toml"), "--diagnose"])
            self.assertEqual(code, 1)
            self.assertIn("配置", stderr.getvalue())

    def test_diagnose_with_explicit_run_dir_creates_redacted_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_path = root / "config.toml"
            save_config(
                AppConfig(paths=PathsConfig(target_dir=str(root / "t"), extract_dir=str(root / "e"))),
                config_path,
            )
            with RunLog(root / "logs") as runlog:
                runlog.log("INFO", "scheduler", "测试日志")
            output = root / "out" / "diag.zip"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main([
                    "--config",
                    str(config_path),
                    "--diagnose",
                    "--run-dir",
                    str(runlog.run_dir),
                    "--output",
                    str(output),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertEqual(stdout.getvalue().strip(), str(output))
            self.assertTrue(output.exists())
            with zipfile.ZipFile(output) as archive:
                names = archive.namelist()
                self.assertIn("main.log", names)
                self.assertIn("config_summary.json", names)
                self.assertIn("environment.json", names)

    def test_diagnose_uses_latest_run_dir_from_logs_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs_root = root / "logs"
            with RunLog(logs_root) as runlog:
                runlog.log("INFO", "scheduler", "latest")
            output = root / "latest-diag.zip"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = main([
                    "--logs-dir",
                    str(logs_root),
                    "--diagnose",
                    "--output",
                    str(output),
                ])
            self.assertEqual(code, 0)
            self.assertTrue(output.exists())

    def test_diagnose_without_run_dir_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main([
                    "--logs-dir",
                    str(root / "empty-logs"),
                    "--diagnose",
                ])
            self.assertEqual(code, 1)
            self.assertIn("未找到运行日志目录", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
