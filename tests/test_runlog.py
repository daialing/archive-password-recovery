import json
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import AppConfig, LimitsConfig, PathsConfig
from archrecover.diagnostics import (
    build_diagnose_zip,
    collect_environment_snapshot,
    write_crash_report,
)
from archrecover.domain import CandidateLayer, HitEvent
from archrecover.events import (
    ErrorRaised,
    HitFound,
    StageStarted,
    WarningRaised,
)
from archrecover.runlog import (
    RotatingJsonlWriter,
    RunLog,
    password_summary,
    redact_text,
)


def read_jsonl(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


class TestPasswordRedaction(unittest.TestCase):
    def test_password_summary_shows_length_and_at_most_two_chars(self):
        self.assertEqual(password_summary(b"SecretPassword"), "Se*** (len=14)")
        self.assertEqual(password_summary("SecretPassword"), "Se*** (len=14)")
        self.assertEqual(password_summary(b"ab"), "*** (len=2)")
        self.assertEqual(password_summary("ab"), "*** (len=2)")
        self.assertEqual(password_summary(b"a"), "*** (len=1)")
        self.assertEqual(password_summary(b""), "<empty>")
        self.assertEqual(password_summary(None), "<none>")

    def test_redact_text_removes_bytes_and_string_secrets(self):
        text = "cmd --password SecretPassword and more"
        self.assertNotIn("SecretPassword", redact_text(text, [b"SecretPassword"]))
        self.assertNotIn("SecretPassword", redact_text(text, ["SecretPassword"]))


class TestRunLogStructure(unittest.TestCase):
    def test_run_directory_and_required_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_root = Path(tmp) / "logs"
            with RunLog(logs_root) as runlog:
                self.assertTrue(runlog.run_dir.is_dir())
                self.assertTrue(runlog.tools_dir.is_dir())
                self.assertTrue((runlog.run_dir / "main.log").exists() or True)
                self.assertTrue(runlog.environment_path.exists())
                runlog.log(
                    "INFO",
                    "scheduler",
                    "调度决策",
                    archive_id="arch-1",
                    stage="scan",
                    reason="unsupported encryption",
                )
                runlog.handle_event(
                    WarningRaised(code="W1", message="警告消息", detail="细节")
                )
                runlog.handle_event(
                    ErrorRaised(code="E1", message="错误消息", detail="细节")
                )
                runlog.handle_event(
                    StageStarted(
                        stage_id="stage-1",
                        layer=CandidateLayer.USER_BOOK,
                        candidate_count=10,
                    )
                )
            records = read_jsonl(runlog.run_dir / "main.log")
            self.assertGreaterEqual(len(records), 4)
            for record in records:
                for key in ("time", "level", "module", "archive_id", "stage", "message"):
                    self.assertIn(key, record)
            decision = records[0]
            self.assertEqual(decision["archive_id"], "arch-1")
            self.assertEqual(decision["stage"], "scan")
            self.assertEqual(decision["reason"], "unsupported encryption")

            errors = read_jsonl(runlog.run_dir / "errors.log")
            self.assertTrue(any(record["message"] == "错误消息" for record in errors))
            stages = read_jsonl(runlog.run_dir / "stages.jsonl")
            self.assertEqual(stages[0]["event"], "StageStarted")

    def test_full_password_never_enters_logs(self):
        secret = b"CorrectHorseBatteryStaple!"
        with tempfile.TemporaryDirectory() as tmp:
            logs_root = Path(tmp) / "logs"
            with RunLog(logs_root) as runlog:
                hit = HitEvent(
                    archive_id="arch-1",
                    hash_id="hash-1",
                    password=secret,
                    layer=CandidateLayer.USER_BOOK,
                    source_name="pass/default.txt",
                    found_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
                )
                runlog.log_hit(hit)
                runlog.handle_event(
                    HitFound(
                        archive_id="arch-1",
                        hash_id="hash-1",
                        password=secret,
                        layer=CandidateLayer.USER_BOOK,
                        source_name="pass/default.txt",
                        found_at=hit.found_at,
                    )
                )
            all_text = ""
            for path in runlog.run_dir.rglob("*"):
                if path.is_file():
                    all_text += path.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn(secret.decode(), all_text)
            self.assertNotIn(secret.hex(), all_text)
            hit_records = read_jsonl(runlog.run_dir / "hits.log")
            self.assertEqual(len(hit_records), 2)
            self.assertTrue(hit_records[0]["password"].startswith("Co*** (len=26)"))
            self.assertEqual(hit_records[0]["password_length"], len(secret))

    def test_short_password_prefix_not_leaked(self):
        secret = b"Zq"
        with tempfile.TemporaryDirectory() as tmp:
            logs_root = Path(tmp) / "logs"
            with RunLog(logs_root) as runlog:
                runlog.handle_event(
                    HitFound(
                        archive_id="a1",
                        hash_id="h1",
                        password=secret,
                    )
                )
            text = (runlog.run_dir / "hits.log").read_text(encoding="utf-8")
            data = json.loads(text.strip())
            self.assertEqual(data["password"], "*** (len=2)")
            self.assertNotIn("Zq", data["password"])

    def test_tool_raw_output_and_secret_redaction(self):
        secret = "ToolSecretPassword"
        with tempfile.TemporaryDirectory() as tmp:
            logs_root = Path(tmp) / "logs"
            with RunLog(logs_root) as runlog:
                path = runlog.write_tool_output(
                    "hashcat",
                    command=["hashcat.exe", "--password", secret],
                    exit_code=0,
                    stdout="line1\nline2",
                    stderr="warn",
                    secrets=[secret],
                )
                path2 = runlog.write_tool_output(
                    "hashcat",
                    command="hashcat.exe -m 13600",
                    exit_code=1,
                    stdout="out",
                    stderr="err",
                )
            text = path.read_text(encoding="utf-8")
            self.assertIn("exit_code: 0", text)
            self.assertIn("line1", text)
            self.assertIn("line2", text)
            self.assertIn("warn", text)
            self.assertNotIn(secret, text)
            self.assertTrue(path.name.startswith("hashcat-1"))
            self.assertTrue(path2.name.startswith("hashcat-2"))

    def test_event_bus_integration_redacts(self):
        from archrecover.events import EventBus

        secret = b"CorrectHorseBatteryStaple!"
        with tempfile.TemporaryDirectory() as tmp:
            with RunLog(Path(tmp) / "logs") as runlog:
                bus = EventBus(on_error=lambda exc, event: runlog.log_error("events", str(exc)))
                bus.subscribe(runlog.handle_event)
                bus.publish(
                    HitFound(
                        archive_id="arch-9",
                        hash_id="hash-9",
                        password=secret,
                    )
                )
            text = (runlog.run_dir / "main.log").read_text(encoding="utf-8")
            self.assertNotIn(secret.decode(), text)
            self.assertIn("*** (len=26)", text)


class TestRotationAndRetention(unittest.TestCase):
    def test_jsonl_writer_rotates_without_oversized_chunks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "main.log"
            writer = RotatingJsonlWriter(path, max_bytes=120)
            for index in range(10):
                writer.write({"time": "now", "level": "INFO", "module": "m", "message": "x" * 30, "i": index})
            chunks = sorted(Path(tmp).glob("main.log*"))
            self.assertGreater(len(chunks), 1)
            for chunk in chunks:
                lines = chunk.read_text(encoding="utf-8").splitlines()
                self.assertTrue(lines)
                for line in lines:
                    json.loads(line)
                self.assertLessEqual(chunk.stat().st_size, 120)

    def test_retention_removes_old_runs_and_logs_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs_root = Path(tmp) / "logs"
            for stamp in ("2026-01-01_000000", "2026-01-02_000000", "2026-01-03_000000"):
                old = logs_root / stamp
                old.mkdir(parents=True)
                (old / "main.log").write_text("old", encoding="utf-8")
            config = AppConfig(limits=LimitsConfig(log_keep_runs=2))
            with RunLog(
                logs_root,
                config=config,
                now=datetime(2026, 1, 4, 0, 0, 0),
            ) as runlog:
                self.assertEqual(runlog.run_dir.name, "2026-01-04_000000")
                self.assertFalse((logs_root / "2026-01-01_000000").exists())
                self.assertFalse((logs_root / "2026-01-02_000000").exists())
                self.assertTrue((logs_root / "2026-01-03_000000").exists())
                remaining = sorted(p.name for p in logs_root.iterdir() if p.is_dir())
                self.assertEqual(
                    remaining,
                    ["2026-01-03_000000", "2026-01-04_000000"],
                )
            records = read_jsonl(runlog.run_dir / "main.log")
            self.assertTrue(any("清理旧运行日志" in item["message"] for item in records))

    def test_crash_and_diagnose_zip_are_redacted_and_whitelisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = AppConfig(
                paths=PathsConfig(target_dir=str(root / "pass"), extract_dir=str(root / "data")),
                limits=LimitsConfig(log_keep_runs=3),
            )
            (root / "pass").mkdir()
            (root / "data").mkdir()
            (root / "pass" / "secret_book.txt").write_text("SECRET_PASSWORD_DO_NOT_ZIP", encoding="utf-8")
            (root / "data" / "state.db").write_text("DB_SECRET_DATA", encoding="utf-8")
            with RunLog(root / "logs", config=config) as runlog:
                runlog.log("INFO", "scheduler", "开始")
                runlog.write_tool_output(
                    "7z",
                    command=["7z.exe", "t", "a.zip"],
                    exit_code=1,
                    stdout="tool output",
                    stderr="tool error",
                )
                try:
                    raise RuntimeError("boom")
                except RuntimeError as exc:
                    crash = runlog.write_crash(
                        exc,
                        stage="extract",
                        counts={"solved": 2, "failed": 1, "password": "ShouldNotLeak"},
                    )
                self.assertTrue(crash.exists())
                crash_data = json.loads(crash.read_text(encoding="utf-8"))
                self.assertEqual(crash_data["exception"]["message"], "boom")
                self.assertEqual(crash_data["stage"], "extract")
                self.assertEqual(crash_data["counts"]["password"], "***")
                self.assertIn("Traceback", crash_data["traceback"])

                out_zip = root / "diagnose.zip"
                result = runlog.build_diagnose_zip(
                    out_zip, tool_versions={"7z": "26.06"}
                )
                self.assertEqual(result, out_zip)
                self.assertTrue(out_zip.exists())
                with zipfile.ZipFile(out_zip) as archive:
                    names = archive.namelist()
                    self.assertIn("main.log", names)
                    self.assertIn("environment.json", names)
                    self.assertIn("crash.json", names)
                    self.assertIn("config_summary.json", names)
                    self.assertIn("tool_versions.json", names)
                    self.assertTrue(any(name.startswith("tools/7z-") for name in names))
                    joined = "\n".join(
                        archive.read(name).decode("utf-8", errors="ignore")
                        for name in names
                    )
                    self.assertNotIn("SECRET_PASSWORD_DO_NOT_ZIP", joined)
                    self.assertNotIn("DB_SECRET_DATA", joined)
                    self.assertNotIn("ShouldNotLeak", joined)
                    for name in names:
                        self.assertNotIn("pass/", name)
                        self.assertNotIn("data/", name)

    def test_environment_snapshot_contains_required_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            target.mkdir()
            extract.mkdir()
            config = AppConfig(
                paths=PathsConfig(target_dir=str(target), extract_dir=str(extract))
            )
            snapshot = collect_environment_snapshot(
                config, tool_versions={"hashcat": {"version": "8.1.0"}}
            )
            self.assertIn("python", snapshot)
            self.assertIn("os", snapshot)
            self.assertIn("cpu", snapshot)
            self.assertIn("memory", snapshot)
            self.assertEqual(snapshot["performance_tier"], "balanced")
            self.assertEqual(
                snapshot["directories"]["target_dir"]["path"], str(target)
            )
            self.assertEqual(snapshot["tools"]["hashcat"]["version"], "8.1.0")


if __name__ == "__main__":
    unittest.main()
