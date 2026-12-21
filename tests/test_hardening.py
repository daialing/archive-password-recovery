import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import sanitize_hashcat_output
from archrecover.config import AppConfig, PathsConfig, save_config, load_config
from archrecover.diagnostics import build_diagnose_zip
from archrecover.runlog import RunLog
from archrecover.store import StateStore
from archrecover.tool_manifest import verify_manifest


class TestHardening(unittest.TestCase):
    def test_hashcat_candidate_echo_redacted(self):
        raw = (
            "Status...........: Cracked\n"
            "Candidates.#01...: wrong -> SuperSecret123\n"
            "Hardware.Mon.#01.: Temp: 45c\n"
        )
        sanitized = sanitize_hashcat_output(raw)
        self.assertNotIn("SuperSecret123", sanitized)
        self.assertIn("Candidates.#01...: ***", sanitized)

    def test_log_rotation_retention_and_diagnose_redaction_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = AppConfig(
                paths=PathsConfig(target_dir=str(root / "t"), extract_dir=str(root / "e")),
            )
            with RunLog(root / "logs", config=config) as runlog:
                for index in range(40):
                    runlog.log("INFO", "hardening", "line " + str(index), extra="x" * 80)
                runlog.log_hit(
                    __import__("archrecover.domain", fromlist=["HitEvent"]).HitEvent(
                        archive_id="a1",
                        hash_id="h1",
                        password=b"HardeningSecret!",
                        source_name="pass",
                    )
                )
                log_text = ""
                for path in runlog.run_dir.rglob("*"):
                    if path.is_file():
                        log_text += path.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn("HardeningSecret!", log_text)
                output = root / "diag.zip"
                build_diagnose_zip(runlog.run_dir, output, config=config)
                self.assertTrue(output.exists())
                with zipfile.ZipFile(output) as archive:
                    names = archive.namelist()
                    self.assertIn("main.log", names)
                    joined = "\n".join(
                        archive.read(name).decode("utf-8", errors="ignore")
                        for name in names
                    )
                    self.assertNotIn("HardeningSecret!", joined)

    def test_known_password_and_stars_survive_deleted_archive(self):
        from archrecover.domain import ArchiveFormat, ArchiveInfo, CandidateLayer, EncryptionKind

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "a.zip"
            archive_path.write_bytes(b"PK")
            with StateStore(root / "state.db") as store:
                info = ArchiveInfo(
                    archive_id="a1",
                    paths=(archive_path,),
                    format=ArchiveFormat.ZIP,
                    encryption=EncryptionKind.ZIPCRYPTO,
                    header_encrypted=False,
                    codec_ids=("deflate",),
                    total_size=2,
                    unpacked_size=1,
                    file_count=1,
                    fingerprint="fp",
                    extension_mismatch=False,
                    quarantine_reason=None,
                )
                store.register_archive(info)
                hash_id = store.add_hash("a1", 17200, b"hash-bytes", "john")
                store.record_solution(
                    hash_id,
                    b"HistoryPass123",
                    CandidateLayer.USER_BOOK,
                    "pass",
                    verified=True,
                    run_id="r1",
                )
                store.mark_extracted(
                    "a1", str(root / "out"), deleted_at="2026-01-01T00:00:00+00:00"
                )
                self.assertEqual(
                    store.lookup_known_password(b"hash-bytes"), b"HistoryPass123"
                )
                self.assertIn(b"HistoryPass123", store.export_known_passwords())
                stars = store.star_passwords()
                self.assertEqual(stars[0]["password"], b"HistoryPass123")
                self.assertEqual(stars[0]["solved_count"], 1)
                self.assertTrue(
                    any(item["layer"] == "USER_BOOK" for item in store.layer_results())
                )

    def test_tool_manifest_still_valid_and_config_roundtrip_preserves_selfcheck(self):
        checks = verify_manifest()
        self.assertTrue(all(check.ok for check in checks), checks)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            config = AppConfig()
            save_config(config, path)
            loaded = load_config(path)
            self.assertEqual(loaded, config)
            self.assertTrue(loaded.run.self_check)


if __name__ == "__main__":
    unittest.main()
