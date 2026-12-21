import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "fixtures"
SAMPLES = FIXTURES / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.scanner import scan_directory


class TestFixtureManifest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        cls.samples = cls.manifest["samples"]
        cls.result = scan_directory(SAMPLES, project_root=ROOT)
        cls.by_relative = {
            finding.relative_path: finding for finding in cls.result.findings
        }

    def test_manifest_is_not_empty_and_every_sample_exists(self):
        self.assertGreaterEqual(len(self.samples), 10)
        for sample in self.samples:
            for filename in sample["files"]:
                path = SAMPLES / filename
                self.assertTrue(path.is_file(), f"缺少样本：{filename}")

    def test_every_manifest_sample_consumed_and_matches_expectations(self):
        consumed = set()
        for sample in self.samples:
            with self.subTest(sample=sample["name"]):
                key = sample["file"]
                self.assertIn(key, self.by_relative)
                finding = self.by_relative[key]
                consumed.add(key)
                info = finding.info
                self.assertEqual(info.format.value, sample["format"])
                self.assertEqual(info.encryption.value, sample["encryption"])
                self.assertEqual(info.header_encrypted, sample["header_encrypted"])
                self.assertEqual(list(info.codec_ids), sample["codec_ids"])
                self.assertEqual(info.file_count, sample["file_count"])
                expected_reason = sample["quarantine_reason"]
                actual_reason = (
                    info.quarantine_reason.value
                    if info.quarantine_reason is not None
                    else None
                )
                self.assertEqual(actual_reason, expected_reason)
                self.assertEqual(info.extension_mismatch, sample["extension_mismatch"])
                self.assertEqual(finding.no_suffix, sample["no_suffix"])
        self.assertEqual(set(self.by_relative), consumed)

    def test_duplicate_and_same_name_different_content(self):
        by_name = {item["name"]: item for item in self.samples}
        dup_group = set(self.result.duplicate_groups[0])
        self.assertEqual(dup_group, {"dup_a.zip", "dup_b.zip"})
        same_a = self.by_relative["dir_a/same.zip"]
        same_b = self.by_relative["dir_b/same.zip"]
        self.assertNotEqual(same_a.info.fingerprint, same_b.info.fingerprint)
        self.assertIsNotNone(by_name["dir_a/same.zip"])
        self.assertIsNotNone(by_name["dir_b/same.zip"])


if __name__ == "__main__":
    unittest.main()
