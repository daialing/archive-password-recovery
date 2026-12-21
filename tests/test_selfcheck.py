import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = ROOT / "fixtures"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.selfcheck import run_self_check


class TestSelfCheck(unittest.TestCase):
    def test_selfcheck_single_sample_real_and_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            first = run_self_check(
                FIXTURES, data, selected_names=["enc_zipcrypto.zip"], timeout=120
            )
            self.assertTrue(first.ok, first.to_dict())
            self.assertFalse(first.cached)
            self.assertEqual(len(first.checks), 4)
            self.assertEqual({step.step for step in first.checks}, {"probe", "extract", "hashcat", "verify"})
            self.assertTrue(all(step.ok for step in first.checks))
            self.assertTrue((data / "selfcheck.json").is_file())
            second = run_self_check(
                FIXTURES, data, selected_names=["enc_zipcrypto.zip"], timeout=120
            )
            self.assertTrue(second.ok)
            self.assertTrue(second.cached)
            cache = json.loads((data / "selfcheck.json").read_text(encoding="utf-8"))
            self.assertTrue(cache["ok"])

    def test_missing_manifest_and_missing_sample_fail_clearly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = run_self_check(root / "fixtures", root / "data")
            self.assertFalse(result.ok)
            self.assertIn("manifest_missing", result.failed_step or "")
            missing_manifest = root / "bad" / "manifest.json"
            missing_manifest.parent.mkdir()
            missing_manifest.write_text("{not-json", encoding="utf-8")
            result2 = run_self_check(missing_manifest.parent, root / "data")
            self.assertFalse(result2.ok)
            self.assertIn("manifest_invalid", result2.failed_step or "")
            result3 = run_self_check(
                FIXTURES, root / "data", selected_names=["does-not-exist.zip"]
            )
            self.assertFalse(result3.ok)
            self.assertEqual(result3.failed_step, "no_selfcheck_samples")

    def test_default_selfcheck_covers_main_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_self_check(FIXTURES, Path(tmp) / "data", timeout=120)
            self.assertTrue(result.ok, result.to_dict())
            samples = {step.sample for step in result.checks}
            self.assertEqual(
                samples,
                {
                    "enc_zipcrypto.zip",
                    "enc_aes256.zip",
                    "enc_rar5.rar",
                    "enc_7z_aes.7z",
                },
            )
            self.assertEqual(len(result.checks), 16)


if __name__ == "__main__":
    unittest.main()
