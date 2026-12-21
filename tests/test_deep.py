import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.deep import (
    SpeedCalibrator,
    chinese_weak_candidates,
    clue_candidates,
    default_mask_stages,
    mask_candidates,
    prince_candidates,
    rule_candidates,
)


class TestDeepGenerators(unittest.TestCase):
    def test_rule_candidates_transform_base(self):
        candidates = list(rule_candidates([b"password"], max_total=500))
        self.assertIn(b"password", candidates)
        self.assertIn(b"PASSWORD", candidates)
        self.assertIn(b"Password", candidates)
        self.assertIn(b"password123", candidates)
        self.assertIn(b"password2025", candidates)
        self.assertIn(b"password!", candidates)
        self.assertIn(b"p@$$w0rd", candidates)
        self.assertLessEqual(len(candidates), 500)
        self.assertEqual(len(candidates), len(set(candidates)))

    def test_clue_candidates(self):
        candidates = list(
            clue_candidates([b"alice"], years=[b"2024"], suffixes=[b"!", b"123"])
        )
        self.assertIn(b"alice", candidates)
        self.assertIn(b"ALICE", candidates)
        self.assertIn(b"alice2024", candidates)
        self.assertIn(b"2024alice", candidates)
        self.assertIn(b"alice!", candidates)
        self.assertIn(b"123alice", candidates)

    def test_chinese_weak_candidates_common_values(self):
        candidates = list(chinese_weak_candidates(max_total=5000))
        self.assertIn(b"123456", candidates)
        self.assertIn(b"woaini1314", candidates)
        self.assertIn(b"5201314", candidates)
        self.assertIn(b"qwerty", candidates)
        self.assertIn(b"zhang123", candidates)
        self.assertIn(b"1990", candidates)

    def test_prince_and_mask(self):
        prince = list(prince_candidates([b"one", b"two"], max_total=100))
        self.assertIn(b"one", prince)
        self.assertIn(b"onetwo", prince)
        self.assertIn(b"one_two", prince)
        mask = list(mask_candidates("?d?d", max_count=100))
        self.assertEqual(len(mask), 100)
        self.assertEqual(mask[0], b"00")
        self.assertEqual(mask[-1], b"99")
        custom = list(mask_candidates("?x?d", charsets={"x": b"ab"}, max_count=10))
        self.assertEqual(custom, [b"a0", b"a1", b"a2", b"a3", b"a4", b"a5", b"a6", b"a7", b"a8", b"a9"])
        stages = default_mask_stages(max_per_mask=10)
        self.assertTrue(stages)
        self.assertEqual(len(list(stages[0][1]())), 10)

    def test_speed_calibrator_persist_and_estimate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "calibration.json"
            calibrator = SpeedCalibrator(path)
            self.assertIsNone(calibrator.speed_for(11600))
            estimate = calibrator.record(
                11600, candidate_count=1000, salt_count=1, elapsed_seconds=10.0
            )
            self.assertAlmostEqual(estimate.single_salt_speed, 100.0)
            self.assertTrue(path.exists())
            reloaded = SpeedCalibrator(path)
            self.assertAlmostEqual(reloaded.speed_for(11600), 100.0)
            self.assertAlmostEqual(reloaded.estimate_seconds(11600, 500, 2), 10.0)
            self.assertIsNone(reloaded.estimate_seconds(9999, 10, 1))


if __name__ == "__main__":
    unittest.main()
