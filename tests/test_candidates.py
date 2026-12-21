import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.candidates import PassBook


class TestPassBook(unittest.TestCase):
    def test_utf8_bom_crlf_lf_spaces_and_chinese_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            pass_dir = Path(tmp) / "pass"
            pass_dir.mkdir()
            (pass_dir / "a.txt").write_bytes(
                b"\xef\xbb\xbf"
                + "  首尾空格密码  \r\n".encode("utf-8")
                + b"\r\n"
                + "中文密码\n".encode("utf-8")
                + b"plain\r\n"
            )
            (pass_dir / "b.txt").write_bytes(b"  leading\n trailing  \n\n")
            book = PassBook(pass_dir)
            result = book.sync()
            self.assertFalse(result.is_empty)
            self.assertEqual(result.candidate_count, 5)
            self.assertEqual(result.invalid_count, 0)
            candidates = list(result.iter_candidates())
            self.assertIn("  首尾空格密码  ".encode("utf-8"), candidates)
            self.assertIn("中文密码".encode("utf-8"), candidates)
            self.assertIn(b"plain", candidates)
            self.assertIn(b"  leading", candidates)
            self.assertIn(b" trailing  ", candidates)

    def test_invalid_utf8_lines_reported_not_silently_swallowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            pass_dir = Path(tmp) / "pass"
            pass_dir.mkdir()
            (pass_dir / "mixed.txt").write_bytes(
                b"good-one\n" + b"bad\xffline\n" + b"good-two\r\n" + b"\x80\x81\n"
            )
            result = PassBook(pass_dir).sync()
            self.assertEqual(result.candidate_count, 2)
            self.assertEqual(result.invalid_count, 2)
            reports = result.invalid_reports()
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["file"], "mixed.txt")
            self.assertEqual(reports[0]["invalid_lines"], [2, 4])
            self.assertEqual(
                list(result.iter_candidates()),
                [b"good-one", b"good-two"],
            )

    def test_empty_or_missing_pass_dir_is_explicitly_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = PassBook(root / "pass")
            result = empty.sync()
            self.assertTrue(result.is_empty)
            self.assertEqual(list(result.iter_candidates()), [])
            (root / "pass").mkdir()
            (root / "pass" / "only_other.bin").write_bytes(b"ignored")
            result2 = empty.sync()
            self.assertTrue(result2.is_empty)

    def test_incremental_sync_changed_removed_and_new_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            pass_dir = Path(tmp) / "pass"
            pass_dir.mkdir()
            first = pass_dir / "first.txt"
            second = pass_dir / "second.txt"
            first.write_bytes(b"old-first\n")
            second.write_bytes(b"second\n")
            book = PassBook(pass_dir)
            initial = book.sync()
            self.assertEqual(set(initial.changed_files), {"first.txt", "second.txt"})

            unchanged = book.sync(initial.metadata)
            self.assertEqual(unchanged.changed_files, ())
            self.assertEqual(set(unchanged.unchanged_files), {"first.txt", "second.txt"})

            # 修改 first、新增 third、删除 second
            first.write_bytes(b"new-first\nnew-first-2\n")
            (pass_dir / "third.txt").write_bytes(b"third\n")
            second.unlink()
            changed = book.sync(unchanged.metadata)
            self.assertEqual(set(changed.changed_files), {"first.txt", "third.txt"})
            self.assertEqual(changed.unchanged_files, ())
            self.assertEqual(set(changed.removed_files), {str(second)})
            ordered_names = [entry.relative_path for entry in changed.files]
            self.assertLess(ordered_names.index("first.txt"), ordered_names.index("third.txt"))
            candidates = list(changed.iter_candidates())
            self.assertIn(b"new-first", candidates)
            self.assertIn(b"third", candidates)
            self.assertNotIn(b"second", candidates)

    def test_dedup_preserves_first_occurrence_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            pass_dir = Path(tmp) / "pass"
            pass_dir.mkdir()
            (pass_dir / "a.txt").write_bytes(b"one\ntwo\n")
            (pass_dir / "b.txt").write_bytes(b"two\nthree\n")
            result = PassBook(pass_dir).sync()
            self.assertEqual(result.candidate_count, 4)
            self.assertEqual(
                list(result.iter_candidates()),
                [b"one", b"two", b"three"],
            )
            self.assertEqual(
                list(result.iter_candidates(dedup=False)),
                [b"one", b"two", b"two", b"three"],
            )


if __name__ == "__main__":
    unittest.main()
