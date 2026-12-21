import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.postprocess import (
    FULL_PATH_BUDGET,
    archive_base_name,
    check_disk_space,
    delete_original_paths,
    entry_requires_isolation,
    is_safe_archive_entry,
    plan_extracted_files,
    plan_source_files,
    sanitize_component,
    verify_tree,
)


class TestSanitizeAndPlan(unittest.TestCase):
    def test_sanitize_component_windows_rules(self):
        self.assertEqual(sanitize_component("bad<name>:x?.txt")[0], "bad_name__x_.txt")
        self.assertEqual(sanitize_component("CON.txt")[0], "_CON.txt")
        self.assertEqual(sanitize_component("lpt1")[0], "_lpt1")
        self.assertEqual(sanitize_component("trail. ")[0], "trail")
        self.assertEqual(sanitize_component("")[0], "_")
        self.assertIn("illegal_chars", sanitize_component("a:b.txt")[1])
        self.assertIn("reserved_name", sanitize_component("NUL")[1])

    def test_traversal_absolute_and_isolation_detection(self):
        self.assertFalse(is_safe_archive_entry("../evil.txt"))
        self.assertFalse(is_safe_archive_entry("a/../../evil.txt"))
        self.assertFalse(is_safe_archive_entry("/abs/evil.txt"))
        self.assertFalse(is_safe_archive_entry("C:/abs/evil.txt"))
        self.assertTrue(is_safe_archive_entry("dir/sub/file.txt"))
        self.assertTrue(entry_requires_isolation("bad<name>.txt"))
        self.assertTrue(entry_requires_isolation("CON.txt"))
        self.assertTrue(entry_requires_isolation("trail. "))
        self.assertFalse(entry_requires_isolation("normal/file.txt"))

    def test_archive_base_name_volume_suffixes(self):
        self.assertEqual(archive_base_name(["movie.zip.001"]), "movie")
        self.assertEqual(archive_base_name(["movie.part1.rar"]), "movie")
        self.assertEqual(archive_base_name(["movie.7z.002"]), "movie")
        self.assertEqual(archive_base_name(["name.001"]), "name")

    def test_plan_policies_conflicts_and_long_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            extract = root / "extract"
            extract.mkdir()
            sources = [
                (root / "s1", "pack/pack/a.txt"),
                (root / "s2", "pack/pack/Case.txt"),
                (root / "s3", "pack/pack/case.txt"),
                (root / "s4", "pack/pack/sub/" + "长" * 300 + ".txt"),
            ]
            for source, _ in sources:
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text("x", encoding="utf-8")
            _, planned_strip = plan_source_files(
                sources, "pack", extract, "strip_same_root"
            )
            rels = [item.target_rel for item in planned_strip]
            self.assertIn("a.txt", rels)
            self.assertIn("Case.txt", rels)
            self.assertIn("case~2.txt", rels)
            conflict = next(item for item in planned_strip if item.target_rel == "case~2.txt")
            self.assertIn("conflict", conflict.reason)
            long_item = next(
                item
                for item in planned_strip
                if item.original_rel.endswith(".txt") and "/" in item.target_rel
            )
            full_path = extract / "pack" / long_item.target_rel
            self.assertLessEqual(len(str(full_path)), FULL_PATH_BUDGET)
            self.assertIn("long_path", long_item.reason)

            _, planned_keep = plan_source_files(sources[:1], "pack", extract, "keep")
            self.assertEqual(planned_keep[0].target_rel, "pack/pack/a.txt")
            _, planned_flat = plan_source_files(sources[:1], "pack", extract, "flatten")
            self.assertEqual(planned_flat[0].target_rel, "a.txt")
            self.assertIn("flatten", planned_flat[0].reason)

    def test_plan_extracted_files_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            raw.mkdir()
            (raw / "archive").mkdir()
            (raw / "archive" / "file.txt").write_text("x", encoding="utf-8")
            extract = root / "extract"
            extract.mkdir()
            _, planned = plan_extracted_files(raw, "archive", extract, "strip_same_root")
            self.assertEqual([item.target_rel for item in planned], ["file.txt"])

    def test_verify_tree_counts_and_sizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_bytes(b"123")
            ok, _ = verify_tree(root, 1, 3)
            self.assertTrue(ok)
            bad_count, msg1 = verify_tree(root, 2, 3)
            self.assertFalse(bad_count)
            self.assertIn("文件数不符", msg1)
            bad_size, msg2 = verify_tree(root, 1, 4)
            self.assertFalse(bad_size)
            self.assertIn("总大小不符", msg2)


class TestDeleteSafety(unittest.TestCase):
    def test_delete_modes_and_whole_group_preflight(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = root / "grp.zip.001"
            v2 = root / "grp.zip.002"
            v1.write_bytes(b"one")
            v2.write_bytes(b"two")
            missing_group = [v1, root / "grp.zip.003"]
            with self.assertRaises(Exception) as ctx:
                delete_original_paths(missing_group, "delete")
            self.assertEqual(getattr(ctx.exception, "code", None), "DELETE_PREFLIGHT_FAILED")
            self.assertTrue(v1.exists() and v2.exists())
            deleted = delete_original_paths([v1, v2], "delete")
            self.assertEqual(len(deleted), 2)
            self.assertFalse(v1.exists())
            self.assertFalse(v2.exists())

            m1 = root / "m.zip.001"
            m2 = root / "m.zip.002"
            m1.write_bytes(b"a")
            m2.write_bytes(b"b")
            processed = root / "processed"
            delete_original_paths([m1, m2], "move_processed", processed_dir=processed)
            self.assertFalse(m1.exists())
            self.assertFalse(m2.exists())
            self.assertTrue((processed / m1.name).is_file())
            self.assertTrue((processed / m2.name).is_file())

            r1 = root / "r1.zip"
            r2 = root / "r2.zip"
            r1.write_bytes(b"r1")
            r2.write_bytes(b"r2")
            delete_original_paths([r1, r2], "recycle")
            self.assertFalse(r1.exists())
            self.assertFalse(r2.exists())

    def test_space_precheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            free = check_disk_space(root, 1, margin_bytes=0)
            self.assertGreater(free, 0)
            with self.assertRaises(Exception):
                check_disk_space(root, 10**18, margin_bytes=0)


if __name__ == "__main__":
    unittest.main()
