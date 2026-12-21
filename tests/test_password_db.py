import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.password_db import (
    SEGMENT_BOUNDS_DEFAULT,
    LibrarySourceSpec,
    PasswordLibrary,
)
from archrecover.store import StateStore


def iter_values(values):
    return lambda: iter(tuple(values))


class TestPasswordLibrary(unittest.TestCase):
    def test_default_segment_bounds(self):
        self.assertEqual(SEGMENT_BOUNDS_DEFAULT, (100_000, 1_000_000, 10_000_000))

    def test_scoring_dedup_chinese_weight_pass_and_known_top(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pass_file = root / "pass.txt"
            pass_file.write_bytes(b"passmaster\nshared\n")
            inbox_a = root / "a.txt"
            inbox_a.write_bytes(b"shared\nalpha\nbeta\n")
            cn_file = root / "中文.txt"
            cn_file.write_bytes("cnfirst\n".encode("utf-8"))
            known = (b"cracked-top",)
            sources = [
                LibrarySourceSpec(
                    key="pass",
                    kind="pass",
                    path=pass_file,
                    factory=iter_values([b"passmaster", b"shared"]),
                ),
                LibrarySourceSpec(
                    key="inbox-a",
                    kind="inbox",
                    path=inbox_a,
                    factory=iter_values([b"shared", b"alpha", b"beta"]),
                ),
                LibrarySourceSpec(
                    key="inbox-cn",
                    kind="inbox",
                    path=cn_file,
                    factory=iter_values(["cnfirst".encode("utf-8")]),
                ),
                LibrarySourceSpec(
                    key="known",
                    kind="known",
                    entries=known,
                    factory=iter_values(known),
                ),
            ]
            with StateStore(root / "state.db") as store:
                library = PasswordLibrary(
                    root / "data",
                    store=store,
                    hot_cap=100,
                    segment_bounds=(2, 4, 6),
                    chunk_limit=3,
                )
                result = library.build(sources)
                self.assertEqual(result.total_count, 6)
                self.assertEqual(result.hot_count, 6)
                self.assertEqual(result.cold_count, 0)
                ranked = list(library.iter_ranks(1, 6))
                self.assertEqual(len(ranked), 6)
                self.assertEqual(set(ranked), {b"cracked-top", b"passmaster", b"shared", b"alpha", b"beta", b"cnfirst"})
                self.assertEqual(ranked[0], b"cracked-top")
                self.assertEqual(ranked[1], b"passmaster")
                # shared 同时来自 pass+inbox，次数合并加权；中文表 cnfirst 高于同排名普通表 alpha
                self.assertLess(ranked.index(b"shared"), ranked.index(b"alpha"))
                self.assertLess(ranked.index(b"cnfirst"), ranked.index(b"beta"))
                self.assertEqual(len(store.list_segments()), 3)
                total_meta = sum(item["entry_count"] for item in store.list_segments())
                self.assertEqual(total_meta, 6)
                self.assertEqual(library.layer_count("top1000"), 6)
                self.assertEqual(list(library.iter_layer("top1000")), ranked)
                self.assertEqual(list(library.iter_layer("full")), ranked)

    def test_hot_cap_cold_archive_and_zstd_segments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            values = [f"pw-{index:04d}".encode() for index in range(12)]
            source = LibrarySourceSpec(
                key="dict",
                kind="inbox",
                entries=tuple(values),
                factory=iter_values(values),
            )
            library = PasswordLibrary(
                root / "data", hot_cap=5, segment_bounds=(2, 4), chunk_limit=3
            )
            result = library.build([source])
            self.assertEqual(result.hot_count, 5)
            self.assertEqual(result.cold_count, 7)
            hot = list(library.iter_ranks(1, None))
            cold = list(library.iter_cold())
            full = list(library.iter_layer("full"))
            self.assertEqual(len(hot), 5)
            self.assertEqual(len(cold), 7)
            self.assertEqual(len(full), 12)
            self.assertEqual(set(full), set(values))
            # zstd 段文件魔数
            segment_path = library.data_dir / result.segments[0]["file_name"]
            self.assertEqual(segment_path.read_bytes()[:4], b"\x28\xb5\x2f\xfd")
            cold_path = library.data_dir / "segments" / "cold_overflow.zst"
            self.assertEqual(cold_path.read_bytes()[:4], b"\x28\xb5\x2f\xfd")
            self.assertEqual(library.layer_count("full"), 12)
            self.assertEqual(library.layer_count("top1000"), 5)

    def test_incremental_reuse_and_invalidated_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "first.txt"
            second = root / "second.txt"
            first.write_bytes(b"one\ntwo\n")
            second.write_bytes(b"three\n")
            library = PasswordLibrary(root / "data", hot_cap=100, chunk_limit=4)
            specs = [
                LibrarySourceSpec(
                    key="first", kind="inbox", path=first,
                    factory=lambda p=first: (line for line in [b"one", b"two"]),
                ),
                LibrarySourceSpec(
                    key="second", kind="inbox", path=second,
                    factory=lambda: iter((b"three",)),
                ),
            ]
            result1 = library.build(specs)
            self.assertEqual(result1.sources_processed, 2)
            self.assertEqual(result1.sources_reused, 0)
            result2 = library.build(specs)
            self.assertEqual(result2.sources_processed, 0)
            self.assertEqual(result2.sources_reused, 2)
            second.write_bytes(b"three\nfour\n")
            specs[1] = LibrarySourceSpec(
                key="second", kind="inbox", path=second,
                factory=lambda: iter((b"three", b"four")),
            )
            result3 = library.build(specs)
            self.assertEqual(result3.sources_processed, 1)
            self.assertEqual(result3.sources_reused, 1)
            self.assertEqual(set(library.iter_ranks(1, None)), {b"one", b"two", b"three", b"four"})

if __name__ == "__main__":
    unittest.main()
