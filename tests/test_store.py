import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
    HashRecord,
    HitEvent,
    QuarantineReason,
)
from archrecover.errors import InvalidTransitionError, StoreError
from archrecover.store import StateStore, default_db_path


def make_info(archive_id, path, *, fingerprint="fp-1", fmt=ArchiveFormat.ZIP):
    return ArchiveInfo(
        archive_id=archive_id,
        paths=(Path(path),),
        format=fmt,
        encryption=EncryptionKind.ZIPCRYPTO,
        header_encrypted=False,
        codec_ids=("deflate",),
        total_size=10,
        unpacked_size=20,
        file_count=2,
        fingerprint=fingerprint,
        extension_mismatch=False,
        quarantine_reason=None,
    )


class TestStateStoreSchema(unittest.TestCase):
    def test_wal_schema_tables_and_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "data" / "state.db"
            with StateStore(db_path) as store:
                conn = sqlite3.connect(db_path)
                try:
                    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                    self.assertEqual(mode.lower(), "wal")
                    version = conn.execute("PRAGMA user_version").fetchone()[0]
                    self.assertEqual(version, 1)
                    tables = {
                        row[0]
                        for row in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                    for expected in (
                        "archives",
                        "archive_paths",
                        "hashes",
                        "solutions",
                        "stage_progress",
                        "stage_runs",
                        "sources",
                        "segments",
                        "rename_map",
                        "archive_status_history",
                        "schema_migrations",
                        "runs",
                    ):
                        self.assertIn(expected, tables)
                    archive_cols = {
                        row[1] for row in conn.execute("PRAGMA table_info(archives)").fetchall()
                    }
                    self.assertTrue(
                        {
                            "id",
                            "fingerprint",
                            "format",
                            "encryption",
                            "codec_ids_json",
                            "total_size",
                            "status",
                            "quarantine_reason",
                            "priority",
                            "first_seen_at",
                            "last_seen_at",
                            "extracted_to",
                            "deleted_at",
                        }.issubset(archive_cols)
                    )
                    migration_count = conn.execute(
                        "SELECT COUNT(*) FROM schema_migrations"
                    ).fetchone()[0]
                    self.assertEqual(migration_count, 1)
                finally:
                    conn.close()

    def test_migration_backs_up_existing_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "state.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE legacy_marker(id INTEGER PRIMARY KEY)")
            conn.execute("INSERT INTO legacy_marker(id) VALUES (7)")
            conn.execute("PRAGMA user_version = 0")
            conn.commit()
            conn.close()
            with StateStore(db_path) as store:
                self.assertEqual(store.db_path, db_path)
            backups = list(root.glob("state.db.bak-v0-*"))
            self.assertEqual(len(backups), 1)
            backup_conn = sqlite3.connect(backups[0])
            try:
                value = backup_conn.execute("SELECT id FROM legacy_marker").fetchone()[0]
                self.assertEqual(value, 7)
            finally:
                backup_conn.close()

    def test_corrupt_database_raises_and_preserves_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.db"
            broken = b"this is definitely not a sqlite database\x00\x01"
            db_path.write_bytes(broken)
            with self.assertRaises(StoreError) as ctx:
                StateStore(db_path)
            self.assertEqual(ctx.exception.code, "STORE_CORRUPT")
            self.assertEqual(db_path.read_bytes(), broken)
            self.assertEqual(list(Path(tmp).glob("state.db.bak-*")), [])


class TestArchiveAndStateMachine(unittest.TestCase):
    def test_register_archive_and_transition_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "a.zip"
            archive_path.write_bytes(b"PK\x03\x04fake")
            db_path = Path(tmp) / "state.db"
            with StateStore(db_path) as store:
                info = make_info("a1", archive_path, fingerprint="fp-a")
                self.assertEqual(store.register_archive(info, priority=5), "a1")
                row = store.get_archive("a1")
                self.assertIsNotNone(row)
                self.assertEqual(row["status"], "DISCOVERED")
                self.assertEqual(row["priority"], 5)
                self.assertEqual(row["codec_ids"], ("deflate",))
                self.assertEqual(row["format"], "ZIP")
                paths = store.list_archive_paths("a1")
                self.assertEqual(len(paths), 1)
                self.assertEqual(paths[0]["size"], archive_path.stat().st_size)

                store.transition_archive("a1", ArchiveStatus.READY, reason="probe ok")
                store.transition_archive("a1", ArchiveStatus.CRACKING, reason="start stage")
                store.transition_archive("a1", ArchiveStatus.SOLVED, reason="hit verified")
                self.assertEqual(store.get_archive("a1")["status"], "SOLVED")
                history = store.archive_status_history("a1")
                self.assertEqual(
                    [item["to_status"] for item in history],
                    ["DISCOVERED", "READY", "CRACKING", "SOLVED"],
                )
                self.assertEqual(history[-1]["reason"], "hit verified")
                self.assertTrue(all(item["changed_at"] for item in history))

    def test_illegal_transition_raises_and_leaves_no_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "a.zip"
            archive_path.write_bytes(b"PK")
            with StateStore(Path(tmp) / "state.db") as store:
                store.register_archive(make_info("a1", archive_path))
                before_history = store.archive_status_history("a1")
                with self.assertRaises(InvalidTransitionError) as ctx:
                    store.transition_archive("a1", ArchiveStatus.DONE, reason="illegal jump")
                self.assertEqual(ctx.exception.code, "INVALID_STATE_TRANSITION")
                self.assertEqual(store.get_archive("a1")["status"], "DISCOVERED")
                self.assertEqual(store.archive_status_history("a1"), before_history)

    def test_quarantine_record_and_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = Path(tmp) / "q.bin"
            archive_path.write_bytes(b"junk")
            with StateStore(Path(tmp) / "state.db") as store:
                info = make_info("q1", archive_path, fingerprint="fp-q")
                info = ArchiveInfo(
                    **{
                        **{field: getattr(info, field) for field in (
                            "archive_id",
                            "paths",
                            "format",
                            "encryption",
                            "header_encrypted",
                            "codec_ids",
                            "total_size",
                            "unpacked_size",
                            "file_count",
                            "fingerprint",
                            "extension_mismatch",
                        )},
                        "quarantine_reason": QuarantineReason.CORRUPTED,
                    }
                )
                store.register_archive(info)
                store.transition_archive("q1", ArchiveStatus.QUARANTINED, reason="corrupted")
                quarantined = store.list_quarantined()
                self.assertEqual([item["id"] for item in quarantined], ["q1"])
                self.assertEqual(store.list_suspended(), [])
                self.assertEqual([item["id"] for item in store.list_unresolved()], ["q1"])


class TestHashesAndSolutions(unittest.TestCase):
    def _register_ready_archive(self, store, archive_id, root, fingerprint):
        path = root / f"{archive_id}.zip"
        path.write_bytes(b"PK")
        store.register_archive(make_info(archive_id, path, fingerprint=fingerprint))
        store.transition_archive(archive_id, ArchiveStatus.READY)
        store.transition_archive(archive_id, ArchiveStatus.CRACKING)
        return path

    def test_hash_record_known_password_and_star_leaderboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with StateStore(root / "state.db") as store:
                hashes = {}
                for archive_id, fingerprint, hash_bytes, password, run_id in (
                    ("a1", "fp1", b"\x01\x01", b"alpha", "run-1"),
                    ("a2", "fp2", b"\x02\x02", b"alpha", "run-1"),
                    ("a3", "fp3", b"\x03\x03", b"beta", "run-2"),
                ):
                    self._register_ready_archive(store, archive_id, root, fingerprint)
                    record = HashRecord(
                        archive_id=archive_id,
                        hashcat_mode=13600,
                        normalized_hash=hash_bytes,
                        extractor="zip2john",
                        raw_output_ref=f"logs/{archive_id}.txt",
                    )
                    hash_id = store.register_hash(record)
                    hashes[archive_id] = (hash_id, hash_bytes)
                    store.record_verified_hit(
                        archive_id,
                        hash_id,
                        password,
                        CandidateLayer.USER_BOOK,
                        "pass/default.txt",
                        run_id=run_id,
                    )
                    self.assertEqual(store.get_archive(archive_id)["status"], "SOLVED")

                # 已破解直查
                self.assertEqual(store.lookup_known_password(b"\x01\x01"), b"alpha")
                self.assertIsNone(store.lookup_known_password(b"\xff"))
                solution = store.lookup_known_solution(b"\x03\x03")
                self.assertEqual(solution["password"], b"beta")
                self.assertEqual(solution["archive_id"], "a3")

                # 重复登记同一 normalized_hash 返回同 id
                extra_id = store.add_hash("a1", 13600, b"\x01\x01", "zip2john", "ref")
                self.assertEqual(extra_id, hashes["a1"][0])

                # 明星榜累计与本次
                stars = store.star_passwords()
                self.assertEqual(stars[0]["password"], b"alpha")
                self.assertEqual(stars[0]["solved_count"], 2)
                self.assertEqual(stars[1]["password"], b"beta")
                self.assertEqual(stars[1]["solved_count"], 1)
                run2_stars = store.star_passwords(run_id="run-2")
                self.assertEqual([item["password"] for item in run2_stars], [b"beta"])
                self.assertEqual(store.export_known_passwords(), [b"alpha", b"beta"])
                layers = store.layer_results()
                self.assertEqual(layers[0]["layer"], "USER_BOOK")
                self.assertEqual(layers[0]["solved_archives"], 3)

    def test_hit_write_and_transition_are_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with StateStore(root / "state.db") as store:
                path = root / "a.zip"
                path.write_bytes(b"PK")
                store.register_archive(make_info("a1", path, fingerprint="fp"))
                hash_id = store.add_hash("a1", 13600, b"\x10", "zip2john")
                # DISCOVERED 直接到 SOLVED 非法，命中写入也必须回滚
                with self.assertRaises(InvalidTransitionError):
                    store.record_verified_hit(
                        "a1",
                        hash_id,
                        b"secret",
                        CandidateLayer.USER_BOOK,
                        "pass/book.txt",
                    )
                self.assertIsNone(store.lookup_known_password(b"\x10"))
                self.assertEqual(store.get_archive("a1")["status"], "DISCOVERED")

                store.transition_archive("a1", ArchiveStatus.READY)
                store.transition_archive("a1", ArchiveStatus.CRACKING)
                hit = HitEvent(
                    archive_id="a1",
                    hash_id=hash_id,
                    password=b"secret",
                    layer=CandidateLayer.USER_BOOK,
                    source_name="pass/book.txt",
                    found_at=datetime(2026, 2, 3, tzinfo=timezone.utc),
                )
                store.record_hit(hash_id, hit, run_id="run-1")
                self.assertEqual(store.get_archive("a1")["status"], "SOLVED")
                self.assertEqual(store.lookup_known_password(b"\x10"), b"secret")

    def test_binary_passwords_are_preserved_as_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with StateStore(root / "state.db") as store:
                path = root / "a.zip"
                path.write_bytes(b"PK")
                store.register_archive(make_info("a1", path, fingerprint="fp"))
                hash_id = store.add_hash("a1", 13600, b"\xaa\xbb", "zip2john")
                raw = b"\x00\xff\xfe\x80pass\x00"
                store.record_solution(
                    hash_id,
                    raw,
                    CandidateLayer.USER_BOOK,
                    "pass/binary.bin",
                    verified=True,
                )
                self.assertEqual(store.lookup_known_password(b"\xaa\xbb"), raw)
                self.assertEqual(store.star_passwords()[0]["password"], raw)


class TestDuplicateAndProgress(unittest.TestCase):
    def test_duplicate_merge_by_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "orig.zip"
            p2 = root / "copy.zip"
            p1.write_bytes(b"PK-one")
            p2.write_bytes(b"PK-two")
            with StateStore(root / "state.db") as store:
                store.register_archive(make_info("orig", p1, fingerprint="same-fp"))
                dup_id, original_id = store.register_or_merge_archive(
                    make_info("dup", p2, fingerprint="same-fp")
                )
                self.assertEqual(dup_id, "dup")
                self.assertEqual(original_id, "orig")
                self.assertEqual(store.get_archive("dup")["status"], "DUPLICATE")
                paths = store.list_archive_paths("orig")
                by_path = {item["path"]: item for item in paths}
                self.assertEqual(by_path[str(p1)]["is_duplicate"], 0)
                self.assertEqual(by_path[str(p2)]["is_duplicate"], 1)
                self.assertEqual(
                    [item["id"] for item in store.list_duplicates()], ["dup"]
                )
                with self.assertRaises(StoreError):
                    store.merge_duplicate("orig", "orig")

    def test_stage_progress_breakpoint_and_resume_queries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with StateStore(root / "state.db") as store:
                for archive_id in ("a1", "a2"):
                    path = root / f"{archive_id}.zip"
                    path.write_bytes(b"PK")
                    store.register_archive(make_info(archive_id, path, fingerprint=archive_id))
                store.start_run("run-1", config_summary={"performance_tier": "balanced"})
                self.assertEqual(store.get_run("run-1")["status"], "running")
                store.finish_run("run-1", status="finished", notes="ok")
                self.assertEqual(store.get_run("run-1")["status"], "finished")

                # a1：同层两个来源，一完成一运行中，不算整层完成
                store.set_stage_progress(
                    "a1", CandidateLayer.USER_BOOK, "pass/a.txt", "completed"
                )
                store.set_stage_progress(
                    "a1", CandidateLayer.USER_BOOK, "pass/b.txt", "running"
                )
                self.assertEqual(store.completed_layers("a1"), set())
                store.set_stage_progress(
                    "a1", CandidateLayer.USER_BOOK, "pass/b.txt", "completed"
                )
                self.assertEqual(store.completed_layers("a1"), {"USER_BOOK"})

                # a2 只完成第一层，第二层未开始；断点续跑只需补第二层
                store.set_stage_progress(
                    "a2", CandidateLayer.USER_BOOK, "pass/a.txt", "completed"
                )
                self.assertNotIn("KNOWN", store.completed_layers("a2"))
                progress = store.get_stage_progress("a2")
                self.assertEqual(progress[0]["status"], "completed")
                self.assertTrue(progress[0]["completed_at"])
                with self.assertRaises(StoreError):
                    store.set_stage_progress(
                        "a2", CandidateLayer.USER_BOOK, "x", "bogus"
                    )

    def test_sources_segments_rename_and_stage_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with StateStore(root / "state.db") as store:
                path = root / "a.zip"
                path.write_bytes(b"PK")
                store.register_archive(make_info("a1", path, fingerprint="fp"))
                source_id = store.upsert_source(
                    "pass",
                    root / "pass" / "book.txt",
                    size=100,
                    mtime_ns=123,
                    entry_count=10,
                    weight=2.5,
                    checksum="abc",
                )
                source_id2 = store.upsert_source(
                    "pass",
                    root / "pass" / "book.txt",
                    size=200,
                    mtime_ns=456,
                    entry_count=20,
                    weight=3.0,
                    checksum="def",
                )
                self.assertEqual(source_id, source_id2)
                sources = store.list_sources("pass")
                self.assertEqual(len(sources), 1)
                self.assertEqual(sources[0]["size"], 200)
                with self.assertRaises(StoreError):
                    store.upsert_source("other", "x")

                seg_id = store.add_segment(0, 99, 100, "seg-0.bin", checksum="s0")
                self.assertGreater(seg_id, 0)
                segments = store.list_segments()
                self.assertEqual(segments[0]["rank_end"], 99)

                store.add_rename_map("a1", "old.zip", "new.zip", "normalized")
                renames = store.list_rename_map("a1")
                self.assertEqual(renames[0]["actual_name"], "new.zip")

                stage_run_id = store.start_stage_run(
                    "run-1",
                    CandidateLayer.USER_BOOK,
                    (ArchiveFormat.ZIP, ArchiveFormat.RAR5),
                    candidate_count=1000,
                    salt_count=5,
                )
                store.finish_stage_run(
                    stage_run_id,
                    solved_count=3,
                    stop_reason="exhausted",
                )
                conn = sqlite3.connect(root / "state.db")
                try:
                    row = conn.execute(
                        "SELECT * FROM stage_runs WHERE id=?", (stage_run_id,)
                    ).fetchone()
                finally:
                    conn.close()
                self.assertEqual(row[4], 1000)
                self.assertEqual(row[8], 3)
                self.assertEqual(row[9], "exhausted")

                store.mark_extracted("a1", str(root / "out"), deleted_at="2026-01-01T00:00:00+00:00")
                row = store.get_archive("a1")
                self.assertEqual(row["extracted_to"], str(root / "out"))
                self.assertEqual(row["deleted_at"], "2026-01-01T00:00:00+00:00")


class TestConcurrentWriteQueue(unittest.TestCase):
    def test_multi_producer_writes_are_accurate_without_locked_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with StateStore(root / "state.db", batch_size=32) as store:
                path = root / "a.zip"
                path.write_bytes(b"PK")
                store.register_archive(make_info("a1", path, fingerprint="fp"))

                def producer(worker_id):
                    for index in range(40):
                        store.set_stage_progress(
                            "a1",
                            CandidateLayer.USER_BOOK,
                            f"worker-{worker_id}-item-{index}",
                            "completed",
                        )
                    return worker_id

                errors = []
                with ThreadPoolExecutor(max_workers=8) as pool:
                    futures = [pool.submit(producer, worker_id) for worker_id in range(8)]
                    for future in futures:
                        try:
                            future.result(timeout=30)
                        except Exception as exc:  # 收集后断言，避免吞错
                            errors.append(exc)
                self.assertEqual(errors, [])
                progress = store.get_stage_progress("a1")
                self.assertEqual(len(progress), 320)
                self.assertTrue(all(item["status"] == "completed" for item in progress))
                # 读操作独立连接可用，且与写队列互不阻塞
                self.assertEqual(store.get_archive("a1")["id"], "a1")


if __name__ == "__main__":
    unittest.main()
