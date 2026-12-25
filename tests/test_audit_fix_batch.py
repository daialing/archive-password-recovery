"""审计高优先级 1-5 与 7、13 修复批次的回归测试（全部走生产调用路径，临时目录自建样本）。"""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SAMPLES = ROOT / "fixtures" / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import (
    HashcatAdapter,
    ProcessResult,
    SevenZipAdapter,
    detect_seven_zip_selection,
    run_process,
)
from archrecover.cli import _drain_dashboard_events
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.domain import (
    ArchiveFormat,
    ArchiveInfo,
    ArchiveStatus,
    CandidateLayer,
    EncryptionKind,
)
from archrecover.events import EventBus, StationUpdated
from archrecover.inbox import InboxParser, file_checksum
from archrecover.menu import _top_star_label, render_main_screen
from archrecover.password_db import LibrarySourceSpec, PasswordLibrary
from archrecover.postprocess import Postprocessor
from archrecover.runlog import RunLog
from archrecover.scanner import scan_directory
from archrecover.scheduler import (
    Scheduler,
    _bytes_sequence_version,
    _library_sources_version,
)
from archrecover.store import StateStore
from archrecover.terminal import TerminalDashboard, TerminalState


def _make_config(root: Path, *, engine: str = "direct", deep_enabled: bool = False) -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(exist_ok=True)
    extract.mkdir(exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(engine=engine, deep_enabled=deep_enabled, self_check=False),
    )


def _archive_names(store: StateStore) -> dict[str, dict]:
    mapping: dict[str, dict] = {}
    for row in store.list_archives():
        for path_row in store.list_archive_paths(row["id"]):
            if int(path_row.get("is_duplicate", 0)) == 0:
                mapping.setdefault(Path(path_row["path"]).name, row)
    return mapping


class TestPassBookChangeRescan(unittest.TestCase):
    def test_new_pass_password_rescans_unsolved_then_unchanged_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct")
            target = Path(config.paths.target_dir)
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")  # TestPass123
            shutil.copyfile(SAMPLES / "enc_zipcrypto_dbonly.zip", target / "enc_zipcrypto_dbonly.zip")  # DbOnlyPass456
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "p.txt").write_text("wrongpw\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                # 第 1 轮：错误密码 0 命中
                with RunLog(root / "logs", config=config) as runlog1:
                    s1 = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog1, run_id="pass-change-1",
                    ).run()
                self.assertEqual(s1.solved, 0)
                self.assertEqual(s1.pass_hits, 0)
                self.assertGreaterEqual(s1.groups_processed, 1)
                self.assertEqual(
                    _archive_names(store)["enc_zipcrypto.zip"]["status"], "CRACKING"
                )

                # 往 pass/ 追加正确密码：第 2 轮必须重扫未解包并命中
                (pass_dir / "p.txt").write_text("wrongpw\nTestPass123\n", encoding="utf-8")
                with RunLog(root / "logs", config=config) as runlog2:
                    s2 = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog2, run_id="pass-change-2",
                    ).run()
                self.assertEqual(s2.pass_hits, 1)
                self.assertEqual(s2.solved, 1)
                names = _archive_names(store)
                self.assertEqual(names["enc_zipcrypto.zip"]["status"], "SOLVED")
                self.assertEqual(names["enc_zipcrypto_dbonly.zip"]["status"], "CRACKING")

                # 密码本不再变化：第 3 轮不重跑（未解包保持 USER_BOOK 已完成 → 跳过）
                with RunLog(root / "logs", config=config) as runlog3:
                    s3 = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog3, run_id="pass-change-3",
                    ).run()
                self.assertEqual(s3.groups_processed, 0)
                self.assertGreaterEqual(s3.groups_skipped_resumed, 1)
                self.assertEqual(s3.pass_hits, 0)
                # 第 3 轮没有新增 pass 失败记录
                self.assertEqual(_archive_names(store)["enc_zipcrypto.zip"]["status"], "SOLVED")

    def test_store_reset_layer_progress_only_affects_unsolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_file = root / "a.zip"
            archive_file.write_bytes(b"PK\x03\x04dummy")
            with StateStore(root / "state.db") as store:
                for aid, final in (("ready", "READY"), ("cracking", "CRACKING"), ("solved", "SOLVED")):
                    info = ArchiveInfo(
                        archive_id=aid,
                        paths=(archive_file,),
                        format=ArchiveFormat.ZIP,
                        encryption=EncryptionKind.ZIPCRYPTO,
                        fingerprint=f"fp-{aid}",
                    )
                    store.register_archive(info)
                    store.transition_archive(aid, ArchiveStatus.READY)
                    if final in ("CRACKING", "SOLVED"):
                        store.transition_archive(aid, ArchiveStatus.CRACKING)
                    if final == "SOLVED":
                        store.transition_archive(aid, ArchiveStatus.SOLVED)
                    store.set_stage_progress(aid, CandidateLayer.USER_BOOK, "pass:17200", "completed")
                store.set_stage_progress(
                    "ready", CandidateLayer.PASSWORD_DB, "password_db:top1000:v1", "completed"
                )
                removed = store.reset_layer_progress_for_unsolved(CandidateLayer.USER_BOOK)
                self.assertEqual(removed, 2)
                self.assertEqual(store.get_stage_progress("ready"), [
                    {
                        "archive_id": "ready",
                        "layer": "PASSWORD_DB",
                        "source_ref": "password_db:top1000:v1",
                        "status": "completed",
                        "completed_at": store.get_stage_progress("ready")[0]["completed_at"],
                    }
                ])
                self.assertEqual(len(store.get_stage_progress("cracking")), 0)
                self.assertEqual(len(store.get_stage_progress("solved")), 1)


class TestDeepSourceVersions(unittest.TestCase):
    def test_deep_source_refs_carry_content_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct", deep_enabled=True)
            inbox = root / "inbox"
            inbox.mkdir()
            dict_path = inbox / "dict.txt"
            dict_path.write_text("one\ntwo\n", encoding="utf-8")
            library = PasswordLibrary(root / "data", hot_cap=100)
            values = [b"alpha", b"beta"]
            spec = LibrarySourceSpec(
                key="pass:store",
                kind="pass",
                entries=tuple(values),
                factory=lambda: iter(tuple(values)),
            )
            build1 = library.build([spec])
            version1 = _library_sources_version(build1.source_records)

            def make_specs(version, inbox_versions):
                scheduler = Scheduler(config, project_root=root, pass_dir=root / "pass", clues=[b"alice"])
                return scheduler._build_deep_specs(
                    library,
                    known_passwords=(b"known1",),
                    base_words=list(values),
                    inbox_sources=InboxParser(inbox).discover(),
                    sevenzip=SevenZipAdapter(),
                    library_version=version,
                    inbox_versions=inbox_versions,
                )

            stat = dict_path.stat()
            checksum = file_checksum(dict_path)
            refs1 = [item.source_ref for item in make_specs(
                version1, {str(dict_path): f"{stat.st_size}:{stat.st_mtime_ns}:{checksum}"}
            )]
            self.assertTrue(any(ref.startswith("deep:known:") for ref in refs1))
            self.assertTrue(any(ref.startswith("password_db:top1000:") for ref in refs1))
            self.assertTrue(any(ref.startswith("rules:") for ref in refs1))
            self.assertTrue(any(ref.startswith("clues:") for ref in refs1))
            self.assertTrue(any(ref.startswith("prince:") for ref in refs1))
            inbox_ref = next(ref for ref in refs1 if ref.startswith("inbox:"))
            self.assertIn(f"dict.txt:{stat.st_size}:{stat.st_mtime_ns}:{checksum}", inbox_ref)

            # 同一来源重建：库版本稳定不变；内容变更：版本变化
            build2 = library.build([spec])
            self.assertEqual(version1, _library_sources_version(build2.source_records))
            changed_values = [b"alpha", b"beta", b"gamma"]
            changed_spec = LibrarySourceSpec(
                key="pass:store",
                kind="pass",
                entries=tuple(changed_values),
                factory=lambda: iter(tuple(changed_values)),
            )
            build3 = library.build([changed_spec])
            self.assertNotEqual(version1, _library_sources_version(build3.source_records))

            # inbox 文件内容/大小变化：inbox source_ref 随之变化
            dict_path.write_text("one\ntwo\nthree\n", encoding="utf-8")
            stat2 = dict_path.stat()
            checksum2 = file_checksum(dict_path)
            refs2 = [item.source_ref for item in make_specs(
                version1, {str(dict_path): f"{stat2.st_size}:{stat2.st_mtime_ns}:{checksum2}"}
            )]
            inbox_ref2 = next(ref for ref in refs2 if ref.startswith("inbox:"))
            self.assertNotEqual(inbox_ref, inbox_ref2)
            self.assertNotEqual(_bytes_sequence_version([b"a", b"b"]), _bytes_sequence_version([b"a", b"c"]))


class TestNestedScanFix(unittest.TestCase):
    def test_nested_archives_in_subdirectories_all_discovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root)
            outer = Path(config.paths.target_dir) / "outer.zip"
            with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(SAMPLES / "enc_zipcrypto.zip", "top.zip")
                archive.write(SAMPLES / "enc_aes256.zip", "sub/mid.zip")
                archive.write(SAMPLES / "enc_zipcrypto_dbonly.zip", "sub/deep/low.zip")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store,
                        runlog=runlog, run_id="nested-subdirs",
                    )
                    post = Postprocessor(
                        config, store, project_root=root, runlog=runlog
                    ).process_all("nested-subdirs")
                    self.assertEqual(post.done, 1, post.to_dict())
                    names = _archive_names(store)
                    for expected in ("outer.zip", "top.zip", "mid.zip", "low.zip"):
                        self.assertIn(expected, names)
                    for nested_name in ("top.zip", "mid.zip", "low.zip"):
                        row = names[nested_name]
                        self.assertEqual(row["status"], "READY", nested_name)
                        self.assertIsNone(row["quarantine_reason"], nested_name)
                        self.assertEqual(store.get_archive_nesting(row["id"])["depth"], 1)

    def test_nested_zstd_7z_not_quarantined_when_zs_present(self):
        selection = detect_seven_zip_selection()
        if not selection.supports_zstd or selection.exe_path is None:
            self.skipTest("7-Zip ZS with zstd codec not available")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root)
            payload = root / "payload.txt"
            payload.write_text("nested zstd payload\n", encoding="utf-8")
            inner_zstd = root / "inner_zstd.7z"
            result = run_process(
                [
                    str(selection.exe_path), "a", "-t7z", "-m0=zstd",
                    "-pNestedZstd123", "-mhe=off", str(inner_zstd), str(payload),
                ],
                timeout=60,
                tool_name="7z",
            )
            if result.exit_code != 0 or not inner_zstd.is_file():
                self.skipTest(f"ZS 无法生成 zstd 7z 样本：exit={result.exit_code}")
            outer = Path(config.paths.target_dir) / "outer_zs.zip"
            with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(inner_zstd, "folder/inner_zstd.7z")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    scan_directory(
                        config.paths.target_dir, project_root=root, store=store,
                        runlog=runlog, run_id="nested-zstd",
                    )
                    post = Postprocessor(
                        config, store, project_root=root, runlog=runlog
                    ).process_all("nested-zstd")
                    self.assertEqual(post.done, 1, post.to_dict())
                    names = _archive_names(store)
                    self.assertIn("inner_zstd.7z", names)
                    row = names["inner_zstd.7z"]
                    self.assertEqual(row["status"], "READY")
                    self.assertIsNone(row["quarantine_reason"])
                    self.assertIn("zstd", row.get("codec_ids") or ())


class TestMainScreenStarMasked(unittest.TestCase):
    def test_top_star_label_and_main_frame_never_show_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "data" / "state.db"
            secret = b"SuperSecret99"
            with StateStore(db_path) as store:
                info = ArchiveInfo(
                    archive_id="star-a1",
                    paths=(root / "x.zip",),
                    format=ArchiveFormat.ZIP,
                    encryption=EncryptionKind.ZIPCRYPTO,
                    fingerprint="fp-star",
                )
                store.register_archive(info)
                store.transition_archive("star-a1", ArchiveStatus.READY)
                hash_id = store.add_hash("star-a1", 17200, b"$pkzip2$abc", "john")
                store.transition_archive("star-a1", ArchiveStatus.CRACKING)
                store.record_verified_hit("star-a1", hash_id, secret, "USER_BOOK", "pass")
            label = _top_star_label(db_path)
            self.assertIn("Su*** (len=13)", label)
            self.assertIn("解包=1", label)
            self.assertNotIn("SuperSecret99", label)
            self.assertNotIn("cret99", label)

            config = replace(
                AppConfig(),
                paths=PathsConfig(target_dir=str(root), extract_dir=str(root)),
                run=RunConfig(engine="direct", self_check=False),
            )
            frame = render_main_screen(
                config,
                pass_dir=root / "pass",
                tool_status={
                    "hashcat": True,
                    "7zip": True,
                    "john": True,
                    "sevenzip_label": "7-Zip ZS 26.05",
                },
                config_path=root / "config.toml",
                star_text=label,
                ansi=False,
                width=120,
            )
            self.assertIn("明星密码：Su*** (len=13) 解包=1", frame)
            self.assertNotIn("SuperSecret99", frame)


class _StubHashcatAdapter(HashcatAdapter):
    """返回真实 HashcatAdapter 同形态的 HashcatResult，speed 为真实文本格式。"""

    def __init__(self, speed_text: str, password: bytes) -> None:
        super().__init__()
        self.speed_text = speed_text
        self.password_bytes = password

    def crack_wordlist(self, hashes, hash_mode, candidates, **kwargs):
        hash_list = [hashes] if isinstance(hashes, str) else list(hashes)
        for _candidate in candidates:
            pass
        from archrecover.adapters import HashcatMatch, HashcatResult

        return HashcatResult(
            exit_code=0,
            found=(self.password_bytes,),
            matches=(HashcatMatch(hash_value=hash_list[0], password=self.password_bytes),),
            status="Exhausted",
            progress="1/1",
            speed=self.speed_text,
            temp_celsius=55,
            recovered="1/1",
            elapsed_seconds=0.2,
            cancelled=False,
            timed_out=False,
            process=ProcessResult(
                command=("hashcat",), exit_code=0, stdout=b"", stderr=b"", duration_seconds=0.2
            ),
        )


class TestHashcatSpeedEvent(unittest.TestCase):
    def test_string_speed_converted_to_float_and_dashboard_drain_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="hashcat")
            target = Path(config.paths.target_dir)
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "p.txt").write_text("TestPass123\n", encoding="utf-8")
            events: list = []
            bus = EventBus()
            dashboard = TerminalDashboard(state=TerminalState())
            bus.subscribe(dashboard.handle_event)
            bus.subscribe(events.append)
            stub = _StubHashcatAdapter("12.3 MH/s", b"TestPass123")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog, event_bus=bus, hashcat=stub,
                        run_id="hc-speed",
                    ).run()
                self.assertEqual(summary.solved, 1)
                done_events = [
                    event for event in events
                    if isinstance(event, StationUpdated)
                    and event.station == "gpu"
                    and event.status == "done"
                ]
                self.assertTrue(done_events)
                self.assertIsInstance(done_events[-1].speed, float)
                self.assertAlmostEqual(done_events[-1].speed, 12_300_000.0)
                drained = dashboard.drain_events()
                self.assertGreaterEqual(drained, 1)
                slot = dashboard.state.station_slots["gpu"]["1"]
                self.assertEqual(slot.status, "done")
                self.assertAlmostEqual(slot.speed, 12_300_000.0)

    def test_drain_guard_swallows_bad_event(self):
        dashboard = TerminalDashboard(state=TerminalState())
        dashboard.handle_event(
            StationUpdated(station="gpu", worker_id="1", status="done", speed="12.3 MH/s")
        )
        # 守卫吞掉异常事件（修复后的生产路径不会再产生字符串速度）
        self.assertEqual(_drain_dashboard_events(dashboard), 0)


class TestDirectOnlyPreciseVerify(unittest.TestCase):
    def test_two_direct_only_archives_solved_without_false_verify_failures(self):
        selection = detect_seven_zip_selection()
        if not selection.supports_zstd or selection.exe_path is None:
            self.skipTest("7-Zip ZS with zstd codec not available")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="auto")
            target = Path(config.paths.target_dir)
            for name, text, password in (
                ("za.7z", "payload-A", "alpha-pw-111"),
                ("zb.7z", "payload-B", "bravo-pw-222"),
            ):
                payload = root / f"{name}.txt"
                payload.write_text(text, encoding="utf-8")
                result = run_process(
                    [
                        str(selection.exe_path), "a", "-t7z", "-m0=zstd",
                        f"-p{password}", "-mhe=off", str(target / name), str(payload),
                    ],
                    timeout=60,
                    tool_name="7z",
                )
                if result.exit_code != 0:
                    self.skipTest(f"ZS 无法生成 zstd 7z 样本：exit={result.exit_code}")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            (pass_dir / "p.txt").write_text("alpha-pw-111\nbravo-pw-222\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog:
                    summary = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog, run_id="direct-only-precise",
                    ).run()
                    self.assertEqual(summary.errors, ())
                    self.assertEqual(summary.solved, 2)
                    self.assertEqual(summary.unsolved, 0)
                    self.assertEqual(summary.pass_hits, 2)
                    self.assertEqual(summary.verified_failures, 0)
                    log_text = ""
                    for path in runlog.run_dir.rglob("main.log*"):
                        log_text += path.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("原工具复核未通过", log_text)


class TestRescanQuarantineRecovery(unittest.TestCase):
    def test_quarantined_archive_revived_when_supported_codecs_gained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            shutil.copyfile(SAMPLES / "zstd_thirdparty.7z", target / "zstd_thirdparty.7z")
            with StateStore(root / "state.db") as store:
                scan_directory(
                    target, project_root=root, store=store, supported_codecs=frozenset()
                )
                rows = store.list_archives()
                self.assertEqual(len(rows), 1)
                archive_id = rows[0]["id"]
                self.assertEqual(rows[0]["status"], "QUARANTINED")
                self.assertEqual(rows[0]["quarantine_reason"], "UNSUPPORTED_CODEC")

                scan_directory(
                    target, project_root=root, store=store,
                    supported_codecs=frozenset({"zstd"}),
                )
                self.assertEqual(len(store.list_archives()), 1)
                row = store.get_archive(archive_id)
                self.assertEqual(row["status"], "READY")
                self.assertIsNone(row["quarantine_reason"])
                self.assertIn("zstd", row.get("codec_ids") or ())
                history = store.archive_status_history(archive_id)
                self.assertTrue(any(
                    item["from_status"] == "QUARANTINED" and item["to_status"] == "READY"
                    for item in history
                ))

    def test_ready_archive_quarantined_when_codec_support_lost(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            shutil.copyfile(SAMPLES / "zstd_thirdparty.7z", target / "zstd_thirdparty.7z")
            with StateStore(root / "state.db") as store:
                scan_directory(
                    target, project_root=root, store=store,
                    supported_codecs=frozenset({"zstd"}),
                )
                archive_id = store.list_archives()[0]["id"]
                self.assertEqual(store.get_archive(archive_id)["status"], "READY")
                scan_directory(
                    target, project_root=root, store=store, supported_codecs=frozenset()
                )
                row = store.get_archive(archive_id)
                self.assertEqual(row["status"], "QUARANTINED")
                self.assertEqual(row["quarantine_reason"], "UNSUPPORTED_CODEC")
                self.assertEqual(len(store.list_archives()), 1)

    def test_failed_archive_reverified_to_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")
            with StateStore(root / "state.db") as store:
                scan_directory(target, project_root=root, store=store)
                archive_id = store.list_archives()[0]["id"]
                self.assertEqual(store.get_archive(archive_id)["status"], "READY")
                store.transition_archive(
                    archive_id, ArchiveStatus.CRACKING, reason="test failure path"
                )
                store.transition_archive(
                    archive_id, ArchiveStatus.FAILED, reason="test failure path"
                )
                scan_directory(target, project_root=root, store=store)
                row = store.get_archive(archive_id)
                self.assertEqual(row["status"], "READY")
                self.assertIsNone(row["quarantine_reason"])
                self.assertEqual(len(store.list_archives()), 1)
                history = store.archive_status_history(archive_id)
                self.assertTrue(any(
                    item["from_status"] == "FAILED" and item["to_status"] == "READY"
                    for item in history
                ))


class TestPassCandidateCountFromDb(unittest.TestCase):
    def test_history_only_round_counts_match_db_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = _make_config(root, engine="direct")
            target = Path(config.paths.target_dir)
            shutil.copyfile(SAMPLES / "enc_zipcrypto.zip", target / "enc_zipcrypto.zip")
            pass_dir = root / "pass"
            pass_dir.mkdir()
            pass_file = pass_dir / "p.txt"
            pass_file.write_text("TestPass123\n", encoding="utf-8")
            with StateStore(root / "state.db") as store:
                with RunLog(root / "logs", config=config) as runlog1:
                    s1 = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog1, run_id="hist-1",
                    ).run()
                self.assertEqual(s1.solved, 1)
                self.assertEqual(s1.pass_candidates, 1)

                # pass/ 清空，仅用库内历史候选跑第 2 轮（新增一个未解包）
                pass_file.unlink()
                shutil.copyfile(SAMPLES / "enc_aes256.zip", target / "enc_aes256.zip")
                with RunLog(root / "logs", config=config) as runlog2:
                    s2 = Scheduler(
                        config, project_root=root, target_dir=target, pass_dir=pass_dir,
                        store=store, runlog=runlog2, run_id="hist-2",
                    ).run()
                self.assertEqual(s2.pass_hits, 1)
                self.assertEqual(s2.pass_candidates, 1)
                self.assertTrue(s2.stages)
                self.assertEqual([stage["candidate_count"] for stage in s2.stages], [1])
                self.assertEqual(store.count_pass_candidates(), 1)
                self.assertTrue(any("库内历史 pass" in item for item in s2.warnings))


if __name__ == "__main__":
    unittest.main()
