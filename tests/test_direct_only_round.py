import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import (
    SevenZipAdapter,
    detect_seven_zip_selection,
    run_process,
)
from archrecover.config import AppConfig, PathsConfig, RunConfig
from archrecover.events import (
    ArchiveQuarantined,
    HitFound,
    RunInfoUpdated,
    RunStarted,
    StageStarted,
    StationUpdated,
)
from archrecover.domain import ArchiveFormat, CandidateLayer, QuarantineReason
from archrecover.scanner import scan_directory
from archrecover.scheduler import Scheduler
from archrecover.store import StateStore
from archrecover.terminal import (
    TerminalDashboard,
    TerminalState,
    display_width,
    format_run_summary,
)
from archrecover.tool_manifest import SEVEN_ZIP_EXE, SEVEN_ZIP_ZS_EXE

SAMPLES = ROOT / "fixtures" / "samples"
KNOWN_PASS = "KnownPass123"


def create_zs_samples(root: Path) -> tuple[Path, Path, Path]:
    plain = root / "payload_secret.txt"
    plain.write_text("third-party codec payload 第三方编码载荷\n", encoding="utf-8")
    zstd = root / "zstd_data.7z"
    xc = root / "xchacha_data.7z"
    for target, method in ((zstd, "zstd"), (xc, "XChaCha20")):
        result = run_process(
            [
                str(SEVEN_ZIP_ZS_EXE),
                "a",
                "-t7z",
                f"-m0={method}",
                f"-p{KNOWN_PASS}",
                "-mhe=off",
                str(target),
                str(plain),
            ],
            timeout=60,
            tool_name="7z",
        )
        if result.exit_code != 0 or not target.is_file():
            raise unittest.SkipTest(
                f"ZS 无法生成 {method} 样本：exit={result.exit_code} {result.stderr_text[-200:]}"
            )
    return zstd, xc, plain


def make_config(root: Path, engine: str) -> AppConfig:
    target = root / "target"
    extract = root / "extract"
    target.mkdir(parents=True, exist_ok=True)
    extract.mkdir(parents=True, exist_ok=True)
    return AppConfig(
        paths=PathsConfig(target_dir=str(target), extract_dir=str(extract)),
        run=RunConfig(engine=engine, self_check=False),
    )


def run_temp_scheduler(
    root: Path,
    *,
    engine: str,
    files: list[Path],
    pass_lines: list[str],
    sevenzip: SevenZipAdapter | None = None,
):
    config = make_config(root, engine)
    target = root / "target"
    pass_dir = root / "pass"
    pass_dir.mkdir(exist_ok=True)
    (pass_dir / "p.txt").write_text("\n".join(pass_lines) + "\n", encoding="utf-8")
    for file in files:
        shutil.copyfile(file, target / file.name)
    scheduler = Scheduler(
        config,
        project_root=root,
        target_dir=target,
        pass_dir=pass_dir,
        db_path=root / "state.db",
        logs_root=root / "logs",
        data_dir=root / "data",
        sevenzip=sevenzip,
        enable_postprocess=True,
        delete_ask_handler=None,
    )
    summary = scheduler.run()
    return summary, config


class TestThirdPartyCodecEnvironment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.sample_root = Path(cls._tmp.name)
        cls.zstd, cls.xc, cls.plain = create_zs_samples(cls.sample_root)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_probe_and_scanner_mark_direct_only_when_zs_supported(self):
        selection = detect_seven_zip_selection()
        self.assertEqual(selection.variant, "zs")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(self.zstd, root / "zstd_data.7z")
            shutil.copyfile(self.xc, root / "xchacha_data.7z")
            result = scan_directory(
                root,
                project_root=root,
                supported_codecs=selection.supported_codecs,
                worker_count=2,
            )
            by_name = {item.primary_path.name: item for item in result.findings}
            self.assertEqual(set(by_name), {"zstd_data.7z", "xchacha_data.7z"})
            for item in by_name.values():
                self.assertIsNone(item.info.quarantine_reason)
                self.assertIn("仅直试", item.detail)
            self.assertIn("zstd", by_name["zstd_data.7z"].info.codec_ids)
            self.assertIn("xchacha20", by_name["xchacha_data.7z"].info.codec_ids)

    def test_probe_and_scanner_isolate_when_current_7z_unsupported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(self.zstd, root / "zstd_data.7z")
            shutil.copyfile(self.xc, root / "xchacha_data.7z")
            shutil.copyfile(SAMPLES / "enc_aes256.zip", root / "standard.zip")
            result = scan_directory(
                root,
                project_root=root,
                supported_codecs=(),
                worker_count=1,
            )
            by_name = {item.primary_path.name: item for item in result.findings}
            self.assertEqual(
                by_name["zstd_data.7z"].info.quarantine_reason,
                QuarantineReason.UNSUPPORTED_CODEC,
            )
            self.assertIn("当前 7z 不支持", by_name["zstd_data.7z"].detail)
            self.assertEqual(
                by_name["xchacha_data.7z"].info.quarantine_reason,
                QuarantineReason.UNSUPPORTED_ENCRYPTION,
            )
            self.assertIsNone(by_name["standard.zip"].info.quarantine_reason)

    def test_auto_forces_direct_and_extracts_third_party_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary, _config = run_temp_scheduler(
                root,
                engine="auto",
                files=[self.zstd, self.xc],
                pass_lines=["WrongPass1", KNOWN_PASS],
            )
            self.assertEqual(summary.solved, 2)
            self.assertEqual(summary.quarantined, 0)
            self.assertEqual(summary.third_party_skipped, 0)
            self.assertEqual(summary.third_party_note, "")
            output_dir = Path(summary.output_dir)
            self.assertTrue(output_dir.is_dir())
            payloads = list(output_dir.rglob("payload_secret.txt"))
            self.assertEqual(len(payloads), 2)

    def test_hashcat_engine_skips_third_party_and_notes_in_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary, _config = run_temp_scheduler(
                root,
                engine="hashcat",
                files=[self.zstd, self.xc],
                pass_lines=["WrongPass1", KNOWN_PASS],
            )
            self.assertEqual(summary.solved, 0)
            self.assertEqual(summary.third_party_skipped, 2)
            self.assertEqual(
                summary.third_party_note,
                "第三方 codec，hashcat 不支持，已跳过 2 个",
            )
            self.assertIn("第三方 codec，hashcat 不支持，已跳过 2 个", summary.warnings)
            rendered = format_run_summary(summary)
            self.assertIn("第三方 codec，hashcat 不支持，已跳过 2 个", rendered)

    def test_original_only_environment_isolates_third_party_and_runs_standard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            summary, _config = run_temp_scheduler(
                root,
                engine="auto",
                files=[self.zstd, self.xc, SAMPLES / "enc_aes256.zip"],
                pass_lines=["WrongPass1", "TestPass123", KNOWN_PASS],
                sevenzip=SevenZipAdapter(SEVEN_ZIP_EXE),
            )
            self.assertEqual(summary.quarantined, 2)
            self.assertEqual(summary.solved, 1)
            self.assertEqual(summary.third_party_skipped, 0)
            with StateStore(root / "state.db") as store:
                names = {}
                for row in store.list_archives():
                    path_rows = store.list_archive_paths(str(row["id"]))
                    if path_rows:
                        names[Path(path_rows[0]["path"]).name] = row
            self.assertEqual(names["zstd_data.7z"]["status"], "QUARANTINED")
            self.assertEqual(names["zstd_data.7z"]["quarantine_reason"], "UNSUPPORTED_CODEC")
            self.assertEqual(
                names["xchacha_data.7z"]["quarantine_reason"], "UNSUPPORTED_ENCRYPTION"
            )
            self.assertEqual(names["enc_aes256.zip"]["status"], "DONE")


class TestDashboardHardRules(unittest.TestCase):
    def test_height_budget_merges_idle_then_truncates_worker_list(self):
        state = TerminalState(performance_mode="max")
        state.stage_engine = "direct"
        dashboard = TerminalDashboard(state=state)
        for index in range(1, 25):
            state.update_station(
                "direct",
                str(index),
                status="running",
                current_file=f"archive_{index}.7z",
                tested=index,
                total=100,
                speed=10.0 + index,
            )
        for height in (16, 20, 24, 30):
            frame = dashboard.render_frame(width=110, ansi=True, height=height)
            lines = frame.splitlines()
            # render_frame 控制序列与首行同行，不计额外行
            self.assertLessEqual(len(lines), height - 2, (height, len(lines)))
            plain = dashboard.render(width=110, ansi=False, height=height)
            self.assertLessEqual(len(plain.splitlines()), height - 2)
            for line in plain.splitlines():
                self.assertLessEqual(display_width(line), 110, line)
            self.assertIn("其余", plain)
            self.assertNotIn("TEXT", plain)
            self.assertNotIn("[GPU]", plain)

    def test_hashcat_single_gpu_row_and_speed_rules(self):
        state = TerminalState()
        state.stage_engine = "gpu"
        state.stage_total = 1
        state.stage_tested = 0
        state.engine_ready = {"hashcat": True, "7zip": True, "john": True}
        state.seven_zip_label = "7-Zip ZS 26.05"
        state.pass_count = 7
        dashboard = TerminalDashboard(state=state)
        dashboard.apply_event(
            RunStarted(run_id="r1", root=Path("D:/in"), profile_mode="BALANCED", engine="hashcat")
        )
        dashboard.apply_event(
            RunInfoUpdated(
                pass_count=7,
                seven_zip_label="7-Zip ZS 26.05",
                hashcat_ready=True,
                seven_zip_ready=True,
                john_ready=True,
            )
        )
        for worker_id in ("1", "2", "3"):
            dashboard.apply_event(
                StationUpdated(
                    station="gpu",
                    worker_id=worker_id,
                    status="running",
                    current_file="one.7z",
                    tested=1,
                    total=1,
                    speed=999.0,
                    eta_seconds=1.0,
                )
            )
        text = dashboard.render(width=120, ansi=False, height=24)
        gpu_rows = [line for line in text.splitlines() if "[GPU]" in line]
        self.assertEqual(len(gpu_rows), 1, gpu_rows)
        self.assertIn("候选 1/1", gpu_rows[0])
        self.assertNotIn("速度 —", gpu_rows[0])
        self.assertNotIn("ETA --:--:--", gpu_rows[0])
        self.assertNotIn("GPU(hashcat)", text)
        self.assertNotIn("0.0%", gpu_rows[0])
        self.assertNotIn("TEXT", text)

    def test_direct_multi_worker_frame_and_masked_password_dynamic(self):
        state = TerminalState(performance_mode="balanced")
        state.stage_engine = "direct"
        state.engine_ready = {"hashcat": True, "7zip": True, "john": True}
        state.seven_zip_label = "7-Zip ZS 26.05"
        dashboard = TerminalDashboard(state=state)
        dashboard.apply_event(
            RunStarted(run_id="r1", root=Path("D:/in"), profile_mode="BALANCED", engine="direct")
        )
        dashboard.apply_event(
            StageStarted(
                stage_id="s1",
                layer=CandidateLayer.USER_BOOK,
                format_group=(ArchiveFormat.SEVEN_ZIP,),
                candidate_count=200,
                salt_count=2,
                engine="direct",
            )
        )
        for index in range(1, 6):
            dashboard.apply_event(
                StationUpdated(
                    station="direct",
                    worker_id=str(index),
                    status="running",
                    current_file=f"part_{index}.7z",
                    tested=index * 20,
                    total=200,
                    speed=12.5,
                    eta_seconds=8.0,
                )
            )
        dashboard.apply_event(
            ArchiveQuarantined(
                archive_id="q1",
                paths=(Path("D:/in/broken.7z"),),
                reason=QuarantineReason.CORRUPTED,
                detail="truncated",
            )
        )
        text = dashboard.render(width=120, ansi=False, height=26)
        for index in range(1, 6):
            self.assertIn(f"[直试-{index}]", text)
        self.assertNotIn("[GPU]", text)
        self.assertIn("损坏（CORRUPTED）", text)
        # 动态行不含完整密码（HitFound 只打码）
        dashboard.apply_event(
            HitFound(
                archive_id="a1",
                hash_id="h1",
                password=b"TopSecret999",
                layer=CandidateLayer.USER_BOOK,
                source_name="pass",
            )
        )
        dashboard.drain_events()
        text2 = dashboard.render(width=120, ansi=False, height=26)
        self.assertNotIn("TopSecret999", text2)
        self.assertIn("To*** (len=12)", text2)

    def test_main_screen_shows_actual_seven_zip_version(self):
        from archrecover.config import default_config
        from archrecover.menu import render_main_screen

        with tempfile.TemporaryDirectory() as tmp:
            pass_dir = Path(tmp) / "pass"
            pass_dir.mkdir()
            text = render_main_screen(
                default_config(),
                pass_dir=pass_dir,
                tool_status={
                    "hashcat": True,
                    "7zip": True,
                    "john": True,
                    "sevenzip_label": "7-Zip ZS 26.05",
                },
                ansi=False,
                width=90,
            )
            self.assertIn("7-Zip ZS 26.05✓", text)
            self.assertNotIn("配置文件:", text)
            self.assertNotIn("档位代价", text)


if __name__ == "__main__":
    unittest.main()
