import ctypes
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
SAMPLES = ROOT / "fixtures" / "samples"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.adapters import (
    HashcatAdapter,
    JohnAdapter,
    SevenZipAdapter,
    decode_hashcat_password,
    detect_seven_zip_selection,
    hashcat_mode_for,
    normalize_john_output,
    parse_7z_list_output,
    parse_hashcat_devices,
    parse_hashcat_status,
    run_process,
    verify_toolchain,
)
from archrecover.domain import ArchiveFormat, EncryptionKind
from archrecover.errors import ExtractionError, ToolFailedError, ToolMissingError
from archrecover.runlog import RunLog
from archrecover.tool_manifest import SEVEN_ZIP_EXE, SEVEN_ZIP_ZS_EXE


def pid_alive(pid):
    if sys.platform != "win32":
        try:
            import os
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return False
    try:
        exit_code = ctypes.c_ulong(0)
        if not kernel32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(exit_code)):
            return False
        return exit_code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(handle))


class TestParsers(unittest.TestCase):
    def test_parse_7z_list_output(self):
        text = (
            "Listing archive: a.zip\n"
            "Path = a.zip\n"
            "----------\n"
            "Path = dir/a.txt\n"
            "Size = 10\n"
            "Method = Deflate\n"
            "\n"
            "Path = b.txt\n"
            "Size = 20\n"
            "\n"
        )
        entries = parse_7z_list_output(text)
        self.assertEqual([entry["Path"] for entry in entries], ["dir/a.txt", "b.txt"])
        self.assertEqual(entries[0]["Method"], "Deflate")

    def test_normalize_john_output_strips_filename_prefix_and_suffix(self):
        pkzip = "archive.zip/file.txt:$pkzip$1*1*2*0*2e*22*b96f*$/pkzip$:file.txt:archive.zip:D:\\x\\archive.zip"
        zip2 = "aes.zip/f.txt:$zip2$*0*3*0*abcd*fade*22*dead*$/zip2$:f.txt:aes.zip:D:\\x\\aes.zip"
        rar5 = "r.rar:$rar5$16$d6de$15$ce43$8$2033"
        rar3 = "r3.rar:$RAR3$*0*001d3108*0066696c65:0::::r3.rar"
        seven = "a.7z:$7z$2$19$0$$16$aa$123$48$38$dead$34$00"
        raw = "\n".join([pkzip, zip2, rar5, rar3, seven])
        hashes = normalize_john_output(raw)
        self.assertEqual(len(hashes), 5)
        self.assertTrue(hashes[0].startswith("$pkzip$"))
        self.assertTrue(hashes[0].endswith("$/pkzip$"))
        self.assertTrue(hashes[1].startswith("$zip2$"))
        self.assertTrue(hashes[1].endswith("$/zip2$"))
        self.assertEqual(hashes[2], "$rar5$16$d6de$15$ce43$8$2033")
        self.assertTrue(hashes[3].startswith("$RAR3$"))
        self.assertTrue(hashes[4].startswith("$7z$"))

    def test_parse_hashcat_status_and_password_decode(self):
        text = (
            "Status...........: Cracked\n"
            "Progress.........: 2/2 (100.00%)\n"
            "Speed.#01........: 123 H/s @ Accel:96\n"
            "Recovered........: 1/1 (100.00%) Digests\n"
            "Hardware.Mon.#01.: Temp: 46c Fan: 34% Util: 99% Core:2295MHz\n"
        )
        status = parse_hashcat_status(text)
        self.assertEqual(status["status"], "Cracked")
        self.assertEqual(status["progress"], "2/2 (100.00%)")
        self.assertEqual(status["speed"], "123 H/s @ Accel:96")
        self.assertEqual(status["temp_celsius"], 46)
        self.assertEqual(status["recovered"], "1/1 (100.00%) Digests")
        self.assertEqual(decode_hashcat_password("$HEX[616263]"), b"abc")
        self.assertEqual(decode_hashcat_password("plain"), b"plain")

    def test_parse_hashcat_devices_cuda_and_opencl(self):
        text = (
            "CUDA Info:\n"
            "==========\n"
            "Backend Device ID #01\n"
            "  Name...........: NVIDIA Test GPU\n"
            "  Processor(s)...: 36\n"
            "  Memory.Total...: 16310 MB\n"
            "OpenCL Info:\n"
            "OpenCL Platform ID #1\n"
            "  Name....: Intel Platform\n"
            "  Backend Device ID #02\n"
            "  Name...........: Intel iGPU\n"
            "  Processor(s)...: 8\n"
            "  Memory.Total...: 30203 MB\n"
        )
        devices = parse_hashcat_devices(text)
        self.assertEqual(len(devices), 2)
        self.assertEqual(devices[0].backend, "cuda")
        self.assertEqual(devices[0].name, "NVIDIA Test GPU")
        self.assertEqual(devices[0].processor_count, 36)
        self.assertEqual(devices[1].backend, "opencl")
        self.assertEqual(devices[1].name, "Intel iGPU")

    def test_mode_mapping(self):
        self.assertEqual(hashcat_mode_for(ArchiveFormat.SEVEN_ZIP), 11600)
        self.assertEqual(hashcat_mode_for(ArchiveFormat.RAR5), 13000)
        self.assertEqual(
            hashcat_mode_for(ArchiveFormat.RAR3, header_encrypted=True), 12500
        )
        self.assertEqual(
            hashcat_mode_for(ArchiveFormat.RAR3, compressed=False), 23700
        )
        self.assertEqual(
            hashcat_mode_for(ArchiveFormat.ZIP, EncryptionKind.WINZIP_AES_256), 13600
        )
        self.assertEqual(
            hashcat_mode_for(ArchiveFormat.ZIP, EncryptionKind.ZIPCRYPTO, compressed=True),
            17200,
        )
        self.assertEqual(
            hashcat_mode_for(ArchiveFormat.ZIP, EncryptionKind.ZIPCRYPTO, compressed=False),
            17210,
        )


class TestToolsAndAdapters(unittest.TestCase):
    def test_verify_toolchain_and_extractors_real(self):
        checks = verify_toolchain()
        self.assertTrue(all(check.ok for check in checks), checks)
        adapter = SevenZipAdapter()
        self.assertEqual(adapter.selection.variant, "zs")
        self.assertEqual(adapter.version(), "26.05")
        self.assertEqual(adapter.display_name, "7-Zip ZS 26.05")
        self.assertTrue(adapter.selection.supports_zstd)
        self.assertIn("zstd", adapter.supported_codecs)
        self.assertEqual(SevenZipAdapter(SEVEN_ZIP_EXE).version(), "26.06")
        self.assertEqual(HashcatAdapter().version(), "8.1.0")
        john = JohnAdapter()
        version = john.version()
        self.assertIn("1.9.0-jumbo-1", version)
        extractors = john.extractor_info()
        self.assertTrue(extractors["zip2john"]["exists"])
        self.assertEqual(extractors["zip2john"]["form"], "exe")
        self.assertTrue(extractors["rar2john"]["exists"])
        self.assertEqual(extractors["rar2john"]["form"], "exe")
        self.assertTrue(extractors["7z2john"]["exists"])
        self.assertEqual(extractors["7z2john"]["form"], "pl")
        self.assertFalse(extractors["7z2john"]["python_variant_exists"])
        devices = HashcatAdapter().devices()
        self.assertTrue(any(device.backend == "cuda" for device in devices))
        self.assertEqual(HashcatAdapter().preferred_backend(), "cuda")

    def test_seven_zip_selection_prefers_zs_and_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.exe"
            zs = detect_seven_zip_selection(
                zs_path=SEVEN_ZIP_ZS_EXE, original_path=SEVEN_ZIP_EXE
            )
            self.assertEqual(zs.variant, "zs")
            self.assertTrue(zs.supports_zstd)
            self.assertIn("zstd", zs.supported_codecs)
            self.assertEqual(zs.display_name, "7-Zip ZS 26.05")
            only_original = detect_seven_zip_selection(
                zs_path=missing, original_path=SEVEN_ZIP_EXE
            )
            self.assertEqual(only_original.variant, "original")
            self.assertEqual(only_original.display_name, "7-Zip 26.06")
            self.assertNotIn("zstd", only_original.supported_codecs)
            # 存在但不是 ZS（无 ZSTD codec）时回退原版
            zs_without_zstd = detect_seven_zip_selection(
                zs_path=SEVEN_ZIP_EXE, original_path=SEVEN_ZIP_EXE
            )
            self.assertEqual(zs_without_zstd.variant, "original")
            self.assertEqual(zs_without_zstd.version, "26.06")
            none = detect_seven_zip_selection(zs_path=missing, original_path=missing)
            self.assertEqual(none.variant, "missing")
            self.assertFalse(none.present)
            self.assertEqual(none.check_label, "7-Zip 缺失")

    def test_missing_tools_report_clear_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.exe"
            with self.assertRaises(ToolMissingError) as ctx:
                SevenZipAdapter(missing).version()
            self.assertEqual(ctx.exception.code, "SEVENZIP_MISSING")
            with self.assertRaises(ToolMissingError) as ctx2:
                HashcatAdapter(missing).version()
            self.assertEqual(ctx2.exception.code, "HASHCAT_MISSING")
            self.assertIn("隔离区", ctx2.exception.message)
            with self.assertRaises(ToolMissingError) as ctx3:
                JohnAdapter(Path(tmp) / "john").version()
            self.assertEqual(ctx3.exception.code, "JOHN_MISSING")

    def test_sevenzip_list_test_extract_and_log_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with RunLog(root / "logs") as runlog:
                sz = SevenZipAdapter(runlog=runlog)
                entries = sz.list_entries(
                    SAMPLES / "enc_zipcrypto.zip", password="TestPass123"
                )
                self.assertEqual(entries[0]["Path"], "known_payload.txt")
                self.assertTrue(
                    sz.test(SAMPLES / "enc_zipcrypto.zip", password="TestPass123")
                )
                self.assertFalse(
                    sz.test(SAMPLES / "enc_zipcrypto.zip", password="WrongPass999")
                )
                dest = root / "out dir 中文 & (x)"
                sz.extract(
                    SAMPLES / "enc_zipcrypto.zip",
                    dest,
                    password="TestPass123",
                )
                extracted = dest / "known_payload.txt"
                self.assertTrue(extracted.is_file())
                self.assertTrue(
                    extracted.read_bytes().startswith(b"archrecover known password payload")
                )
                with self.assertRaises(ExtractionError):
                    sz.extract(
                        SAMPLES / "enc_zipcrypto.zip",
                        root / "bad_out",
                        password="WrongPass999",
                    )
                # 带空格/中文/特殊字符路径
                weird = root / "输入 目录 & (测试)" / "加密 包 (1).zip"
                weird.parent.mkdir(parents=True)
                shutil.copyfile(SAMPLES / "enc_aes256.zip", weird)
                self.assertTrue(sz.test(weird, password="TestPass123"))
                weird_out = root / "输出 目录 & (结果)"
                sz.extract(weird, weird_out, password="TestPass123")
                self.assertTrue((weird_out / "known_payload.txt").is_file())

            log_text = ""
            for path in runlog.run_dir.rglob("*"):
                if path.is_file():
                    log_text += path.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn("TestPass123", log_text)
            self.assertNotIn("WrongPass999", log_text)
            tool_logs = list((runlog.run_dir / "tools").glob("7z-*.log"))
            self.assertTrue(tool_logs)
            first = tool_logs[0].read_text(encoding="utf-8")
            self.assertIn("command:", first)
            self.assertIn("cwd:", first)
            self.assertIn("exit_code:", first)
            self.assertIn("duration_seconds:", first)
            self.assertIn("--- stdout ---", first)
            self.assertIn("--- stderr ---", first)

    def test_john_extract_hash_all_formats_real(self):
        with tempfile.TemporaryDirectory() as tmp:
            with RunLog(Path(tmp) / "logs") as runlog:
                john = JohnAdapter(runlog=runlog)
                zip_hash = john.extract_hash(SAMPLES / "enc_zipcrypto.zip")
                aes_hash = john.extract_hash(SAMPLES / "enc_aes256.zip")
                rar5_hash = john.extract_hash(SAMPLES / "enc_rar5.rar")
                rar3_hash = john.extract_hash(SAMPLES / "rar3_header_only.rar")
                seven_hash = john.extract_hash(SAMPLES / "enc_7z_aes.7z")
                store_hash = john.extract_hash(SAMPLES / "enc_7z_store.7z")
                cn_hash = john.extract_hash(SAMPLES / "enc_cn_7z.7z")
                mhe_hash = john.extract_hash(SAMPLES / "enc_7z_mhe.7z")
                mhe_multi_hash = john.extract_hash(SAMPLES / "enc_7z_mhe_multi.7z")
            self.assertTrue(zip_hash.startswith("$pkzip$"))
            self.assertTrue(aes_hash.startswith("$zip2$"))
            self.assertTrue(rar5_hash.startswith("$rar5$"))
            self.assertTrue(rar3_hash.startswith("$RAR3$"))
            self.assertTrue(seven_hash.startswith("$7z$2$"))
            self.assertTrue(store_hash.startswith("$7z$0$"))
            self.assertTrue(cn_hash.startswith("$7z$2$"))
            self.assertTrue(mhe_hash.startswith("$7z$0$"))
            self.assertTrue(mhe_multi_hash.startswith("$7z$1$"))
            self.assertNotIn(".zip", zip_hash)
            logs = list((runlog.run_dir / "tools").glob("*.log"))
            names = {path.name for path in logs}
            self.assertTrue(any(name.startswith("zip2john-") for name in names))
            self.assertTrue(any(name.startswith("rar2john-") for name in names))

    def test_bad_archive_hash_extraction_raises_tool_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "junk.zip"
            junk.write_bytes(b"not an archive")
            with self.assertRaises(ToolFailedError):
                JohnAdapter().extract_hash(junk)

    def test_run_process_cancel_and_timeout_kill_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "sleeper.py"
            script.write_text(
                "import os, subprocess, sys, time\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                "with open(sys.argv[1], 'w') as handle:\n"
                "    handle.write(str(os.getpid()) + ' ' + str(child.pid))\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            pidfile = root / "pids.txt"
            cancel_event = threading.Event()

            def cancel_when_ready():
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if pidfile.is_file() and pidfile.read_text(encoding="utf-8").strip():
                        cancel_event.set()
                        return
                    time.sleep(0.05)

            thread = threading.Thread(target=cancel_when_ready, daemon=True)
            thread.start()
            result = run_process(
                [sys.executable, str(script), str(pidfile)],
                cancel_event=cancel_event,
                timeout=20,
            )
            thread.join(timeout=2)
            self.assertTrue(result.cancelled)
            self.assertFalse(result.timed_out)
            pids = [int(part) for part in pidfile.read_text(encoding="utf-8").split()]
            time.sleep(0.5)
            for pid in pids:
                self.assertFalse(pid_alive(pid), f"取消后仍有残留进程 {pid}")
            self.assertIsNotNone(result.pid)
            self.assertFalse(pid_alive(result.pid))

            pidfile2 = root / "pids2.txt"
            result2 = run_process(
                [sys.executable, str(script), str(pidfile2)],
                timeout=1.0,
            )
            self.assertTrue(result2.timed_out)
            if pidfile2.is_file():
                for pid in (int(part) for part in pidfile2.read_text(encoding="utf-8").split()):
                    time.sleep(0.3)
                    self.assertFalse(pid_alive(pid), f"超时后仍有残留进程 {pid}")

    def test_hashcat_cancel_kills_process(self):
        adapter = HashcatAdapter()
        hash_text = "$7z$0$19$0$$16$" + "00" * 16 + "$0$16$16$" + "00" * 16
        result = adapter.crack_wordlist(
            hash_text,
            11600,
            [b"wrong1", b"wrong2"],
            timeout=0.5,
        )
        self.assertTrue(result.timed_out)
        self.assertIsNotNone(result.process.pid)
        time.sleep(0.5)
        self.assertFalse(pid_alive(result.process.pid))


class TestHashcatKnownPasswordHits(unittest.TestCase):
    def test_zipcrypto_and_aes_zip_hit(self):
        john = JohnAdapter()
        hashcat = HashcatAdapter()
        zip_hash = john.extract_hash(SAMPLES / "enc_zipcrypto.zip")
        result = hashcat.crack_wordlist(
            zip_hash,
            17200,
            [b"wrong-pass", b"TestPass123"],
            timeout=120,
        )
        self.assertIn(b"TestPass123", result.found)
        self.assertEqual(result.status, "Cracked")

        aes_hash = john.extract_hash(SAMPLES / "enc_aes256.zip")
        result2 = hashcat.crack_wordlist(
            aes_hash,
            13600,
            [b"wrong-pass", b"TestPass123"],
            timeout=120,
        )
        self.assertIn(b"TestPass123", result2.found)

    def test_rar5_hit(self):
        john = JohnAdapter()
        hashcat = HashcatAdapter()
        rar_hash = john.extract_hash(SAMPLES / "enc_rar5.rar")
        result = hashcat.crack_wordlist(
            rar_hash,
            13000,
            [b"wrong-pass", b"TestPass123"],
            timeout=120,
        )
        self.assertIn(b"TestPass123", result.found)

    def test_7z_hits_including_chinese_and_spaces(self):
        john = JohnAdapter()
        hashcat = HashcatAdapter()
        hashes = [
            john.extract_hash(SAMPLES / "enc_7z_aes.7z"),
            john.extract_hash(SAMPLES / "enc_7z_store.7z"),
            john.extract_hash(SAMPLES / "enc_cn_7z.7z"),
        ]
        cn_password = " 中文 密码 ".encode("utf-8")
        result = hashcat.crack_wordlist(
            hashes,
            11600,
            [b"wrong-pass", b"TestPass123", cn_password],
            timeout=120,
        )
        self.assertIn(b"TestPass123", result.found)
        self.assertIn(cn_password, result.found)

    def test_7z_encrypted_header_extract_hashcat_hit_and_7zip_extract(self):
        john = JohnAdapter()
        hashcat = HashcatAdapter()
        sevenzip = SevenZipAdapter()
        payload = (SAMPLES / "known_payload.txt").read_bytes()
        for name in ("enc_7z_mhe.7z", "enc_7z_mhe_multi.7z"):
            with self.subTest(sample=name):
                archive = SAMPLES / name
                hash_text = john.extract_hash(archive)
                result = hashcat.crack_wordlist(
                    hash_text,
                    11600,
                    [b"wrong-pass", b"TestPass123"],
                    timeout=120,
                )
                self.assertIn(b"TestPass123", result.found)
                self.assertEqual(result.status, "Cracked")
                self.assertTrue(sevenzip.test(archive, password="TestPass123"))
                with tempfile.TemporaryDirectory() as tmp:
                    dest = Path(tmp) / "out"
                    sevenzip.extract(archive, dest, password="TestPass123")
                    self.assertEqual((dest / "known_payload.txt").read_bytes(), payload)
                    if name == "enc_7z_mhe_multi.7z":
                        self.assertEqual(
                            (dest / "mhe_extra_entry.txt").read_bytes(),
                            (SAMPLES / "mhe_extra_entry.txt").read_bytes(),
                        )


if __name__ == "__main__":
    unittest.main()
