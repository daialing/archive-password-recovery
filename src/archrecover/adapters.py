"""外部工具适配器：全工程唯一允许 subprocess 的模块。

包含：
- run_process：列表参数、原始输出落盘、超时/取消杀进程树
- SevenZipAdapter：列表、测试、解压
- JohnAdapter：zip2john/rar2john.exe 与纯 Python 7z 回退
- HashcatAdapter：设备检测、模式映射、候选 bytes 管道、状态/命中解析
- verify_toolchain / recover_tool
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from .domain import ArchiveFormat, EncryptionKind, QuarantineReason
from .errors import (
    ArchRecoverError,
    ExtractionError,
    ToolFailedError,
    ToolMissingError,
)
from .probe import (
    SEVEN_ZIP_CODEC_NAME_BY_INT,
    CombinedVolumeWorkspace,
    detect_magic_format,
    is_legacy_zip_volumes,
    read_head_bytes,
)
from .sevenzip_hash import SevenZipHashError, extract_7z_hash
from .tool_manifest import (
    HASHCAT_EXE,
    JOHN_RUN_DIR,
    MANIFEST_PATH,
    SEVEN_ZIP_EXE,
    SEVEN_ZIP_ZS_EXE,
    TOOLS_DIR,
    ToolCheck,
    load_manifest,
    sha256_file,
    verify_manifest,
)

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
CREATE_NEW_PROCESS_GROUP = 0x00000200 if os.name == "nt" else 0


def sanitize_hashcat_output(text: str) -> str:
    """hashcat 状态行 Candidates.#xx 会回显当前候选密码；日志中脱敏该行值。"""
    lines = []
    for line in text.splitlines():
        if re.match(r"^\s*Candidates\.#\d+", line):
            if ":" in line:
                prefix = line.split(":", 1)[0]
                lines.append(prefix + ": ***")
            else:
                lines.append("Candidates: ***")
        else:
            lines.append(line)
    return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class ProcessResult:
    command: tuple[str, ...]
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    duration_seconds: float
    cancelled: bool = False
    timed_out: bool = False
    pid: int | None = None

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")


def _kill_process_tree(process: subprocess.Popen[bytes]) -> list[str]:
    errors: list[str] = []
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=CREATE_NO_WINDOW,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
    else:
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError) as exc:
            errors.append(str(exc))
    try:
        process.kill()
    except OSError as exc:
        errors.append(str(exc))
    return errors


def _iter_input_chunks(input_value: Any) -> Iterable[bytes]:
    if isinstance(input_value, str):
        yield input_value.encode("utf-8")
        return
    if isinstance(input_value, (bytes, bytearray, memoryview)):
        yield bytes(input_value)
        return
    for item in input_value:
        if isinstance(item, str):
            yield item.encode("utf-8")
        else:
            yield bytes(item)


def run_process(
    command: Sequence[str | os.PathLike[str]],
    *,
    cwd: Path | str | None = None,
    input_bytes: Any | None = None,
    timeout: float | None = None,
    cancel_event: threading.Event | None = None,
    runlog: Any | None = None,
    tool_name: str | None = None,
    secrets: Iterable[bytes | bytearray | memoryview | str] = (),
    env: Mapping[str, str] | None = None,
    output_callback: Callable[[str, bytes], None] | None = None,
) -> ProcessResult:
    args = [str(part) for part in command]
    if not args:
        raise ToolFailedError("空命令", code="TOOL_EMPTY_COMMAND")
    try:
        process = subprocess.Popen(
            args,
            cwd=str(cwd) if cwd is not None else None,
            env=dict(env) if env is not None else None,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
            start_new_session=(os.name != "nt"),
        )
    except OSError as exc:
        raise ToolFailedError(
            f"无法启动外部程序：{args[0]}",
            code="TOOL_START_FAILED",
            details={"command": args, "error": str(exc)},
        ) from exc

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    io_errors: list[str] = []

    def read_pipe(pipe, chunks: list[bytes], stream_name: str) -> None:
        try:
            while True:
                data = pipe.read(4096)
                if not data:
                    break
                chunks.append(data)
                if output_callback is not None:
                    try:
                        output_callback(stream_name, data)
                    except Exception as callback_exc:
                        io_errors.append("output_callback: " + str(callback_exc))
        except OSError as exc:
            io_errors.append(str(exc))
        finally:
            try:
                pipe.close()
            except OSError as exc:
                io_errors.append(str(exc))

    stdout_thread = threading.Thread(
        target=read_pipe, args=(process.stdout, stdout_chunks, "stdout"), daemon=True
    )
    stderr_thread = threading.Thread(
        target=read_pipe, args=(process.stderr, stderr_chunks, "stderr"), daemon=True
    )
    stdout_thread.start()
    stderr_thread.start()

    stdin_thread: threading.Thread | None = None
    if input_bytes is not None and process.stdin is not None:
        def feed_stdin() -> None:
            try:
                for chunk in _iter_input_chunks(input_bytes):
                    if process.poll() is not None:
                        break
                    if chunk:
                        process.stdin.write(chunk)
                        process.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                io_errors.append(str(exc))
            finally:
                try:
                    process.stdin.close()
                except (OSError, ValueError) as exc:
                    io_errors.append(str(exc))

        stdin_thread = threading.Thread(target=feed_stdin, daemon=True)
        stdin_thread.start()

    start = time.monotonic()
    cancelled = False
    timed_out = False
    while True:
        if process.poll() is not None:
            break
        elapsed = time.monotonic() - start
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            _kill_process_tree(process)
            break
        if timeout is not None and elapsed >= timeout:
            timed_out = True
            _kill_process_tree(process)
            break
        time.sleep(0.02)
    try:
        exit_code = process.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        _kill_process_tree(process)
        try:
            exit_code = process.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            exit_code = None
    if cancelled or timed_out:
        exit_code = process.poll()
    duration = time.monotonic() - start
    for thread in (stdin_thread, stdout_thread, stderr_thread):
        if thread is not None:
            thread.join(timeout=5.0)
    stdout = b"".join(stdout_chunks)
    stderr = b"".join(stderr_chunks)
    result = ProcessResult(
        command=tuple(args),
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=duration,
        cancelled=cancelled,
        timed_out=timed_out,
        pid=process.pid,
    )
    if runlog is not None:
        name = tool_name or Path(args[0]).stem
        stdout_for_log = result.stdout_text
        stderr_for_log = result.stderr_text
        if name.lower() == "hashcat":
            stdout_for_log = sanitize_hashcat_output(stdout_for_log)
            stderr_for_log = sanitize_hashcat_output(stderr_for_log)
        runlog.write_tool_output(
            name,
            command=args,
            exit_code=exit_code,
            stdout=stdout_for_log,
            stderr=stderr_for_log,
            secrets=secrets,
            cwd=cwd,
            duration_seconds=duration,
        )
        runlog.log(
            "INFO",
            "tools",
            "外部工具调用完成",
            tool=name,
            exit_code=exit_code,
            duration_seconds=round(duration, 3),
            cancelled=cancelled,
            timed_out=timed_out,
        )
    return result


@dataclass(frozen=True, slots=True)
class SevenZipSelection:
    exe_path: Path | None
    variant: str  # "zs" | "original" | "missing"
    version: str = ""
    display_name: str = ""
    supported_codecs: frozenset[str] = frozenset()
    supports_zstd: bool = False
    reason: str = ""

    @property
    def present(self) -> bool:
        return self.variant in ("zs", "original") and self.exe_path is not None

    @property
    def check_label(self) -> str:
        if not self.present:
            return "7-Zip 缺失"
        return self.display_name + "✓"


def _parse_7z_info_output(text: str) -> tuple[str, frozenset[str]]:
    """解析 7z i 输出：返回 (版本, 支持的规范 codec 名集合)。"""
    version_match = re.search(r"7-Zip\s+([0-9A-Za-z._-]+)", text)
    version = version_match.group(1) if version_match else ""
    codecs: set[str] = set()
    in_codecs = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped == "Codecs:":
            in_codecs = True
            continue
        if not in_codecs:
            continue
        if not stripped:
            continue
        if stripped.endswith(":") and not re.match(r"^\d", stripped):
            break
        match = re.match(r"^\d+\s+\S*\s+([0-9A-Fa-f]+)\s+(\S+)", stripped)
        if not match:
            continue
        try:
            codec_int = int(match.group(1), 16)
        except ValueError:
            continue
        known = SEVEN_ZIP_CODEC_NAME_BY_INT.get(codec_int)
        if known:
            codecs.add(known)
        name = match.group(2).strip().lower()
        if name == "7zaes":
            codecs.add("aes")
        elif name in (
            "zstd",
            "brotli",
            "lz4",
            "lz5",
            "lizard",
            "xchacha20",
            "xchacha20-poly1305",
            "aes+xchacha20-poly1305",
            "aes+xchacha20+ascon",
            "xchacha20+aes+aegis",
            "aes256cbc",
        ):
            codecs.add(name)
    return version, frozenset(codecs)


def detect_seven_zip_selection(
    *,
    runlog: Any | None = None,
    zs_path: Path | str | None = None,
    original_path: Path | str | None = None,
) -> SevenZipSelection:
    """选择 7z 二进制：优先 ZS（存在且 7z i 含 ZSTD 4F71101），否则回退原版。"""
    zs_exe = Path(zs_path) if zs_path is not None else SEVEN_ZIP_ZS_EXE
    original_exe = Path(original_path) if original_path is not None else SEVEN_ZIP_EXE
    notes: list[str] = []
    if zs_exe.is_file():
        try:
            result = run_process(
                [zs_exe, "i"],
                timeout=30,
                runlog=runlog,
                tool_name="7z",
            )
            text = result.stdout_text + "\n" + result.stderr_text
            version, codecs = _parse_7z_info_output(text)
            has_zstd_id = bool(re.search(r"\b4F71101\b", text, re.I))
            has_zstd = has_zstd_id and ("zstd" in codecs or "zstd" in text.lower())
            if result.exit_code == 0 and version and has_zstd:
                return SevenZipSelection(
                    exe_path=zs_exe,
                    variant="zs",
                    version=version,
                    display_name=f"7-Zip ZS {version}",
                    supported_codecs=codecs,
                    supports_zstd=True,
                )
            notes.append("ZS 缺少 ZSTD codec(4F71101)，回退原版")
        except ArchRecoverError as exc:
            notes.append(f"ZS 探测失败（{exc.message}），回退原版")
    else:
        notes.append("ZS 路径不存在")
    if original_exe.is_file():
        try:
            result = run_process(
                [original_exe, "i"],
                timeout=30,
                runlog=runlog,
                tool_name="7z",
            )
            text = result.stdout_text + "\n" + result.stderr_text
            version, codecs = _parse_7z_info_output(text)
            if not version:
                # 无参数版本输出更稳定
                fallback = run_process(
                    [original_exe],
                    timeout=30,
                    runlog=runlog,
                    tool_name="7z",
                )
                version_match = re.search(r"7-Zip\s+([0-9A-Za-z._-]+)", fallback.stdout_text)
                version = version_match.group(1) if version_match else ""
            if result.exit_code == 0 and version:
                return SevenZipSelection(
                    exe_path=original_exe,
                    variant="original",
                    version=version,
                    display_name=f"7-Zip {version}",
                    supported_codecs=codecs,
                    supports_zstd="zstd" in codecs,
                    reason="；".join(notes),
                )
            notes.append("原版 7z 探测输出无法解析")
        except ArchRecoverError as exc:
            notes.append(f"原版 7z 探测失败（{exc.message}）")
    else:
        notes.append("原版 7z 路径不存在")
    return SevenZipSelection(
        exe_path=None,
        variant="missing",
        display_name="7-Zip 缺失",
        reason="；".join(notes),
    )


class SevenZipAdapter:
    def __init__(
        self,
        exe_path: Path | str | None = None,
        *,
        runlog: Any | None = None,
        zs_path: Path | str | None = None,
        original_path: Path | str | None = None,
    ) -> None:
        self.runlog = runlog
        self.selection: SevenZipSelection | None = None
        if exe_path is None:
            selection = detect_seven_zip_selection(
                runlog=None,
                zs_path=zs_path,
                original_path=original_path,
            )
            self.selection = selection
            self.exe_path = selection.exe_path or (
                Path(original_path) if original_path is not None else SEVEN_ZIP_EXE
            )
        else:
            self.exe_path = Path(exe_path)
        if runlog is not None:
            self.runlog = runlog

    @property
    def supported_codecs(self) -> frozenset[str]:
        if self.selection is not None:
            return self.selection.supported_codecs
        return frozenset()

    @property
    def display_name(self) -> str:
        if self.selection is not None and self.selection.display_name:
            return self.selection.display_name
        try:
            return f"7-Zip {self.version()}"
        except ArchRecoverError:
            return "7-Zip 缺失"


    def _require_exe(self) -> Path:
        if not self.exe_path.is_file():
            raise ToolMissingError(
                f"7-Zip 缺失：{self.exe_path}",
                code="SEVENZIP_MISSING",
                details={
                    "path": str(self.exe_path),
                    "hint": "运行自带安装包并确认 UAC；若被杀软删除请检查隔离区/白名单",
                },
            )
        return self.exe_path

    def version(self) -> str:
        exe = self._require_exe()
        result = run_process([exe], timeout=30, runlog=self.runlog, tool_name="7z")
        match = re.search(r"7-Zip\s+([0-9A-Za-z._-]+)", result.stdout_text)
        if not match:
            raise ToolFailedError(
                "无法解析 7-Zip 版本",
                code="SEVENZIP_VERSION_PARSE_FAILED",
                details={"stdout": result.stdout_text, "stderr": result.stderr_text},
            )
        return match.group(1)

    @staticmethod
    def _password_args(password: bytes | str | None) -> tuple[list[str], list[Any]]:
        if password is None:
            return [], []
        if isinstance(password, (bytes, bytearray, memoryview)):
            password_bytes = bytes(password)
            try:
                password_text = password_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ToolFailedError(
                    "7z 密码无法按 UTF-8 传给命令行",
                    code="SEVENZIP_PASSWORD_ENCODING",
                ) from exc
        else:
            password_text = str(password)
            password_bytes = password_text.encode("utf-8")
        return [f"-p{password_text}"], [password_bytes]

    @staticmethod
    def _archive_path(archive: Path | str | Sequence[Path | str]) -> Path:
        if isinstance(archive, (str, Path)):
            return Path(archive)
        paths = [Path(item) for item in archive]
        if not paths:
            raise ExtractionError("未提供归档路径", code="SEVENZIP_EMPTY_PATH")
        return paths[0]

    def list_entries(
        self,
        archive: Path | str | Sequence[Path | str],
        *,
        password: bytes | str | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float | None = 120,
    ) -> list[dict[str, str]]:
        exe = self._require_exe()
        password_args, secrets = self._password_args(password)
        with CombinedVolumeWorkspace() as workspace:
            archive_path = workspace.prepare(archive)
            command = [str(exe), "l", "-slt", "-sccUTF-8", *password_args, str(archive_path)]
            result = run_process(
                command,
                timeout=timeout,
                cancel_event=cancel_event,
                runlog=self.runlog,
                tool_name="7z",
                secrets=secrets,
            )
        if result.exit_code != 0:
            raise ToolFailedError(
                f"7-Zip 列表失败：exit={result.exit_code}",
                code="SEVENZIP_LIST_FAILED",
                details={
                    "archive": str(archive_path),
                    "exit_code": result.exit_code,
                    "stdout": result.stdout_text,
                    "stderr": result.stderr_text,
                },
            )
        return parse_7z_list_output(result.stdout_text)

    def test(
        self,
        archive: Path | str | Sequence[Path | str],
        *,
        password: bytes | str | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float | None = 600,
    ) -> bool:
        exe = self._require_exe()
        password_args, secrets = self._password_args(password)
        with CombinedVolumeWorkspace() as workspace:
            archive_path = workspace.prepare(archive)
            command = [str(exe), "t", "-y", "-sccUTF-8", *password_args, str(archive_path)]
            result = run_process(
                command,
                timeout=timeout,
                cancel_event=cancel_event,
                runlog=self.runlog,
                tool_name="7z",
                secrets=secrets,
            )
        if result.timed_out or result.cancelled:
            return False
        return result.exit_code == 0

    def extract(
        self,
        archive: Path | str | Sequence[Path | str],
        destination: Path | str,
        *,
        password: bytes | str | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float | None = 3600,
    ) -> ProcessResult:
        exe = self._require_exe()
        dest = Path(destination)
        dest.mkdir(parents=True, exist_ok=True)
        password_args, secrets = self._password_args(password)
        with CombinedVolumeWorkspace() as workspace:
            archive_path = workspace.prepare(archive)
            command = [
                str(exe),
                "x",
                "-y",
                "-sccUTF-8",
                f"-o{dest}",
                *password_args,
                str(archive_path),
            ]
            result = run_process(
                command,
                timeout=timeout,
                cancel_event=cancel_event,
                runlog=self.runlog,
                tool_name="7z",
                secrets=secrets,
            )
        if result.exit_code != 0:
            raise ExtractionError(
                f"7-Zip 解压失败：exit={result.exit_code}",
                code="SEVENZIP_EXTRACT_FAILED",
                details={
                    "archive": str(archive_path),
                    "destination": str(dest),
                    "exit_code": result.exit_code,
                    "stdout": result.stdout_text,
                    "stderr": result.stderr_text,
                },
            )
        return result

    def extract_entry(
        self,
        archive: Path | str | Sequence[Path | str],
        destination: Path | str,
        entry_name: str,
        *,
        password: bytes | str | None = None,
        cancel_event: threading.Event | None = None,
        timeout: float | None = 600,
    ) -> ProcessResult:
        """按单条目提取，-spd 精确匹配，避免 Windows 大小写冲突/非法名覆盖丢文件。"""
        exe = self._require_exe()
        dest = Path(destination)
        dest.mkdir(parents=True, exist_ok=True)
        password_args, secrets = self._password_args(password)
        with CombinedVolumeWorkspace() as workspace:
            archive_path = workspace.prepare(archive)
            command = [
                str(exe),
                "x",
                "-y",
                "-spd",
                "-sccUTF-8",
                f"-o{dest}",
                *password_args,
                str(archive_path),
                entry_name,
            ]
            result = run_process(
                command,
                timeout=timeout,
                cancel_event=cancel_event,
                runlog=self.runlog,
                tool_name="7z",
                secrets=secrets,
            )
        if result.exit_code != 0:
            raise ExtractionError(
                f"7-Zip 单条目解压失败：exit={result.exit_code}",
                code="SEVENZIP_EXTRACT_ENTRY_FAILED",
                details={
                    "archive": str(archive_path),
                    "entry": entry_name,
                    "exit_code": result.exit_code,
                    "stdout": result.stdout_text,
                    "stderr": result.stderr_text,
                },
            )
        return result


def parse_7z_list_output(text: str) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    current: dict[str, str] = {}
    in_entries = False
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line.strip() == "----------":
            in_entries = True
            if current:
                entries.append(current)
                current = {}
            continue
        if not in_entries:
            continue
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            continue
        if " = " in line:
            key, value = line.split(" = ", 1)
            current[key.strip()] = value
    if current:
        entries.append(current)
    return [entry for entry in entries if entry.get("Path")]


_ZIP_HASH_RE = re.compile(
    r"\$(?:pkzip2|pkzip|zip2)\$.*?\$/(?:pkzip2|pkzip|zip2)\$"
)
_RAR_HASH_RE = re.compile(r"\$(?:RAR3|rar3|RAR5|rar5)\$[^\s]+")
_SEVEN_ZIP_HASH_RE = re.compile(r"\$7z\$[^\s]+")


def normalize_john_output(raw_output: str) -> list[str]:
    hashes: list[str] = []
    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = (
            _ZIP_HASH_RE.search(line)
            or _RAR_HASH_RE.search(line)
            or _SEVEN_ZIP_HASH_RE.search(line)
        )
        if match:
            token = match.group(0)
            if token not in hashes:
                hashes.append(token)
    return hashes


class JohnAdapter:
    def __init__(
        self,
        run_dir: Path | str = JOHN_RUN_DIR,
        *,
        runlog: Any | None = None,
    ) -> None:
        self.run_dir = Path(run_dir)
        self.runlog = runlog

    @property
    def john_exe(self) -> Path:
        return self.run_dir / "john.exe"

    @property
    def zip2john_exe(self) -> Path:
        return self.run_dir / "zip2john.exe"

    @property
    def rar2john_exe(self) -> Path:
        return self.run_dir / "rar2john.exe"

    @property
    def sevenzip_script(self) -> Path:
        return self.run_dir / "7z2john.pl"

    def extractor_info(self) -> dict[str, Any]:
        info: dict[str, Any] = {}
        for name, path in (
            ("zip2john", self.zip2john_exe),
            ("rar2john", self.rar2john_exe),
            ("7z2john", self.sevenzip_script),
        ):
            info[name] = {
                "path": str(path),
                "exists": path.is_file(),
                "form": "exe" if path.suffix.lower() == ".exe" else path.suffix.lstrip("."),
            }
        python_7z = self.run_dir / "7z2john.py"
        info["7z2john"]["python_variant_exists"] = python_7z.is_file()
        info["7z2john"]["python_fallback"] = "archrecover.sevenzip_hash.extract_7z_hash"
        return info

    def version(self) -> str:
        if not self.john_exe.is_file():
            raise ToolMissingError(
                f"John 缺失：{self.john_exe}",
                code="JOHN_MISSING",
                details={"path": str(self.john_exe)},
            )
        result = run_process(
            [self.john_exe, "--list=build-info"],
            timeout=30,
            runlog=self.runlog,
            tool_name="john",
        )
        for line in result.stdout_text.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
        raise ToolFailedError(
            "无法解析 John 版本",
            code="JOHN_VERSION_PARSE_FAILED",
            details={"stdout": result.stdout_text, "stderr": result.stderr_text},
        )

    def extract_hash(
        self,
        archive: Path | str | Sequence[Path | str],
        *,
        cancel_event: threading.Event | None = None,
        timeout: float | None = 120,
    ) -> str:
        if isinstance(archive, (str, Path)):
            archive_path = Path(archive)
            archive_paths: list[Path] = [archive_path]
        else:
            archive_paths = [Path(item) for item in archive]
            if not archive_paths:
                raise ToolFailedError("未提供归档路径", code="JOHN_EMPTY_PATH")
            archive_path = archive_paths[0]
        head = read_head_bytes(archive_path, 32)
        detected = detect_magic_format(head)
        if detected == ArchiveFormat.SEVEN_ZIP:
            try:
                hash_text = extract_7z_hash(archive_path)
            except SevenZipHashError as exc:
                raise ToolFailedError(
                    f"7z 哈希提取失败：{exc}",
                    code="JOHN_7Z_HASH_FAILED",
                    details={"archive": str(archive_path)},
                ) from exc
            if self.runlog is not None:
                self.runlog.log(
                    "INFO",
                    "tools",
                    "7z 哈希提取完成（纯 Python 回退，无需 Perl）",
                    tool="7z2john-python",
                    archive=str(archive_path),
                    hash_length=len(hash_text),
                )
            return hash_text
        if detected == ArchiveFormat.ZIP:
            extractor = self.zip2john_exe
            tool_name = "zip2john"
            if is_legacy_zip_volumes(archive_paths):
                # 旧式分卷 ZIP：按 .z01 < ... < .zip 卷序拼接成临时单文件后提取哈希
                workspace = CombinedVolumeWorkspace()
                archive_path = workspace.prepare(archive_paths)
            else:
                workspace = None
        elif detected in (ArchiveFormat.RAR3, ArchiveFormat.RAR5):
            extractor = self.rar2john_exe
            tool_name = "rar2john"
            workspace = None
        else:
            raise ToolFailedError(
                f"John 提取器不支持该格式：{archive_path}",
                code="JOHN_UNSUPPORTED_FORMAT",
                details={"archive": str(archive_path)},
            )
        if not extractor.is_file():
            if workspace is not None:
                workspace.close()
            raise ToolMissingError(
                f"John 提取器缺失：{extractor}",
                code="JOHN_EXTRACTOR_MISSING",
                details={"path": str(extractor)},
            )
        try:
            result = run_process(
                [extractor, str(archive_path)],
                timeout=timeout,
                cancel_event=cancel_event,
                runlog=self.runlog,
                tool_name=tool_name,
            )
        finally:
            if workspace is not None:
                workspace.close()
        hashes = normalize_john_output(result.stdout_text)
        if result.exit_code != 0 and not hashes:
            raise ToolFailedError(
                f"{tool_name} 执行失败：exit={result.exit_code}",
                code="JOHN_EXTRACT_FAILED",
                details={
                    "archive": str(archive_path),
                    "stdout": result.stdout_text,
                    "stderr": result.stderr_text,
                },
            )
        if not hashes:
            raise ToolFailedError(
                f"{tool_name} 未输出可用哈希",
                code="JOHN_NO_HASH",
                details={
                    "archive": str(archive_path),
                    "stdout": result.stdout_text,
                    "stderr": result.stderr_text,
                },
            )
        return hashes[0]


HASHCAT_MODE_BY_FORMAT = {
    ArchiveFormat.SEVEN_ZIP: 11600,
    ArchiveFormat.RAR5: 13000,
    ArchiveFormat.ZIP: 17200,
}


def hashcat_mode_for(
    archive_format: ArchiveFormat,
    encryption: EncryptionKind | None = None,
    *,
    header_encrypted: bool | None = None,
    compressed: bool = True,
    multi_file: bool = False,
) -> int:
    if archive_format == ArchiveFormat.SEVEN_ZIP:
        return 11600
    if archive_format == ArchiveFormat.RAR5:
        return 13000
    if archive_format == ArchiveFormat.RAR3:
        if header_encrypted:
            return 12500
        return 23800 if compressed else 23700
    if archive_format == ArchiveFormat.ZIP:
        if encryption in (
            EncryptionKind.WINZIP_AES_128,
            EncryptionKind.WINZIP_AES_192,
            EncryptionKind.WINZIP_AES_256,
        ):
            return 13600
        if multi_file:
            return 17225
        return 17200 if compressed else 17210
    raise ToolFailedError(
        f"没有可用的 hashcat 模式映射：{archive_format}",
        code="HASHCAT_MODE_UNMAPPED",
    )


@dataclass(frozen=True, slots=True)
class DeviceInfo:
    backend: str
    device_id: int
    name: str
    processor_count: int | None = None
    memory_mb: int | None = None


@dataclass(frozen=True, slots=True)
class HashcatMatch:
    hash_value: str | None
    password: bytes


@dataclass(frozen=True, slots=True)
class HashcatResult:
    exit_code: int | None
    found: tuple[bytes, ...]
    matches: tuple[HashcatMatch, ...]
    status: str | None
    progress: str | None
    speed: str | None
    temp_celsius: int | None
    recovered: str | None
    elapsed_seconds: float
    cancelled: bool
    timed_out: bool
    process: ProcessResult


def _parse_memory_mb(value: str) -> int | None:
    match = re.search(r"(\d+)\s*(MB|GB)", value, re.I)
    if not match:
        return None
    amount = int(match.group(1))
    unit = match.group(2).upper()
    return amount * 1024 if unit == "GB" else amount


def parse_hashcat_devices(text: str) -> list[DeviceInfo]:
    devices: list[DeviceInfo] = []
    backend: str | None = None
    current: dict[str, Any] | None = None

    def finish_current() -> None:
        nonlocal current
        if current is not None:
            devices.append(
                DeviceInfo(
                    backend=str(current.get("backend", backend or "unknown")),
                    device_id=int(current.get("device_id", 0)),
                    name=str(current.get("name", "")),
                    processor_count=current.get("processor_count"),
                    memory_mb=current.get("memory_mb"),
                )
            )
            current = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        header = re.match(r"^(CUDA|OpenCL|HIP|Metal) Info:$", line)
        if header:
            finish_current()
            backend = header.group(1).lower()
            continue
        if re.match(r"^(?:CUDA|OpenCL|HIP|Metal) Platform ID #\d+$", line):
            finish_current()
            continue
        device_match = re.match(r"^Backend Device ID #(\d+)(?:\s+\(Alias: #\d+\))?$", line)
        if device_match:
            finish_current()
            current = {
                "backend": backend or "unknown",
                "device_id": int(device_match.group(1)),
            }
            continue
        if current is not None and ":" in line:
            key, value = line.split(":", 1)
            key = key.strip().rstrip(".").strip()
            value = value.strip()
            if key == "Name":
                current["name"] = value
            elif key.startswith("Processor"):
                digits = re.search(r"(\d+)", value)
                if digits:
                    current["processor_count"] = int(digits.group(1))
            elif key == "Memory.Total":
                current["memory_mb"] = _parse_memory_mb(value)
    finish_current()
    return devices


def parse_hashcat_status(text: str) -> dict[str, Any]:
    parsed: dict[str, Any] = {
        "status": None,
        "progress": None,
        "speed": None,
        "recovered": None,
        "temp_celsius": None,
        "time_estimated": None,
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().rstrip(".").strip()
        value = value.strip()
        if key == "Status":
            parsed["status"] = value
        elif key == "Progress":
            parsed["progress"] = value
        elif key.startswith("Speed"):
            parsed["speed"] = value
        elif key == "Recovered":
            parsed["recovered"] = value
        elif key.startswith("Time.Estimated"):
            parsed["time_estimated"] = value
        elif key.startswith("Hardware.Mon"):
            match = re.search(r"Temp:\s*(\d+)c", value)
            if match:
                parsed["temp_celsius"] = int(match.group(1))
    return parsed


def parse_hashcat_init_phase(line: str) -> str | None:
    """识别 hashcat 初始化输出行对应的子阶段；无法识别返回 None。"""
    lowered = (line or "").strip().lower()
    if not lowered:
        return None
    if "autotune" in lowered or "tuning" in lowered or "optimizing" in lowered:
        return "autotune"
    if (
        "self-test" in lowered
        or "self test" in lowered
        or "selftest" in lowered
        or "benchmark" in lowered
        or "initializing" in lowered and "kernel" in lowered
    ):
        return "自检"
    if (
        "initializing" in lowered
        or "device #" in lowered
        or "backend runtime" in lowered
        or "hardware" in lowered
        or "opencl" in lowered
        or "cuda" in lowered
    ):
        return "设备探测"
    return None


def decode_hashcat_password(token: str) -> bytes:
    token = token.rstrip("\r\n")
    if token.startswith("$HEX[") and token.endswith("]"):
        try:
            return bytes.fromhex(token[5:-1])
        except ValueError:
            return token.encode("utf-8", "replace")
    return token.encode("utf-8")


def _parse_hashcat_outfile(path: Path) -> list[tuple[str | None, bytes]]:
    if not path.is_file():
        return []
    matches: list[tuple[str | None, bytes]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line:
            continue
        hash_part: str | None = None
        password_part = line
        if ":" in line:
            left, right = line.split(":", 1)
            if left.startswith("$"):
                hash_part = left
                password_part = right
        password = decode_hashcat_password(password_part)
        item = (hash_part, password)
        if item not in matches:
            matches.append(item)
    return matches


class HashcatAdapter:
    def __init__(
        self,
        exe_path: Path | str = HASHCAT_EXE,
        *,
        work_dir: Path | str | None = None,
        runlog: Any | None = None,
    ) -> None:
        self.exe_path = Path(exe_path)
        self.work_dir = Path(work_dir) if work_dir is not None else self.exe_path.parent
        self.runlog = runlog

    def _require_exe(self) -> Path:
        if not self.exe_path.is_file():
            raise ToolMissingError(
                f"hashcat 缺失：{self.exe_path}（可能被杀软隔离/删除，请检查隔离区/白名单）",
                code="HASHCAT_MISSING",
                details={"path": str(self.exe_path)},
            )
        return self.exe_path

    def version(self) -> str:
        exe = self._require_exe()
        result = run_process(
            [exe, "--version"],
            timeout=30,
            cwd=self.work_dir,
            runlog=self.runlog,
            tool_name="hashcat",
        )
        version = result.stdout_text.strip().splitlines()[-1].strip() if result.stdout_text.strip() else ""
        if not version:
            raise ToolFailedError(
                "无法解析 hashcat 版本",
                code="HASHCAT_VERSION_PARSE_FAILED",
                details={"stdout": result.stdout_text, "stderr": result.stderr_text},
            )
        return version[1:] if version.startswith("v") else version

    def devices(self, *, timeout: float = 60) -> list[DeviceInfo]:
        exe = self._require_exe()
        result = run_process(
            [exe, "-I"],
            timeout=timeout,
            cwd=self.work_dir,
            runlog=self.runlog,
            tool_name="hashcat",
        )
        devices = parse_hashcat_devices(result.stdout_text + "\n" + result.stderr_text)
        if not devices and result.exit_code != 0:
            raise ToolFailedError(
                f"hashcat 设备检测失败：exit={result.exit_code}",
                code="HASHCAT_DEVICE_DETECT_FAILED",
                details={"stdout": result.stdout_text, "stderr": result.stderr_text},
            )
        devices.sort(key=lambda device: (0 if device.backend == "cuda" else 1, device.device_id))
        return devices

    def preferred_backend(self) -> str | None:
        devices = self.devices()
        if any(device.backend == "cuda" for device in devices):
            return "cuda"
        if any(device.backend == "opencl" for device in devices):
            return "opencl"
        return devices[0].backend if devices else None

    def crack_wordlist(
        self,
        hashes: str | Sequence[str],
        hash_mode: int,
        candidates: Any,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
        session_name: str | None = None,
        extra_args: Sequence[str] = (),
        status_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> HashcatResult:
        exe = self._require_exe()
        hash_lines = (
            [hashes.strip()]
            if isinstance(hashes, str) and "\n" not in hashes
            else [line.strip() for line in (hashes.splitlines() if isinstance(hashes, str) else hashes) if line.strip()]
        )
        if not hash_lines:
            raise ToolFailedError("未提供哈希", code="HASHCAT_EMPTY_HASH")
        with tempfile.TemporaryDirectory(prefix="archrecover-hc-") as temp_text:
            temp_dir = Path(temp_text)
            hash_file = temp_dir / "hashes.txt"
            hash_file.write_text("\n".join(hash_lines) + "\n", encoding="utf-8")
            outfile = temp_dir / "cracked.txt"
            command = [
                str(exe),
                "-m",
                str(int(hash_mode)),
                str(hash_file),
                "--potfile-disable",
                "-o",
                str(outfile),
                "--outfile-format",
                "1,2",
                "--status",
                "--status-timer=1",
            ]
            if session_name:
                command.extend(["--session", session_name])
            command.extend(extra_args)

            wordlist_path: Path | None = None
            input_bytes: Any | None = None
            if isinstance(candidates, (str, Path)):
                wordlist_path = Path(candidates)
                command.append(str(wordlist_path))
            else:
                def candidate_lines() -> Iterable[bytes]:
                    if isinstance(candidates, (bytes, bytearray, memoryview, str)):
                        items = [candidates]
                    else:
                        items = candidates
                    for item in items:
                        if isinstance(item, str):
                            raw = item.encode("utf-8")
                        else:
                            raw = bytes(item)
                        if raw.endswith(b"\n"):
                            yield raw
                        else:
                            yield raw + b"\n"

                input_bytes = candidate_lines()
            stream_state: dict[str, Any] = {
                "status": None,
                "progress": None,
                "speed": None,
                "recovered": None,
                "temp_celsius": None,
                "time_estimated": None,
            }
            stream_buffer = ""

            def _on_hashcat_output(stream_name: str, chunk: bytes) -> None:
                nonlocal stream_buffer
                if status_callback is None:
                    return
                stream_buffer += chunk.decode("utf-8", "replace")
                normalized = stream_buffer.replace("\r", "\n")
                lines = normalized.split("\n")
                stream_buffer = lines.pop() if lines else ""
                if len(stream_buffer) > 4096:
                    stream_buffer = stream_buffer[-4096:]
                for raw_line in lines:
                    line = raw_line.strip()
                    if not line:
                        continue
                    init_stage = parse_hashcat_init_phase(line)
                    if init_stage is not None:
                        stream_state["init_stage"] = init_stage
                        try:
                            status_callback(dict(stream_state))
                        except Exception:
                            pass
                    if ":" not in line:
                        continue
                    key, value = line.split(":", 1)
                    key = key.strip().rstrip(".").strip()
                    value = value.strip()
                    applied = True
                    if key == "Status":
                        stream_state["status"] = value
                        if value.lower() not in ("init", "initializing"):
                            stream_state["init_stage"] = ""
                    elif key == "Progress":
                        stream_state["progress"] = value
                    elif key.startswith("Speed"):
                        stream_state["speed"] = value
                    elif key == "Recovered":
                        stream_state["recovered"] = value
                    elif key.startswith("Time.Estimated"):
                        stream_state["time_estimated"] = value
                    elif key.startswith("Hardware.Mon"):
                        match = re.search(r"Temp:\s*(\d+)c", value)
                        if match:
                            stream_state["temp_celsius"] = int(match.group(1))
                    else:
                        applied = False
                    if applied:
                        try:
                            status_callback(dict(stream_state))
                        except Exception:
                            pass

            process = run_process(
                command,
                cwd=temp_dir,
                input_bytes=input_bytes,
                timeout=timeout,
                cancel_event=cancel_event,
                runlog=self.runlog,
                tool_name="hashcat",
                output_callback=_on_hashcat_output if status_callback is not None else None,
            )
            if process.cancelled or process.timed_out:
                return HashcatResult(
                    exit_code=process.exit_code,
                    found=(),
                    matches=(),
                    status="cancelled" if process.cancelled else "timeout",
                    progress=None,
                    speed=None,
                    temp_celsius=None,
                    recovered=None,
                    elapsed_seconds=process.duration_seconds,
                    cancelled=process.cancelled,
                    timed_out=process.timed_out,
                    process=process,
                )
            if process.exit_code not in (0, 1):
                raise ToolFailedError(
                    f"hashcat 执行失败：exit={process.exit_code}",
                    code="HASHCAT_FAILED",
                    details={
                        "exit_code": process.exit_code,
                        "stdout": process.stdout_text[-4000:],
                        "stderr": process.stderr_text[-4000:],
                    },
                )
            raw_matches = _parse_hashcat_outfile(outfile)
            matches = tuple(
                HashcatMatch(hash_value=hash_value, password=password)
                for hash_value, password in raw_matches
            )
            found: list[bytes] = []
            for _hash_value, password in raw_matches:
                if password not in found:
                    found.append(password)
            combined = process.stdout_text + "\n" + process.stderr_text
            status = parse_hashcat_status(combined)
            return HashcatResult(
                exit_code=process.exit_code,
                found=tuple(found),
                matches=matches,
                status=status["status"],
                progress=status["progress"],
                speed=status["speed"],
                temp_celsius=status["temp_celsius"],
                recovered=status["recovered"],
                elapsed_seconds=process.duration_seconds,
                cancelled=False,
                timed_out=False,
                process=process,
            )


@dataclass(frozen=True, slots=True)
class DirectMatch:
    hash_value: str
    password: bytes
    archive_id: str = ""


@dataclass(frozen=True, slots=True)
class DirectResult:
    matches: tuple[DirectMatch, ...] = ()
    cancel_cancelled: bool = False
    cancelled: bool = False
    timed_out: bool = False
    tested: int = 0
    total: int | None = None
    elapsed_seconds: float = 0.0
    speed: float = 0.0
    error_codes: tuple[int, ...] = ()
    suspected_corrupt: tuple[str, ...] = ()
    status: str = "completed"

    @property
    def found(self) -> tuple[bytes, ...]:
        seen: list[bytes] = []
        for item in self.matches:
            if item.password not in seen:
                seen.append(item.password)
        return tuple(seen)


_CORRUPT_MARKERS = (
    "data error",
    "crc failed",
    "crc error",
    "unexpected end",
    "can not open",
    "cannot open",
    "headers error",
    "archive is corrupted",
    "is not archive",
    "unexpected end of data",
    "damaged",
)


class DirectCracker:
    """直接试引擎：用系统 7z 对每个候选逐个测试，CPU 多线程并行。

    所有子进程仍通过 run_process 启动；取消时统一终止进程树。
    错误归因粗（7z 退出码），未命中结论成立，损坏类标记为疑似。
    """

    def __init__(
        self,
        exe_path: Path | str | None = None,
        *,
        runlog: Any | None = None,
    ) -> None:
        self.runlog = runlog
        self._sevenzip = SevenZipAdapter(exe_path, runlog=runlog)
        self.exe_path = self._sevenzip.exe_path

    def crack_wordlist(
        self,
        archives: Sequence[Mapping[str, Any]],
        candidates: Any,
        *,
        candidate_count: int | None = None,
        cancel_event: threading.Event | None = None,
        timeout_per_try: float = 15.0,
        worker_count: int = 1,
        worker_limit_fn: Callable[[], int] | None = None,
        pause_wait: Callable[[], bool] | None = None,
        status_callback: Callable[[dict[str, Any]], None] | None = None,
        timeout: float | None = None,
    ) -> DirectResult:
        exe = self._sevenzip._require_exe()
        if not archives:
            return DirectResult(status="completed")
        workers = max(1, int(worker_count or 1))
        total_archives = len(archives)
        total_attempts = (
            int(candidate_count) * total_archives
            if candidate_count is not None and candidate_count > 0
            else None
        )
        pending: dict[str, dict[str, Any]] = {}
        for index, item in enumerate(archives):
            key = str(item.get("archive_id") or index)
            normalized = dict(item)
            normalized["_key"] = key
            normalized["archive_id"] = key
            pending[key] = normalized
        matches: list[DirectMatch] = []
        error_codes: dict[int, int] = {}
        suspected: set[str] = set()
        lock = threading.Lock()
        candidate_lock = threading.Lock()
        stop = threading.Event()
        sentinel = object()
        iterator = iter(candidates)
        stats = {"attempts": 0}
        start = time.monotonic()
        cancelled_flag = {"value": False}
        timed_out_flag = {"value": False}

        def next_candidate() -> Any:
            with candidate_lock:
                try:
                    return next(iterator)
                except StopIteration:
                    return sentinel

        def emit(payload: dict[str, Any]) -> None:
            if status_callback is None:
                return
            try:
                status_callback(payload)
            except Exception:
                pass

        def worker(worker_index: int) -> None:
            local_attempts = 0
            last_emit = 0.0
            while not stop.is_set():
                if pause_wait is not None:
                    # 暂停闸门：安全点挂起（当前候选已测试完毕，无在途 7z 子进程）
                    if not pause_wait():
                        cancelled_flag["value"] = True
                        stop.set()
                        return
                if worker_limit_fn is not None:
                    # 自动降档/切档后多余 worker 在安全点退出（升级后新 worker 数于下一阶段生效）
                    try:
                        if worker_index > max(1, int(worker_limit_fn())):
                            return
                    except Exception:
                        pass
                if cancel_event is not None and cancel_event.is_set():
                    cancelled_flag["value"] = True
                    stop.set()
                    return
                if timeout is not None and time.monotonic() - start >= timeout:
                    timed_out_flag["value"] = True
                    stop.set()
                    return
                candidate = next_candidate()
                if candidate is sentinel:
                    return
                if isinstance(candidate, str):
                    password = candidate.encode("utf-8")
                else:
                    password = bytes(candidate)
                with lock:
                    active = list(pending.values())
                if not active:
                    return
                for item in active:
                    if stop.is_set():
                        return
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled_flag["value"] = True
                        stop.set()
                        return
                    key = item["_key"]
                    with lock:
                        if key not in pending:
                            continue
                    archive_path = Path(item["path"])
                    archive_name = str(item.get("name") or archive_path.name)
                    try:
                        password_args, secrets = SevenZipAdapter._password_args(password)
                    except ToolFailedError:
                        with lock:
                            stats["attempts"] += 1
                            local_attempts += 1
                            error_codes[-1] = error_codes.get(-1, 0) + 1
                        continue
                    command = [
                        str(exe),
                        "t",
                        "-y",
                        "-sccUTF-8",
                        *password_args,
                        str(archive_path),
                    ]
                    result = run_process(
                        command,
                        timeout=timeout_per_try,
                        cancel_event=cancel_event,
                        runlog=self.runlog,
                        tool_name="7z",
                        secrets=secrets,
                    )
                    with lock:
                        stats["attempts"] += 1
                        local_attempts += 1
                        tested_now = stats["attempts"]
                    if result.cancelled:
                        cancelled_flag["value"] = True
                        stop.set()
                        return
                    if result.timed_out:
                        with lock:
                            error_codes[-2] = error_codes.get(-2, 0) + 1
                        continue
                    if result.exit_code == 0:
                        with lock:
                            if key in pending:
                                pending.pop(key, None)
                                matches.append(
                                    DirectMatch(
                                        hash_value=str(item.get("hash_value") or ""),
                                        password=password,
                                        archive_id=key,
                                    )
                                )
                        if not pending:
                            stop.set()
                            return
                    else:
                        with lock:
                            code = int(result.exit_code or 0)
                            error_codes[code] = error_codes.get(code, 0) + 1
                        combined = (
                            result.stdout_text + "\n" + result.stderr_text
                        ).lower()
                        if any(marker in combined for marker in _CORRUPT_MARKERS):
                            with lock:
                                suspected.add(key)
                    now_mono = time.monotonic()
                    if status_callback is not None and (
                        now_mono - last_emit >= 0.15 or tested_now == total_attempts
                    ):
                        last_emit = now_mono
                        elapsed = max(0.001, now_mono - start)
                        emit(
                            {
                                "worker_id": str(worker_index),
                                "current_file": archive_name,
                                "tested": local_attempts,
                                "global_tested": tested_now,
                                "total": total_attempts,
                                "speed": stats["attempts"] / elapsed,
                                "detail": f"直试 {archive_name}",
                            }
                        )
            return

        threads = [
            threading.Thread(
                target=worker,
                args=(index,),
                name=f"direct-{index}",
                daemon=True,
            )
            for index in range(1, workers + 1)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = max(0.0, time.monotonic() - start)
        tested = int(stats["attempts"])
        status = (
            "cancelled"
            if cancelled_flag["value"]
            else ("timeout" if timed_out_flag["value"] else "completed")
        )
        return DirectResult(
            matches=tuple(matches),
            cancelled=bool(cancelled_flag["value"]),
            timed_out=bool(timed_out_flag["value"]),
            tested=tested,
            total=total_attempts,
            elapsed_seconds=elapsed,
            speed=(tested / elapsed) if elapsed > 0 else 0.0,
            error_codes=tuple(sorted(error_codes)),
            suspected_corrupt=tuple(sorted(suspected)),
            status=status,
        )


def verify_toolchain(*, runlog: Any | None = None) -> list[ToolCheck]:
    detected: dict[str, str] = {}
    extra_problems: list[ToolCheck] = []
    sevenzip_selection = detect_seven_zip_selection(runlog=None)
    try:
        if sevenzip_selection.present:
            detected["7zip"] = sevenzip_selection.version
    except ArchRecoverError as exc:
        extra_problems.append(
            ToolCheck("7zip", False, "version_check_failed", exc.message)
        )
    for name, getter in (
        ("hashcat", lambda: HashcatAdapter(runlog=runlog).version()),
        ("john", lambda: JohnAdapter(runlog=runlog).version()),
    ):
        try:
            detected[name] = getter()
        except ToolMissingError:
            continue
        except ArchRecoverError as exc:
            extra_problems.append(
                ToolCheck(name, False, "version_check_failed", exc.message)
            )
    accepted_versions: dict[str, tuple[str, ...]] | None = None
    installed_overrides: dict[str, Path] | None = None
    if sevenzip_selection.variant == "zs" and sevenzip_selection.exe_path is not None:
        accepted_versions = {"7zip": (sevenzip_selection.version,)}
        installed_overrides = {"7zip": sevenzip_selection.exe_path}
    checks = verify_manifest(
        detected_versions=detected,
        accepted_versions=accepted_versions,
        installed_path_overrides=installed_overrides,
    )
    if sevenzip_selection.variant == "zs" and sevenzip_selection.exe_path is not None:
        for index, check in enumerate(checks):
            if check.name == "7zip" and check.ok:
                checks[index] = ToolCheck(
                    "7zip",
                    True,
                    "ok",
                    f"{sevenzip_selection.display_name} 校验通过",
                    str(sevenzip_selection.exe_path),
                )
    checks.extend(extra_problems)
    return checks


def recover_tool(name: str, *, runlog: Any | None = None) -> ToolCheck:
    manifest = load_manifest(MANIFEST_PATH)
    entry = manifest.get("tools", {}).get(name)
    if not isinstance(entry, Mapping):
        raise ToolMissingError(f"manifest 缺少工具：{name}", code="TOOL_MANIFEST_MISSING")
    package = TOOLS_DIR / str(entry.get("package", ""))
    expected = str(entry.get("sha256", "")).upper()
    if not package.is_file():
        raise ToolMissingError(f"自带安装包缺失：{package}", code="TOOL_PACKAGE_MISSING")
    actual = sha256_file(package)
    if expected and actual != expected:
        raise ToolFailedError(
            "自带安装包 SHA256 不符，拒绝恢复",
            code="TOOL_PACKAGE_CORRUPT",
            details={"package": str(package), "expected": expected, "actual": actual},
        )
    if name == "7zip":
        result = run_process(
            [package, "/S", r"/D=C:\Program Files\7-Zip"],
            timeout=300,
            runlog=runlog,
            tool_name="7z-installer",
        )
        if result.exit_code != 0 or not SEVEN_ZIP_EXE.is_file():
            raise ToolMissingError(
                "7-Zip 静默安装未完成，请确认 UAC 或检查磁盘/权限",
                code="SEVENZIP_INSTALL_FAILED",
                details={"exit_code": result.exit_code},
            )
        return ToolCheck("7zip", True, "recovered", "7-Zip 已从自带安装包恢复", str(SEVEN_ZIP_EXE))
    if name not in ("hashcat", "john"):
        raise ToolMissingError(f"未知工具：{name}", code="TOOL_UNKNOWN")
    with tempfile.TemporaryDirectory(prefix=f"archrecover-recover-{name}-") as temp_text:
        temp_dir = Path(temp_text)
        extract_result = run_process(
            [SEVEN_ZIP_EXE, "x", package, f"-o{temp_dir}", "-y"],
            timeout=600,
            runlog=runlog,
            tool_name="7z",
        )
        if extract_result.exit_code != 0:
            raise ToolFailedError(
                "从自带包解压工具失败",
                code="TOOL_RECOVER_EXTRACT_FAILED",
                details={"package": str(package), "exit_code": extract_result.exit_code},
            )
        exe_name = "hashcat.exe" if name == "hashcat" else "john.exe"
        found = list(temp_dir.rglob(exe_name))
        if not found:
            raise ToolFailedError(
                f"自带包内未找到 {exe_name}",
                code="TOOL_RECOVER_EXE_MISSING",
            )
        exe_path = found[0]
        if name == "hashcat":
            source_root = exe_path.parent
            target_root = TOOLS_DIR / "hashcat"
        else:
            source_root = exe_path.parent.parent
            target_root = TOOLS_DIR / "john"
        target_root.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source_root, target_root, dirs_exist_ok=True)
    return ToolCheck(
        name,
        True,
        "recovered",
        f"{name} 已从自带包恢复",
        str(target_root),
    )


__all__ = [
    "ProcessResult",
    "run_process",
    "SevenZipSelection",
    "detect_seven_zip_selection",
    "SevenZipAdapter",
    "JohnAdapter",
    "HashcatAdapter",
    "DeviceInfo",
    "HashcatMatch",
    "HashcatResult",
    "HASHCAT_MODE_BY_FORMAT",
    "hashcat_mode_for",
    "normalize_john_output",
    "parse_7z_list_output",
    "parse_hashcat_devices",
    "parse_hashcat_status",
    "decode_hashcat_password",
    "verify_toolchain",
    "recover_tool",
]
