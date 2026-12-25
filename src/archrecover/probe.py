"""种子魔数识别与结构探针：ZIP / RAR3 / RAR5 / 7z。

识别只认魔数与结构，扩展名仅作提示。探针按需 seek 读取头部与清单，
不整包载入，不假定文件扩展名正确。返回 ArchiveInfo，隔离原因枚举化。
"""

from __future__ import annotations

import io
import lzma
import re
import shutil
import struct
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Sequence

from .domain import (
    ArchiveFormat,
    ArchiveInfo,
    EncryptionKind,
    QuarantineReason,
)
from .fingerprint import compute_file_fingerprint, compute_group_fingerprint

ZIP_LOCAL_MAGIC = b"PK\x03\x04"
ZIP_EMPTY_MAGIC = b"PK\x05\x06"
ZIP_SPANNED_MAGIC = b"PK\x07\x08"
RAR4_MAGIC = b"Rar!\x1a\x07\x00"
RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"
SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
MAX_PROBE_HEADER = 64 * 1024 * 1024

ZIP_METHOD_NAMES = {
    0: "stored",
    8: "deflate",
    9: "deflate64",
    12: "bzip2",
    14: "lzma",
    93: "zstd",
    95: "xz",
    98: "ppmd",
    99: "aes",
}

AES_CODEC_ID = b"\x06\xf1\x07\x01"
ZSTD_CODEC_IDS = (b"\x04\xf7\x11\x01",)

# 7-Zip ZS（第三方扩展）codec/加密 ID（7z 内大端编码）
THIRD_PARTY_CODEC_NAMES_BY_ID = {
    b"\x04\xf7\x11\x01": "zstd",
    b"\x04\xf7\x11\x02": "brotli",
    b"\x04\xf7\x11\x04": "lz4",
    b"\x04\xf7\x11\x05": "lz5",
    b"\x04\xf7\x11\x06": "lizard",
}
NONSTANDARD_ENCRYPTION_NAMES_BY_ID = {
    b"\x06\xf1\x07\x02": "xchacha20",
    b"\x06\xf1\x07\x03": "xchacha20-poly1305",
    b"\x06\xf1\x07\x04": "aes+xchacha20-poly1305",
    b"\x06\xf1\x07\x05": "aes+xchacha20+ascon",
    b"\x06\xf1\x07\x06": "xchacha20+aes+aegis",
}
THIRD_PARTY_CODEC_NAMES = frozenset(THIRD_PARTY_CODEC_NAMES_BY_ID.values())
NONSTANDARD_ENCRYPTION_NAMES = frozenset(NONSTANDARD_ENCRYPTION_NAMES_BY_ID.values())
DIRECT_ONLY_CODEC_NAMES = THIRD_PARTY_CODEC_NAMES | NONSTANDARD_ENCRYPTION_NAMES
# 7z i 输出里的十进制整数值（作为十六进制）到规范 codec 名的映射
SEVEN_ZIP_CODEC_NAME_BY_INT = {
    0x04F71101: "zstd",
    0x04F71102: "brotli",
    0x04F71104: "lz4",
    0x04F71105: "lz5",
    0x04F71106: "lizard",
    0x06F10701: "aes",
    0x06F10702: "xchacha20",
    0x06F10703: "xchacha20-poly1305",
    0x06F10704: "aes+xchacha20-poly1305",
    0x06F10705: "aes+xchacha20+ascon",
    0x06F10706: "xchacha20+aes+aegis",
    0x06F00181: "aes256cbc",
}


def direct_only_codecs(codec_ids: Sequence[str] | tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """返回 codec 列表中属于第三方/非标准加密的条目（按出现顺序去重）。"""
    result: list[str] = []
    for name in codec_ids or ():
        text = str(name)
        if text in DIRECT_ONLY_CODEC_NAMES and text not in result:
            result.append(text)
    return tuple(result)


def is_direct_only_archive(codec_ids: Sequence[str] | tuple[str, ...] | list[str]) -> bool:
    return bool(direct_only_codecs(codec_ids))


class ProbeFormatError(Exception):
    def __init__(self, message: str, *, corrupt: bool = True) -> None:
        super().__init__(message)
        self.corrupt = corrupt


class _MultiVolumeReader(io.RawIOBase):
    """把按卷序排列的文件拼成一个可 seek 的只读虚拟文件，不整包载入。"""

    def __init__(self, paths: Sequence[Path]) -> None:
        super().__init__()
        self._paths = list(paths)
        self._handles = [path.open("rb") for path in self._paths]
        self._sizes = [path.stat().st_size for path in self._paths]
        starts = []
        total = 0
        for size in self._sizes:
            starts.append(total)
            total += size
        self._starts = starts
        self._total = total
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._total + offset
        else:
            raise ValueError(f"不支持的 whence: {whence}")
        if new_pos < 0:
            raise ValueError("seek 到负位置")
        self._pos = new_pos
        return self._pos

    def _locate(self, pos: int) -> tuple[int, int]:
        for index in range(len(self._starts) - 1, -1, -1):
            if pos >= self._starts[index]:
                return index, pos - self._starts[index]
        return 0, 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = max(0, self._total - self._pos)
        if size == 0 or self._pos >= self._total:
            return b""
        index, local = self._locate(self._pos)
        chunks: list[bytes] = []
        remaining = min(size, self._total - self._pos)
        while remaining > 0 and index < len(self._handles):
            handle = self._handles[index]
            available = self._sizes[index] - local
            if available <= 0:
                index += 1
                local = 0
                continue
            handle.seek(local)
            piece = handle.read(min(remaining, available))
            if not piece:
                index += 1
                local = 0
                continue
            chunks.append(piece)
            remaining -= len(piece)
            local += len(piece)
            self._pos += len(piece)
        return b"".join(chunks)

    def close(self) -> None:
        for handle in self._handles:
            handle.close()
        self._handles = []
        super().close()


@dataclass(slots=True)
class _ParsedProbe:
    format: ArchiveFormat
    encryption: EncryptionKind = EncryptionKind.NONE
    header_encrypted: bool | None = False
    codec_ids: tuple[str, ...] = ()
    unpacked_size: int | None = None
    file_count: int | None = None
    quarantine_reason: QuarantineReason | None = None


def read_head_bytes(path: Path | str, count: int = 32) -> bytes:
    try:
        with Path(path).open("rb") as handle:
            return handle.read(count)
    except OSError:
        return b""


def detect_magic_format(head: bytes) -> ArchiveFormat | None:
    if head.startswith(ZIP_LOCAL_MAGIC) or head.startswith(ZIP_EMPTY_MAGIC) or head.startswith(
        ZIP_SPANNED_MAGIC
    ):
        return ArchiveFormat.ZIP
    if head.startswith(RAR5_MAGIC):
        return ArchiveFormat.RAR5
    if head.startswith(RAR4_MAGIC):
        return ArchiveFormat.RAR3
    if head.startswith(SEVEN_ZIP_MAGIC):
        return ArchiveFormat.SEVEN_ZIP
    return None


def _total_size(paths: Sequence[Path]) -> int:
    total = 0
    for path in paths:
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


_LEGACY_ZIP_SUFFIX_RE = re.compile(r"\.z\d{2}$", re.IGNORECASE)


def is_legacy_zip_volumes(paths: Sequence[Path | str]) -> bool:
    """判断路径序列是否为完整的旧式分卷 ZIP（.z01 < .z02 < ... < .zip）。"""
    items = [Path(item) for item in paths]
    if len(items) < 2:
        return False
    last = items[-1].name
    if not last.lower().endswith(".zip"):
        return False
    base = last[:-4]
    for index, item in enumerate(items[:-1], start=1):
        if item.name.lower() != f"{base}.z{index:02d}".lower():
            return False
    return True


def materialize_combined_archive(
    paths: Sequence[Path | str],
    *,
    temp_parent: Path | str | None = None,
) -> tuple[Path, Path]:
    """按卷序把旧式分卷 ZIP 拼成临时单文件，返回 (单文件路径, 临时目录)。"""
    items = [Path(item) for item in paths]
    if not items:
        raise ValueError("未提供分卷路径")
    parent = Path(temp_parent) if temp_parent is not None else None
    temp_dir = Path(tempfile.mkdtemp(prefix="archrecover-vol-", dir=str(parent) if parent else None))
    target = temp_dir / (items[-1].stem + ".combined.zip")
    try:
        with target.open("wb") as out_handle:
            for item in items:
                with item.open("rb") as in_handle:
                    shutil.copyfileobj(in_handle, out_handle, 1024 * 1024)
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    return target, temp_dir


class CombinedVolumeWorkspace:
    """旧式分卷 ZIP 拼接工作区：同一序列只拼一次，退出时清理临时目录。"""

    def __init__(self) -> None:
        self._temp_dirs: list[Path] = []
        self._cache: dict[tuple[str, ...], Path] = {}

    def prepare(self, archive: Path | str | Sequence[Path | str]) -> Path:
        if isinstance(archive, (str, Path)):
            return Path(archive)
        items = [Path(item) for item in archive]
        if not items:
            raise ValueError("未提供归档路径")
        if is_legacy_zip_volumes(items):
            key = tuple(str(item) for item in items)
            cached = self._cache.get(key)
            if cached is not None:
                return cached
            target, temp_dir = materialize_combined_archive(items)
            self._temp_dirs.append(temp_dir)
            self._cache[key] = target
            return target
        return items[0]

    def close(self) -> None:
        while self._temp_dirs:
            temp_dir = self._temp_dirs.pop()
            shutil.rmtree(temp_dir, ignore_errors=True)
        self._cache.clear()

    def __enter__(self) -> "CombinedVolumeWorkspace":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def _probe_with_reader(
    reader: BinaryIO,
    size: int,
    fmt: ArchiveFormat,
    *,
    allow_zip_fallback: bool = False,
    supported_codecs: Sequence[str] | frozenset[str] | set[str] | None = None,
) -> _ParsedProbe:
    if fmt == ArchiveFormat.ZIP:
        return _probe_zip_reader(reader, size, allow_fallback=allow_zip_fallback)
    if fmt == ArchiveFormat.RAR3:
        return _probe_rar4_reader(reader, size)
    if fmt == ArchiveFormat.RAR5:
        return _probe_rar5_reader(reader, size)
    if fmt == ArchiveFormat.SEVEN_ZIP:
        return _probe_7z_reader(reader, size, supported_codecs=supported_codecs)
    raise ProbeFormatError("未知格式", corrupt=False)


# ---------------------------------------------------------------------------
# ZIP
# ---------------------------------------------------------------------------

def _zip_method_name(method: int) -> str:
    return ZIP_METHOD_NAMES.get(method, f"zip-method-{method}")


def _parse_zip_aes_extra(extra: bytes) -> int | None:
    pos = 0
    while pos + 4 <= len(extra):
        header_id = int.from_bytes(extra[pos : pos + 2], "little")
        data_size = int.from_bytes(extra[pos + 2 : pos + 4], "little")
        pos += 4
        if pos + data_size > len(extra):
            break
        data = extra[pos : pos + data_size]
        pos += data_size
        if header_id == 0x9901 and len(data) >= 7:
            vendor = data[2:4]
            if vendor == b"AE":
                strength = data[4]
                if strength == 1:
                    return 128
                if strength == 2:
                    return 192
                if strength == 3:
                    return 256
                return 0
    return None


def _probe_zip_reader(
    reader: BinaryIO, size: int, *, allow_fallback: bool = False
) -> _ParsedProbe:
    try:
        reader.seek(0)
        archive = zipfile.ZipFile(reader, "r")
    except (zipfile.BadZipFile, OSError, EOFError, ValueError) as exc:
        # 仅分卷 ZIP 允许退回本地头结构检查；单文件损坏必须报 CORRUPTED
        if allow_fallback:
            return _probe_zip_local_fallback(reader, size, str(exc))
        raise ProbeFormatError(f"ZIP 结构损坏：{exc}") from exc
    try:
        infos = archive.infolist()
    finally:
        archive.close()

    if not infos:
        reader.seek(0)
        head = reader.read(4)
        if head not in (ZIP_EMPTY_MAGIC, ZIP_LOCAL_MAGIC, ZIP_SPANNED_MAGIC):
            raise ProbeFormatError("ZIP 空包魔数不匹配")

    aes_strength: int | None = None
    any_zipcrypto = False
    unsupported_crypto = False
    codecs: list[str] = []
    unpacked = 0
    for info in infos:
        unpacked += int(info.file_size)
        method_name = _zip_method_name(info.compress_type)
        if method_name not in codecs:
            codecs.append(method_name)
        if info.flag_bits & 0x0001:
            strength = _parse_zip_aes_extra(info.extra)
            if strength is not None:
                if aes_strength is None or strength > aes_strength:
                    aes_strength = strength
            elif info.flag_bits & 0x0040:
                unsupported_crypto = True
            else:
                any_zipcrypto = True

    encryption = EncryptionKind.NONE
    if aes_strength == 128:
        encryption = EncryptionKind.WINZIP_AES_128
    elif aes_strength == 192:
        encryption = EncryptionKind.WINZIP_AES_192
    elif aes_strength == 256:
        encryption = EncryptionKind.WINZIP_AES_256
    elif aes_strength == 0 or (unsupported_crypto and not any_zipcrypto):
        encryption = EncryptionKind.UNSUPPORTED
    elif any_zipcrypto:
        encryption = EncryptionKind.ZIPCRYPTO

    quarantine = (
        QuarantineReason.UNSUPPORTED_ENCRYPTION
        if encryption == EncryptionKind.UNSUPPORTED
        else None
    )
    return _ParsedProbe(
        format=ArchiveFormat.ZIP,
        encryption=encryption,
        header_encrypted=False,
        codec_ids=tuple(codecs),
        unpacked_size=unpacked,
        file_count=len(infos),
        quarantine_reason=quarantine,
    )


def _probe_zip_local_fallback(reader: BinaryIO, size: int, error_text: str) -> _ParsedProbe:
    reader.seek(0)
    local = reader.read(30)
    if len(local) < 30:
        raise ProbeFormatError(f"ZIP 头截断：{error_text}")
    if not local.startswith(ZIP_LOCAL_MAGIC):
        reader.seek(0)
        head = reader.read(4)
        if head == ZIP_EMPTY_MAGIC:
            return _ParsedProbe(
                format=ArchiveFormat.ZIP,
                encryption=EncryptionKind.NONE,
                header_encrypted=False,
                codec_ids=(),
                unpacked_size=0,
                file_count=0,
            )
        raise ProbeFormatError(f"ZIP 本地头魔数错误：{error_text}")
    flags = int.from_bytes(local[6:8], "little")
    method = int.from_bytes(local[8:10], "little")
    name_len = int.from_bytes(local[26:28], "little")
    extra_len = int.from_bytes(local[28:30], "little")
    reader.seek(30)
    name = reader.read(name_len)
    extra = reader.read(extra_len)
    if len(name) != name_len or len(extra) != extra_len:
        raise ProbeFormatError("ZIP 本地头截断")
    encryption = EncryptionKind.NONE
    if flags & 0x0001:
        strength = _parse_zip_aes_extra(extra)
        if strength == 128:
            encryption = EncryptionKind.WINZIP_AES_128
        elif strength == 192:
            encryption = EncryptionKind.WINZIP_AES_192
        elif strength == 256:
            encryption = EncryptionKind.WINZIP_AES_256
        elif strength == 0 or (flags & 0x0040):
            encryption = EncryptionKind.UNSUPPORTED
        else:
            encryption = EncryptionKind.ZIPCRYPTO
    quarantine = (
        QuarantineReason.UNSUPPORTED_ENCRYPTION
        if encryption == EncryptionKind.UNSUPPORTED
        else None
    )
    return _ParsedProbe(
        format=ArchiveFormat.ZIP,
        encryption=encryption,
        header_encrypted=False,
        codec_ids=(_zip_method_name(method),),
        unpacked_size=None,
        file_count=None,
        quarantine_reason=quarantine,
    )


# ---------------------------------------------------------------------------
# RAR4 / RAR5
# ---------------------------------------------------------------------------

def _read_exact(reader: BinaryIO, length: int, what: str) -> bytes:
    data = reader.read(length)
    if len(data) != length:
        raise ProbeFormatError(f"{what} 截断")
    return data


def _probe_rar4_reader(reader: BinaryIO, size: int) -> _ParsedProbe:
    reader.seek(0)
    signature = _read_exact(reader, len(RAR4_MAGIC), "RAR4 签名")
    if signature != RAR4_MAGIC:
        raise ProbeFormatError("RAR4 签名不匹配")
    pos = len(RAR4_MAGIC)
    file_count = 0
    unpacked_total = 0
    encryption = EncryptionKind.NONE
    header_encrypted = False
    codecs: list[str] = []
    saw_header = False
    while pos < size:
        reader.seek(pos)
        base = reader.read(7)
        if len(base) < 7:
            if pos == size:
                break
            raise ProbeFormatError("RAR4 块头截断")
        _crc, head_type, flags, head_size = struct.unpack("<HBHH", base)
        if head_size < 7:
            raise ProbeFormatError("RAR4 块头长度非法")
        consumed = 7
        add_size = 0
        add_raw = b""
        if flags & 0x8000:
            add_raw = _read_exact(reader, 4, "RAR4 ADD_SIZE")
            add_size = int.from_bytes(add_raw, "little")
            consumed += 4
        rest_len = head_size - consumed
        if rest_len < 0:
            raise ProbeFormatError("RAR4 块头负长度")
        rest = reader.read(rest_len)
        if len(rest) != rest_len:
            raise ProbeFormatError("RAR4 块体截断")
        body = rest
        saw_header = True
        if head_type == 0x73:  # main archive header
            if flags & 0x0080:
                header_encrypted = True
                encryption = EncryptionKind.RAR3
                return _ParsedProbe(
                    format=ArchiveFormat.RAR3,
                    encryption=encryption,
                    header_encrypted=True,
                    codec_ids=tuple(codecs),
                    unpacked_size=None,
                    file_count=None,
                )
        elif head_type == 0x74:  # file header
            if len(body) < 21:
                raise ProbeFormatError("RAR4 文件头过短")
            unpacked_low = int.from_bytes(body[0:4], "little")
            method = body[14]
            offset = 21
            unpacked_high = 0
            if flags & 0x0100:
                if len(body) < offset + 8:
                    raise ProbeFormatError("RAR4 大文件头截断")
                offset += 4  # high pack size
                unpacked_high = int.from_bytes(body[offset : offset + 4], "little")
                offset += 4
            file_count += 1
            unpacked_total += unpacked_low + (unpacked_high << 32)
            codec = "stored" if method == 0x30 else "rar3-compressed"
            if codec not in codecs:
                codecs.append(codec)
            if flags & 0x0004:
                encryption = EncryptionKind.RAR3
        elif head_type == 0x7B:  # end archive
            break
        next_pos = pos + head_size + add_size
        if next_pos <= pos or next_pos > size:
            raise ProbeFormatError("RAR4 块偏移越界")
        pos = next_pos
    if not saw_header:
        raise ProbeFormatError("RAR4 缺少有效块")
    return _ParsedProbe(
        format=ArchiveFormat.RAR3,
        encryption=encryption,
        header_encrypted=header_encrypted,
        codec_ids=tuple(codecs),
        unpacked_size=unpacked_total,
        file_count=file_count,
    )


def _read_vint_from_bytes(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ProbeFormatError("RAR5 vint 截断")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
        if shift > 63:
            raise ProbeFormatError("RAR5 vint 过长")


def _read_vint_from_reader(reader: BinaryIO) -> int:
    value = 0
    shift = 0
    while True:
        byte = reader.read(1)
        if not byte:
            raise ProbeFormatError("RAR5 头部 vint 截断")
        value |= (byte[0] & 0x7F) << shift
        if not (byte[0] & 0x80):
            return value
        shift += 7
        if shift > 63:
            raise ProbeFormatError("RAR5 vint 过长")


def _rar5_extra_has_encryption(extra: bytes) -> bool:
    pos = 0
    while pos < len(extra):
        record_size, pos = _read_vint_from_bytes(extra, pos)
        record_start = pos
        if pos >= len(extra):
            break
        record_type, pos = _read_vint_from_bytes(extra, pos)
        if record_type == 0x01:
            return True
        consumed_type = pos - record_start
        payload = record_size - consumed_type
        if payload < 0 or pos + payload > len(extra):
            break
        pos += payload
    return False


def _probe_rar5_reader(reader: BinaryIO, size: int) -> _ParsedProbe:
    reader.seek(0)
    signature = _read_exact(reader, len(RAR5_MAGIC), "RAR5 签名")
    if signature != RAR5_MAGIC:
        raise ProbeFormatError("RAR5 签名不匹配")
    pos = len(RAR5_MAGIC)
    file_count = 0
    unpacked_total = 0
    encryption = EncryptionKind.NONE
    header_encrypted = False
    codecs: list[str] = []
    saw_header = False
    while pos < size:
        reader.seek(pos)
        _crc = _read_exact(reader, 4, "RAR5 块 CRC")
        header_size = _read_vint_from_reader(reader)
        if header_size <= 0 or header_size > MAX_PROBE_HEADER:
            raise ProbeFormatError("RAR5 块头长度非法")
        header_data = _read_exact(reader, header_size, "RAR5 块头")
        p = 0
        header_type, p = _read_vint_from_bytes(header_data, p)
        header_flags, p = _read_vint_from_bytes(header_data, p)
        extra_size = 0
        data_size = 0
        if header_flags & 0x0001:
            extra_size, p = _read_vint_from_bytes(header_data, p)
        if header_flags & 0x0002:
            data_size, p = _read_vint_from_bytes(header_data, p)
        saw_header = True
        if header_type == 0x04:  # encryption header
            header_encrypted = True
            encryption = EncryptionKind.RAR5
            return _ParsedProbe(
                format=ArchiveFormat.RAR5,
                encryption=encryption,
                header_encrypted=True,
                codec_ids=()
                if not codecs
                else tuple(codecs),
                unpacked_size=None,
                file_count=None,
            )
        if header_type == 0x02:  # file header
            file_flags, p = _read_vint_from_bytes(header_data, p)
            unpacked, p = _read_vint_from_bytes(header_data, p)
            _attrs, p = _read_vint_from_bytes(header_data, p)
            if file_flags & 0x0002:
                if p + 4 > len(header_data):
                    raise ProbeFormatError("RAR5 mtime 截断")
                p += 4
            if file_flags & 0x0004:
                if p + 4 > len(header_data):
                    raise ProbeFormatError("RAR5 data crc 截断")
                p += 4
            comp_info, p = _read_vint_from_bytes(header_data, p)
            _host_os, p = _read_vint_from_bytes(header_data, p)
            name_len, p = _read_vint_from_bytes(header_data, p)
            if p + name_len > len(header_data):
                raise ProbeFormatError("RAR5 文件名截断")
            p += name_len
            method = (comp_info >> 6) & 0x07
            codec = "stored" if method == 0 else "rar5-compressed"
            if codec not in codecs:
                codecs.append(codec)
            file_count += 1
            unpacked_total += unpacked
            if extra_size > 0:
                if p + extra_size <= len(header_data):
                    extra = header_data[p : p + extra_size]
                else:
                    extra = header_data[-extra_size:]
                if _rar5_extra_has_encryption(extra):
                    encryption = EncryptionKind.RAR5
        # 跳过块体数据（打包数据）
        block_end = reader.tell() + data_size
        if block_end > size:
            raise ProbeFormatError("RAR5 数据区越界")
        pos = block_end
        if header_type == 0x05:  # end archive
            break
    if not saw_header:
        raise ProbeFormatError("RAR5 缺少有效块")
    return _ParsedProbe(
        format=ArchiveFormat.RAR5,
        encryption=encryption,
        header_encrypted=header_encrypted,
        codec_ids=tuple(codecs),
        unpacked_size=unpacked_total,
        file_count=file_count,
    )


# ---------------------------------------------------------------------------
# 7z 头部解析（支持明文头与 LZMA/LZMA2 编码头）
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class _SevenZipFolder:
    coders: list[tuple[bytes, bytes, int, int]]
    unpack_sizes: list[int]
    packed_indices: list[int]


def _read_num(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise ProbeFormatError("7z 数字截断")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    mask = 0x80
    value = 0
    for index in range(8):
        if (first & mask) == 0:
            high = first & (mask - 1)
            value += high << (index * 8)
            return value, pos
        if pos >= len(data):
            raise ProbeFormatError("7z 数字字节截断")
        value |= data[pos] << (8 * index)
        pos += 1
        mask >>= 1
    return value, pos


def _skip_digests(data: bytes, pos: int, count: int) -> int:
    if pos >= len(data):
        raise ProbeFormatError("7z CRC 截断")
    all_defined = data[pos]
    pos += 1
    defined_count = count
    if all_defined == 0:
        bitmask_len = (count + 7) // 8
        if pos + bitmask_len > len(data):
            raise ProbeFormatError("7z CRC 位图截断")
        bitmask = data[pos : pos + bitmask_len]
        pos += bitmask_len
        defined_count = 0
        for index in range(count):
            if bitmask[index // 8] & (0x80 >> (index % 8)):
                defined_count += 1
    if pos + defined_count * 4 > len(data):
        raise ProbeFormatError("7z CRC 数据截断")
    return pos + defined_count * 4


def _parse_7z_folder(data: bytes, pos: int) -> tuple[_SevenZipFolder, int]:
    num_coders, pos = _read_num(data, pos)
    if num_coders <= 0 or num_coders > 64:
        raise ProbeFormatError("7z coder 数量非法")
    coders: list[tuple[bytes, bytes, int, int]] = []
    total_in = 0
    total_out = 0
    for _ in range(num_coders):
        if pos >= len(data):
            raise ProbeFormatError("7z coder 标志截断")
        flags = data[pos]
        pos += 1
        id_size = flags & 0x0F
        if id_size == 0 or pos + id_size > len(data):
            raise ProbeFormatError("7z coder id 非法")
        codec_id = data[pos : pos + id_size]
        pos += id_size
        if flags & 0x10:
            in_streams, pos = _read_num(data, pos)
            out_streams, pos = _read_num(data, pos)
            if in_streams <= 0 or out_streams <= 0:
                raise ProbeFormatError("7z 复杂 coder 流数量非法")
        else:
            in_streams = 1
            out_streams = 1
        props = b""
        if flags & 0x20:
            props_size, pos = _read_num(data, pos)
            if pos + props_size > len(data):
                raise ProbeFormatError("7z coder 属性截断")
            props = data[pos : pos + props_size]
            pos += props_size
        coders.append((codec_id, props, in_streams, out_streams))
        total_in += in_streams
        total_out += out_streams
    bind_count = total_out - 1
    for _ in range(bind_count):
        _in_index, pos = _read_num(data, pos)
        _out_index, pos = _read_num(data, pos)
    num_packed = total_in - bind_count
    packed_indices: list[int] = []
    if num_packed > 1:
        for _ in range(num_packed):
            idx, pos = _read_num(data, pos)
            packed_indices.append(idx)
    elif num_packed == 1:
        packed_indices = [0]
    else:
        raise ProbeFormatError("7z packed stream 数量非法")
    return _SevenZipFolder(coders=coders, unpack_sizes=[], packed_indices=packed_indices), pos


@dataclass(slots=True)
class _SevenZipStreams:
    pack_pos: int = 0
    pack_sizes: list[int] | None = None
    folders: list[_SevenZipFolder] | None = None
    end: int = 0


def _parse_7z_streams_info(data: bytes, pos: int) -> tuple[_SevenZipStreams, int]:
    streams = _SevenZipStreams(pack_sizes=[], folders=[])
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 0x00:
            break
        if tag == 0x04:  # MainStreamsInfo is not inside StreamsInfo
            raise ProbeFormatError("7z StreamsInfo 标签错误")
        if tag == 0x06:  # PackInfo
            streams.pack_pos, pos = _read_num(data, pos)
            num_pack, pos = _read_num(data, pos)
            if pos >= len(data) or data[pos] != 0x09:
                raise ProbeFormatError("7z PackInfo 缺少 kSize")
            pos += 1
            sizes = []
            for _ in range(num_pack):
                value, pos = _read_num(data, pos)
                sizes.append(value)
            streams.pack_sizes = sizes
            while pos < len(data):
                next_tag = data[pos]
                pos += 1
                if next_tag == 0x00:
                    break
                if next_tag == 0x0A:
                    pos = _skip_digests(data, pos, num_pack)
                    continue
                raise ProbeFormatError("7z PackInfo 未知标签")
        elif tag == 0x07:  # UnpackInfo
            if pos >= len(data) or data[pos] != 0x0B:
                raise ProbeFormatError("7z UnpackInfo 缺少 kFolder")
            pos += 1
            num_folders, pos = _read_num(data, pos)
            if pos >= len(data):
                raise ProbeFormatError("7z UnpackInfo 截断")
            external = data[pos]
            pos += 1
            if external != 0:
                raise ProbeFormatError("7z 外部 folder 不支持", corrupt=False)
            folders: list[_SevenZipFolder] = []
            for _ in range(num_folders):
                folder, pos = _parse_7z_folder(data, pos)
                folders.append(folder)
            if pos >= len(data) or data[pos] != 0x0C:
                raise ProbeFormatError("7z UnpackInfo 缺少 kCodersUnpackSize")
            pos += 1
            for folder in folders:
                out_streams = sum(coder[3] for coder in folder.coders)
                sizes = []
                for _ in range(out_streams):
                    value, pos = _read_num(data, pos)
                    sizes.append(value)
                folder.unpack_sizes = sizes
            streams.folders = folders
            while pos < len(data):
                next_tag = data[pos]
                pos += 1
                if next_tag == 0x00:
                    break
                if next_tag == 0x0A:
                    # UnpackInfo 的 CRC 向量按 folder 计数（不是按 coder 输出流计数）；
                    # 加密头 7z 的编码头 folder 可同时含 AES 与压缩 coder。
                    pos = _skip_digests(data, pos, len(folders))
                    continue
                raise ProbeFormatError("7z UnpackInfo 未知标签")
        elif tag == 0x08:  # SubStreamsInfo
            folders = streams.folders or []
            num_unpack_streams = [1] * len(folders)
            while pos < len(data):
                sub_tag = data[pos]
                pos += 1
                if sub_tag == 0x00:
                    break
                if sub_tag == 0x0D:
                    for index in range(len(folders)):
                        value, pos = _read_num(data, pos)
                        num_unpack_streams[index] = value
                elif sub_tag == 0x09:
                    for index, folder in enumerate(folders):
                        for _ in range(max(0, num_unpack_streams[index] - 1)):
                            _value, pos = _read_num(data, pos)
                elif sub_tag == 0x0A:
                    total_streams = sum(num_unpack_streams)
                    pos = _skip_digests(data, pos, total_streams)
                else:
                    raise ProbeFormatError("7z SubStreamsInfo 未知标签")
        else:
            raise ProbeFormatError(f"7z StreamsInfo 未知标签 0x{tag:02x}", corrupt=False)
    streams.end = pos
    return streams, pos


def _parse_7z_header(data: bytes) -> dict[str, Any]:
    if not data:
        raise ProbeFormatError("7z 头为空")
    pos = 0
    if data[pos] != 0x01:
        raise ProbeFormatError("7z 头缺少 kHeader")
    pos += 1
    codecs: list[str] = []
    unpacked_total: int | None = None
    file_count: int | None = None
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 0x00:
            break
        if tag == 0x02:  # ArchiveProperties
            while pos < len(data):
                prop = data[pos]
                pos += 1
                if prop == 0x00:
                    break
                size, pos = _read_num(data, pos)
                if pos + size > len(data):
                    raise ProbeFormatError("7z ArchiveProperties 截断")
                pos += size
        elif tag == 0x03:  # AdditionalStreamsInfo
            streams, pos = _parse_7z_streams_info(data, pos)
            for folder in streams.folders or []:
                for codec_id, _props, _ins, _outs in folder.coders:
                    name = _seven_zip_codec_name(codec_id)
                    if name not in codecs:
                        codecs.append(name)
        elif tag == 0x04:  # MainStreamsInfo
            streams, pos = _parse_7z_streams_info(data, pos)
            folder_total = 0
            for folder in streams.folders or []:
                for codec_id, _props, _ins, _outs in folder.coders:
                    name = _seven_zip_codec_name(codec_id)
                    if name not in codecs:
                        codecs.append(name)
                if folder.unpack_sizes:
                    folder_total += max(folder.unpack_sizes)
            unpacked_total = folder_total if streams.folders is not None else None
        elif tag == 0x05:  # FilesInfo
            count, pos = _read_num(data, pos)
            file_count = count
            while pos < len(data):
                prop_type = data[pos]
                pos += 1
                if prop_type == 0x00:
                    break
                size, pos = _read_num(data, pos)
                if pos + size > len(data):
                    raise ProbeFormatError("7z FilesInfo 属性截断")
                pos += size
        else:
            raise ProbeFormatError(f"7z 头未知标签 0x{tag:02x}", corrupt=False)
    return {
        "codecs": codecs,
        "unpacked_size": unpacked_total,
        "file_count": file_count,
    }


def _seven_zip_codec_name(codec_id: bytes) -> str:
    if codec_id == AES_CODEC_ID:
        return "aes"
    if codec_id in THIRD_PARTY_CODEC_NAMES_BY_ID:
        return THIRD_PARTY_CODEC_NAMES_BY_ID[codec_id]
    if codec_id in NONSTANDARD_ENCRYPTION_NAMES_BY_ID:
        return NONSTANDARD_ENCRYPTION_NAMES_BY_ID[codec_id]
    if codec_id == b"\x06\xf0\x01\x81":
        return "aes256cbc"
    if codec_id in ZSTD_CODEC_IDS or b"ZSTD" in codec_id.upper():
        return "zstd"
    if codec_id == b"\x21":
        return "lzma2"
    if codec_id == b"\x03\x01\x01":
        return "lzma"
    if codec_id == b"\x03\x03\x01\x03":
        return "bcj"
    if codec_id == b"\x00":
        return "copy"
    if codec_id == b"\x04\x01\x08":
        return "deflate"
    if codec_id == b"\x04\x02\x02":
        return "bzip2"
    return "7z-" + codec_id.hex()


def _decode_lzma_props(codec_id: bytes, props: bytes) -> dict[str, Any]:
    if codec_id == b"\x21":  # LZMA2
        if len(props) < 1 or props[0] > 40:
            raise ProbeFormatError("7z LZMA2 属性非法", corrupt=False)
        prop = props[0]
        dict_size = (2 | (prop & 1)) << (prop // 2 + 11)
        return {"id": lzma.FILTER_LZMA2, "dict_size": dict_size}
    if codec_id == b"\x03\x01\x01":  # LZMA1
        if len(props) < 5:
            raise ProbeFormatError("7z LZMA 属性非法", corrupt=False)
        value = props[0]
        lc = value % 9
        value //= 9
        lp = value % 5
        pb = value // 5
        dict_size = int.from_bytes(props[1:5], "little")
        return {
            "id": lzma.FILTER_LZMA1,
            "dict_size": dict_size,
            "lc": lc,
            "lp": lp,
            "pb": pb,
        }
    raise ProbeFormatError("7z 编码头压缩算法不支持", corrupt=False)


def _probe_7z_reader(
    reader: BinaryIO,
    size: int,
    *,
    supported_codecs: Sequence[str] | frozenset[str] | set[str] | None = None,
) -> _ParsedProbe:
    supported = frozenset(str(item).lower() for item in (supported_codecs or ()))
    reader.seek(0)
    signature_header = _read_exact(reader, 32, "7z 签名头")
    if not signature_header.startswith(SEVEN_ZIP_MAGIC):
        raise ProbeFormatError("7z 魔数不匹配")
    start_crc = int.from_bytes(signature_header[8:12], "little")
    actual_start_crc = zlib.crc32(signature_header[12:32]) & 0xFFFFFFFF
    if start_crc != actual_start_crc:
        raise ProbeFormatError("7z 开始头 CRC 不符")
    next_offset = int.from_bytes(signature_header[12:20], "little")
    next_size = int.from_bytes(signature_header[20:28], "little")
    next_crc = int.from_bytes(signature_header[28:32], "little")
    if next_size > MAX_PROBE_HEADER:
        raise ProbeFormatError("7z 头过大")
    next_abs = 32 + next_offset
    if next_abs + next_size > size:
        raise ProbeFormatError("7z 下一头越界")
    reader.seek(next_abs)
    next_header = _read_exact(reader, next_size, "7z 下一头")
    if zlib.crc32(next_header) & 0xFFFFFFFF != next_crc:
        raise ProbeFormatError("7z 下一头 CRC 不符")

    header_encrypted = False
    encoded_header_codecs: list[str] = []
    if next_header and next_header[0] == 0x17:
        streams, _pos = _parse_7z_streams_info(next_header, 1)
        folders = streams.folders or []
        pack_sizes = streams.pack_sizes or []
        if not folders:
            raise ProbeFormatError("7z 编码头缺少 folder")
        header_codec_names: list[str] = []
        for folder in folders:
            for codec_id, _props, _ins, _outs in folder.coders:
                header_codec_names.append(_seven_zip_codec_name(codec_id))
        encoded_header_codecs = header_codec_names
        if "aes" in header_codec_names or any(
            name in NONSTANDARD_ENCRYPTION_NAMES for name in header_codec_names
        ):
            unsupported_header = [
                name
                for name in header_codec_names
                if name in DIRECT_ONLY_CODEC_NAMES and name not in supported
            ]
            quarantine_header = None
            if unsupported_header:
                quarantine_header = (
                    QuarantineReason.UNSUPPORTED_ENCRYPTION
                    if any(name in NONSTANDARD_ENCRYPTION_NAMES for name in unsupported_header)
                    else QuarantineReason.UNSUPPORTED_CODEC
                )
            return _ParsedProbe(
                format=ArchiveFormat.SEVEN_ZIP,
                encryption=EncryptionKind.SEVEN_ZIP_AES,
                header_encrypted=True,
                codec_ids=tuple(header_codec_names),
                unpacked_size=None,
                file_count=None,
                quarantine_reason=quarantine_header,
            )
        if len(folders) != 1 or len(folders[0].coders) != 1:
            raise ProbeFormatError("7z 多 folder 编码头暂不支持", corrupt=False)
        folder = folders[0]
        codec_id, props, _ins, _outs = folder.coders[0]
        if not pack_sizes:
            raise ProbeFormatError("7z 编码头缺少打包大小")
        pack_abs = 32 + streams.pack_pos
        if pack_abs + pack_sizes[0] > size:
            raise ProbeFormatError("7z 编码头打包数据越界")
        reader.seek(pack_abs)
        packed = _read_exact(reader, pack_sizes[0], "7z 编码头数据")
        unpack_size = folder.unpack_sizes[0] if folder.unpack_sizes else None
        if unpack_size is None or unpack_size > MAX_PROBE_HEADER:
            raise ProbeFormatError("7z 编码头解压大小非法")
        filter_spec = _decode_lzma_props(codec_id, props)
        try:
            decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filter_spec])
            decoded = decompressor.decompress(packed, max_length=unpack_size)
        except lzma.LZMAError as exc:
            raise ProbeFormatError(f"7z 编码头解压失败：{exc}", corrupt=False) from exc
        header_data = decoded
    else:
        header_data = next_header

    parsed = _parse_7z_header(header_data)
    codecs: list[str] = list(parsed["codecs"])
    if not codecs and encoded_header_codecs:
        codecs = list(encoded_header_codecs)
    encryption = EncryptionKind.NONE
    quarantine: QuarantineReason | None = None
    if "aes" in codecs or any(
        name in NONSTANDARD_ENCRYPTION_NAMES for name in codecs
    ):
        encryption = EncryptionKind.SEVEN_ZIP_AES
    direct_only = direct_only_codecs(codecs)
    unsupported = [name for name in direct_only if name not in supported]
    if unsupported:
        if any(name in NONSTANDARD_ENCRYPTION_NAMES for name in unsupported):
            quarantine = QuarantineReason.UNSUPPORTED_ENCRYPTION
        else:
            quarantine = QuarantineReason.UNSUPPORTED_CODEC
    return _ParsedProbe(
        format=ArchiveFormat.SEVEN_ZIP,
        encryption=encryption,
        header_encrypted=header_encrypted,
        codec_ids=tuple(codecs),
        unpacked_size=parsed["unpacked_size"],
        file_count=parsed["file_count"],
        quarantine_reason=quarantine,
    )


# ---------------------------------------------------------------------------
# 对外探针入口
# ---------------------------------------------------------------------------

_FORMAT_HINT_SUFFIXES = {
    ".zip": ArchiveFormat.ZIP,
    ".zipx": ArchiveFormat.ZIP,
    ".rar": ArchiveFormat.RAR3,
    ".7z": ArchiveFormat.SEVEN_ZIP,
}


def format_hint_from_name(path: Path | str) -> ArchiveFormat | None:
    name = Path(path).name.lower()
    for suffix, fmt in _FORMAT_HINT_SUFFIXES.items():
        if name.endswith(suffix) or name.endswith(suffix + ".001") or f".part" in name and name.endswith(".rar"):
            if name.endswith(".rar") or name.endswith(".rar.001"):
                return ArchiveFormat.RAR3
            return fmt
    if ".z0" in name:
        return ArchiveFormat.ZIP
    if ".r0" in name:
        return ArchiveFormat.RAR3
    return None


def probe_archive_paths(
    paths: Sequence[Path | str],
    *,
    archive_id: str = "",
    fingerprint: str | None = None,
    extension_mismatch: bool = False,
    missing_indices: Sequence[int] = (),
    duplicate_indices: Sequence[int] = (),
    format_hint: ArchiveFormat | None = None,
    supported_codecs: Sequence[str] | frozenset[str] | set[str] | None = None,
) -> ArchiveInfo:
    normalized = [Path(item) for item in paths]
    existing = [path for path in normalized if path.exists()]
    total_size = _total_size(existing)
    first_head = read_head_bytes(existing[0], 32) if existing else b""
    detected = detect_magic_format(first_head)
    fmt = detected or format_hint or ArchiveFormat.UNKNOWN
    if fingerprint is None:
        if len(existing) == 1:
            fingerprint = compute_file_fingerprint(existing[0])
        elif existing:
            fingerprint = compute_group_fingerprint(existing)
        else:
            fingerprint = "missing"

    if not existing:
        return ArchiveInfo(
            archive_id=archive_id,
            paths=tuple(normalized),
            format=fmt,
            encryption=EncryptionKind.NONE,
            header_encrypted=None,
            codec_ids=(),
            total_size=0,
            unpacked_size=None,
            file_count=None,
            fingerprint=fingerprint,
            extension_mismatch=extension_mismatch,
            quarantine_reason=QuarantineReason.MISSING_VOLUME,
        )
    if missing_indices:
        return ArchiveInfo(
            archive_id=archive_id,
            paths=tuple(normalized),
            format=fmt,
            encryption=EncryptionKind.NONE,
            header_encrypted=None,
            codec_ids=(),
            total_size=total_size,
            unpacked_size=None,
            file_count=None,
            fingerprint=fingerprint,
            extension_mismatch=extension_mismatch,
            quarantine_reason=QuarantineReason.MISSING_VOLUME,
        )
    if duplicate_indices:
        return ArchiveInfo(
            archive_id=archive_id,
            paths=tuple(normalized),
            format=fmt,
            encryption=EncryptionKind.NONE,
            header_encrypted=None,
            codec_ids=(),
            total_size=total_size,
            unpacked_size=None,
            file_count=None,
            fingerprint=fingerprint,
            extension_mismatch=extension_mismatch,
            quarantine_reason=QuarantineReason.OTHER,
        )
    if detected is None:
        return ArchiveInfo(
            archive_id=archive_id,
            paths=tuple(normalized),
            format=fmt,
            encryption=EncryptionKind.NONE,
            header_encrypted=None,
            codec_ids=(),
            total_size=total_size,
            unpacked_size=None,
            file_count=None,
            fingerprint=fingerprint,
            extension_mismatch=extension_mismatch,
            quarantine_reason=QuarantineReason.UNSUPPORTED_FORMAT,
        )

    try:
        if len(existing) == 1:
            with existing[0].open("rb") as reader:
                parsed = _probe_with_reader(
                    reader,
                    total_size,
                    detected,
                    supported_codecs=supported_codecs,
                )
        else:
            with _MultiVolumeReader(existing) as reader:
                if detected == ArchiveFormat.RAR3 or detected == ArchiveFormat.RAR5:
                    parsed = _probe_rar_volumes(existing, detected)
                else:
                    parsed = _probe_with_reader(
                        reader,
                        total_size,
                        detected,
                        allow_zip_fallback=True,
                        supported_codecs=supported_codecs,
                    )
    except ProbeFormatError as exc:
        quarantine = (
            QuarantineReason.CORRUPTED if exc.corrupt else QuarantineReason.UNSUPPORTED_FORMAT
        )
        return ArchiveInfo(
            archive_id=archive_id,
            paths=tuple(normalized),
            format=detected,
            encryption=EncryptionKind.NONE,
            header_encrypted=None,
            codec_ids=(),
            total_size=total_size,
            unpacked_size=None,
            file_count=None,
            fingerprint=fingerprint,
            extension_mismatch=extension_mismatch,
            quarantine_reason=quarantine,
        )
    except (OSError, struct.error, zipfile.BadZipFile, EOFError) as exc:
        return ArchiveInfo(
            archive_id=archive_id,
            paths=tuple(normalized),
            format=detected,
            encryption=EncryptionKind.NONE,
            header_encrypted=None,
            codec_ids=(),
            total_size=total_size,
            unpacked_size=None,
            file_count=None,
            fingerprint=fingerprint,
            extension_mismatch=extension_mismatch,
            quarantine_reason=QuarantineReason.CORRUPTED,
        )

    return ArchiveInfo(
        archive_id=archive_id,
        paths=tuple(normalized),
        format=parsed.format,
        encryption=parsed.encryption,
        header_encrypted=parsed.header_encrypted,
        codec_ids=parsed.codec_ids,
        total_size=total_size,
        unpacked_size=parsed.unpacked_size,
        file_count=parsed.file_count,
        fingerprint=fingerprint,
        extension_mismatch=extension_mismatch,
        quarantine_reason=parsed.quarantine_reason,
    )


def _probe_rar_volumes(paths: Sequence[Path], fmt: ArchiveFormat) -> _ParsedProbe:
    total_files = 0
    total_unpacked = 0
    unknown_counts = False
    encryption = EncryptionKind.NONE
    header_encrypted = False
    codecs: list[str] = []
    parsed_any = False
    for path in paths:
        with path.open("rb") as reader:
            try:
                parsed = _probe_with_reader(reader, path.stat().st_size, fmt)
            except ProbeFormatError:
                # 后续卷可能缺少完整主头；首卷已解析则容忍
                if not parsed_any:
                    raise
                continue
        parsed_any = True
        if parsed.file_count is None:
            unknown_counts = True
        else:
            total_files += parsed.file_count
        if parsed.unpacked_size is not None:
            total_unpacked += parsed.unpacked_size
        if parsed.encryption != EncryptionKind.NONE:
            encryption = parsed.encryption
        if parsed.header_encrypted:
            header_encrypted = True
        for codec in parsed.codec_ids:
            if codec not in codecs:
                codecs.append(codec)
    if not parsed_any:
        raise ProbeFormatError("分卷 RAR 无法解析")
    return _ParsedProbe(
        format=fmt,
        encryption=encryption,
        header_encrypted=header_encrypted,
        codec_ids=tuple(codecs),
        unpacked_size=None if unknown_counts else total_unpacked,
        file_count=None if unknown_counts else total_files,
    )


__all__ = [
    "detect_magic_format",
    "read_head_bytes",
    "format_hint_from_name",
    "probe_archive_paths",
    "is_legacy_zip_volumes",
    "materialize_combined_archive",
    "CombinedVolumeWorkspace",
    "ProbeFormatError",
    "direct_only_codecs",
    "is_direct_only_archive",
    "THIRD_PARTY_CODEC_NAMES",
    "NONSTANDARD_ENCRYPTION_NAMES",
    "DIRECT_ONLY_CODEC_NAMES",
    "SEVEN_ZIP_CODEC_NAME_BY_INT",
]
