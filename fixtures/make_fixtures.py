#!/usr/bin/env python3
"""生成 fixture 第一版样本与 manifest。

只使用标准库，可复现生成：
无后缀、怪后缀、后缀不符、分卷完整/缺卷、损坏、未加密、空包、重复改名、同名不同内容。
生成后逐个写入 SHA256 与期望判定，测试逐条消费 manifest。
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Any

FIXTURES_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = FIXTURES_DIR / "samples"
MANIFEST_PATH = FIXTURES_DIR / "manifest.json"
SEVEN_ZIP_EXE = Path(r"C:\Program Files\7-Zip\7z.exe")
RAR_EXE = Path(r"C:\Program Files\WinRAR\Rar.exe")
ENCRYPTED_PASSWORD = "TestPass123"
CN_SPACE_PASSWORD = " 中文 密码 "


def zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            info.create_system = 0
            archive.writestr(info, data)
    return buffer.getvalue()


def split_three(data: bytes) -> tuple[bytes, bytes, bytes]:
    a = max(1, len(data) // 3)
    b = max(a + 1, (2 * len(data)) // 3)
    return data[:a], data[a:b], data[b:]


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def write_sample(relative: str, data: bytes) -> Path:
    path = SAMPLES_DIR / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def build_manifest_entry(
    *,
    name: str,
    files: list[str],
    fmt: str,
    encryption: str,
    header_encrypted: bool,
    codec_ids: list[str],
    file_count: int | None,
    quarantine_reason: str | None,
    extension_mismatch: bool,
    no_suffix: bool,
    duplicate_of: str | None,
    expected_judgment: str,
    generation: str,
    real_password: str = "",
    expected_hashcat_mode: int | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    files_sha = {file: sha256_file(SAMPLES_DIR / file) for file in files}
    return {
        "name": name,
        "file": files[0],
        "files": files,
        "format": fmt,
        "encryption": encryption,
        "header_encrypted": header_encrypted,
        "codec": codec_ids[0] if codec_ids else None,
        "codec_ids": codec_ids,
        "file_count": file_count,
        "quarantine_reason": quarantine_reason,
        "extension_mismatch": extension_mismatch,
        "no_suffix": no_suffix,
        "duplicate_of": duplicate_of,
        "real_password": real_password,
        "expected_hashcat_mode": expected_hashcat_mode,
        "expected_judgment": expected_judgment,
        "generation": generation,
        "note": note,
        "sha256": files_sha[files[0]],
        "files_sha256": files_sha,
    }


def run_tool(args: list[str], cwd: Path) -> None:
    result = subprocess.run(
        args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "fixture 工具失败：" + " ".join(args) + " :: "
            + result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
        )


def make_rar3_header_blob() -> bytes:
    magic = b"Rar!\x1a\x07\x00"
    main = struct.pack("<HBHH", 0, 0x73, 0x0080, 7)
    file_header = struct.pack("<HBHH", 0, 0x74, 0x8000 | 0x0004, 7 + 4 + 21 + 8)
    file_header += struct.pack("<I", 0)
    file_header += struct.pack("<I", 123) + b"\x02" + struct.pack("<I", 0) + struct.pack("<I", 0)
    file_header += b"\x1d\x31" + struct.pack("<H", 8) + struct.pack("<I", 0) + b"file.txt"
    end = struct.pack("<HBHH", 0, 0x7B, 0, 7)
    return magic + main + file_header + end


def generate() -> dict[str, Any]:
    if SAMPLES_DIR.exists():
        shutil.rmtree(SAMPLES_DIR)
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, Any]] = []

    plain = zip_bytes([("hello.txt", b"plain-one")])
    write_sample("plain.zip", plain)
    entries.append(
        build_manifest_entry(
            name="plain.zip",
            files=["plain.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="python zipfile deterministic deflate",
        )
    )

    no_extension = zip_bytes([("noext.txt", b"no-extension-content")])
    write_sample("no_extension", no_extension)
    entries.append(
        build_manifest_entry(
            name="no_extension",
            files=["no_extension"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=True,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="magic-only zip copied to extensionless name",
        )
    )

    strange = zip_bytes([("strange.txt", b"strange-suffix-content")])
    write_sample("strange.xyz", strange)
    entries.append(
        build_manifest_entry(
            name="strange.xyz",
            files=["strange.xyz"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=True,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="magic-only zip with weird suffix",
        )
    )

    fake = zip_bytes([("inside.txt", b"fake-rar-extension")])
    write_sample("fake.rar", fake)
    entries.append(
        build_manifest_entry(
            name="fake.rar",
            files=["fake.rar"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=True,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="zip bytes with .rar extension (extension mismatch)",
        )
    )

    empty = zip_bytes([])
    write_sample("empty.zip", empty)
    entries.append(
        build_manifest_entry(
            name="empty.zip",
            files=["empty.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=[],
            file_count=0,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="empty zip central directory only",
        )
    )

    corrupt_full = zip_bytes([("corrupt.txt", b"will-be-truncated")])
    corrupt = corrupt_full[:12]
    write_sample("corrupt.zip", corrupt)
    entries.append(
        build_manifest_entry(
            name="corrupt.zip",
            files=["corrupt.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=None,
            codec_ids=[],
            file_count=None,
            quarantine_reason="CORRUPTED",
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="QUARANTINED",
            generation="zip truncated to 12 bytes after PK local magic",
        )
    )

    split_data = zip_bytes([("split.txt", b"split-volume-complete-content")])
    a, b, c = split_three(split_data)
    write_sample("split.zip.001", a + b)
    write_sample("split.zip.002", c)
    entries.append(
        build_manifest_entry(
            name="split.zip",
            files=["split.zip.001", "split.zip.002"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="deterministic zip bytes split into .zip.001/.zip.002",
        )
    )

    missing_data = zip_bytes([("missing.txt", b"split-volume-missing-middle")])
    m1, m2, m3 = split_three(missing_data)
    write_sample("missing.zip.001", m1)
    write_sample("missing.zip.003", m3 + m2)
    entries.append(
        build_manifest_entry(
            name="missing.zip",
            files=["missing.zip.001", "missing.zip.003"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=None,
            codec_ids=[],
            file_count=None,
            quarantine_reason="MISSING_VOLUME",
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="QUARANTINED",
            generation="split zip missing part .002 (present .001/.003)",
        )
    )
    # 修正缺失卷条目的 header_encrypted 期望为 None
    entries[-1]["header_encrypted"] = None

    duplicate = zip_bytes([("dup.txt", b"duplicate-rename-content")])
    write_sample("dup_a.zip", duplicate)
    write_sample("dup_b.zip", duplicate)
    entries.append(
        build_manifest_entry(
            name="dup_a.zip",
            files=["dup_a.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="original duplicate content",
        )
    )
    entries.append(
        build_manifest_entry(
            name="dup_b.zip",
            files=["dup_b.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of="dup_a.zip",
            expected_judgment="DUPLICATE",
            generation="renamed copy of dup_a.zip",
        )
    )

    same_a = zip_bytes([("same.txt", b"same-name-different-content-a")])
    same_b = zip_bytes([("same.txt", b"same-name-different-content-b")])
    write_sample("dir_a/same.zip", same_a)
    write_sample("dir_b/same.zip", same_b)
    entries.append(
        build_manifest_entry(
            name="dir_a/same.zip",
            files=["dir_a/same.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="same-name different-content group A",
        )
    )
    entries.append(
        build_manifest_entry(
            name="dir_b/same.zip",
            files=["dir_b/same.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="same-name different-content group B",
        )
    )

    # 加密与编码极值样本：由已安装的 7-Zip / WinRAR 生成本地样本
    payload = (b"archrecover known password payload " * 60)
    payload_path = SAMPLES_DIR / "known_payload.txt"
    payload_path.write_bytes(payload)
    mhe_extra_path = SAMPLES_DIR / "mhe_extra_entry.txt"
    mhe_extra_path.write_bytes(b"archrecover mhe extra entry " * 40)
    if not SEVEN_ZIP_EXE.is_file():
        raise RuntimeError(f"缺少 7-Zip，无法生成加密样本：{SEVEN_ZIP_EXE}")

    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-tzip", f"-p{ENCRYPTED_PASSWORD}", "-mem=ZipCrypto",
         "enc_zipcrypto.zip", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_zipcrypto.zip",
            files=["enc_zipcrypto.zip"],
            fmt="ZIP",
            encryption="ZIPCRYPTO",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -tzip -mem=ZipCrypto",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=17200,
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-tzip", "-pDbOnlyPass456", "-mem=ZipCrypto",
         "enc_zipcrypto_dbonly.zip", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_zipcrypto_dbonly.zip",
            files=["enc_zipcrypto_dbonly.zip"],
            fmt="ZIP",
            encryption="ZIPCRYPTO",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -tzip -mem=ZipCrypto with password reserved for password-db decoy test",
            real_password="DbOnlyPass456",
            expected_hashcat_mode=17200,
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-tzip", f"-p{ENCRYPTED_PASSWORD}", "-mem=AES256",
         "enc_aes256.zip", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_aes256.zip",
            files=["enc_aes256.zip"],
            fmt="ZIP",
            encryption="WINZIP_AES_256",
            header_encrypted=False,
            codec_ids=["aes"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -tzip -mem=AES256",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=13600,
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-t7z", f"-p{CN_SPACE_PASSWORD}", "-mhe=off",
         "enc_cn_7z.7z", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_cn_7z.7z",
            files=["enc_cn_7z.7z"],
            fmt="SEVEN_ZIP",
            encryption="SEVEN_ZIP_AES",
            header_encrypted=False,
            codec_ids=["aes", "lzma2"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -t7z -mhe=off with leading/trailing spaces + Chinese password",
            real_password=CN_SPACE_PASSWORD,
            expected_hashcat_mode=11600,
            note="7-Zip 26.06 的 zip 加密不接受非 ASCII 密码，中文/首尾空格密码样本用 7z 容器验证",
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-t7z", f"-p{ENCRYPTED_PASSWORD}", "-mhe=off",
         "enc_7z_aes.7z", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_7z_aes.7z",
            files=["enc_7z_aes.7z"],
            fmt="SEVEN_ZIP",
            encryption="SEVEN_ZIP_AES",
            header_encrypted=False,
            codec_ids=["aes", "lzma2"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -t7z -mhe=off (LZMA2 + AES)",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=11600,
            note="官方 7z2john 仅 Perl；使用纯 Python sevenzip_hash 回退",
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-t7z", "-mx=0", f"-p{ENCRYPTED_PASSWORD}", "-mhe=off",
         "enc_7z_store.7z", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_7z_store.7z",
            files=["enc_7z_store.7z"],
            fmt="SEVEN_ZIP",
            encryption="SEVEN_ZIP_AES",
            header_encrypted=False,
            codec_ids=["aes", "copy"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -t7z -mx=0 -mhe=off (Copy + AES)",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=11600,
        )
    )
    if RAR_EXE.is_file():
        run_tool(
            [str(RAR_EXE), "a", "-idq", "-ma5", f"-p{ENCRYPTED_PASSWORD}",
             "enc_rar5.rar", "known_payload.txt"],
            SAMPLES_DIR,
        )
        entries.append(
            build_manifest_entry(
                name="enc_rar5.rar",
                files=["enc_rar5.rar"],
                fmt="RAR5",
                encryption="RAR5",
                header_encrypted=False,
                codec_ids=["rar5-compressed"],
                file_count=1,
                quarantine_reason=None,
                extension_mismatch=False,
                no_suffix=False,
                duplicate_of=None,
                expected_judgment="ENCRYPTED",
                generation="WinRAR 7.00 rar.exe -ma5 -p",
                real_password=ENCRYPTED_PASSWORD,
                expected_hashcat_mode=13000,
            )
        )
    (SAMPLES_DIR / "rar3_header_only.rar").write_bytes(make_rar3_header_blob())
    entries.append(
        build_manifest_entry(
            name="rar3_header_only.rar",
            files=["rar3_header_only.rar"],
            fmt="RAR3",
            encryption="RAR3",
            header_encrypted=True,
            codec_ids=[],
            file_count=None,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="synthetic RAR3 header-encrypted probe/extractor fixture",
            real_password="",
            expected_hashcat_mode=12500,
            note="本机 WinRAR 7.00 仅支持创建 RAR5（-ma4 未知选项），无法创建真实 RAR3 加密样本；此样本仅验证解析与 rar2john 提取形态",
        )
    )

    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-tzip", f"-p{ENCRYPTED_PASSWORD}", "-mem=AES128",
         "enc_aes128.zip", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_aes128.zip",
            files=["enc_aes128.zip"],
            fmt="ZIP",
            encryption="WINZIP_AES_128",
            header_encrypted=False,
            codec_ids=["aes"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -tzip -mem=AES128",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=13600,
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-tzip", f"-p{ENCRYPTED_PASSWORD}", "-mem=AES192",
         "enc_aes192.zip", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_aes192.zip",
            files=["enc_aes192.zip"],
            fmt="ZIP",
            encryption="WINZIP_AES_192",
            header_encrypted=False,
            codec_ids=["aes"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -tzip -mem=AES192",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=13600,
        )
    )
    long_password = "LongPassword-1234567890-ABCDEFGHIJKLMNOPQRSTUVWXYZ-!@#%^&*()"
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-t7z", f"-p{long_password}", "-mhe=off",
         "enc_7z_long.7z", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_7z_long.7z",
            files=["enc_7z_long.7z"],
            fmt="SEVEN_ZIP",
            encryption="SEVEN_ZIP_AES",
            header_encrypted=False,
            codec_ids=["aes", "lzma2"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -t7z -mhe=off with long special password",
            real_password=long_password,
            expected_hashcat_mode=11600,
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-t7z", f"-p{ENCRYPTED_PASSWORD}", "-mhe=on",
         "enc_7z_mhe.7z", "known_payload.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_7z_mhe.7z",
            files=["enc_7z_mhe.7z"],
            fmt="SEVEN_ZIP",
            encryption="SEVEN_ZIP_AES",
            header_encrypted=True,
            codec_ids=["aes"],
            file_count=None,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -t7z -mhe=on (encrypted header)",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=11600,
        )
    )
    run_tool(
        [str(SEVEN_ZIP_EXE), "a", "-t7z", f"-p{ENCRYPTED_PASSWORD}", "-mhe=on",
         "enc_7z_mhe_multi.7z", "known_payload.txt", "mhe_extra_entry.txt"],
        SAMPLES_DIR,
    )
    entries.append(
        build_manifest_entry(
            name="enc_7z_mhe_multi.7z",
            files=["enc_7z_mhe_multi.7z"],
            fmt="SEVEN_ZIP",
            encryption="SEVEN_ZIP_AES",
            header_encrypted=True,
            codec_ids=["aes", "lzma"],
            file_count=None,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="ENCRYPTED",
            generation="7z a -t7z -mhe=on with two entries (LZMA1-compressed encrypted header)",
            real_password=ENCRYPTED_PASSWORD,
            expected_hashcat_mode=11600,
            note="加密头编码流含 AES+LZMA1 双 coder；纯 Python sevenzip_hash 提取 hashcat 11600 哈希",
        )
    )
    if RAR_EXE.is_file():
        run_tool(
            [str(RAR_EXE), "a", "-idq", "-ma5", f"-hp{ENCRYPTED_PASSWORD}",
             "enc_rar5_hp.rar", "known_payload.txt"],
            SAMPLES_DIR,
        )
        entries.append(
            build_manifest_entry(
                name="enc_rar5_hp.rar",
                files=["enc_rar5_hp.rar"],
                fmt="RAR5",
                encryption="RAR5",
                header_encrypted=True,
                codec_ids=[],
                file_count=None,
                quarantine_reason=None,
                extension_mismatch=False,
                no_suffix=False,
                duplicate_of=None,
                expected_judgment="ENCRYPTED",
                generation="WinRAR 7.00 rar.exe -ma5 -hp (encrypted header)",
                real_password=ENCRYPTED_PASSWORD,
                expected_hashcat_mode=13000,
            )
        )
    nested_outer = zip_bytes([])
    import io as _io
    nested_buffer = _io.BytesIO()
    with zipfile.ZipFile(nested_buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("inner_enc.zip", date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, (SAMPLES_DIR / "enc_zipcrypto.zip").read_bytes())
    write_sample("nested_outer.zip", nested_buffer.getvalue())
    entries.append(
        build_manifest_entry(
            name="nested_outer.zip",
            files=["nested_outer.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="zip containing encrypted inner zip (nested fixture)",
        )
    )
    names_buffer = _io.BytesIO()
    with zipfile.ZipFile(names_buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for weird in ("bad<name>.txt", "CON.txt", "trail. ", "Case.txt", "case.txt"):
            info = zipfile.ZipInfo(weird, date_time=(2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, "weird-windows-name")
    write_sample("names_windows.zip", names_buffer.getvalue())
    entries.append(
        build_manifest_entry(
            name="names_windows.zip",
            files=["names_windows.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=5,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="zip with Windows illegal/reserved/trailing/case-conflict names",
        )
    )
    long_buffer = _io.BytesIO()
    with zipfile.ZipFile(long_buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("a" * 240 + ".txt", date_time=(2020, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, "long-path-entry")
    write_sample("long_path.zip", long_buffer.getvalue())
    entries.append(
        build_manifest_entry(
            name="long_path.zip",
            files=["long_path.zip"],
            fmt="ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["deflate"],
            file_count=1,
            quarantine_reason=None,
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="UNENCRYPTED",
            generation="zip with 240-char filename entry",
        )
    )
    def _enc7_num(v):
        if v < 0x80:
            return bytes([v])
        for n in range(1, 9):
            if v < (1 << (7 * n + 7)):
                prefix = (0xFF << (8 - n)) & 0xFF
                high = v >> (8 * n)
                low = (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
                return bytes([prefix | high]) + low
        raise ValueError(v)
    zstd_codec = bytes([0x04, 0xF7, 0x11, 0x01])
    hb = bytearray([0x01, 0x04, 0x06])
    hb += _enc7_num(0) + _enc7_num(1) + bytes([0x09]) + _enc7_num(0) + bytes([0x00])
    hb += bytes([0x07, 0x0B]) + _enc7_num(1) + bytes([0x00])
    hb += _enc7_num(1) + bytes([len(zstd_codec)]) + zstd_codec
    hb += bytes([0x0C]) + _enc7_num(10) + bytes([0x00, 0x00])
    hb += bytes([0x05]) + _enc7_num(1) + bytes([0x00])
    header_bytes = bytes(hb)
    import zlib as _zlib
    next_crc = _zlib.crc32(header_bytes) & 0xFFFFFFFF
    tail = struct.pack("<QQL", 0, len(header_bytes), next_crc)
    start_crc = _zlib.crc32(tail) & 0xFFFFFFFF
    seven_file = (
        b"7z\xbc\xaf\x27\x1c" + b"\x00\x04" + struct.pack("<I", start_crc) + tail + header_bytes
    )
    write_sample("zstd_thirdparty.7z", seven_file)
    entries.append(
        build_manifest_entry(
            name="zstd_thirdparty.7z",
            files=["zstd_thirdparty.7z"],
            fmt="SEVEN_ZIP",
            encryption="NONE",
            header_encrypted=False,
            codec_ids=["zstd"],
            file_count=1,
            quarantine_reason="UNSUPPORTED_CODEC",
            extension_mismatch=False,
            no_suffix=False,
            duplicate_of=None,
            expected_judgment="QUARANTINED",
            generation="synthetic 7z header with third-party ZSTD codec (isolate only)",
            note="第三方 zstd 7z 只识别隔离，不承诺恢复",
        )
    )

    return {
        "version": 1,
        "generated_by": "fixtures/make_fixtures.py",
        "note": "测试样本；加密样本由本机 7-Zip 26.06 与 WinRAR 7.00 生成；RAR3 为合成解析样本。",
        "samples": entries,
    }


def main() -> int:
    manifest = generate()
    MANIFEST_PATH.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {len(manifest['samples'])} samples and {MANIFEST_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
