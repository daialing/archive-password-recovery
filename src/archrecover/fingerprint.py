"""文件指纹：小文件全量 SHA256，大文件固定头/中/尾采样哈希。

采样参数固定并写入本模块常量：
- FULL_HASH_THRESHOLD = 8 MiB：<= 该值全量 SHA256
- SAMPLE_PART_BYTES = 64 KiB：大文件分别取头、中、尾各 64 KiB
- 采样哈希包含文件大小，采样算法版本写入指纹前缀，避免参数漂移
读取始终按 CHUNK_SIZE 流式进行，内存不随文件大小增长。
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Sequence

FULL_HASH_THRESHOLD = 8 * 1024 * 1024
SAMPLE_PART_BYTES = 64 * 1024
CHUNK_SIZE = 1024 * 1024
FULL_PREFIX = "sha256-full-v1"
SAMPLE_PREFIX = "sha256-sample-v1"


def _feed_range(hasher: "hashlib._Hash", handle, offset: int, length: int) -> None:
    handle.seek(offset)
    remaining = length
    while remaining > 0:
        chunk = handle.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            break
        hasher.update(chunk)
        remaining -= len(chunk)


def compute_file_fingerprint(
    path: Path | str,
    *,
    full_threshold: int = FULL_HASH_THRESHOLD,
    sample_part_bytes: int = SAMPLE_PART_BYTES,
) -> str:
    target = Path(path)
    size = target.stat().st_size
    hasher = hashlib.sha256()
    if size <= full_threshold:
        hasher.update(b"full-v1\x00")
        hasher.update(size.to_bytes(8, "big"))
        with target.open("rb") as handle:
            remaining = size
            while remaining > 0:
                chunk = handle.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                hasher.update(chunk)
                remaining -= len(chunk)
        return f"{FULL_PREFIX}:{hasher.hexdigest()}"

    hasher.update(b"sample-v1\x00")
    hasher.update(size.to_bytes(8, "big"))
    hasher.update(int(sample_part_bytes).to_bytes(8, "big"))
    part = min(size, sample_part_bytes)
    offsets = (
        0,
        max(0, (size // 2) - (part // 2)),
        max(0, size - part),
    )
    with target.open("rb") as handle:
        for offset in offsets:
            hasher.update(offset.to_bytes(8, "big"))
            _feed_range(hasher, handle, offset, part)
    return f"{SAMPLE_PREFIX}:{hasher.hexdigest()}"


def compute_group_fingerprint(paths: Sequence[Path | str]) -> str:
    """分卷整组指纹：按卷序组合每卷指纹与文件大小，不含文件名。"""
    hasher = hashlib.sha256()
    hasher.update(b"group-v1\x00")
    hasher.update(len(paths).to_bytes(8, "big"))
    for path in paths:
        target = Path(path)
        size = target.stat().st_size
        part_fp = compute_file_fingerprint(target)
        hasher.update(size.to_bytes(8, "big"))
        hasher.update(part_fp.encode("utf-8"))
        hasher.update(b"\x00")
    return f"group-v1:{hasher.hexdigest()}"


__all__ = [
    "FULL_HASH_THRESHOLD",
    "SAMPLE_PART_BYTES",
    "CHUNK_SIZE",
    "FULL_PREFIX",
    "SAMPLE_PREFIX",
    "compute_file_fingerprint",
    "compute_group_fingerprint",
]
