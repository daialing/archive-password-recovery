"""纯 Python 7z 加密流哈希提取（hashcat 11600 / 7z2john 兼容格式）。

官方 John 包内 7z2john 只有 Perl 版（7z2john.pl），本机无 Perl。
本模块直接解析 7z 签名头、编码头与 StreamsInfo，提取 AES coder 参数与密文流，
生成 $7z$... 哈希，避免悄悄依赖 Perl。支持常见加密 7z（数据加密与加密头
-mhe=on；Copy 或单一压缩 coder）。
"""

from __future__ import annotations

import lzma
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

SEVEN_ZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
AES_CODEC_ID = b"\x06\xf1\x07\x01"
COPY_CODEC_ID = b"\x00"
LZMA1_CODEC_ID = b"\x03\x01\x01"
LZMA2_CODEC_ID = b"\x21"
PPMD_CODEC_ID = b"\x03\x04\x01"
BZIP2_CODEC_ID = b"\x04\x02\x02"
DEFLATE_CODEC_ID = b"\x04\x01\x08"
CODEC_TYPE_IDS = {
    LZMA1_CODEC_ID: 1,
    LZMA2_CODEC_ID: 2,
    PPMD_CODEC_ID: 3,
    BZIP2_CODEC_ID: 6,
    DEFLATE_CODEC_ID: 7,
}


class SevenZipHashError(Exception):
    pass


@dataclass(slots=True)
class _Coder:
    codec_id: bytes
    props: bytes
    in_streams: int
    out_streams: int


@dataclass(slots=True)
class _Folder:
    coders: list[_Coder]
    bind_pairs: list[tuple[int, int]]
    packed_indices: list[int]
    unpack_sizes: list[int] = field(default_factory=list)
    main_output_index: int = 0
    digest_defined: bool = False
    digest_crc: int = 0

    def main_unpack_size(self) -> int:
        if not self.unpack_sizes:
            raise SevenZipHashError("folder 缺少 unpack size")
        if self.main_output_index >= len(self.unpack_sizes):
            return self.unpack_sizes[-1]
        return self.unpack_sizes[self.main_output_index]


@dataclass(slots=True)
class _StreamsInfo:
    pack_pos: int = 0
    pack_sizes: list[int] = field(default_factory=list)
    folders: list[_Folder] = field(default_factory=list)
    substream_counts: list[int] = field(default_factory=list)
    substream_sizes: list[int] = field(default_factory=list)
    substream_digests: list[tuple[bool, int]] = field(default_factory=list)


def _read_num(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise SevenZipHashError("7z 数字截断")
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
            raise SevenZipHashError("7z 数字字节截断")
        value |= data[pos] << (8 * index)
        pos += 1
        mask >>= 1
    return value, pos


def _read_defined_vector(data: bytes, pos: int, count: int) -> tuple[list[bool], int]:
    if pos >= len(data):
        raise SevenZipHashError("7z 布尔向量截断")
    all_defined = data[pos]
    pos += 1
    if all_defined == 1:
        return [True] * count, pos
    byte_count = (count + 7) // 8
    if pos + byte_count > len(data):
        raise SevenZipHashError("7z 布尔向量位图截断")
    bitmap = data[pos : pos + byte_count]
    pos += byte_count
    return [
        bool(bitmap[index // 8] & (0x80 >> (index % 8))) for index in range(count)
    ], pos


def _read_digests_all(data: bytes, pos: int, count: int) -> tuple[list[tuple[bool, int]], int]:
    defined, pos = _read_defined_vector(data, pos, count)
    digests: list[tuple[bool, int]] = []
    for index in range(count):
        if pos + 4 > len(data):
            raise SevenZipHashError("7z CRC 截断")
        crc = int.from_bytes(data[pos : pos + 4], "little")
        pos += 4
        digests.append((defined[index], crc))
    return digests, pos


def _read_digests_defined_only(
    data: bytes, pos: int, count: int
) -> tuple[list[tuple[bool, int]], int]:
    defined, pos = _read_defined_vector(data, pos, count)
    digests: list[tuple[bool, int]] = []
    for index in range(count):
        if defined[index]:
            if pos + 4 > len(data):
                raise SevenZipHashError("7z CRC 截断")
            crc = int.from_bytes(data[pos : pos + 4], "little")
            pos += 4
            digests.append((True, crc))
        else:
            digests.append((False, 0))
    return digests, pos


def _parse_folder(data: bytes, pos: int) -> tuple[_Folder, int]:
    num_coders, pos = _read_num(data, pos)
    if num_coders <= 0 or num_coders > 64:
        raise SevenZipHashError("7z coder 数量非法")
    coders: list[_Coder] = []
    total_in = 0
    total_out = 0
    for _ in range(num_coders):
        if pos >= len(data):
            raise SevenZipHashError("7z coder 标志截断")
        flags = data[pos]
        pos += 1
        id_size = flags & 0x0F
        if id_size == 0 or pos + id_size > len(data):
            raise SevenZipHashError("7z coder id 非法")
        codec_id = data[pos : pos + id_size]
        pos += id_size
        if flags & 0x10:
            in_streams, pos = _read_num(data, pos)
            out_streams, pos = _read_num(data, pos)
        else:
            in_streams = 1
            out_streams = 1
        props = b""
        if flags & 0x20:
            props_size, pos = _read_num(data, pos)
            if pos + props_size > len(data):
                raise SevenZipHashError("7z coder 属性截断")
            props = data[pos : pos + props_size]
            pos += props_size
        coders.append(_Coder(codec_id, props, in_streams, out_streams))
        total_in += in_streams
        total_out += out_streams
    bind_pairs: list[tuple[int, int]] = []
    bind_count = total_out - 1
    for _ in range(bind_count):
        in_index, pos = _read_num(data, pos)
        out_index, pos = _read_num(data, pos)
        bind_pairs.append((in_index, out_index))
    num_packed = total_in - bind_count
    packed_indices: list[int] = []
    if num_packed > 1:
        for _ in range(num_packed):
            idx, pos = _read_num(data, pos)
            packed_indices.append(idx)
    elif num_packed == 1:
        packed_indices = [0]
    else:
        raise SevenZipHashError("7z packed stream 数量非法")
    if total_out == 1:
        main_output_index = 0
    else:
        used_outputs = {pair[1] for pair in bind_pairs}
        main_output_index = -1
        for index in range(total_out):
            if index not in used_outputs:
                main_output_index = index
                break
        if main_output_index < 0:
            raise SevenZipHashError("无法确定 folder 主输出流")
    return (
        _Folder(
            coders=coders,
            bind_pairs=bind_pairs,
            packed_indices=packed_indices,
            main_output_index=main_output_index,
        ),
        pos,
    )


def _parse_streams_info(data: bytes, pos: int) -> tuple[_StreamsInfo, int]:
    streams = _StreamsInfo()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 0x00:
            break
        if tag == 0x06:  # PackInfo
            streams.pack_pos, pos = _read_num(data, pos)
            num_pack, pos = _read_num(data, pos)
            if pos >= len(data) or data[pos] != 0x09:
                raise SevenZipHashError("7z PackInfo 缺少 kSize")
            pos += 1
            sizes: list[int] = []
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
                    _digests, pos = _read_digests_all(data, pos, num_pack)
                    continue
                length = data[pos]
                pos += 1 + length
                if pos > len(data):
                    raise SevenZipHashError("7z PackInfo 字段截断")
        elif tag == 0x07:  # UnpackInfo
            if pos >= len(data) or data[pos] != 0x0B:
                raise SevenZipHashError("7z UnpackInfo 缺少 kFolder")
            pos += 1
            num_folders, pos = _read_num(data, pos)
            if pos >= len(data):
                raise SevenZipHashError("7z UnpackInfo 截断")
            external = data[pos]
            pos += 1
            if external != 0:
                raise SevenZipHashError("7z 外部 folder 不支持")
            folders: list[_Folder] = []
            for _ in range(num_folders):
                folder, pos = _parse_folder(data, pos)
                folders.append(folder)
            if pos >= len(data) or data[pos] != 0x0C:
                raise SevenZipHashError("7z UnpackInfo 缺少 kCodersUnpackSize")
            pos += 1
            for folder in folders:
                total_outputs = sum(coder.out_streams for coder in folder.coders)
                sizes = []
                for _ in range(total_outputs):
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
                    digests, pos = _read_digests_all(data, pos, len(folders))
                    for folder, (defined, crc) in zip(folders, digests):
                        folder.digest_defined = defined
                        folder.digest_crc = crc
                    continue
                length = data[pos]
                pos += 1 + length
                if pos > len(data):
                    raise SevenZipHashError("7z UnpackInfo 字段截断")
        elif tag == 0x08:  # SubStreamsInfo
            folders = streams.folders
            counts = [1] * len(folders)
            sizes: list[int] = []
            digests: list[tuple[bool, int]] = []
            next_tag: int | None = None
            while pos < len(data):
                sub_tag = data[pos]
                pos += 1
                if sub_tag == 0x00:
                    next_tag = 0x00
                    break
                if sub_tag == 0x0D:
                    for index in range(len(folders)):
                        value, pos = _read_num(data, pos)
                        counts[index] = value
                elif sub_tag in (0x09, 0x0A):
                    next_tag = sub_tag
                    break
                else:
                    raise SevenZipHashError("7z SubStreamsInfo 未知标签")
            if next_tag == 0x09:
                for index, folder in enumerate(folders):
                    count = counts[index]
                    if count == 0:
                        continue
                    parts_sum = 0
                    for _ in range(count - 1):
                        value, pos = _read_num(data, pos)
                        sizes.append(value)
                        parts_sum += value
                    folder_size = folder.main_unpack_size()
                    if folder_size < parts_sum:
                        raise SevenZipHashError("7z substream 大小超过 folder")
                    sizes.append(folder_size - parts_sum)
                if pos >= len(data):
                    raise SevenZipHashError("7z SubStreamsInfo 截断")
                next_tag = data[pos]
                pos += 1
            else:
                for index, folder in enumerate(folders):
                    count = counts[index]
                    if count > 1:
                        raise SevenZipHashError("7z 缺少 substream 大小")
                    if count == 1:
                        sizes.append(folder.main_unpack_size())
                if next_tag is None:
                    next_tag = 0x00
            number_digests = 0
            for index, count in enumerate(counts):
                folder = folders[index]
                if count == 1 and folder.digest_defined:
                    number_digests += 0
                else:
                    number_digests += count
            raw_digests: list[tuple[bool, int]] = []
            if next_tag == 0x0A:
                raw_digests, pos = _read_digests_defined_only(
                    data, pos, number_digests
                )
                if pos >= len(data):
                    next_tag = 0x00
                else:
                    next_tag = data[pos]
                    pos += 1
            raw_index = 0
            for index, count in enumerate(counts):
                folder = folders[index]
                if count == 1 and folder.digest_defined:
                    digests.append((True, folder.digest_crc))
                else:
                    for _ in range(count):
                        if raw_index < len(raw_digests):
                            digests.append(raw_digests[raw_index])
                        else:
                            digests.append((False, 0))
                        raw_index += 1
            while next_tag not in (0x00, None):
                if next_tag == 0x0A:
                    raw_more, pos = _read_digests_defined_only(
                        data, pos, number_digests
                    )
                    if raw_more and not raw_digests:
                        raw_digests = raw_more
                elif next_tag == 0x09:
                    for index, folder in enumerate(folders):
                        count = counts[index]
                        for _ in range(max(0, count - 1)):
                            _value, pos = _read_num(data, pos)
                else:
                    raise SevenZipHashError("7z SubStreamsInfo 未知标签")
                if pos >= len(data):
                    break
                next_tag = data[pos]
                pos += 1
            streams.substream_counts = counts
            streams.substream_sizes = sizes
            streams.substream_digests = digests
        else:
            raise SevenZipHashError(f"7z StreamsInfo 未知标签 0x{tag:02x}")
    return streams, pos


def _parse_header(data: bytes) -> _StreamsInfo | None:
    if not data or data[0] != 0x01:
        raise SevenZipHashError("7z 头缺少 kHeader")
    pos = 1
    main_streams: _StreamsInfo | None = None
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 0x00:
            break
        if tag == 0x02:
            while pos < len(data):
                prop = data[pos]
                pos += 1
                if prop == 0:
                    break
                size, pos = _read_num(data, pos)
                pos += size
        elif tag == 0x03:
            _streams, pos = _parse_streams_info(data, pos)
        elif tag == 0x04:
            main_streams, pos = _parse_streams_info(data, pos)
        elif tag == 0x05:
            count, pos = _read_num(data, pos)
            del count
            while pos < len(data):
                prop_type = data[pos]
                pos += 1
                if prop_type == 0x00:
                    break
                size, pos = _read_num(data, pos)
                pos += size
        else:
            raise SevenZipHashError(f"7z 头未知标签 0x{tag:02x}")
    return main_streams


def _decode_lzma_props(codec_id: bytes, props: bytes) -> dict:
    if codec_id == LZMA2_CODEC_ID:
        if len(props) < 1 or props[0] > 40:
            raise SevenZipHashError("7z LZMA2 属性非法")
        prop = props[0]
        dict_size = (2 | (prop & 1)) << (prop // 2 + 11)
        return {"id": lzma.FILTER_LZMA2, "dict_size": dict_size}
    if codec_id == LZMA1_CODEC_ID:
        if len(props) < 5:
            raise SevenZipHashError("7z LZMA 属性非法")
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
    raise SevenZipHashError("7z 编码头压缩算法不支持")


def _streams_have_aes(streams: _StreamsInfo) -> bool:
    return any(
        coder.codec_id == AES_CODEC_ID
        for folder in streams.folders
        for coder in folder.coders
    )


def _decode_encoded_header(
    handle: BinaryIO, streams: _StreamsInfo, file_size: int
) -> bytes:
    if _streams_have_aes(streams):
        raise SevenZipHashError("7z 加密编码头不能按明文编码头解压")
    if len(streams.folders) != 1 or len(streams.folders[0].coders) != 1:
        raise SevenZipHashError("7z 多 folder/多 coder 编码头不支持")
    folder = streams.folders[0]
    coder = folder.coders[0]
    if not streams.pack_sizes:
        raise SevenZipHashError("7z 编码头缺少打包大小")
    pack_offset = 32 + streams.pack_pos
    pack_size = streams.pack_sizes[0]
    if pack_offset + pack_size > file_size:
        raise SevenZipHashError("7z 编码头数据越界")
    handle.seek(pack_offset)
    packed = handle.read(pack_size)
    filter_spec = _decode_lzma_props(coder.codec_id, coder.props)
    try:
        decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[filter_spec])
        return decompressor.decompress(packed, max_length=folder.main_unpack_size())
    except lzma.LZMAError as exc:
        raise SevenZipHashError(f"7z 编码头解压失败：{exc}") from exc


def _decode_aes_props(props: bytes) -> tuple[bytes, int, bytes, int]:
    if len(props) < 1:
        raise SevenZipHashError("7z AES 属性为空")
    first = props[0]
    cycles = first & 0x3F
    if (first & 0xC0) == 0:
        return b"", 16, b"\x00" * 16, cycles
    if len(props) < 2:
        raise SevenZipHashError("7z AES 属性截断")
    second = props[1]
    salt_len = ((first >> 7) & 1) + (second >> 4)
    iv_len = ((first >> 6) & 1) + (second & 0x0F)
    offset = 2
    if offset + salt_len + iv_len > len(props):
        raise SevenZipHashError("7z AES salt/iv 截断")
    salt = props[offset : offset + salt_len]
    offset += salt_len
    iv = props[offset : offset + iv_len]
    iv = (iv + b"\x00" * 16)[:16]
    return salt, iv_len, iv, cycles


def _folder_stream_indices(streams: _StreamsInfo, folder_index: int) -> tuple[int, int]:
    start = sum(streams.substream_counts[:folder_index])
    count = (
        streams.substream_counts[folder_index]
        if folder_index < len(streams.substream_counts)
        else 1
    )
    return start, count


def _extract_hash_from_streams(
    handle: BinaryIO, file_size: int, streams: _StreamsInfo
) -> str:
    if not streams.folders:
        raise SevenZipHashError("7z 无主流")
    aes_folder_index = -1
    aes_coder_index = -1
    for folder_index, folder in enumerate(streams.folders):
        for coder_index, coder in enumerate(folder.coders):
            if coder.codec_id == AES_CODEC_ID:
                aes_folder_index = folder_index
                aes_coder_index = coder_index
                break
        if aes_folder_index >= 0:
            break
    if aes_folder_index < 0:
        raise SevenZipHashError("7z 内未找到 AES 加密 coder")
    folder = streams.folders[aes_folder_index]
    packed_count_before = sum(
        len(item.packed_indices)
        for item in streams.folders[:aes_folder_index]
    )
    local_pack = folder.packed_indices[0] if folder.packed_indices else 0
    pack_index = packed_count_before + local_pack
    if pack_index >= len(streams.pack_sizes):
        raise SevenZipHashError("7z pack stream 索引越界")
    pack_offset = 32 + streams.pack_pos + sum(streams.pack_sizes[:pack_index])
    data_len = streams.pack_sizes[pack_index]
    if pack_offset + data_len > file_size:
        raise SevenZipHashError("7z 加密数据越界")
    handle.seek(pack_offset)
    encrypted_data = handle.read(data_len)
    if len(encrypted_data) != data_len:
        raise SevenZipHashError("7z 加密数据截断")

    aes_coder = folder.coders[aes_coder_index]
    salt, iv_len, iv, cycles = _decode_aes_props(aes_coder.props)
    output_offset = sum(
        coder.out_streams for coder in folder.coders[:aes_coder_index]
    )
    if output_offset >= len(folder.unpack_sizes):
        raise SevenZipHashError("7z AES 输出大小缺失")
    aes_unpack_size = folder.unpack_sizes[output_offset]

    compression_coders: list[_Coder] = []
    for coder in folder.coders[aes_coder_index + 1 :]:
        if coder.codec_id == COPY_CODEC_ID:
            continue
        compression_coders.append(coder)
    if not compression_coders:
        type_of_data = 0
        coder_attributes = ""
    elif len(compression_coders) == 1:
        coder = compression_coders[0]
        if coder.codec_id not in CODEC_TYPE_IDS:
            raise SevenZipHashError(
                "不支持的 7z 压缩 coder：" + coder.codec_id.hex()
            )
        type_of_data = CODEC_TYPE_IDS[coder.codec_id]
        coder_attributes = coder.props.hex()
    else:
        raise SevenZipHashError("7z 多压缩 coder 链暂不支持")

    stream_start, stream_count = _folder_stream_indices(
        streams, aes_folder_index
    )
    digest_defined = False
    digest_crc = 0
    if stream_count == 1 and folder.digest_defined:
        digest_defined = True
        digest_crc = folder.digest_crc
    elif stream_start < len(streams.substream_digests):
        digest_defined, digest_crc = streams.substream_digests[stream_start]
    if not digest_defined:
        raise SevenZipHashError("7z 缺少可用的 CRC 校验值")

    base_hash = (
        "$7z$" + str(type_of_data) + "$" + str(cycles)
        + "$" + str(len(salt)) + "$" + salt.hex()
        + "$" + str(iv_len) + "$" + iv.hex()
        + "$" + str(digest_crc) + "$" + str(data_len)
        + "$" + str(aes_unpack_size) + "$" + encrypted_data.hex()
    )
    if type_of_data == 0:
        return base_hash
    if stream_start < len(streams.substream_sizes):
        crc_len = streams.substream_sizes[stream_start]
    else:
        # 加密编码头等没有 SubStreamsInfo 的单流场景：整段 folder 输出即首文件
        crc_len = folder.main_unpack_size()
    return base_hash + "$" + str(crc_len) + "$" + coder_attributes


def extract_7z_hash(path: Path | str) -> str:
    target = Path(path)
    file_size = target.stat().st_size
    try:
        with target.open("rb") as handle:
            signature_header = handle.read(32)
            if len(signature_header) < 32 or not signature_header.startswith(SEVEN_ZIP_MAGIC):
                raise SevenZipHashError("不是有效 7z 签名头")
            next_offset = int.from_bytes(signature_header[12:20], "little")
            next_size = int.from_bytes(signature_header[20:28], "little")
            next_abs = 32 + next_offset
            if next_abs + next_size > file_size:
                raise SevenZipHashError("7z 下一头越界")
            handle.seek(next_abs)
            next_header = handle.read(next_size)
            if len(next_header) != next_size:
                raise SevenZipHashError("7z 下一头截断")
            if next_header and next_header[0] == 0x17:
                encoded_streams, _ = _parse_streams_info(next_header, 1)
                if not encoded_streams.folders:
                    raise SevenZipHashError("7z 编码头缺少 folder")
                if _streams_have_aes(encoded_streams):
                    return _extract_hash_from_streams(handle, file_size, encoded_streams)
                header_data = _decode_encoded_header(handle, encoded_streams, file_size)
            else:
                header_data = next_header
            streams = _parse_header(header_data)
            if streams is None or not streams.folders:
                raise SevenZipHashError("7z 无主流")
            return _extract_hash_from_streams(handle, file_size, streams)
    except OSError as exc:
        raise SevenZipHashError(f"读取 7z 失败：{exc}") from exc


__all__ = ["SevenZipHashError", "extract_7z_hash"]
