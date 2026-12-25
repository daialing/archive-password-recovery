"""深挖候选生成与本机速度校准。

所有生成器仅返回 bytes 流；仅在配置 deep_enabled=true 时由调度器调用。
"""

from __future__ import annotations

import itertools
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from .domain import CandidateLayer

DEFAULT_YEARS = tuple(str(year).encode("ascii") for year in range(2018, 2027))
DEFAULT_SUFFIXES = (b"", b"1", b"12", b"123", b"1234", b"12345", b"123456", b"!", b"@", b"#", b"520", b"888")

PINYIN_BASES = (
    "woaini",
    "wang",
    "li",
    "zhang",
    "liu",
    "chen",
    "yang",
    "huang",
    "zhao",
    "wu",
    "zhou",
    "xu",
    "sun",
    "ma",
    "zhu",
    "hu",
    "guo",
    "he",
    "gao",
    "lin",
    "xiaoming",
    "xiaohua",
    "admin",
    "qwerty",
    "abc",
)

_COMMON_WEAK = (
    b"123456",
    b"12345678",
    b"123456789",
    b"1234567890",
    b"111111",
    b"000000",
    b"888888",
    b"666666",
    b"520520",
    b"5201314",
    b"1314520",
    b"woaini",
    b"woaini1314",
    b"woaini520",
    b"aini1314",
    b"a123456",
    b"a12345678",
    b"abc123",
    b"qwerty",
    b"qwerty123",
    b"admin123",
    b"password",
    b"password123",
    b"iloveyou",
    b"asdfgh",
    b"zxcvbnm",
    b"1qaz2wsx",
    b"q1w2e3r4",
    b"asd123456",
    b"abc123456",
)

_KEYBOARD_WALKS = (
    b"qwerty",
    b"qwertyuiop",
    b"asdfghjkl",
    b"zxcvbnm",
    b"1qaz2wsx",
    b"1qazxsw2",
    b"qazwsx",
    b"zaq12wsx",
    b"qwe123",
    b"asd123",
    b"zxc123",
)


@dataclass(frozen=True, slots=True)
class DeepStageSpec:
    layer: CandidateLayer
    source_ref: str
    label: str
    source_name: str
    factory: Callable[[], Iterable[bytes]]
    estimated_count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer.value,
            "source_ref": self.source_ref,
            "label": self.label,
            "source_name": self.source_name,
            "estimated_count": self.estimated_count,
        }


def _bounded_unique(generator: Iterator[bytes], limit: int) -> Iterator[bytes]:
    seen: set[bytes] = set()
    emitted = 0
    for item in generator:
        if item in seen:
            continue
        seen.add(item)
        yield item
        emitted += 1
        if emitted >= limit:
            return


def _take(items: Iterable[bytes], limit: int) -> list[bytes]:
    result: list[bytes] = []
    for item in items:
        if isinstance(item, str):
            result.append(item.encode("utf-8"))
        else:
            result.append(bytes(item))
        if len(result) >= limit:
            break
    return result


def _leet(word: bytes) -> bytes:
    table = {
        ord("a"): b"@",
        ord("e"): b"3",
        ord("i"): b"1",
        ord("o"): b"0",
        ord("s"): b"$",
        ord("A"): b"@",
        ord("E"): b"3",
        ord("O"): b"0",
        ord("S"): b"$",
    }
    return b"".join(table.get(byte, bytes([byte])) for byte in word)


def rule_candidates(
    base_words: Iterable[bytes],
    *,
    max_base: int = 2000,
    max_total: int = 200000,
) -> Iterator[bytes]:
    bases = _take(base_words, max_base)

    def generator() -> Iterator[bytes]:
        for base in bases:
            if not base:
                continue
            lower = base.lower()
            upper = base.upper()
            variants = [
                lower,
                upper,
                lower.capitalize(),
                lower + b"!",
                lower + b"@",
                b"1" + lower,
                _leet(lower),
            ]
            for year in DEFAULT_YEARS:
                variants.append(lower + year)
                variants.append(lower + year + b"!")
            for suffix in DEFAULT_SUFFIXES:
                variants.append(lower + suffix)
            for digit in b"0123456789":
                variants.append(lower + bytes([digit]))
                variants.append(lower + bytes([digit, digit]))
            for variant in variants:
                yield variant

    yield from _bounded_unique(generator(), max_total)


def clue_candidates(
    clues: Iterable[bytes | str],
    *,
    years: Iterable[bytes | str] = DEFAULT_YEARS,
    suffixes: Iterable[bytes | str] = DEFAULT_SUFFIXES,
    max_total: int = 100000,
) -> Iterator[bytes]:
    base_clues = _take(clues, 200)
    year_list = _take(years, 50)
    suffix_list = _take(suffixes, 50)

    def generator() -> Iterator[bytes]:
        for clue in base_clues:
            if not clue:
                continue
            yield clue
            yield clue.lower()
            yield clue.upper()
            for year in year_list:
                yield clue + year
                yield year + clue
                yield clue + year + b"!"
            for suffix in suffix_list:
                if suffix:
                    yield clue + suffix
                    yield suffix + clue

    yield from _bounded_unique(generator(), max_total)


def chinese_weak_candidates(*, max_total: int = 50000) -> Iterator[bytes]:
    def generator() -> Iterator[bytes]:
        for item in _COMMON_WEAK:
            yield item
        for walk in _KEYBOARD_WALKS:
            yield walk
            yield walk.upper()
            yield walk + b"123"
            yield walk + b"!"
        for pinyin in PINYIN_BASES:
            base = pinyin.encode("ascii")
            yield base
            yield base.capitalize()
            yield base + base
            for year in DEFAULT_YEARS:
                yield base + year
            for suffix in (b"123", b"123456", b"520", b"5201314", b"888", b"666", b"!", b"@"):
                yield base + suffix
        for start in range(1950, 2027):
            yield str(start).encode("ascii")

    yield from _bounded_unique(generator(), max_total)


def prince_candidates(
    base_words: Iterable[bytes],
    *,
    max_words: int = 1000,
    max_total: int = 100000,
) -> Iterator[bytes]:
    words = _take(base_words, max_words)

    def generator() -> Iterator[bytes]:
        for left in words:
            if not left:
                continue
            yield left
            yield left.lower()
            yield left.capitalize()
        for left, right in itertools.product(words, repeat=2):
            if not left or not right:
                continue
            yield left + right
            yield left + b"_" + right
            yield left.capitalize() + right

    yield from _bounded_unique(generator(), max_total)


def mask_candidates(
    mask: str,
    *,
    charsets: Mapping[str, bytes | str] | None = None,
    max_count: int = 100000,
) -> Iterator[bytes]:
    sets: dict[str, bytes] = {
        "?d": b"0123456789",
        "?l": b"abcdefghijklmnopqrstuvwxyz",
        "?u": b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "?s": b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
        "?a": (
            b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
        ),
    }
    if charsets:
        for key, value in charsets.items():
            sets["?" + key] = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    tokens: list[tuple[bytes, ...]] = []
    index = 0
    while index < len(mask):
        if mask[index] == "?" and index + 1 < len(mask):
            token = mask[index : index + 2]
            if token in sets:
                tokens.append(tuple(bytes([byte]) for byte in sets[token]))
                index += 2
                continue
        tokens.append((mask[index].encode("utf-8"),))
        index += 1
    emitted = 0
    for combo in itertools.product(*tokens):
        yield b"".join(combo)
        emitted += 1
        if emitted >= max_count:
            return


def default_mask_stages(
    *,
    max_per_mask: int = 20000,
) -> list[tuple[str, Callable[[], Iterator[bytes]]]]:
    masks = [
        ("mask-6d", "?d?d?d?d?d?d"),
        ("mask-6l", "?l?l?l?l?l?l"),
        ("mask-4l4d", "?l?l?l?l?d?d?d?d"),
        ("mask-upper-4l4d", "?u?l?l?l?d?d?d?d"),
    ]
    result = []
    for label, pattern in masks:
        result.append(
            (label, lambda pattern=pattern: mask_candidates(pattern, max_count=max_per_mask))
        )
    return result


@dataclass(frozen=True, slots=True)
class SpeedEstimate:
    hashcat_mode: int
    single_salt_speed: float
    sample_count: int
    salt_count: int
    elapsed_seconds: float
    calibrated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "hashcat_mode": self.hashcat_mode,
            "single_salt_speed": self.single_salt_speed,
            "sample_count": self.sample_count,
            "salt_count": self.salt_count,
            "elapsed_seconds": self.elapsed_seconds,
            "calibrated_at": self.calibrated_at,
        }


class SpeedCalibrator:
    """本机实测校准，不依赖公开基准；11600 用真实 7z 迭代实测值。"""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._entries: dict[int, SpeedEstimate] = {}
        self.load()

    def load(self) -> None:
        if not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for key, value in data.items():
            try:
                mode = int(key)
                estimate = SpeedEstimate(
                    hashcat_mode=mode,
                    single_salt_speed=float(value["single_salt_speed"]),
                    sample_count=int(value["sample_count"]),
                    salt_count=int(value["salt_count"]),
                    elapsed_seconds=float(value["elapsed_seconds"]),
                    calibrated_at=str(value.get("calibrated_at", "")),
                )
                if estimate.single_salt_speed > 0:
                    self._entries[mode] = estimate
            except (KeyError, TypeError, ValueError):
                continue

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            str(mode): estimate.to_dict() for mode, estimate in self._entries.items()
        }
        temp = self.path.with_name(self.path.name + ".tmp")
        temp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temp.replace(self.path)

    def record(
        self,
        hashcat_mode: int,
        *,
        candidate_count: int,
        salt_count: int,
        elapsed_seconds: float,
        persist: bool = True,
    ) -> SpeedEstimate:
        candidates = max(1, int(candidate_count))
        salts = max(1, int(salt_count))
        elapsed = max(0.001, float(elapsed_seconds))
        # 单盐速度 = 候选数 × 盐数 ÷ 实测耗时；estimate_seconds 用 候选数 × 盐数 ÷ 单盐速度
        # 与之自洽（salt_count=4 时不再出现 4 倍高估）。
        speed = candidates * salts / elapsed
        estimate = SpeedEstimate(
            hashcat_mode=int(hashcat_mode),
            single_salt_speed=speed,
            sample_count=candidates,
            salt_count=salts,
            elapsed_seconds=elapsed,
            calibrated_at=datetime.now(timezone.utc).isoformat(),
        )
        self._entries[int(hashcat_mode)] = estimate
        if persist:
            self.save()
        return estimate

    def speed_for(self, hashcat_mode: int) -> float | None:
        estimate = self._entries.get(int(hashcat_mode))
        return estimate.single_salt_speed if estimate else None

    def estimate_seconds(
        self,
        hashcat_mode: int,
        candidate_count: int,
        salt_count: int = 1,
    ) -> float | None:
        speed = self.speed_for(hashcat_mode)
        if speed is None or speed <= 0:
            return None
        return max(0, int(candidate_count)) * max(1, int(salt_count)) / speed


__all__ = [
    "DeepStageSpec",
    "DEFAULT_YEARS",
    "DEFAULT_SUFFIXES",
    "rule_candidates",
    "clue_candidates",
    "chinese_weak_candidates",
    "prince_candidates",
    "mask_candidates",
    "default_mask_stages",
    "SpeedEstimate",
    "SpeedCalibrator",
]
