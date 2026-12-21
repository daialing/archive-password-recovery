"""启动自检：主力格式已知密码小包走探针、提取、hashcat 命中、7z 复核。

默认开启；结果按工具与 fixture 校验值缓存到 data/selfcheck.json。
任何一步失败返回失败详情并阻止正式运行。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .adapters import HashcatAdapter, JohnAdapter, SevenZipAdapter
from .probe import probe_archive_paths
from .tool_manifest import MANIFEST_PATH, PROJECT_ROOT

PREFERRED_SELFCHECK_SAMPLES = (
    "enc_zipcrypto.zip",
    "enc_aes256.zip",
    "enc_rar5.rar",
    "enc_7z_aes.7z",
)


@dataclass(frozen=True, slots=True)
class SelfCheckStep:
    sample: str
    step: str
    ok: bool
    detail: str
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample": self.sample,
            "step": self.step,
            "ok": self.ok,
            "detail": self.detail,
            "elapsed_seconds": self.elapsed_seconds,
        }


@dataclass(frozen=True, slots=True)
class SelfCheckResult:
    ok: bool
    cached: bool
    checks: tuple[SelfCheckStep, ...]
    elapsed_seconds: float
    failed_step: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "cached": self.cached,
            "checks": [item.to_dict() for item in self.checks],
            "elapsed_seconds": self.elapsed_seconds,
            "failed_step": self.failed_step,
        }


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _cache_key(fixtures_dir: Path, manifest: dict[str, Any], samples: Sequence[dict[str, Any]]) -> str:
    hasher = hashlib.sha256()
    hasher.update(b"selfcheck-v1\x00")
    if MANIFEST_PATH.is_file():
        hasher.update(MANIFEST_PATH.read_bytes())
    for sample in samples:
        path = fixtures_dir / "samples" / sample["file"]
        if path.is_file():
            hasher.update(sample["file"].encode("utf-8"))
            hasher.update(_sha256(path).encode("ascii"))
    return hasher.hexdigest()


def run_self_check(
    fixtures_dir: Path | str | None = None,
    data_dir: Path | str | None = None,
    *,
    sevenzip: SevenZipAdapter | None = None,
    john: JohnAdapter | None = None,
    hashcat: HashcatAdapter | None = None,
    runlog: Any | None = None,
    force: bool = False,
    selected_names: Sequence[str] | None = None,
    timeout: float = 120.0,
) -> SelfCheckResult:
    started = time.monotonic()
    fixtures = Path(fixtures_dir) if fixtures_dir is not None else PROJECT_ROOT / "fixtures"
    data = Path(data_dir) if data_dir is not None else PROJECT_ROOT / "data"
    manifest_path = fixtures / "manifest.json"
    if not manifest_path.is_file():
        return SelfCheckResult(
            ok=False,
            cached=False,
            checks=(),
            elapsed_seconds=time.monotonic() - started,
            failed_step="manifest_missing: " + str(manifest_path),
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return SelfCheckResult(
            ok=False,
            cached=False,
            checks=(),
            elapsed_seconds=time.monotonic() - started,
            failed_step="manifest_invalid: " + str(exc),
        )
    all_samples = manifest.get("samples", [])
    by_name = {item.get("name"): item for item in all_samples}
    if selected_names is None:
        selected = [
            by_name[name]
            for name in PREFERRED_SELFCHECK_SAMPLES
            if name in by_name and by_name[name].get("real_password")
        ]
    else:
        selected = [
            by_name[name]
            for name in selected_names
            if name in by_name
        ]
    if not selected:
        return SelfCheckResult(
            ok=False,
            cached=False,
            checks=(),
            elapsed_seconds=time.monotonic() - started,
            failed_step="no_selfcheck_samples",
        )
    cache_path = data / "selfcheck.json"
    key = _cache_key(fixtures, manifest, selected)
    if not force and cache_path.is_file():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cached = None
        if (
            isinstance(cached, dict)
            and cached.get("key") == key
            and cached.get("ok") is True
        ):
            cached_checks = tuple(
                SelfCheckStep(
                    sample=item.get("sample", ""),
                    step=item.get("step", ""),
                    ok=bool(item.get("ok", False)),
                    detail=str(item.get("detail", "")),
                    elapsed_seconds=float(item.get("elapsed_seconds", 0.0)),
                )
                for item in cached.get("checks", [])
            )
            return SelfCheckResult(
                ok=True,
                cached=True,
                checks=cached_checks,
                elapsed_seconds=time.monotonic() - started,
                failed_step=None,
            )
    sevenzip = sevenzip or SevenZipAdapter(runlog=runlog)
    john = john or JohnAdapter(runlog=runlog)
    hashcat = hashcat or HashcatAdapter(runlog=runlog)
    checks: list[SelfCheckStep] = []
    failed: str | None = None

    def add(sample: str, step: str, ok: bool, detail: str, clock: float) -> None:
        nonlocal failed
        checks.append(
            SelfCheckStep(
                sample=sample,
                step=step,
                ok=ok,
                detail=detail,
                elapsed_seconds=time.monotonic() - clock,
            )
        )
        if not ok and failed is None:
            failed = sample + ":" + step + ":" + detail

    for sample in selected:
        name = str(sample.get("name") or sample.get("file"))
        sample_path = fixtures / "samples" / sample["file"]
        password = str(sample.get("real_password", "")).encode("utf-8")
        mode = sample.get("expected_hashcat_mode")
        clock = time.monotonic()
        if not sample_path.is_file() or not password or mode is None:
            add(name, "fixture", False, "样本缺失或 manifest 缺少密码/模式", clock)
            break
        try:
            info = probe_archive_paths([sample_path])
        except Exception as exc:
            add(name, "probe", False, str(exc), clock)
            break
        probe_ok = (
            info.format.value == sample.get("format")
            and info.encryption.value == sample.get("encryption")
            and info.quarantine_reason is None
        )
        add(
            name,
            "probe",
            probe_ok,
            f"format={info.format.value} encryption={info.encryption.value}",
            clock,
        )
        if not probe_ok:
            break
        clock = time.monotonic()
        try:
            hash_text = john.extract_hash(sample_path)
        except Exception as exc:
            add(name, "extract", False, str(exc), clock)
            break
        add(name, "extract", bool(hash_text.startswith("$")), "hash len=" + str(len(hash_text)), clock)
        if not hash_text.startswith("$"):
            break
        clock = time.monotonic()
        try:
            result = hashcat.crack_wordlist(
                hash_text,
                int(mode),
                [b"definitely-wrong-selfcheck-password", password],
                timeout=timeout,
            )
        except Exception as exc:
            add(name, "hashcat", False, str(exc), clock)
            break
        hit = password in result.found and not result.cancelled and not result.timed_out
        add(
            name,
            "hashcat",
            hit,
            f"mode={mode} status={result.status} elapsed={result.elapsed_seconds:.2f}s",
            clock,
        )
        if not hit:
            break
        clock = time.monotonic()
        try:
            verified = sevenzip.test(sample_path, password=password)
        except Exception as exc:
            add(name, "verify", False, str(exc), clock)
            break
        add(name, "verify", bool(verified), "7z test ok" if verified else "7z test rejected", clock)
        if not verified:
            break

    elapsed = time.monotonic() - started
    result = SelfCheckResult(
        ok=failed is None and len(checks) == len(selected) * 4,
        cached=False,
        checks=tuple(checks),
        elapsed_seconds=elapsed,
        failed_step=failed,
    )
    if result.ok:
        data.mkdir(parents=True, exist_ok=True)
        payload = {
            "key": key,
            "ok": True,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "checks": [item.to_dict() for item in result.checks],
        }
        temp = cache_path.with_name(cache_path.name + ".tmp")
        temp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temp, cache_path)
    return result


__all__ = [
    "PREFERRED_SELFCHECK_SAMPLES",
    "SelfCheckStep",
    "SelfCheckResult",
    "run_self_check",
]
