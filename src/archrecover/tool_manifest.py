"""工具清单与完整性校验（不调用外部程序）。

manifest.json 记录版本、官方来源、SHA256、许可证与提取器形态。
所有 subprocess 调用在 adapters.py；本模块只做文件校验与报告。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = PROJECT_ROOT / "tools"
PACKAGES_DIR = TOOLS_DIR / "packages"
LICENSES_DIR = TOOLS_DIR / "licenses"
MANIFEST_PATH = TOOLS_DIR / "manifest.json"

SEVEN_ZIP_EXE = Path(r"C:\Program Files\7-Zip\7z.exe")
SEVEN_ZIP_ZS_EXE = Path(r"C:\Program Files\7-Zip-Zstandard\7z.exe")
HASHCAT_DIR = TOOLS_DIR / "hashcat"
HASHCAT_EXE = HASHCAT_DIR / "hashcat.exe"
JOHN_DIR = TOOLS_DIR / "john"
JOHN_RUN_DIR = JOHN_DIR / "run"
JOHN_EXE = JOHN_RUN_DIR / "john.exe"

SEVEN_ZIP_SHA256 = "9B697F65ECC2D9B0152F5EE96D72DDE522A7827690349D9307935DACF40F42EC"
HASHCAT_SHA256 = "876B8F03C980580A5293334476DDF9EBF5781C4F730C87373C1B4D44EEEA97A0"
JOHN_SHA256 = "8259F751378FD0F81A298E52C1277D9C6B08A0D5EB6BA66C46D5DC25B9DE3607"


def sha256_file(path: Path | str) -> str:
    hasher = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest().upper()


def build_default_manifest() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "tools": {
            "7zip": {
                "version": "26.06",
                "source": "https://www.7-zip.org/a/7z2606-x64.exe",
                "package": "packages/7z2606-x64.exe",
                "sha256": SEVEN_ZIP_SHA256,
                "installed_path": str(SEVEN_ZIP_EXE),
                "license": "licenses/7zip-LICENSE.txt",
                "kind": "installer",
            },
            "hashcat": {
                "version": "8.1.0",
                "source": "https://hashcat.net/files/hashcat-8.1.0.7z",
                "signature_source": "https://hashcat.net/files/hashcat-8.1.0.7z.asc",
                "package": "packages/hashcat-8.1.0.7z",
                "signature": "packages/hashcat-8.1.0.7z.asc",
                "sha256": HASHCAT_SHA256,
                "installed_path": "hashcat/hashcat.exe",
                "license": "licenses/hashcat-LICENSE.txt",
                "kind": "archive",
            },
            "john": {
                "version": "1.9.0-jumbo-1+bleeding-126b2a4814 2025-01-28 23:51:55 +0100",
                "release": "v1.9.1-ce",
                "release_url": "https://github.com/openwall/john-packages/releases/latest",
                "source": "https://github.com/openwall/john-packages/releases/download/v1.9.1-ce/winX64_1_JtR.7z",
                "package": "packages/john-win64.7z",
                "sha256": JOHN_SHA256,
                "installed_path": "john/run/john.exe",
                "license": "licenses/john-LICENSE.txt",
                "kind": "archive",
                "extractors": {
                    "zip2john": {
                        "path": "john/run/zip2john.exe",
                        "form": "exe",
                    },
                    "rar2john": {
                        "path": "john/run/rar2john.exe",
                        "form": "exe",
                    },
                    "7z2john": {
                        "path": "john/run/7z2john.pl",
                        "form": "perl-only",
                        "note": "官方包仅提供 Perl 版且本机无 Perl；使用纯 Python 回退 archrecover.sevenzip_hash.extract_7z_hash，不要求安装 Perl",
                        "python_fallback": "archrecover.sevenzip_hash.extract_7z_hash",
                    },
                },
            },
        },
    }


def load_manifest(path: Path | str | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else MANIFEST_PATH
    return json.loads(target.read_text(encoding="utf-8"))


def save_manifest(manifest: Mapping[str, Any], path: Path | str | None = None) -> Path:
    target = Path(path) if path is not None else MANIFEST_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = dict(manifest)
    payload.setdefault("schema_version", 1)
    payload["updated_at"] = datetime.now(timezone.utc).isoformat()
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return target


@dataclass(frozen=True, slots=True)
class ToolCheck:
    name: str
    ok: bool
    status: str
    message: str
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "status": self.status,
            "message": self.message,
            "path": self.path,
        }


def _resolve(base_dir: Path, value: str) -> Path:
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate
    return base_dir / candidate


def verify_manifest(
    manifest: Mapping[str, Any] | None = None,
    *,
    base_dir: Path | str | None = None,
    verify_hashes: bool = True,
    detected_versions: Mapping[str, str] | None = None,
    accepted_versions: Mapping[str, Sequence[str]] | None = None,
    installed_path_overrides: Mapping[str, Path | str] | None = None,
) -> list[ToolCheck]:
    tools_root = Path(base_dir) if base_dir is not None else TOOLS_DIR
    if manifest is None:
        manifest_path = tools_root / "manifest.json"
        if manifest_path.is_file():
            manifest = load_manifest(manifest_path)
        else:
            manifest = build_default_manifest()
    checks: list[ToolCheck] = []
    detected = dict(detected_versions or {})
    accepted = {
        str(name): tuple(str(item) for item in values if str(item))
        for name, values in (accepted_versions or {}).items()
    }
    overrides = dict(installed_path_overrides or {})
    tool_entries = manifest.get("tools", {})
    for name in ("7zip", "hashcat", "john"):
        entry = tool_entries.get(name)
        if not isinstance(entry, Mapping):
            checks.append(
                ToolCheck(name, False, "manifest_missing", "manifest 缺少工具条目")
            )
            continue
        problems: list[ToolCheck] = []
        package_value = entry.get("package")
        if package_value:
            package_path = _resolve(tools_root, str(package_value))
            if not package_path.is_file():
                problems.append(
                    ToolCheck(
                        name,
                        False,
                        "package_missing",
                        f"自带安装包缺失：{package_path}",
                        str(package_path),
                    )
                )
            elif verify_hashes:
                expected = str(entry.get("sha256", "")).upper()
                actual = sha256_file(package_path)
                if expected and actual != expected:
                    problems.append(
                        ToolCheck(
                            name,
                            False,
                            "package_corrupt",
                            f"安装包 SHA256 不符：期望 {expected}，实际 {actual}",
                            str(package_path),
                        )
                    )
        if name in overrides and overrides[name]:
            installed_path = Path(overrides[name])
        else:
            installed_path = _resolve(tools_root, str(entry.get("installed_path", "")))
        if not installed_path.is_file():
            hint = "（可能被杀软隔离/删除，请检查隔离区/白名单）"
            problems.append(
                ToolCheck(
                    name,
                    False,
                    "executable_missing",
                    f"工具可执行文件缺失：{installed_path}{hint}",
                    str(installed_path),
                )
            )
        if not problems:
            if name in detected:
                expected_version = str(entry.get("version", ""))
                actual_version = detected[name]
                allowed_versions = accepted.get(name, ())
                accepted_match = any(
                    item and (item in actual_version or actual_version in item)
                    for item in allowed_versions
                )
                expected_match = (
                    not expected_version
                    or expected_version in actual_version
                    or actual_version in expected_version
                )
                if not accepted_match and not expected_match:
                    problems.append(
                        ToolCheck(
                            name,
                            False,
                            "version_mismatch",
                            f"版本不符：期望 {expected_version}"
                            + (f"（允许 {', '.join(allowed_versions)}）" if allowed_versions else "")
                            + f"，检测到 {actual_version}",
                            str(installed_path),
                        )
                    )
            license_value = entry.get("license")
            if license_value:
                license_path = _resolve(tools_root, str(license_value))
                if not license_path.is_file():
                    problems.append(
                        ToolCheck(
                            name,
                            False,
                            "license_missing",
                            f"许可证文件缺失：{license_path}",
                            str(license_path),
                        )
                    )
            extractors = entry.get("extractors")
            if isinstance(extractors, Mapping):
                for extractor_name, extractor in extractors.items():
                    if not isinstance(extractor, Mapping):
                        continue
                    extractor_path = _resolve(
                        tools_root, str(extractor.get("path", ""))
                    )
                    if not extractor_path.is_file():
                        problems.append(
                            ToolCheck(
                                name,
                                False,
                                "extractor_missing",
                                f"提取器 {extractor_name} 缺失：{extractor_path}",
                                str(extractor_path),
                            )
                        )
        if problems:
            checks.extend(problems)
        else:
            checks.append(
                ToolCheck(
                    name,
                    True,
                    "ok",
                    f"{name} 校验通过",
                    str(installed_path),
                )
            )
    return checks


def ensure_default_manifest(path: Path | str | None = None) -> Path:
    target = Path(path) if path is not None else MANIFEST_PATH
    if not target.exists():
        return save_manifest(build_default_manifest(), target)
    return target


__all__ = [
    "PROJECT_ROOT",
    "TOOLS_DIR",
    "PACKAGES_DIR",
    "LICENSES_DIR",
    "MANIFEST_PATH",
    "SEVEN_ZIP_EXE",
    "SEVEN_ZIP_ZS_EXE",
    "HASHCAT_DIR",
    "HASHCAT_EXE",
    "JOHN_DIR",
    "JOHN_RUN_DIR",
    "JOHN_EXE",
    "ToolCheck",
    "sha256_file",
    "build_default_manifest",
    "load_manifest",
    "save_manifest",
    "verify_manifest",
    "ensure_default_manifest",
]
