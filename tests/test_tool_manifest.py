import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.tool_manifest import (
    build_default_manifest,
    ensure_default_manifest,
    load_manifest,
    save_manifest,
    sha256_file,
    verify_manifest,
)


class TestToolManifest(unittest.TestCase):
    def test_default_manifest_records_official_sources_hashes_and_extractors(self):
        manifest = build_default_manifest()
        tools = manifest["tools"]
        self.assertEqual(tools["7zip"]["version"], "26.06")
        self.assertEqual(tools["7zip"]["sha256"], "9B697F65ECC2D9B0152F5EE96D72DDE522A7827690349D9307935DACF40F42EC")
        self.assertEqual(tools["hashcat"]["version"], "8.1.0")
        self.assertEqual(tools["hashcat"]["sha256"], "876B8F03C980580A5293334476DDF9EBF5781C4F730C87373C1B4D44EEEA97A0")
        self.assertEqual(tools["john"]["release"], "v1.9.1-ce")
        self.assertEqual(tools["john"]["sha256"], "8259F751378FD0F81A298E52C1277D9C6B08A0D5EB6BA66C46D5DC25B9DE3607")
        extractors = tools["john"]["extractors"]
        self.assertEqual(extractors["zip2john"]["form"], "exe")
        self.assertEqual(extractors["rar2john"]["form"], "exe")
        self.assertEqual(extractors["7z2john"]["form"], "perl-only")
        self.assertIn("Python", extractors["7z2john"]["note"])

    def test_real_tools_manifest_verifies_ok(self):
        manifest = load_manifest()
        checks = verify_manifest(manifest)
        by_name = {check.name: check for check in checks}
        self.assertEqual(set(by_name), {"7zip", "hashcat", "john"})
        for check in checks:
            self.assertTrue(check.ok, check)

    def test_missing_corrupt_license_version_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packages = root / "packages"
            licenses = root / "licenses"
            hashcat_dir = root / "hashcat"
            john_run = root / "john" / "run"
            for directory in (packages, licenses, hashcat_dir, john_run):
                directory.mkdir(parents=True)
            package_bytes = b"package-data"
            package_path = packages / "fake.7z"
            package_path.write_bytes(package_bytes)
            package_sha = hashlib.sha256(package_bytes).hexdigest().upper()
            (hashcat_dir / "hashcat.exe").write_bytes(b"exe")
            (john_run / "john.exe").write_bytes(b"exe")
            (john_run / "zip2john.exe").write_bytes(b"exe")
            (john_run / "rar2john.exe").write_bytes(b"exe")
            (john_run / "7z2john.pl").write_text("# perl", encoding="utf-8")
            manifest = {
                "schema_version": 1,
                "tools": {
                    "7zip": {
                        "version": "26.06",
                        "package": "packages/fake.7z",
                        "sha256": package_sha,
                        "installed_path": "C:/nonexistent/7z.exe",
                        "license": "licenses/7zip-LICENSE.txt",
                    },
                    "hashcat": {
                        "version": "8.1.0",
                        "package": "packages/fake.7z",
                        "sha256": package_sha,
                        "installed_path": "hashcat/hashcat.exe",
                        "license": "licenses/hashcat-LICENSE.txt",
                    },
                    "john": {
                        "version": "1.9.0-jumbo-1+bleeding",
                        "package": "packages/fake.7z",
                        "sha256": package_sha,
                        "installed_path": "john/run/john.exe",
                        "license": "licenses/john-LICENSE.txt",
                        "extractors": {
                            "zip2john": {"path": "john/run/zip2john.exe", "form": "exe"},
                            "rar2john": {"path": "john/run/rar2john.exe", "form": "exe"},
                            "7z2john": {"path": "john/run/7z2john.pl", "form": "perl-only"},
                        },
                    },
                },
            }
            checks = {check.name: check for check in verify_manifest(manifest, base_dir=root)}
            self.assertFalse(checks["7zip"].ok)
            self.assertEqual(checks["7zip"].status, "executable_missing")
            self.assertIn("隔离区", checks["7zip"].message)
            self.assertEqual(checks["hashcat"].status, "license_missing")
            self.assertEqual(checks["john"].status, "license_missing")

            (licenses / "hashcat-LICENSE.txt").write_text("license", encoding="utf-8")
            (licenses / "john-LICENSE.txt").write_text("license", encoding="utf-8")
            (licenses / "7zip-LICENSE.txt").write_text("license", encoding="utf-8")
            package_path.write_bytes(b"tampered")
            checks2 = {check.name: check for check in verify_manifest(manifest, base_dir=root)}
            self.assertEqual(checks2["hashcat"].status, "package_corrupt")
            self.assertEqual(checks2["john"].status, "package_corrupt")

            package_path.write_bytes(package_bytes)
            (john_run / "rar2john.exe").unlink()
            checks3 = {check.name: check for check in verify_manifest(manifest, base_dir=root)}
            self.assertEqual(checks3["john"].status, "extractor_missing")
            self.assertIn("rar2john", checks3["john"].message)

            (john_run / "rar2john.exe").write_bytes(b"exe")
            checks4 = verify_manifest(
                manifest,
                base_dir=root,
                detected_versions={"hashcat": "9.9.9", "john": "1.9.0-jumbo-1+bleeding"},
            )
            by_name4 = {check.name: check for check in checks4}
            self.assertEqual(by_name4["hashcat"].status, "version_mismatch")
            self.assertTrue(by_name4["john"].ok)

    def test_ensure_default_manifest_does_not_overwrite_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            manifest = build_default_manifest()
            manifest["custom"] = "keep"
            save_manifest(manifest, path)
            before = path.read_text(encoding="utf-8")
            ensure_default_manifest(path)
            self.assertEqual(path.read_text(encoding="utf-8"), before)
            self.assertTrue(json.loads(before)["custom"] == "keep")


if __name__ == "__main__":
    unittest.main()
