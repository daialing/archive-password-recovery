import hashlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.release import build_release


class TestReleasePackaging(unittest.TestCase):
    def test_build_release_whitelist_and_empty_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            (root / "src" / "archrecover").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "fixtures").mkdir()
            (root / "docs").mkdir()
            (root / "tools").mkdir()
            (root / "pass").mkdir()
            (root / "inbox").mkdir()
            (root / "data").mkdir()
            (root / "logs").mkdir()
            (root / "archrecover.py").write_text("# entry", encoding="utf-8")
            (root / "README.md").write_text("readme", encoding="utf-8")
            (root / "src" / "archrecover" / "__init__.py").write_text("x=1", encoding="utf-8")
            (root / "tests" / "test_x.py").write_text("x=2", encoding="utf-8")
            (root / "fixtures" / "manifest.json").write_text("{}", encoding="utf-8")
            (root / "docs" / "a.md").write_text("doc", encoding="utf-8")
            (root / "tools" / "manifest.json").write_text("{}", encoding="utf-8")
            (root / "pass" / "secret.txt").write_text("SECRET", encoding="utf-8")
            (root / "inbox" / "dict.txt").write_text("INBOXSECRET", encoding="utf-8")
            (root / "data" / "state.db").write_text("DB", encoding="utf-8")
            (root / "logs" / "main.log").write_text("LOG", encoding="utf-8")
            (root / "config.toml").write_text("config", encoding="utf-8")
            destination = Path(tmp) / "out.zip"
            info = build_release(destination, root=root)
            self.assertTrue(destination.exists())
            self.assertEqual(info.size_bytes, destination.stat().st_size)
            self.assertEqual(info.sha256, hashlib.sha256(destination.read_bytes()).hexdigest().upper())
            with zipfile.ZipFile(destination) as archive:
                names = set(archive.namelist())
                self.assertIn("archrecover/archrecover.py", names)
                self.assertIn("archrecover/README.md", names)
                self.assertIn("archrecover/src/archrecover/__init__.py", names)
                self.assertIn("archrecover/tools/manifest.json", names)
                self.assertIn("archrecover/pass/README.txt", names)
                self.assertIn("archrecover/inbox/README.txt", names)
                self.assertIn("archrecover/data/", names)
                self.assertIn("archrecover/logs/", names)
                self.assertNotIn("archrecover/config.toml", names)
                self.assertNotIn("archrecover/pass/secret.txt", names)
                self.assertNotIn("archrecover/inbox/dict.txt", names)
                self.assertNotIn("archrecover/data/state.db", names)
                self.assertNotIn("archrecover/logs/main.log", names)

    def test_readme_and_gitignore_boundaries(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("默认轮次只跑", readme)
        self.assertIn("--deep", readme)
        self.assertIn("第三方 zstd", readme)
        self.assertIn("随机长密码", readme)
        self.assertIn("D:\\Deciphering\\archrecover", readme)
        self.assertIn("--diagnose", readme)
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for token in ("/pass/", "/inbox/", "/data/", "/logs/", "/config.toml"):
            self.assertIn(token, gitignore)
        self.assertIn("archrecover-*-win64.zip", gitignore)

    def test_config_selfcheck_flag_default_and_override(self):
        from archrecover.config import apply_cli_overrides, default_config, serialize_config

        config = default_config()
        self.assertTrue(config.run.self_check)
        self.assertIn("self_check = true", serialize_config(config))
        overridden = apply_cli_overrides(config, {"self_check": False})
        self.assertFalse(overridden.run.self_check)
        self.assertTrue(config.run.self_check)


if __name__ == "__main__":
    unittest.main()
