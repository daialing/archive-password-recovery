import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from archrecover.config import (
    AppConfig,
    LimitsConfig,
    PathsConfig,
    RunConfig,
    apply_cli_overrides,
    check_script_dir_warning,
    default_config,
    first_run_setup,
    load_config,
    load_or_create_config,
    save_config,
    serialize_config,
    validate_config,
    validate_directories,
)
from archrecover.errors import ConfigError


class TestConfigLifecycle(unittest.TestCase):
    def test_first_create_and_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            target.mkdir()
            extract.mkdir()
            path = root / "config.toml"
            config = load_or_create_config(path, target_dir=str(target), extract_dir=str(extract))
            self.assertEqual(config.paths.target_dir, str(target))
            self.assertEqual(config.paths.extract_dir, str(extract))
            self.assertFalse(config.run.deep_enabled)
            self.assertEqual(config.run.performance_tier, "balanced")
            self.assertEqual(config.limits.password_db_hot_cap, 100_000_000)
            self.assertTrue(path.exists())

            loaded = load_config(path)
            self.assertEqual(loaded, config)
            self.assertFalse(loaded.run.deep_enabled)

    def test_first_run_setup_prompts_only_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            target.mkdir()
            extract.mkdir()
            path = root / "config.toml"
            prompts = []
            answers = iter([str(target), str(extract)])

            def fake_input(prompt):
                prompts.append(prompt)
                return next(answers)

            config = first_run_setup(
                path,
                input_fn=fake_input,
                print_fn=lambda text: None,
            )
            self.assertEqual(len(prompts), 2)
            self.assertEqual(config.paths.target_dir, str(target))
            self.assertEqual(config.paths.extract_dir, str(extract))

            config2 = first_run_setup(
                path,
                input_fn=lambda prompt: (_ for _ in ()).throw(AssertionError("不应重复询问")),
                print_fn=lambda text: None,
            )
            self.assertEqual(config2, config)

    def test_cli_override_does_not_write_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "config.toml"
            base = load_or_create_config(path, target_dir="D:/in", extract_dir="D:/out")
            before = path.read_bytes()
            overridden = apply_cli_overrides(
                base,
                {
                    "extract_dir": "D:/other",
                    "performance_tier": "max",
                    "deep_enabled": True,
                    "budget_seconds": 60,
                    "log_keep_runs": 5,
                },
            )
            self.assertEqual(overridden.paths.target_dir, "D:/in")
            self.assertEqual(overridden.paths.extract_dir, "D:/other")
            self.assertEqual(overridden.run.performance_tier, "max")
            self.assertTrue(overridden.run.deep_enabled)
            self.assertEqual(overridden.limits.log_keep_runs, 5)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(load_config(path).run.performance_tier, "balanced")
            self.assertFalse(load_config(path).run.deep_enabled)

    def test_cli_override_accepts_dotted_and_namespace_like_values(self):
        class Args:
            pass

        args = Args()
        args.run = {"deep_enabled": True, "engine": "hashcat"}
        args.paths = {"target_dir": "X:/target"}
        base = default_config()
        overridden = apply_cli_overrides(base, args)
        self.assertTrue(overridden.run.deep_enabled)
        self.assertEqual(overridden.run.engine, "hashcat")
        self.assertEqual(overridden.paths.target_dir, "X:/target")

    def test_corrupt_config_raises_and_does_not_overwrite_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "config.toml"
            broken = b"[run\nperformance_tier = 'balanced'\n"
            path.write_bytes(broken)
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertEqual(ctx.exception.code, "CONFIG_CORRUPT")
            self.assertEqual(path.read_bytes(), broken)
            with self.assertRaises(ConfigError):
                load_or_create_config(path)
            self.assertEqual(path.read_bytes(), broken)

    def test_invalid_config_values_rejected_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            original = b"[run]\nperformance_tier = 'turbo'\n"
            path.write_bytes(original)
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertEqual(ctx.exception.code, "CONFIG_INVALID")
            self.assertEqual(path.read_bytes(), original)
            bad = AppConfig(run=RunConfig(performance_tier="turbo"))
            with self.assertRaises(ConfigError):
                save_config(bad, path)
            self.assertEqual(path.read_bytes(), original)

    def test_atomic_save_leaves_no_partial_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "nested" / "config.toml"
            config = AppConfig(
                paths=PathsConfig(target_dir="T", extract_dir="E"),
                run=RunConfig(performance_tier="eco", deep_enabled=False),
                limits=LimitsConfig(log_keep_runs=7, log_max_file_mb=12),
            )
            save_config(config, path)
            text = path.read_text(encoding="utf-8")
            self.assertIn("[paths]", text)
            self.assertIn("performance_tier = \"eco\"", text)
            self.assertEqual(load_config(path), config)
            leftovers = list(path.parent.glob("*.tmp*"))
            self.assertEqual(leftovers, [])
            self.assertEqual(serialize_config(config), text)


class TestDirectoryValidation(unittest.TestCase):
    def test_valid_directories_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            target.mkdir()
            extract.mkdir()
            config = AppConfig(
                paths=PathsConfig(target_dir=str(target), extract_dir=str(extract))
            )
            result = validate_directories(config)
            self.assertTrue(result.ok, result.errors)
            self.assertEqual(result.errors, ())

    def test_missing_and_non_directory_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file_path = root / "file.txt"
            file_path.write_text("x", encoding="utf-8")
            config = AppConfig(
                paths=PathsConfig(
                    target_dir=str(root / "missing"),
                    extract_dir=str(file_path),
                )
            )
            result = validate_directories(config)
            self.assertFalse(result.ok)
            joined = " ".join(result.errors)
            self.assertIn("目标目录 不存在", joined)
            self.assertIn("解压目录 不是目录", joined)

    def test_unset_directory_reported(self):
        result = validate_directories(default_config())
        self.assertFalse(result.ok)
        self.assertEqual(len(result.errors), 2)

    def test_long_path_warnings_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            extract = root / "extract"
            target.mkdir()
            extract.mkdir()
            long_script = "C:/" + "/".join(["very_long_segment"] * 12)
            warning = check_script_dir_warning(long_script)
            self.assertIsNotNone(warning)
            self.assertIn("建议", warning)
            self.assertIsNone(check_script_dir_warning("D:/Deciphering/archrecover"))

            prefix = "C:/" + ("x" * 30) + "/"
            long_target = prefix + ("a" * (205 - len(prefix)))
            self.assertEqual(len(long_target), 205)
            config = AppConfig(
                paths=PathsConfig(target_dir=long_target, extract_dir=str(extract))
            )
            result = validate_directories(config)
            self.assertTrue(any("路径较长" in item for item in result.warnings))

            too_long = prefix + ("b" * (250 - len(prefix)))
            self.assertEqual(len(too_long), 250)
            config2 = AppConfig(
                paths=PathsConfig(target_dir=too_long, extract_dir=str(extract))
            )
            result2 = validate_directories(config2)
            self.assertFalse(result2.ok)
            self.assertTrue(any("路径过长" in item for item in result2.errors))

    def test_deep_enabled_defaults_false_and_cannot_silently_flip(self):
        config = default_config()
        self.assertFalse(config.run.deep_enabled)
        text = serialize_config(config)
        self.assertIn("deep_enabled = false", text)
        validate_config(config)
        with self.assertRaises(ConfigError):
            apply_cli_overrides(config, {"deep_enabled": "yes"})

    def test_legacy_layout_and_delete_mode_keys_ignored_and_cleared_on_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(
                "[paths]\ntarget_dir = 'D:/in'\nextract_dir = 'D:/out'\n"
                "[run]\nperformance_tier = 'balanced'\n"
                "delete_mode = 'ask'\nextract_layout = 'flat'\n"
                "engine = 'direct'\n",
                encoding="utf-8",
            )
            loaded = load_config(path)
            self.assertFalse(hasattr(loaded.run, "delete_mode"))
            self.assertFalse(hasattr(loaded.run, "extract_layout"))
            self.assertEqual(loaded.run.engine, "direct")
            save_config(loaded, path)
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("delete_mode", text)
            self.assertNotIn("extract_layout", text)
            self.assertIn("engine = \"direct\"", text)


if __name__ == "__main__":
    unittest.main()
