"""持久化配置：config.toml 读取、原子写入、首次引导与命令行单次覆盖。

零第三方依赖；读取使用标准库 tomllib，写入使用临时文件加 os.replace。
命令行覆盖只返回新的内存配置对象，绝不回写持久文件。
"""

from __future__ import annotations

import json
import os
import shutil
import tomllib
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Callable, Mapping

from .errors import ConfigError

DEFAULT_CONFIG_FILENAME = "config.toml"
VALID_PERFORMANCE_TIERS = frozenset({"eco", "balanced", "max"})
VALID_NESTED_POLICIES = frozenset({"strip_same_root", "keep", "flatten"})
VALID_ENGINES = frozenset({"auto", "direct", "hashcat"})
LONG_SCRIPT_DIR_THRESHOLD = 180
LONG_PATH_WARN_THRESHOLD = 200
LONG_PATH_ERROR_THRESHOLD = 240


@dataclass(frozen=True, slots=True)
class PathsConfig:
    target_dir: str = ""
    extract_dir: str = ""
    recent_target_dirs: tuple[str, ...] = ()
    recent_extract_dirs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RunConfig:
    performance_tier: str = "balanced"
    deep_enabled: bool = False
    budget_seconds: int = 0
    nested_policy: str = "strip_same_root"
    self_check: bool = True
    engine: str = "auto"


@dataclass(frozen=True, slots=True)
class LimitsConfig:
    password_db_hot_cap: int = 100_000_000
    log_keep_runs: int = 20
    log_max_file_mb: int = 50


@dataclass(frozen=True, slots=True)
class AppConfig:
    paths: PathsConfig = PathsConfig()
    run: RunConfig = RunConfig()
    limits: LimitsConfig = LimitsConfig()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def safe_summary(self) -> dict[str, Any]:
        """配置摘要；配置本身不含密码，这里只输出可序列化基础类型。"""
        return self.to_dict()


@dataclass(frozen=True, slots=True)
class PathValidationResult:
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.errors


def default_config() -> AppConfig:
    return AppConfig()


def default_config_path(base_dir: Path | None = None) -> Path:
    if base_dir is None:
        base_dir = Path(__file__).resolve().parents[2]
    return Path(base_dir) / DEFAULT_CONFIG_FILENAME


def _config_invalid(field: str, value: Any, message: str) -> ConfigError:
    return ConfigError(
        message,
        code="CONFIG_INVALID",
        details={"field": field, "value": value},
    )


def validate_config(config: AppConfig) -> AppConfig:
    if not isinstance(config, AppConfig):
        raise ConfigError("配置对象类型错误", code="CONFIG_INVALID")

    run = config.run
    limits = config.limits
    if not isinstance(config.paths.target_dir, str) or not isinstance(
        config.paths.extract_dir, str
    ):
        raise _config_invalid("paths", config.paths, "目录配置必须是字符串")
    if run.performance_tier not in VALID_PERFORMANCE_TIERS:
        raise _config_invalid(
            "run.performance_tier",
            run.performance_tier,
            "performance_tier 只能是 eco / balanced / max",
        )
    if not isinstance(run.deep_enabled, bool):
        raise _config_invalid("run.deep_enabled", run.deep_enabled, "deep_enabled 必须是布尔值")
    if not isinstance(run.self_check, bool):
        raise _config_invalid("run.self_check", run.self_check, "self_check 必须是布尔值")
    if isinstance(run.budget_seconds, bool) or not isinstance(run.budget_seconds, int):
        raise _config_invalid("run.budget_seconds", run.budget_seconds, "budget_seconds 必须是整数")
    if run.budget_seconds < 0:
        raise _config_invalid("run.budget_seconds", run.budget_seconds, "budget_seconds 不能为负")
    if run.engine not in VALID_ENGINES:
        raise _config_invalid(
            "run.engine",
            run.engine,
            "engine 只能是 auto / direct / hashcat",
        )
    for field_name, value in (
        ("paths.recent_target_dirs", config.paths.recent_target_dirs),
        ("paths.recent_extract_dirs", config.paths.recent_extract_dirs),
    ):
        if not isinstance(value, tuple) or any(not isinstance(x, str) for x in value):
            raise _config_invalid(field_name, value, f"{field_name} 必须是字符串元组")
    if run.nested_policy not in VALID_NESTED_POLICIES:
        raise _config_invalid(
            "run.nested_policy",
            run.nested_policy,
            "nested_policy 只能是 strip_same_root / keep / flatten",
        )
    for field_name, value, minimum in (
        ("limits.password_db_hot_cap", limits.password_db_hot_cap, 0),
        ("limits.log_keep_runs", limits.log_keep_runs, 1),
        ("limits.log_max_file_mb", limits.log_max_file_mb, 1),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise _config_invalid(field_name, value, f"{field_name} 必须是整数")
        if value < minimum:
            raise _config_invalid(field_name, value, f"{field_name} 不能小于 {minimum}")
    return config


def _toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_string_array(values: tuple[str, ...]) -> str:
    return "[" + ", ".join(_toml_string(item) for item in values) + "]"


def serialize_config(config: AppConfig) -> str:
    validate_config(config)
    lines = [
        "[paths]",
        f"target_dir = {_toml_string(config.paths.target_dir)}",
        f"extract_dir = {_toml_string(config.paths.extract_dir)}",
        f"recent_target_dirs = {_toml_string_array(config.paths.recent_target_dirs)}",
        f"recent_extract_dirs = {_toml_string_array(config.paths.recent_extract_dirs)}",
        "",
        "[run]",
        f"performance_tier = {_toml_string(config.run.performance_tier)}",
        f"deep_enabled = {'true' if config.run.deep_enabled else 'false'}",
        f"budget_seconds = {config.run.budget_seconds}",
        f"nested_policy = {_toml_string(config.run.nested_policy)}",
        f"self_check = {'true' if config.run.self_check else 'false'}",
        f"engine = {_toml_string(config.run.engine)}",
        "",
        "[limits]",
        f"password_db_hot_cap = {config.limits.password_db_hot_cap}",
        f"log_keep_runs = {config.limits.log_keep_runs}",
        f"log_max_file_mb = {config.limits.log_max_file_mb}",
        "",
    ]
    return "\n".join(lines)


def save_config(config: AppConfig, path: Path | str) -> Path:
    validate_config(config)
    target = Path(path)
    text = serialize_config(config)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    try:
        with temp_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
        try:
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        try:
            if temp_path.exists():
                temp_path.unlink()
        except OSError as cleanup_exc:
            raise ConfigError(
                "配置写入失败且临时文件清理失败",
                code="CONFIG_WRITE_FAILED",
                details={
                    "path": str(target),
                    "error": str(exc),
                    "cleanup_error": str(cleanup_exc),
                },
            ) from exc
        raise ConfigError(
            "配置写入失败",
            code="CONFIG_WRITE_FAILED",
            details={"path": str(target), "error": str(exc)},
        ) from exc
    return target


def _table(data: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ConfigError(
            f"配置节 [{name}] 格式错误",
            code="CONFIG_INVALID",
            details={"field": name, "value": type(value).__name__},
        )
    return value


def _read_str(
    table: Mapping[str, Any], key: str, field: str, default: str
) -> str:
    if key not in table:
        return default
    value = table[key]
    if not isinstance(value, str):
        raise _config_invalid(field, value, f"{field} 必须是字符串")
    return value


def _read_bool(
    table: Mapping[str, Any], key: str, field: str, default: bool
) -> bool:
    if key not in table:
        return default
    value = table[key]
    if not isinstance(value, bool):
        raise _config_invalid(field, value, f"{field} 必须是布尔值")
    return value


def _read_int(
    table: Mapping[str, Any], key: str, field: str, default: int
) -> int:
    if key not in table:
        return default
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise _config_invalid(field, value, f"{field} 必须是整数")
    return value


def _read_str_tuple(
    table: Mapping[str, Any], key: str, field: str, default: tuple[str, ...]
) -> tuple[str, ...]:
    if key not in table:
        return default
    value = table[key]
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise _config_invalid(field, value, f"{field} 必须是字符串数组")
    return tuple(value)


def config_from_dict(data: Mapping[str, Any], *, base: AppConfig | None = None) -> AppConfig:
    if not isinstance(data, Mapping):
        raise ConfigError("配置根节点必须是表", code="CONFIG_INVALID")
    defaults = base or default_config()
    paths_table = _table(data, "paths")
    run_table = _table(data, "run")
    limits_table = _table(data, "limits")

    config = AppConfig(
        paths=PathsConfig(
            target_dir=_read_str(
                paths_table, "target_dir", "paths.target_dir", defaults.paths.target_dir
            ),
            extract_dir=_read_str(
                paths_table, "extract_dir", "paths.extract_dir", defaults.paths.extract_dir
            ),
            recent_target_dirs=_read_str_tuple(
                paths_table,
                "recent_target_dirs",
                "paths.recent_target_dirs",
                defaults.paths.recent_target_dirs,
            ),
            recent_extract_dirs=_read_str_tuple(
                paths_table,
                "recent_extract_dirs",
                "paths.recent_extract_dirs",
                defaults.paths.recent_extract_dirs,
            ),
        ),
        run=RunConfig(
            performance_tier=_read_str(
                run_table,
                "performance_tier",
                "run.performance_tier",
                defaults.run.performance_tier,
            ),
            deep_enabled=_read_bool(
                run_table, "deep_enabled", "run.deep_enabled", defaults.run.deep_enabled
            ),
            budget_seconds=_read_int(
                run_table,
                "budget_seconds",
                "run.budget_seconds",
                defaults.run.budget_seconds,
            ),
            nested_policy=_read_str(
                run_table,
                "nested_policy",
                "run.nested_policy",
                defaults.run.nested_policy,
            ),
            self_check=_read_bool(
                run_table,
                "self_check",
                "run.self_check",
                defaults.run.self_check,
            ),
            engine=_read_str(
                run_table,
                "engine",
                "run.engine",
                defaults.run.engine,
            ),
        ),
        limits=LimitsConfig(
            password_db_hot_cap=_read_int(
                limits_table,
                "password_db_hot_cap",
                "limits.password_db_hot_cap",
                defaults.limits.password_db_hot_cap,
            ),
            log_keep_runs=_read_int(
                limits_table,
                "log_keep_runs",
                "limits.log_keep_runs",
                defaults.limits.log_keep_runs,
            ),
            log_max_file_mb=_read_int(
                limits_table,
                "log_max_file_mb",
                "limits.log_max_file_mb",
                defaults.limits.log_max_file_mb,
            ),
        ),
    )
    return validate_config(config)


def load_config(path: Path | str | None = None) -> AppConfig:
    target = Path(path) if path is not None else default_config_path()
    if not target.exists():
        raise ConfigError(
            "配置文件不存在",
            code="CONFIG_NOT_FOUND",
            details={"path": str(target)},
        )
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise ConfigError(
            "配置文件读取失败",
            code="CONFIG_READ_FAILED",
            details={"path": str(target), "error": str(exc)},
        ) from exc
    try:
        text = raw.decode("utf-8")
        data = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(
            "配置文件损坏，未覆盖原文件",
            code="CONFIG_CORRUPT",
            details={"path": str(target), "error": str(exc)},
        ) from exc
    return config_from_dict(data)


def load_or_create_config(
    path: Path | str | None = None,
    *,
    target_dir: str | None = None,
    extract_dir: str | None = None,
) -> AppConfig:
    target = Path(path) if path is not None else default_config_path()
    if target.exists():
        return load_config(target)
    config = default_config()
    if target_dir is not None or extract_dir is not None:
        config = replace(
            config,
            paths=PathsConfig(
                target_dir=target_dir if target_dir is not None else config.paths.target_dir,
                extract_dir=extract_dir if extract_dir is not None else config.paths.extract_dir,
            ),
        )
    config = validate_config(config)
    save_config(config, target)
    return config


def _validate_single_directory(
    value: str, label: str
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if not value:
        errors.append(f"{label} 未设置")
        return errors, warnings
    path = Path(value)
    length = len(str(path))
    if length >= LONG_PATH_ERROR_THRESHOLD:
        errors.append(f"{label} 路径过长（{length} 字符），请改用短路径")
    elif length >= LONG_PATH_WARN_THRESHOLD:
        warnings.append(f"{label} 路径较长（{length} 字符），建议改用短路径")
    if not path.exists():
        errors.append(f"{label} 不存在：{value}")
        return errors, warnings
    if not path.is_dir():
        errors.append(f"{label} 不是目录：{value}")
        return errors, warnings
    probe = path / f".archrecover_write_test_{os.getpid()}"
    try:
        probe.write_bytes(b"ok")
        probe.unlink()
    except OSError as exc:
        errors.append(f"{label} 不可写：{value}（{exc}）")
    try:
        usage = shutil.disk_usage(path)
        if usage.free <= 0:
            errors.append(f"{label} 所在磁盘无剩余空间：{value}")
    except OSError as exc:
        errors.append(f"{label} 剩余空间无法读取：{value}（{exc}）")
    return errors, warnings


def validate_directories(config: AppConfig) -> PathValidationResult:
    errors: list[str] = []
    warnings: list[str] = []
    for label, value in (
        ("目标目录", config.paths.target_dir),
        ("解压目录", config.paths.extract_dir),
    ):
        item_errors, item_warnings = _validate_single_directory(value, label)
        errors.extend(item_errors)
        warnings.extend(item_warnings)
    return PathValidationResult(errors=tuple(errors), warnings=tuple(warnings))


def check_script_dir_warning(
    base_dir: Path | str | None = None,
    *,
    threshold: int = LONG_SCRIPT_DIR_THRESHOLD,
) -> str | None:
    path = Path(base_dir) if base_dir is not None else default_config_path().parent
    length = len(str(path))
    if length > threshold:
        return f"脚本目录路径过长（{length} 字符），建议搬到更短的路径（如 D:\\Deciphering\\）：{path}"
    return None


def first_run_setup(
    path: Path | str | None = None,
    *,
    target_dir: str | None = None,
    extract_dir: str | None = None,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
) -> AppConfig:
    target = Path(path) if path is not None else default_config_path()
    if target.exists():
        return load_config(target)
    if target_dir is None or extract_dir is None:
        print_fn("首次运行配置：请填写目标目录和解压目录。")
        if target_dir is None:
            target_dir = _prompt_directory(
                "目标目录", target_dir, input_fn=input_fn, print_fn=print_fn
            )
        if extract_dir is None:
            extract_dir = _prompt_directory(
                "解压目录", extract_dir, input_fn=input_fn, print_fn=print_fn
            )
    return load_or_create_config(target, target_dir=target_dir, extract_dir=extract_dir)


def _prompt_directory(
    label: str,
    preset: str | None,
    *,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
) -> str:
    value = preset
    while True:
        if value is None:
            try:
                value = input_fn(f"{label}: ").strip()
            except EOFError as exc:
                raise ConfigError(
                    f"首次运行未提供{label}",
                    code="CONFIG_FIRST_RUN_ABORTED",
                ) from exc
        errors, warnings = _validate_single_directory(value, label)
        for warning in warnings:
            print_fn(f"警告：{warning}")
        if not errors:
            return value
        for error in errors:
            print_fn(f"无效：{error}")
        value = None


_OVERRIDE_ALIASES: dict[str, tuple[str, str]] = {
    "target_dir": ("paths", "target_dir"),
    "extract_dir": ("paths", "extract_dir"),
    "performance_tier": ("run", "performance_tier"),
    "deep_enabled": ("run", "deep_enabled"),
    "budget_seconds": ("run", "budget_seconds"),
    "nested_policy": ("run", "nested_policy"),
    "self_check": ("run", "self_check"),
    "engine": ("run", "engine"),
    "password_db_hot_cap": ("limits", "password_db_hot_cap"),
    "log_keep_runs": ("limits", "log_keep_runs"),
    "log_max_file_mb": ("limits", "log_max_file_mb"),
}


def _flatten_overrides(overrides: Mapping[str, Any] | Any) -> dict[str, Any]:
    if overrides is None:
        return {}
    if hasattr(overrides, "__dict__") and not isinstance(overrides, Mapping):
        overrides = vars(overrides)
    if not isinstance(overrides, Mapping):
        raise ConfigError("命令行覆盖必须是映射或 Namespace", code="CONFIG_INVALID")
    flat: dict[str, Any] = {}
    for key, value in overrides.items():
        if value is None:
            continue
        if isinstance(value, Mapping):
            for sub_key, sub_value in value.items():
                if sub_value is not None:
                    flat[f"{key}.{sub_key}"] = sub_value
        else:
            flat[str(key)] = value
    return flat


def apply_cli_overrides(
    config: AppConfig, overrides: Mapping[str, Any] | Any
) -> AppConfig:
    """返回覆盖后的新配置；只影响本次运行，不写回文件。"""
    flat = _flatten_overrides(overrides)
    sections: dict[str, dict[str, Any]] = {"paths": {}, "run": {}, "limits": {}}
    for key, value in flat.items():
        if key in _OVERRIDE_ALIASES:
            section, name = _OVERRIDE_ALIASES[key]
        elif "." in key:
            section, name = key.split(".", 1)
            if section not in sections:
                continue
            if name not in _OVERRIDE_ALIASES or _OVERRIDE_ALIASES[name][0] != section:
                valid_names = {
                    alias_name
                    for alias_name, (alias_section, _) in _OVERRIDE_ALIASES.items()
                    if alias_section == section
                }
                if name not in valid_names:
                    continue
        else:
            continue
        sections[section][name] = value
    new_config = AppConfig(
        paths=replace(config.paths, **sections["paths"]),
        run=replace(config.run, **sections["run"]),
        limits=replace(config.limits, **sections["limits"]),
    )
    return validate_config(new_config)


__all__ = [
    "AppConfig",
    "PathsConfig",
    "RunConfig",
    "LimitsConfig",
    "PathValidationResult",
    "DEFAULT_CONFIG_FILENAME",
    "default_config",
    "default_config_path",
    "validate_config",
    "serialize_config",
    "save_config",
    "load_config",
    "load_or_create_config",
    "config_from_dict",
    "validate_directories",
    "check_script_dir_warning",
    "first_run_setup",
    "apply_cli_overrides",
]
