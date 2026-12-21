"""发布包构建：代码、空 pass/inbox 说明、tools 完整包、许可证、README。"""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .tool_manifest import PROJECT_ROOT

PASS_README = """# pass/ 用户密码本

把任意多个 UTF-8 .txt 文件放在此目录，一行一个密码。
保留行首行尾空格；空行跳过；非法 UTF-8 行会计数并警告。
默认轮次只读取本目录，不读取 inbox/ 或合并密码库。
内容不提交进 git。
"""

INBOX_README = """# inbox/ 用户下载字典

用户自行下载的字典放在此目录；脚本不会自动下载。
默认轮次不读取本目录，只有显式 --deep 才会解析并入库。
内容不提交进 git。
"""

_STORE_SUFFIXES = {".7z", ".zip", ".gz", ".xz", ".zst", ".exe", ".dll", ".pyd", ".png", ".jpg"}


@dataclass(frozen=True, slots=True)
class ReleaseInfo:
    path: Path
    size_bytes: int
    sha256: str
    file_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "file_count": self.file_count,
        }


def _add_file(archive: zipfile.ZipFile, source: Path, arcname: str) -> None:
    if source.is_symlink() or not source.is_file():
        return
    if "__pycache__" in source.parts or source.suffix in (".pyc", ".pyo"):
        return
    compression = (
        zipfile.ZIP_STORED
        if source.suffix.lower() in _STORE_SUFFIXES
        else zipfile.ZIP_DEFLATED
    )
    archive.write(source, arcname, compress_type=compression)


def build_release(
    dest_zip: Path | str | None = None,
    *,
    root: Path | str | None = None,
) -> ReleaseInfo:
    project_root = Path(root) if root is not None else PROJECT_ROOT
    destination = (
        Path(dest_zip)
        if dest_zip is not None
        else project_root / ("archrecover-" + __version__ + "-win64.zip")
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        destination.unlink()
    prefix = "archrecover/"
    count = 0
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for filename in ("archrecover.py", "README.md"):
            _add_file(archive, project_root / filename, prefix + filename)
            count += 1
        for directory_name in ("src", "tests", "fixtures", "docs"):
            base = project_root / directory_name
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*"), key=lambda item: str(item).lower()):
                if path.is_file():
                    arcname = prefix + path.relative_to(project_root).as_posix()
                    _add_file(archive, path, arcname)
                    count += 1
        tools_dir = project_root / "tools"
        if tools_dir.is_dir():
            for path in sorted(tools_dir.rglob("*"), key=lambda item: str(item).lower()):
                if path.is_file():
                    arcname = prefix + path.relative_to(project_root).as_posix()
                    _add_file(archive, path, arcname)
                    count += 1
        archive.writestr(prefix + "pass/README.txt", PASS_README)
        archive.writestr(prefix + "inbox/README.txt", INBOX_README)
        archive.writestr(prefix + "data/", b"")
        archive.writestr(prefix + "logs/", b"")
        archive.writestr(
            prefix + "RELEASE_INFO.txt",
            "archrecover " + __version__ + "\nbuilt_at=" + datetime.now(timezone.utc).isoformat() + "\n",
        )
        count += 5
    data = destination.read_bytes()
    return ReleaseInfo(
        path=destination,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest().upper(),
        file_count=count,
    )


__all__ = ["PASS_README", "INBOX_README", "ReleaseInfo", "build_release"]
