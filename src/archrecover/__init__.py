"""archrecover 包入口。"""

from __future__ import annotations

__version__ = "0.1.0"


def main(argv: list[str] | None = None) -> int:
    """薄入口转调 CLI 骨架。"""
    from .cli import main as cli_main

    return cli_main(argv)


__all__ = ["__version__", "main"]
