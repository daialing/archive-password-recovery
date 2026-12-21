#!/usr/bin/env python3
"""archrecover 薄入口：只把 src 加入导入路径并转调包内 main。"""

from __future__ import annotations

import sys
from pathlib import Path


def _bootstrap() -> None:
    src_dir = Path(__file__).resolve().parent / "src"
    src_text = str(src_dir)
    if src_text not in sys.path:
        sys.path.insert(0, src_text)


if __name__ == "__main__":
    _bootstrap()
    from archrecover import main

    raise SystemExit(main())
