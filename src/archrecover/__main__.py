"""支持 python -m archrecover 调用包内 main。"""

from __future__ import annotations

from . import main


if __name__ == "__main__":
    raise SystemExit(main())
