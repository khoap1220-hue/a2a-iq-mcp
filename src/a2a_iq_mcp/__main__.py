"""Module entrypoint for `python -m a2a_iq_mcp`."""

from __future__ import annotations

import os
import sys

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from .cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
