#!/usr/bin/env python3
"""Standalone zero-install hook runner (works with `python3 -I` directly from git clone)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kvkk_ai_guard.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["hook", *sys.argv[1:]]))
