#!/usr/bin/env python3
"""One-command zero-pip installer for kvkk-ai-guard (Antigravity + Claude Code)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from kvkk_ai_guard.cli import main

if __name__ == "__main__":
    args = sys.argv[1:] or ["install"]
    raise SystemExit(main(args))
