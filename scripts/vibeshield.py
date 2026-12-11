#!/usr/bin/env python3
"""Entry point for running VibeShield straight from the skill folder.

Usage: python3 scripts/vibeshield.py audit <path>
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vibeshield.cli import main

if __name__ == "__main__":
    sys.exit(main())
