#!/usr/bin/env python3
"""send_audit.py <target> [--mode ...] [--timeout 900]: same as `python -m redline.cli audit <target>`."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from redline.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["audit", *sys.argv[1:]]))
