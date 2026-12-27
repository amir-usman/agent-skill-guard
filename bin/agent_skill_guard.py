#!/usr/bin/env python3
"""Clone-and-run entry point: python3 bin/agent_skill_guard.py check ./skill"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent_skill_guard.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
