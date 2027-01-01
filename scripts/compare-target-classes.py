#!/usr/bin/env python3
"""Show the target class of each component of a run before and after today's rules. Reads the run, calls no model."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src")]

from appsec_review.reporting.target_classes import main

if __name__ == "__main__":
    raise SystemExit(main())
