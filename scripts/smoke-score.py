#!/usr/bin/env python3
"""Score a completed smoke run: structural checks, and keyed scoring when the user supplies the answer key.

Normal mode writes the smoke score under data/verification/ and optionally renders the scorecard.
--decision-quality writes only external, operator-side JSON and Markdown.
--decision-baseline with both arms' label files adds a paired comparison to that export.
"""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src")]

from appsec_review.reporting.smoke_score import main

if __name__ == "__main__":
    raise SystemExit(main())
