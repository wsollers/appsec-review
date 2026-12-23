#!/usr/bin/env python3
"""Name a pipeline run in the evaluation registry before it starts, after checking its contracts.

The rules are in docs/processes/formalization-value-evaluation.md.
"""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src")]

from appsec_review.reporting.formalization_entries import main

if __name__ == "__main__":
    raise SystemExit(main())
