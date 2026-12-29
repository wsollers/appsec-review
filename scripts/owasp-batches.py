#!/usr/bin/env python3
"""List the batches of an OWASP control assessment attempt with what each one asks. Reads the attempt, calls no model."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src")]

from appsec_review.reporting.owasp_batches import main

if __name__ == "__main__":
    raise SystemExit(main())
