"""Read checked-in configuration the way the loader hands its settings to a job parser."""
from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from appsec_review.config import load_config
from appsec_review.config.timeouts import apply_shared_timeouts, parse_timeouts


def toml_document(path: Path) -> dict[str, Any]:
    """One document with every timeout class name replaced by its seconds."""
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    apply_shared_timeouts(document, parse_timeouts(document.get("timeouts")))
    return document


def profile_settings(root: Path, profile: str, job_id: str) -> dict[str, Any]:
    """The raw settings of one job with the profile applied."""
    config = load_config(root / "appsec-review.toml", profile=profile, overlay="")
    return json.loads(config.resolved_json)["jobs"][job_id]["settings"]
