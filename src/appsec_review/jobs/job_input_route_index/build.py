"""Makes the index of one store, in a process of its own: its memory is limited there and given back at the end."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from appsec_review.jobs.job_program_reachability.build import main
from appsec_review.reachability import input_routes


def build(request: dict[str, Any]) -> dict[str, Any]:
    return input_routes.build(Path(request["store"]), Path(request["output"]))


if __name__ == "__main__":
    raise SystemExit(main(build))
