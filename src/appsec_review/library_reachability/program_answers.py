"""Optional second opinion: does the shared reachability core show untrusted input at a vulnerable function?

A program store holds the calls of the whole program from its source, input functions included. "Not reachable" there never
makes a result better here, because the store covers only one build.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import json
from pathlib import Path

Place = tuple[str, int]


def ask(stores: Sequence[Path], places: Iterable[Place], folder: Path, progress: Callable[..., None] | None = None) -> dict[Place, dict]:
    """The core's answer for each source line."""
    from appsec_review.reachability.query import query  # The core needs Unix, so it is loaded only when there is a store.

    wanted = sorted(set(places))
    if not stores or not wanted:
        return {}
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / "program-answers.jsonl"
    query(stores, [{"path": path, "line": line} for path, line in wanted], output, cache=folder, progress=progress)
    with output.open(encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    output.unlink()
    return {place: {"result": row["result"], "basis": row["basis"], "reasons": row["reasons"], "path": place[0], "line": place[1],
                    "program_sha256": [build["program_sha256"] for build in row["builds"]]}
            for place, row in zip(wanted, rows, strict=True)}


def best(answers: Iterable[dict | None]) -> dict | None:
    """The answer for a set of functions: one that is reachable is enough."""
    known = [item for item in answers if item is not None]
    return min(known, key=lambda item: (item["result"] != "reachable", item["path"], item["line"]), default=None)
