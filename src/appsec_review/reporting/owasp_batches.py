"""List the batches of an OWASP control assessment attempt with what each one asks. Reads the attempt, calls no model."""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
import json
from pathlib import Path
from typing import Any

from appsec_review.storage import run_folder
from appsec_review.storage.whole_file import read_file_text

JOB = "job_owasp_control_assessment"
WORK, PACKAGES = "validation-work.json", "finding-packages.json"


def documents(run: Path, attempt: str | None = None) -> Path:
    """The documents of the named attempt, or of the newest one that got as far as its batches."""
    found = [path.parent for path in (run / "jobs" / JOB).glob(f"*/{attempt or 'attempt_*'}/out/owasp_documents/{WORK}")]
    if not found:
        raise ValueError(f"{run} has no {attempt or 'attempt'} of {JOB} with a list of batches")
    return max(found, key=lambda path: path.parts[-3])


def _read(path: Path) -> Any:
    return json.loads(read_file_text(path))


def _asked(packages: Sequence[Mapping[str, Any]]) -> Counter[str]:
    """Per control how many questions go to a model."""
    asked: Counter[str] = Counter()
    for package in packages:
        asked[package["control"]["id"]] += sum(bool(item.get("supported")) for item in package["proof_obligations"])
    return +asked


def lines(folder: Path) -> Iterator[str]:
    batches = _read(folder / WORK)["batches"]
    yield f"{folder.parts[-3]}: {len(batches)} batches"
    if not (folder / PACKAGES).is_file():
        yield "The attempt stopped before its questions were made, so only the rows of each batch are known."
        for batch in batches:
            yield f"{batch['batch_id']}  {len(batch['row_ids'])} rows  {batch['domain']}  {' '.join(batch['component_ids'])}"
        return
    packages = _read(folder / PACKAGES)["batches"]
    asked = {batch["batch_id"]: _asked(packages.get(batch["batch_id"], ())) for batch in batches}
    ready = sorted((name for name in asked if asked[name]), key=lambda name: (-asked[name].total(), name))
    yield f"{sum(found.total() for found in asked.values())} questions in {len(ready)} batches; the others have nothing to ask"
    for name in ready:
        yield f"{name}  {asked[name].total()} questions  " + " ".join(
            f"{control}:{count}" for control, count in sorted(asked[name].items()))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="owasp-batches", description=__doc__)
    parser.add_argument("--run", type=run_folder, required=True, help="run directory, e.g. runs/2026-11-15-0005")
    parser.add_argument("--attempt", help="e.g. attempt_0003; default: the newest one with a list of batches")
    options = parser.parse_args(argv)
    try:
        folder = documents(options.run, options.attempt)
    except ValueError as error:
        parser.error(str(error))
    print("\n".join(lines(folder)))
    return 0
