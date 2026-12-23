"""The saved run that every Lean job continues from, as the shared settings name it."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from appsec_review.lean.determination.bundle import INDEX_NAME, RoundBundle, load_bundle
from appsec_review.lean.determination.run_record import RUN_NAME, SavedRun, load_run, previous_parts

from .settings import ModelGenerationSettings


def load_previous(settings: ModelGenerationSettings, locate: Callable[[str], Path],
                  ) -> tuple[SavedRun | None, tuple[RoundBundle, ...]]:
    """The run record and the round of each contract, once it is certain that no claim is left out.

    ``locate`` turns a configured path into a file or folder. Nothing looks for a newer round.
    """
    def folder(path: str, index: str) -> Path:
        found = locate(path)
        return found.parent if found.name == index else found

    configured = settings.previous_run
    run = load_run(folder(configured.path, RUN_NAME), configured.sha256) if configured else None
    rounds = []
    for row in settings.previous_rounds:
        bundle = load_bundle(folder(row.path, INDEX_NAME), row.sha256)
        if bundle.contract_id != row.contract_id:
            raise ValueError(f"the previous round configured for {row.contract_id} is about component "
                             f"{bundle.contract_id}")
        rounds.append(bundle)
    previous_parts(run, rounds)
    return run, tuple(rounds)
