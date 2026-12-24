"""The saved run that every Lean job continues from, as the shared settings name it."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from appsec_review.lean.determination.bundle import Opened, RoundBundle, load_bundle
from appsec_review.lean.determination.run_record import SavedRun, load_run, previous_parts

from .settings import ModelGenerationSettings


def load_previous(settings: ModelGenerationSettings, locate: Callable[[str], Path],
                  ) -> tuple[SavedRun | None, tuple[RoundBundle, ...]]:
    """The run record and the round of each contract, once it is certain that no claim is left out.

    ``locate`` turns a configured path into a file or folder. Nothing looks for a newer round.
    """
    configured = settings.previous_run
    opened: Opened = {}
    run = load_run(locate(configured.path), configured.sha256, opened) if configured else None
    rounds = []
    for row in settings.previous_rounds:
        bundle = load_bundle(locate(row.path), row.sha256, opened)
        if bundle.contract_id != row.contract_id:
            raise ValueError(f"the previous round configured for {row.contract_id} is about component "
                             f"{bundle.contract_id}")
        rounds.append(bundle)
    previous_parts(run, rounds)
    return run, tuple(rounds)
