"""Comparisons that several contracts of one run need, made once.

The same compiled function is often part of more than one contract. Comparing it again gives the same result if the
model, the inputs and the answers of functions outside the model are the same. A contract adds three things to them:
the functions that its conditions name, which callbacks in the inputs can then be, its descriptions of outside
functions, and the compiled functions that get no model. The last ones matter only where a pointer in the inputs can
lead to a function, because everything else about them is in the model. Saved inputs that have to run again are named
by whoever asks. All else comes from the build and the harness.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
import hashlib

from appsec_review.lean.compare.descriptions import applying, lean_modules
from appsec_review.lean.compare.record import Harness
from appsec_review.lean.compare.run import Comparison
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.model import ModelFunction
from appsec_review.lean.determination.outside import Outside
from appsec_review.storage.atomic import canonical_json_sha256

from .broken import Replay, replays
from .described import descriptions, readable

#: The names that the contract gives a function's callbacks, or None for a function that the build doesn't have.
Names = Callable[[ModelFunction], tuple[str, ...] | None]


@dataclass(frozen=True)
class Origin:
    """The contract a comparison was made for. ``folder`` has its transcript."""

    contract_id: str
    folder: str


@dataclass(frozen=True)
class Made:
    """A comparison without its transcript and its cost, which count only where it was made.

    ``ran`` is what the transcript says about saved inputs."""

    result: Comparison
    contract_sha256: str
    origin: Origin
    ran: Mapping[str, Replay] = field(default_factory=dict)


@dataclass
class SharedComparisons:
    """What was compared so far in this run, by what is known about a function before it is compared."""

    made: dict[str, list[Made]] = field(default_factory=dict)

    def for_contract(self, origin: Origin, state: DecisionState, harness: Harness,
                     names: Callable[[], Names]) -> ContractComparisons:
        return ContractComparisons(self.made, origin, state, harness, names)


class ContractComparisons:
    """What one contract can take over, and where it leaves what it compared.

    ``names`` is only called once there is something to look up, because it needs the compiled code.
    """

    def __init__(self, made: dict[str, list[Made]], origin: Origin, state: DecisionState, harness: Harness,
                 names: Callable[[], Names]) -> None:
        self._made, self.origin, self._state, self._harness, self._start = made, origin, state, harness, names

    @cached_property
    def _names(self) -> Names:
        return self._start()

    @cached_property
    def _descriptions(self) -> tuple[list[Outside], frozenset[str]]:
        return readable(descriptions(self._state).values())

    @cached_property
    def _common(self) -> dict[str, object]:
        manifest = self._state.manifest
        return {
            "harness": self._harness.sha256, "inventory": manifest.inventory.sha256,
            "tools": [plain(row) for row in (manifest.translator, manifest.support_library, manifest.lean_toolchain)]}

    def _about(self, row: ModelFunction, again: Iterable[str]) -> str | None:
        names = self._names(row)
        if names is None:
            return None
        return canonical_json_sha256({**self._common, "function": [row.key, row.unit, row.linkage_name],
                                      "model": row.model_sha256, "names": sorted(names),
                                      "again": sorted(hashlib.sha256(text.encode()).hexdigest() for text in again)})

    def _said(self, result: Comparison) -> str:
        """What this contract adds to the comparison of a function. Who else calls an outside function does not matter."""
        known, silent = self._descriptions
        assert result.externals is not None
        rows = sorted((known[n] for n in applying(known, result.externals)), key=lambda row: row.assumption_id)
        boundary = sorted(row.key for row in self._state.manifest.boundary_functions) if result.looked_up else None
        return canonical_json_sha256([[repr(replace(row, callers=())) for row in rows],
                                      lean_modules(range(len(rows)), rows, silent), boundary])

    def find(self, row: ModelFunction, again: Iterable[str] = ()) -> Made | None:
        """``again`` are the saved inputs that the comparison has to have run."""
        if not self._made or (about := self._about(row, again)) is None:
            return None
        return next((made for made in self._made.get(about, ())
                     if self._said(made.result) == made.contract_sha256), None)

    def add(self, row: ModelFunction, result: Comparison, again: Iterable[str] = ()) -> None:
        """Offer a result to other contracts, unless something went wrong that the function may not be to blame for."""
        if result.reason or result.failed or result.externals is None or (about := self._about(row, again)) is None:
            return
        self._made.setdefault(about, []).append(
            Made(replace(result, transcript="", seconds=0.0), self._said(result), self.origin, replays(result.transcript)))
