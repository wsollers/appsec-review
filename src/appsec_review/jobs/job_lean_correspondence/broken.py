"""Inputs that broke an earlier text of a description, and whether the text in its place allows their calls.

A contradiction ends once the description says something else. The correction can be wrong as well, so the function
runs the same input again and the calls are checked against the new text. Until they were, no finding is refuted
with it.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
import json
from typing import Any

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import (
    ComparedPart,
    input_sha256,
    needed,
    open_inputs,
    rewritten,
    told,
)
from appsec_review.lean.determination.model import DescriptionTests, RepeatedInput
from appsec_review.lean.extract.inventory import printable

from .described import Described

#: The saved inputs for one description, each with the numbers of the calls that broke the old text.
Inputs = Mapping[str, Collection[int]]


def broken_inputs(state: DecisionState, rows: Mapping[str, Described],
                  earlier: Iterable[DescriptionTests]) -> dict[str, dict[str, dict[str, set[int]]]]:
    """The inputs that each function has to run again for a description, by function and assumption ID.

    ``earlier`` has the tests of earlier rounds of any contract."""
    found: dict[str, dict[str, dict[str, set[int]]]] = {}
    texts = {name: row.assumption for name, row in rows.items()}
    for tests in earlier:
        names = [name for name in rewritten(tests, state.contract, texts) if rows[name].outside is not None]
        for item in tests.contradictions if names else ():
            function = state.manifest.function(item.function_id)
            if item.case is None or function is None or not function.modeled:
                continue
            for name in needed(state.manifest, item.function_id, names):
                inputs = found.setdefault(item.function_id, {}).setdefault(name, {})
                inputs.setdefault(item.case, set()).add(item.call)
    return found


@dataclass(frozen=True)
class Replay:
    """What a comparison saw with one saved input. ``calls`` has the assumption ID, number, result and reason of each
    check, and ``why`` says why there may be none. ``ended`` says that the code and its model ran to the same end."""

    calls: tuple[tuple[str, int, str, str], ...]
    why: str
    ended: bool = False

    def answer(self, digest: str, assumption_id: str, broke: Collection[int]) -> RepeatedInput:
        """Whether this shows if the description allows the calls that broke its old text, and why not.

        A call that the new text says nothing about is fine, because then no proof can use it. ``broke`` has the
        numbers of the calls. An earlier call of the same function says nothing about them."""
        for number in sorted(broke):
            found = next(((result, why) for name, call, result, why in self.calls
                          if name == assumption_id and call >= number), None)
            if found is None:
                return RepeatedInput(digest, "the input led to no such call that could be checked"
                                     + (f": {self.why}" if self.why else ""), self.ended)
            if found[0] == "undecided":
                return RepeatedInput(digest, f"the call could not be judged: {found[1]}")
        return RepeatedInput(digest)


def replays(transcript: str) -> dict[str, Replay]:
    """The saved inputs that a comparison ran, by the digest of the input."""
    found = {}
    for line in transcript.splitlines():
        # The other lines can be long, and there can be thousands.
        if '"again":' in line:
            row = json.loads(line)
            found[row["again"]] = Replay(tuple((name, call, result, seen) for name, call, result, _, seen
                                               in row.get("calls", ())), row.get("why", ""),
                                         row.get("result") in ("value", "error"))
    return found


def answers(assumption_id: str, inputs: Inputs, ran: Mapping[str, Replay]) -> tuple[RepeatedInput, ...]:
    """What the comparison says about each input that broke an earlier text of the description."""
    found = {digest: ran[digest].answer(digest, assumption_id, calls) if digest in ran
             else RepeatedInput(digest, "the comparison did not report on the input")
             for case, calls in inputs.items() for digest in (input_sha256(case),)}
    return tuple(found[digest] for digest in sorted(found))


def open_gaps(parts: Iterable[ComparedPart], earlier: Iterable[DescriptionTests], unit_id: str) -> list[dict[str, Any]]:
    """A gap for the calls that don't show whether a corrected description is right."""
    return [producer_gap(GapCode.PRODUCER_REPORTED_GAP, printable(text, 2000), unit_id=unit_id, scope_id=name)
            for name, text in told(row for rows in open_inputs(parts, earlier).values() for row in rows)]
