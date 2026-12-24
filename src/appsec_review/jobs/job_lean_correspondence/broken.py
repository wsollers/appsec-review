"""Inputs that broke an earlier text of a description, and whether the text in its place allows their calls.

A contradiction ends once the description says something else. The correction can be wrong as well, so the function
runs the same input again and the calls are checked against the new text.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
import hashlib
import json
from typing import Any

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import checkable_descriptions, needed, replaces, rewritten
from appsec_review.lean.determination.model import Contradiction, DescriptionTests, ModelManifest
from appsec_review.lean.extract.inventory import printable

from .described import Described

#: The saved inputs for one description, each with the numbers of the calls that broke the old text.
Inputs = Mapping[str, Collection[int]]
#: How many inputs a gap names.
_NAMED = 20


def input_sha256(case: str) -> str:
    return hashlib.sha256(case.encode()).hexdigest()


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
    check, and ``why`` says why there may be none."""

    calls: tuple[tuple[str, int, str, str], ...]
    why: str

    def problem(self, assumption_id: str, broke: Collection[int]) -> str | None:
        """Why this doesn't show whether the description allows the calls that broke its old text, or None if it does.

        A call that the new text says nothing about is fine, because then no proof can use it. ``broke`` has the
        numbers of the calls. An earlier call of the same function says nothing about them."""
        for number in sorted(broke):
            found = next(((result, why) for name, call, result, why in self.calls
                          if name == assumption_id and call >= number), None)
            if found is None:
                return "the input led to no such call that could be checked" + (f": {self.why}" if self.why else "")
            if found[0] == "undecided":
                return f"the call could not be judged: {found[1]}"
        return None


def replays(transcript: str) -> dict[str, Replay]:
    """The saved inputs that a comparison ran, by the digest of the input."""
    found = {}
    for line in transcript.splitlines():
        # The other lines can be long, and there can be thousands.
        if '"again":' in line:
            row = json.loads(line)
            found[row["again"]] = Replay(tuple((name, call, result, seen) for name, call, result, _, seen
                                               in row.get("calls", ())), row.get("why", ""))
    return found


@dataclass(frozen=True)
class Checked:
    """What one contract says now, and the tests of it that this round has."""

    contract: ComponentContract
    manifest: ModelManifest
    tests: Collection[DescriptionTests]


@dataclass(frozen=True)
class _Open:
    """A call that broke the old text of ``name``, for a text that takes its place."""

    name: str
    sha256: str
    item: Contradiction


def open_inputs(earlier: Iterable[DescriptionTests], parts: Collection[Checked], unit_id: str) -> list[dict[str, Any]]:
    """A gap for the inputs that don't show whether a corrected description is right. They block nothing."""
    modeled = {row.function_id for part in parts for row in part.manifest.functions if row.modeled}
    now: dict[str, list[DescriptionTests]] = {}
    for tests in (row for part in parts for row in part.tests):
        if tests.basis is not None:
            now.setdefault(tests.basis.description_sha256, []).append(tests)
    groups: dict[tuple[str, str, str], set[str]] = {}
    for row in dict.fromkeys(_replaced(earlier, parts)):
        digest = "" if row.item.case is None else input_sha256(row.item.case)
        why = _why_open(row, digest, now.get(row.sha256, ()), modeled)
        if why is not None:
            groups.setdefault((row.name, row.item.function_id, why), set()).add(digest[:12])
    gaps = []
    for (name, function_id, why), digests in sorted(groups.items()):
        named = sorted(digests - {""})
        more = f" and {len(named) - _NAMED} more" if len(named) > _NAMED else ""
        inputs = f"inputs {', '.join(named[:_NAMED])}{more}: " if named else ""
        gaps.append(producer_gap(GapCode.PRODUCER_REPORTED_GAP, printable(
            f"calls of {function_id} broke an earlier text of {name}, and nothing shows whether the text in its place "
            f"allows them: {inputs}{why}", 2000), unit_id=unit_id, scope_id=name))
    return gaps


def _replaced(earlier: Iterable[DescriptionTests], parts: Collection[Checked]) -> Iterator[_Open]:
    texts = [(part.contract, checkable_descriptions(part.contract, part.manifest)) for part in parts]
    for tests in earlier:
        for contract, described in texts:
            for name, sha256 in rewritten(tests, contract, described).items():
                if replaces(tests, contract, described[name]):
                    yield from (_Open(name, sha256, item) for item in tests.contradictions)


def _why_open(row: _Open, digest: str, tests: Collection[DescriptionTests], modeled: Collection[str]) -> str | None:
    if row.item.case is None:
        return "the input was not kept, so the call counts against the new text as well"
    if any(again.input_sha256 == digest and again.problem is None for one in tests for again in one.repeated):
        return None
    own = [one for one in tests if one.basis is not None and one.basis.function_id == row.item.function_id]
    whys = [again.problem for one in own for again in one.repeated if again.input_sha256 == digest and again.problem]
    whys += [one.not_run for one in own if one.not_run]
    if whys:
        return whys[0]
    if own:
        return "the input did not run again"
    return "the function no longer calls it" if row.item.function_id in modeled else "no compared model has the function"
