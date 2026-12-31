"""The places in the source that verifiers and judges cited for an issue, each with what its author said about the issue.

A verifier that rejected the issue also cites the code that it read. So a citation alone doesn't say that the issue is
there. What counts is the author's own answer, which stands in its receipt, or in the ledger for a judge.
``shown_places`` decides what a report shows of this.

Damaged content costs only what it belongs to, and is named in ``gaps``. A fault of the machine is raised.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, NamedTuple

from appsec_review.machine_faults import raise_machine_fault

from .models import JudgeVerdictValue, Role
from .verifier_models import normalized_model
from .verifier_pair import _LOCATED, CONFIRMING_DISPOSITIONS, REJECTING_DISPOSITIONS, VerifierResult

_WHOLE_FILES = frozenset({"source_file", "review_context_file", "tool_observation"})
_EXACT_KINDS = frozenset({"sink_site", "call_site", "range_fact", "guard_fact"})
_JUDGED = {JudgeVerdictValue.RED_CORRECT: VerifierResult.CONFIRM, JudgeVerdictValue.BLUE_CORRECT: VerifierResult.REJECT}
_BEST_FIRST = (VerifierResult.CONFIRM, VerifierResult.UNDECIDED, VerifierResult.REJECT)
#: A content fault of a file or row. Anything else is an error in our code and is raised.
DAMAGE = (KeyError, TypeError, ValueError, AttributeError)

Results = Mapping[str, VerifierResult]
Span = tuple[str, int, int]


class Citation(NamedTuple):
    """The best answer of those that cited the place, and who gave it: a judge, which verifiers, and the kind of entity."""

    result: VerifierResult
    kind: int
    judged: bool
    cells: frozenset[str]


Cited = Mapping[Span, Citation]


class Answer(NamedTuple):
    disposition: str
    model: str


def cited_places(relations: Iterable[Mapping[str, Any]], verifiers: Results, judges: Results | None = None) -> Cited:
    """The places of the defect that verifiers or judges cited, by path and lines.

    ``verifiers`` and ``judges`` have the answer of each cell. A finder's citation doesn't count, nor does one of a whole file.
    """
    found: dict[Span, Citation] = {}
    for row in relations:
        judged = row.get("provenance") == Role.ADJUDICATION_JUDGE
        cell = str(row.get("producing_cell_id") or "")
        result = ((judges or {}) if judged else verifiers).get(cell)
        if (result is None or row.get("predicate") != "affected_construct" or row.get("kind") != "supports"
                or row.get("entity_kind") in _WHOLE_FILES):
            continue
        match = _LOCATED.match(str(row.get("locator") or ""))
        if match is None:
            continue
        key = match["path"], int(match["start"]), int(match["end"])
        kind = 0 if row.get("entity_kind") in _EXACT_KINDS else 1 if row.get("entity_kind") == "ast_node" else 2
        new, known = Citation(result, kind, judged, frozenset(() if judged else (cell,))), found.get(key)
        if known is None or _BEST_FIRST.index(result) < _BEST_FIRST.index(known.result):
            found[key] = new
        elif result is known.result:
            found[key] = Citation(result, min(kind, known.kind), judged or known.judged, known.cells | new.cells)
    return found


def results_of(answers: Mapping[str, Answer | None]) -> dict[str, VerifierResult]:
    """What each verifier cell of one issue said. None is a cell without a readable answer.

    A model that both confirmed and rejected the issue looked at it twice. Which look was the last isn't recorded with
    the answers, so neither of them counts as a confirmation.
    """
    found = {cell: VerifierResult.UNDECIDED if answer is None or not answer.disposition else
             VerifierResult.CONFIRM if answer.disposition in CONFIRMING_DISPOSITIONS else
             VerifierResult.REJECT if answer.disposition in REJECTING_DISPOSITIONS else VerifierResult.UNDECIDED
             for cell, answer in answers.items()}
    said: dict[str, set[VerifierResult]] = defaultdict(set)
    for cell, answer in answers.items():
        if answer is not None:
            said[answer.model].add(found[cell])
    return {cell: VerifierResult.UNDECIDED if (answer := answers[cell]) is not None
            and {VerifierResult.CONFIRM, VerifierResult.REJECT} <= said[answer.model] else result
            for cell, result in found.items()}


class Citations:
    """Reads the citations of a review's ledger (``projection``) and of the findings that the club added."""

    def __init__(self) -> None:
        self.by_claim: dict[str, dict[Span, Citation]] = {}
        self.gaps: dict[str, list[str]] = {}    # by claim, "" for what belongs to no claim

    def _gap(self, claim_id: str, text: str) -> None:
        if text not in self.gaps.setdefault(claim_id, []):
            self.gaps[claim_id].append(text)

    def _add(self, claim_id: str, cited: Cited) -> None:
        self.by_claim.setdefault(claim_id, {}).update(cited)

    def _relations(self, claim_id: str, rows: Any) -> list[Mapping[str, Any]]:
        """The sound rows that cite a place of the defect."""
        whole = rows if isinstance(rows, list) else []
        sound = [row for row in whole if isinstance(row, Mapping) and all(
            isinstance(row.get(name), (str, type(None))) for name in ("predicate", "kind", "entity_kind", "provenance"))]
        if len(sound) < len(whole) or not isinstance(rows, (list, type(None))):
            self._gap(claim_id, "a citation of a verifier or judge is damaged, a place that it named may be missing")
        return [row for row in sound if row.get("predicate") == "affected_construct"]

    def read_ledger(self, projection: Any, attempt: Path) -> None:
        """``attempt`` is the root of the review's attempt, where the receipts of its cells are."""
        parts = [projection.get(name) or {} for name in ("relations", "cells", "judge_verdicts")] if isinstance(
            projection, Mapping) else [None]
        if not all(isinstance(part, Mapping) for part in parts):
            self._gap("", "the claim ledger can't be read, no place that a verifier or judge cited is shown")
            return
        relations, cells, verdicts = parts
        for claim_id, rows in relations.items():
            cited = self._relations(claim_id, rows)
            wanted = {str(row.get("producing_cell_id") or "") for row in cited}
            answers: dict[str, Answer | None] = {}
            for cell in sorted(wanted & cells.keys()):
                try:
                    [row] = cells[cell]
                    if row["role"] != Role.INDEPENDENT_VERIFIER:
                        continue
                    answers[cell] = _receipt(attempt / "cells" / cell / f"attempt-{int(row['attempts'])}.json",
                                             str(row["receipt_sha256"])) if row["status"] == "succeeded" else None
                except (*DAMAGE, OSError) as exc:
                    raise_machine_fault(exc)
                    answers[cell] = None
                    self._gap(claim_id, "the answer of a verifier can't be read, so its places don't count as verified")
            judges: dict[str, VerifierResult] = {}
            try:
                judges = {str(row["cell_id"]): _JUDGED.get(row["verdict"], VerifierResult.UNDECIDED)
                          for row in verdicts.get(claim_id) or ()}
            except DAMAGE:
                self._gap(claim_id, "the verdict of a judge is damaged, so its places don't count as verified")
            self._add(claim_id, cited_places(cited, results_of(answers), judges))

    def read_club(self, files: Mapping[str, Path]) -> None:
        """``files`` are those of the club's verification by name. Only its verifiers' citations are in the promoted relations."""
        for name, path in sorted(files.items()):
            if not name.startswith("promoted/relations/") or not name.endswith(".json"):
                continue
            try:
                document = json.loads(path.read_bytes())
                claim_id, rows = document["claim_id"], document["relations"]
                if not isinstance(claim_id, str) or not claim_id:
                    raise ValueError("the relations name no claim")
            except (*DAMAGE, OSError) as exc:
                raise_machine_fault(exc)
                self._gap("", f"{name} of the club's verification is damaged, the places that it cites are missing")
                continue
            cited = self._relations(claim_id, rows)
            answers: dict[str, Answer | None] = {}
            for cell in sorted({str(row.get("producing_cell_id") or "") for row in cited}):
                try:
                    answers[cell] = next(_club_answers(files, cell), None)
                except (*DAMAGE, OSError) as exc:
                    raise_machine_fault(exc)
                    answers[cell] = None
                if answers[cell] is None:
                    self._gap(claim_id, "the answer of a verifier can't be read, so its places don't count as verified")
            self._add(claim_id, cited_places(cited, results_of(answers)))


def _club_answers(files: Mapping[str, Path], cell: str) -> Iterator[Answer]:
    """The given answers of a club cell, the last attempt first."""
    prefix = f"cells/{cell}/attempt-"
    numbers = sorted((int(number) for name in files if name.startswith(prefix)
                      and (number := name[len(prefix):].removesuffix(".json")).isdigit()), reverse=True)
    for number in numbers:
        receipt = json.loads(files[f"{prefix}{number}.json"].read_bytes())
        if receipt["status"] == "succeeded":
            yield _answer(receipt)


@lru_cache(maxsize=16_384)
def _receipt(path: Path, sha256: str) -> Answer:
    """The answer in a receipt that the ledger names. The trackers of a running review ask for the same ones again."""
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != sha256:
        raise ValueError("the receipt isn't the one that the ledger names")
    return _answer(json.loads(content))


def _answer(receipt: Mapping[str, Any]) -> Answer:
    said = (receipt.get("result") or {}).get("proposed_disposition") or (receipt.get("compact_result") or {}).get("disposition")
    if not isinstance(said, (str, type(None))):
        raise ValueError("the receipt has no readable answer")
    return Answer(said or "", normalized_model(str(receipt.get("model") or "")))
