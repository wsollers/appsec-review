"""How each finding was decided, what the decision rests on, and what changed since the last round.

The one place that knows the files of the jobs that prove facts and decide claims, and of the job that saves the run. No model of
a later round may see any of it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from appsec_review.jobs.artifacts import (
    LEAN_DETERMINATION_RESULT, LEAN_DETERMINATION_ROUND_ITEMS, LEAN_FACT_PROOF, LEAN_FACT_ROUND_ITEMS,
    LEAN_FACT_STATEMENT, LEAN_MAINTENANCE_ROUND, LEAN_RUN_RECORD, LEAN_UNFROZEN_RESULT,
)
from appsec_review.jobs.job_lean_determination.records import (
    ClaimRow, DeterminationRoundItems, FactRoundItems, FactRow, Step,
)
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.rounds import ClaimMove, MaintenanceRound, RoundItem
from appsec_review.lean.determination.run_record import RUN_NAME, load_run
from appsec_review.lean.determination.vocabulary import ItemKind

from .records import Inputs, Parsed, Row

#: Every artifact with ``DeterminationResult`` records, the later job last, and what is unknown without it.
RESULTS = {
    LEAN_UNFROZEN_RESULT: "it is unknown why findings have no Lean statement",
    LEAN_DETERMINATION_RESULT: "nothing says whether a finding with a statement was confirmed or refuted",
}
#: The parts of a result that say what was found. A part that a decision does not have is left out.
_EVIDENCE = ("proof", "counterexample", "satisfiability", "sensitivity", "removal", "facts", "shared", "other_versions")
PROVED, NOT_PROVED = "proved", "not_proved"

ComponentOf = Callable[[DocumentRef | None], str | None]
KeyOf = Callable[[str | None, str], str | None]


class SavedRun:
    """What the saved run says about each claim: the contract it is with now, and what became of the last decision."""

    def __init__(self, inputs: Inputs) -> None:
        self.claims: dict[str, Row] = {}
        #: Only here are the answers for claims that no job of the run answered.
        self.uncovered: list[Parsed[DeterminationResult]] = []
        for item, source in inputs.files(LEAN_RUN_RECORD, "it is unknown which findings changed their contract, and "
                                         "which ones no job answered", only=RUN_NAME):
            try:
                part = load_run(item.path, source["sha256"]).uncovered
            except Exception as error:  # noqa: BLE001 - one bad file must not hide the others
                inputs.unreadable(source, error)
                continue
            self.uncovered += [Parsed(row, source, "") for row in part.results]
            self._add(None, part.round_id, part.items, part.moves, source)
            for saved in inputs.parsed(LEAN_MAINTENANCE_ROUND, MaintenanceRound.from_mapping,
                                       "it is unknown what changed for the findings of any contract"):
                row = saved.value
                self._add(row.contract.id, row.round_id, row.items, row.moves, saved.source)

    def _add(self, contract_id: str | None, round_id: str, items: Iterable[RoundItem], moves: Iterable[ClaimMove],
             source: Any) -> None:
        moved = {row.claim_id: row for row in moves if row.to_contract == contract_id}
        for item in items:
            if item.kind is ItemKind.DECISION:
                self.claims[item.subject] = {"contract_id": contract_id, "round_id": round_id, **_change(item),
                                             "ended": plain(item.ended), "moved": plain(moved.get(item.subject)),
                                             "source": source}


def read_results(inputs: Inputs, saved: SavedRun) -> list[Parsed[DeterminationResult]]:
    """Each result once. The later jobs publish the earlier results again, unchanged."""
    rows = {}
    for artifact, missing in RESULTS.items():
        for item in inputs.parsed(artifact, DeterminationResult.from_mapping, missing):
            rows[item.value.ref] = item
    for item in saved.uncovered:
        rows.setdefault(item.value.ref, item)
    return list(rows.values())


def result_row(item: Parsed[DeterminationResult], component_of: ComponentOf) -> Row:
    record = item.value
    return {
        "record": plain(record.ref), "component": component_of(record.contract), "outcome": record.outcome.value,
        "undecided_reason": plain(record.undecided_reason), "undecided_subject": record.undecided_subject,
        "explanation": record.explanation, "statement": plain(record.proposition), "assumptions": plain(record.assumptions),
        "correspondence": plain(record.correspondence), "checks": plain(record.checks), "build": plain(record.build),
        "remaining_effects": plain(record.remaining_effects),
        "standing_assumptions": plain(record.standing_assumptions),
        "evidence": {name: plain(value) for name in _EVIDENCE if (value := getattr(record, name))},
        "basis": record.basis.value, "basis_reason": record.basis_reason, "previous_decision": plain(record.previous),
        "evidence_from": plain(record.evidence_from), "source": item.source,
    }


def _change(item: RoundItem) -> Row:
    return {"disposition": item.disposition.value, "reason": item.reason, "changes": plain(item.changes),
            "previous": plain(item.previous)}


def _round(item: RoundItem, steps: Iterable[Step]) -> Row:
    return {
        **_change(item),
        "steps": [{"kind": row.kind.value, "result": row.result.value, "detail": row.detail, "tries": len(row.tries)}
                  for row in steps],
    }


def _claim(row: ClaimRow, source: Any) -> Row:
    return {"route": row.route.value, "contract_id": row.contract_id, **_round(row.item, row.steps),
            "ruled_out_a_refutation": plain(row.obstacles), "source": source}


class Round:
    """What was done in this run for each claim and for each fact about the target's objects."""

    def __init__(self, inputs: Inputs) -> None:
        decided = inputs.parsed(LEAN_DETERMINATION_ROUND_ITEMS, DeterminationRoundItems.from_mapping,
                                "nothing says what changed since the last round")
        self.claims = {row.claim.id: _claim(row, item.source) for item in decided for row in item.value.claims}
        self._records = inputs.parsed(LEAN_FACT_ROUND_ITEMS, FactRoundItems.from_mapping,
                                      "it is unknown which facts about objects were proved")
        self._statements: dict[DocumentRef, Parsed[FactStatement]] = {}
        self._proofs: dict[DocumentRef, Parsed[FactProof]] = {}
        if any(item.value.facts for item in self._records):
            self._statements = {row.value.ref: row for row in inputs.parsed(
                LEAN_FACT_STATEMENT, FactStatement.from_mapping, "it is unknown what had to be proved for a fact")}
            self._proofs = {row.value.ref: row for row in inputs.parsed(
                LEAN_FACT_PROOF, FactProof.from_mapping, "it is unknown how facts were proved")}

    def facts(self, component_of: ComponentOf, key_of: KeyOf) -> list[Row]:
        """One row for each statement that has to hold before a decision may rely on a fact."""
        rows = []
        for item in self._records:
            components = {ref.id: component_of(ref) for ref in item.value.contracts}
            rows += [self._fact(row, components.get(row.contract_id), key_of, item.source) for row in item.value.facts]
        return rows

    def _fact(self, row: FactRow, component: str | None, key_of: KeyOf, source: Any) -> Row:
        stated, proof = self._statements.get(row.statement), self._proofs.get(row.proof)
        written = stated.value if stated else None
        return {
            "component": component or row.contract_id, "statement_id": row.statement.id, "fact": row.item.subject
            if written is None else written.fact, "function_id": written.function_id if written else None,
            "function_key": key_of(component, written.function_id) if written else None,
            "part": written.part.value if written else None, "state": PROVED if row.problem is None else NOT_PROVED,
            "not_proved_because": row.problem, "statement": plain(row.statement),
            "lean_statement": with_definitions(written.statement) if written else None,
            "in_words": list(written.reading) if written else [],
            "assumption_ids": list(written.assumption_ids) if written else [],
            "proof": plain(row.proof), "proof_evidence": plain(proof.value.proof) if proof else None,
            "this_round": _round(row.item, row.steps),
            "sources": [source, *(part.source for part in (stated, proof) if part)],
        }
