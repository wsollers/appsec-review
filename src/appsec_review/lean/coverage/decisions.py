"""How each finding was decided, what the decision rests on, and what changed since the last round.

The one place that knows the files of the determination job. No model of a later round may see any of it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from appsec_review.jobs.artifacts import (
    LEAN_DETERMINATION_RESULT, LEAN_DETERMINATION_ROUND_ITEMS, LEAN_FACT_PROOF, LEAN_FACT_STATEMENT, LEAN_UNFROZEN_RESULT,
)
from appsec_review.jobs.job_lean_determination.records import ClaimRow, DeterminationRoundItems, FactRow, Step
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.facts import FactProof, FactStatement
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.rounds import RoundItem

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


def read_results(inputs: Inputs) -> list[Parsed[DeterminationResult]]:
    """Each result once. The determination job publishes the earlier ones again, unchanged."""
    rows = {}
    for artifact, missing in RESULTS.items():
        for item in inputs.parsed(artifact, DeterminationResult.from_mapping, missing):
            rows[item.value.ref] = item
    return list(rows.values())


def result_row(item: Parsed[DeterminationResult], component_of: ComponentOf) -> Row:
    record = item.value
    return {
        "record": plain(record.ref), "component": component_of(record.contract), "outcome": record.outcome.value,
        "undecided_reason": plain(record.undecided_reason), "undecided_subject": record.undecided_subject,
        "explanation": record.explanation, "statement": plain(record.proposition), "assumptions": plain(record.assumptions),
        "correspondence": plain(record.correspondence), "checks": plain(record.checks), "build": plain(record.build),
        "remaining_effects": plain(record.remaining_effects),
        "evidence": {name: plain(value) for name in _EVIDENCE if (value := getattr(record, name))},
        "basis": record.basis.value, "basis_reason": record.basis_reason, "previous_decision": plain(record.previous),
        "evidence_from": plain(record.evidence_from), "source": item.source,
    }


def _round(item: RoundItem, steps: Iterable[Step]) -> Row:
    return {
        "disposition": item.disposition.value, "reason": item.reason, "changes": plain(item.changes),
        "previous": plain(item.previous),
        "steps": [{"kind": row.kind.value, "result": row.result.value, "detail": row.detail, "tries": len(row.tries)}
                  for row in steps],
    }


def _claim(row: ClaimRow, source: Any) -> Row:
    return {"route": row.route.value, "contract_id": row.contract_id, **_round(row.item, row.steps),
            "ruled_out_a_refutation": plain(row.obstacles), "source": source}


class Round:
    """What the determination job did in this run, for each claim and for each fact about the target's objects."""

    def __init__(self, inputs: Inputs) -> None:
        self._records = inputs.parsed(LEAN_DETERMINATION_ROUND_ITEMS, DeterminationRoundItems.from_mapping,
                                      "nothing says what changed since the last round")
        self.claims = {row.claim.id: _claim(row, item.source) for item in self._records for row in item.value.claims}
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
            "lean_statement": written.statement.source if written else None,
            "in_words": list(written.reading) if written else [],
            "assumption_ids": list(written.assumption_ids) if written else [],
            "proof": plain(row.proof), "proof_evidence": plain(proof.value.proof) if proof else None,
            "this_round": _round(row.item, row.steps),
            "sources": [source, *(part.source for part in (stated, proof) if part)],
        }
