"""The finding part: the exact statement of each finding or why it has none, and what was said about it."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from appsec_review.jobs.artifacts import (
    LEAN_CLAIM_INTAKE, LEAN_CLAIM_SET, LEAN_FINDING_RESULTS, LEAN_FROZEN_PROPOSITION, LEAN_HISTORY,
    LEAN_STATEMENT_CHECK,
)
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import StatementCheck
from appsec_review.lean.determination.tracing import functions_at
from appsec_review.lean.determination.vocabulary import ClaimGap
from appsec_review.retrieval.model import sanitize_producer_data

from . import builder
from .decisions import Round, SavedRun, read_results, result_row
from .functions import FunctionPart
from .records import Component, Inputs, Parsed, Row

STATEMENT, NO_STATEMENT, NOT_EXAMINED, EXCLUDED = "statement", "no_statement", "not_examined", "excluded"


class _Functions:
    """Finds the rows of the function part that a finding is about."""

    def __init__(self, part: FunctionPart | None) -> None:
        records = part.records if part else None
        self._components: list[Component] = records.components if records else []
        self._graphs = [CallGraph(row.value) for row in records.inventories] if records else []
        self._keys = {(row["component"], row["function_id"]): row["function_key"]
                      for row in (part.rows[builder.MODELS.name] if part else ())}

    def component(self, contract: DocumentRef | None) -> str | None:
        return next((row.key for row in self._components
                     if row.contract is not None and row.contract.value.ref == contract), None)

    def key(self, component: str | None, function_id: str) -> str | None:
        return self._keys.get((str(component), function_id))

    def at(self, claim: Claim) -> tuple[list[str], bool]:
        """Functions at the places of the claim, and whether the claim is about the inventory's source.

        A claim whose code is not in that source has none, whatever is at its line numbers now.
        """
        if ClaimGap.LOCATION_NOT_IN_SNAPSHOT in claim.gaps:
            return [], False
        found, same = set(), True
        for graph in self._graphs:
            inventory = graph.inventory
            here = {name for place in claim.locations for name in functions_at(place, graph)}
            found |= {f"{inventory.build_profile}|{name}" for name in here}
            same &= claim.snapshot is not None and claim.snapshot.same_source(inventory.snapshot)
        return sorted(found), same


def _statement(item: Parsed[FrozenProposition], functions: _Functions, inputs: Inputs) -> Row:
    record = item.value
    component = functions.component(record.contract)
    if component is None:
        inputs.gap("statement_of_unread_contract", record.claim.id,
                   f"the statement was written for contract {record.contract.id} in a version that is not readable here")
    return {
        "record": plain(record.ref), "component": component, "contract": plain(record.contract),
        "model": plain(record.model), "lean_statement": with_definitions(record.statement),
        "lean_constant": f"{record.statement.module}.{record.statement.constant}",
        "statement_sha256": record.statement_sha256, "in_words": list(record.reading), "function_id": record.function_id,
        "other_versions": list(record.other_versions), "model_functions": list(record.model_functions),
        "property": plain(record.property), "claimed_error_kinds": plain(record.claimed_error_kinds),
        "claimed_endings": plain(record.claimed_endings),
        "precondition_ids": list(record.precondition_ids), "assumption_ids": list(record.assumption_ids),
        "disputed_assumption_ids": list(record.disputed_assumption_ids), "source": item.source,
    }


def _check(item: Parsed[StatementCheck], statements: Sequence[FrozenProposition]) -> Row:
    record = item.value
    stated = next((row for row in statements if row.proposition_id == record.subject_id), None)
    return {
        "record": plain(record.ref), "about": record.subject.value, "subject_id": record.subject_id,
        "subject_sha256": record.subject_sha256, "answer": record.answer.value, "reason": record.reason,
        "attempt": record.attempt, "same_model_wrote_it": record.same_model,
        "about_the_current_statement": None if record.claim is None or stated is None
        else record.claim == stated.claim and record.subject_sha256 == stated.reading_sha256,
        "source": item.source,
    }


def _claim_columns(claim: Claim) -> Row:
    text = sanitize_producer_data({"title": claim.title, "statement": claim.statement})
    return {
        "claim_id": claim.claim_id, "source_id": claim.source_id, "source_kind": claim.source_kind.value,
        "source_finding_id": claim.source_finding_id, "claim": plain(claim.ref), "title": text["title"],
        "claim_text": text["statement"], "cwe": claim.cwe, "property_class": claim.property_class,
        "upstream_state": claim.upstream_state, "upstream_records": plain(claim.upstream_refs),
        "snapshot": plain(claim.snapshot), "claim_gaps": plain(claim.gaps),
    }


def _by_claim(items: Iterable[Parsed[Any]]) -> dict[str, list[Parsed[Any]]]:
    rows: dict[str, list[Parsed[Any]]] = defaultdict(list)
    for item in items:
        if item.value.claim is not None:
            rows[item.value.claim.id].append(item)
    return rows


class _Findings:
    def __init__(self, inputs: Inputs, functions: _Functions) -> None:
        self.inputs, self.functions = inputs, functions
        self.rows: list[Row] = []
        self.places: list[Row] = []
        self.links: dict[tuple[str, str, str], Row] = {}
        self.uses: dict[tuple[str, str, str], Row] = {}

    def add(self, claim: Claim, source: Mapping[str, str], intake: Row | None, frozen: Sequence[Parsed[FrozenProposition]],
            results: Sequence[Parsed[DeterminationResult]], checks: Sequence[Parsed[StatementCheck]],
            this_round: Row | None, saved_round: Row | None) -> None:
        name = claim.claim_id
        if any(item.value.claim != claim.ref for item in (*frozen, *results)):
            self.inputs.gap("record_of_another_claim_version", name,
                            "a statement or result names another version of this claim than the claim set holds")
        statements = [_statement(item, self.functions, self.inputs) for item in frozen]
        decided = [result_row(item, self.functions.component) for item in results]
        located, same_source = self.functions.at(claim)
        for number, place in enumerate(claim.locations):
            self.places.append({"claim_id": name, "position": number, "path": place.path, "start_line": place.start_line,
                                "end_line": place.end_line or place.start_line, "function": place.function,
                                "sources": [source]})
        for key in located:
            self._link(name, key, "at_a_location", [source])
        for row in statements:
            for function_id in {row["function_id"], *row["other_versions"]}:
                self._link(name, self.functions.key(row["component"], function_id), "statement_is_about", [row["source"]])
            for function_id in row["model_functions"]:
                self._link(name, self.functions.key(row["component"], function_id), "statement_relies_on", [row["source"]])
            for used in row["assumption_ids"]:
                self._use(row["component"], used, name, "disputed" if used in row["disputed_assumption_ids"] else "statement",
                          row["source"])
        for item in results:
            for part, how in ((item.value, "decision"), *((part, "decision_through_shared_data") for part in item.value.shared)):
                for use in part.assumptions:
                    self._use(self.functions.component(part.contract), use.assumption_id, name, how, item.source)
        self.rows.append({
            **_claim_columns(claim),
            "status": STATEMENT if statements else NO_STATEMENT if decided else NOT_EXAMINED,
            "outcome": decided[-1]["outcome"] if decided else None, "statements": statements, "results": decided,
            "checks": [_check(item, [row.value for row in frozen]) for item in checks], "this_round": this_round,
            "saved_round": saved_round,
            "traced": sanitize_producer_data(intake) if intake else None,
            "functions_at_location": located, "location_is_of_the_analysed_source": same_source,
            "sources": [source, *(item.source for item in (*frozen, *results, *checks)),
                        *(row["source"] for row in (this_round, saved_round) if row)],
        })

    def _link(self, claim: str, key: str | None, how: str, sources: list[Mapping[str, str]]) -> None:
        if key is not None:
            self.links[claim, key, how] = {"claim_id": claim, "function_key": key, "how": how, "sources": sources}

    def _use(self, component: str | None, assumption: str, claim: str, how: str, source: Mapping[str, str]) -> None:
        component = component or "(unread contract)"
        self.uses.setdefault((component, assumption, claim), {
            "component": component, "assumption_id": assumption, "user_kind": "finding", "user_id": claim, "how": how,
            "sources": [source]})


def _mapping(value: Any) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("expected a JSON object")
    return value


def _earlier_jobs(inputs: Inputs) -> list[Row]:
    """Results of the older jobs: about Lean the target ships, and about findings of an earlier design."""
    rows = []
    for item in inputs.parsed(LEAN_FINDING_RESULTS, _mapping, "the older finding verification left no results"):
        rows.append({"kind": "finding_result", "name": str(item.value.get("claim_id")),
                     "state": item.value.get("verdict"), "sources": [item.source],
                     "record": sanitize_producer_data(dict(item.value))})
    for item in inputs.parsed(LEAN_HISTORY, _mapping, "nothing says which proofs of the target are current"):
        for kind in ("assumptions", "declarations"):
            for row in item.value.get(kind) or ():
                rows.append({"kind": f"target_{kind[:-1]}", "name": str(row.get("id")), "state": row.get("state"),
                             "sources": [item.source], "record": sanitize_producer_data(dict(row))})
    return [{**row, "position": number} for number, row in enumerate(rows)]


def build_findings(inputs: Inputs, part: FunctionPart | None, *, required: bool = False) -> dict[str, list[Row]] | None:
    """Every row of the finding part, or ``None`` when no Lean job took up a finding and it is not ``required``."""
    claim_sets = inputs.parsed(LEAN_CLAIM_SET, ClaimSet.from_mapping, "it is unknown which findings were taken up")
    intakes = inputs.parsed(LEAN_CLAIM_INTAKE, _mapping, "it is unknown how findings were traced to compiled code")
    frozen = inputs.parsed(LEAN_FROZEN_PROPOSITION, FrozenProposition.from_mapping, "no finding has a Lean statement here")
    saved = SavedRun(inputs)
    results, this_round = read_results(inputs, saved), Round(inputs)
    checks = inputs.parsed(LEAN_STATEMENT_CHECK, StatementCheck.from_mapping, "no statement was checked independently")
    earlier = _earlier_jobs(inputs)
    if not (claim_sets or frozen or results or checks or earlier or required):
        return None
    of_claim = _by_claim(frozen), _by_claim(results), _by_claim(checks)
    intake = {str(row.get("claim_id")): row for item in intakes for row in item.value.get("claims", ())}
    functions = _Functions(part)
    findings = _Findings(inputs, functions)
    for item in claim_sets:
        for claim in item.value.claims:
            findings.add(claim, item.source, intake.get(claim.claim_id), *(rows.pop(claim.claim_id, []) for rows in of_claim),
                         this_round.claims.pop(claim.claim_id, None), saved.claims.pop(claim.claim_id, None))
        findings.rows += [{
            "claim_id": f"excluded|{row.source_id}|{row.source_finding_id}|{number}", "source_id": row.source_id,
            "source_kind": None, "source_finding_id": row.source_finding_id, "status": EXCLUDED, "outcome": None,
            "excluded_because": row.reason.value, "detail": sanitize_producer_data(row.detail), "sources": [item.source],
        } for number, row in enumerate(item.value.excluded)]
    for name in sorted({name for rows in (*of_claim, this_round.claims, saved.claims) for name in rows}):
        inputs.gap("record_without_claim", name, "a statement, result or check names a claim that no claim set here has")
    other = sum(not row["location_is_of_the_analysed_source"] for row in findings.rows if row["status"] != EXCLUDED)
    if other:
        inputs.gap("findings_of_other_source", "job_lean_claim_intake",
                   f"{other} findings are about another source state than the inventory, or name none, so the "
                   "functions at their places may be missing or wrong")
    shared = [_check(item, ()) for item in checks if item.value.claim is None]
    facts = this_round.facts(functions.component, functions.key)
    return {
        builder.FINDING_ROWS.name: findings.rows, builder.FINDING_PLACES.name: findings.places,
        builder.FINDING_FUNCTIONS.name: list(findings.links.values()),
        builder.ASSUMPTION_USES.name: [*findings.uses.values(), *(
            {"component": row["component"], "assumption_id": name, "user_kind": "fact", "user_id": row["statement_id"],
             "function_key": row["function_key"], "how": "statement", "sources": row["sources"]}
            for row in facts for name in row["assumption_ids"])],
        builder.FACTS.name: facts,
        builder.SHARED_CHECKS.name: [{**row, "check_id": row["record"]["id"], "sources": [row["source"]]} for row in shared],
        builder.EARLIER_JOBS.name: earlier,
        builder.SOURCES.name: list(inputs.sources.values()), builder.GAPS.name: list(inputs.gaps),
    }
