"""The zero-guard check reads a file's graph rows once, within bounds, and never takes a cut read for "no guard"."""
from __future__ import annotations

from typing import Any

import pytest

from appsec_review.jobs.job_inference_security_review import guard_file_facts
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import _tool_confirms_zero_bounds_guard
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.review.claims import claim_identity
from appsec_review.review.models import (
    Admissibility, Claim, EvidenceRelation, Lane, Predicate, RelationKind, SecurityPredicate,
)

SNAPSHOT = "target-sha256:" + "1" * 64
PATH = "src/table.cpp"
SYMBOL = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "write_row"}).value
CLAIM = Claim(
    claim_id=claim_identity((SYMBOL,), "CWE-787", SecurityPredicate.MEMORY_CORRUPTION), lane=Lane.HUNT,
    package_id="pkg", affected_entities=(SYMBOL,), weakness_cwe="CWE-787",
    security_predicate=SecurityPredicate.MEMORY_CORRUPTION, preconditions=(), statement="Unbounded write.")
RELATION = EvidenceRelation(
    relation_id="evidence_relation-" + "7" * 64, claim_id=CLAIM.claim_id,
    predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD, kind=RelationKind.SUPPORTS, entity_id=SYMBOL,
    entity_kind="symbol", admissibility=Admissibility.ANALYST_ASSESSED, shard_id="analysis/default",
    content_sha256="8" * 64, locator=f"{PATH}:10-16", complete=True, producing_cell_id="cell-" + "9" * 64,
    retrieval_receipt_sha256="a" * 64)


def _guard(number: int, line: int) -> dict[str, Any]:
    return {"identity": f"asr:guard_fact:{number:064x}", "kind": "guard_fact", "index": "graph",
            "location": {"path": PATH, "start_line": line, "end_line": line},
            "payload": {"result": {"guard_state": "dominating", "condition": {"text": "i < n"}}}}


class _Core:
    """A file whose graph rows come in pages of two."""

    scanner_blind = True

    def __init__(self, guards: list[dict[str, Any]]) -> None:
        self.indexes = {"analysis": [{}], "graph": [{}]}
        self.guards = guards
        self.pages_read = 0

    def find(self, *, identity=None, path=None, cursor=None, **_kw) -> dict[str, Any]:
        if identity is not None:
            return {"status": "ok", "truncated": False, "results": [
                {"identity": SYMBOL, "kind": "symbol", "index": "analysis",
                 "location": {"path": PATH, "start_line": 10, "end_line": 16}}]}
        self.pages_read += 1
        start = int(cursor or 0)
        more = start + 2 < len(self.guards)
        return {"status": "ok", "truncated": more, "results": self.guards[start:start + 2],
                "pagination": {"next_cursor": str(start + 2) if more else None}}

    def query_cfg_function(self, **_kw) -> dict[str, Any]:
        return {"status": "ok", "truncated": False, "results": [
            {"function_id": "cfgfn:write_row", "path": PATH, "function_name": "write_row",
             "start_line": 10, "end_line": 16, "guard_count": 0, "nodes": []}]}

    def query_guard_dominators(self, **_kw) -> dict[str, Any]:
        return {"status": "ok", "truncated": False, "results": []}


def _elsewhere(count: int) -> list[dict[str, Any]]:
    return [_guard(number, 100 + number) for number in range(count)]


def test_a_file_is_read_once_for_all_its_claims() -> None:
    core = _Core(_elsewhere(9))
    assert [_tool_confirms_zero_bounds_guard(core, RELATION, CLAIM) for _ in range(3)] == [True] * 3
    assert core.pages_read == 5


def test_a_guard_on_the_last_page_counts() -> None:
    assert _tool_confirms_zero_bounds_guard(_Core([*_elsewhere(9), _guard(9, 12)]), RELATION, CLAIM) is False


@pytest.mark.parametrize("bound,value", [("MAX_FILE_ROWS", 4), ("MAX_FILE_SECONDS", -1)])
def test_a_file_over_a_bound_is_not_shown_unguarded(monkeypatch: pytest.MonkeyPatch, bound: str, value: int) -> None:
    monkeypatch.setattr(guard_file_facts, bound, value)
    core = _Core(_elsewhere(9))
    assert _tool_confirms_zero_bounds_guard(core, RELATION, CLAIM) is False
    assert core.pages_read < 5
