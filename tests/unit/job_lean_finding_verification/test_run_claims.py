"""An earlier run's findings all become claims, whatever state the review left them in."""
from __future__ import annotations

from collections.abc import Mapping
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from appsec_review.jobs.job_lean_finding_verification import run_claims
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.intake import SourceClaims, SourceTree, combine
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json
from tests.issue_stream_support import GOES_ON, STAYS, AcceptedReview, claim_ids, every_case, review_documents

SOURCE = b"int a;\ncopy(n);\n"
SNAPSHOT = SnapshotRef("demo", "tree-1", "sha256-tree", "c" * 64, None)
Entities = Mapping[str, tuple[str, tuple[int, int] | None, str | None]]


def claim(name: str, *entities: str, state: str = "supported", **changes: Any) -> dict[str, Any]:
    return {"claim_id": f"claim-{name}", "state": state, "statement": f"{name} overreads.",
            "security_predicate": "memory_corruption", "weakness_cwe": "CWE-125", "preconditions": [],
            "affected_entities": list(entities), **changes}


def proposed(row: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "claim_proposed", "subject_id": row["claim_id"], "body": {"claim": row}}


def moved(name: str, state: str) -> dict[str, Any]:
    return {"kind": "state_transition", "subject_id": f"claim-{name}", "body": {"to_state": state}}


def relation(name: str, locator: str, **changes: Any) -> dict[str, Any]:
    return {"claim_id": f"claim-{name}", "kind": "supports", "predicate": "affected_construct",
            "locator": locator, **changes}


def related(row: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "relation_added", "subject_id": row["claim_id"], "body": {"relation": row}}


class Run:
    def __init__(self, root: Path) -> None:
        self.root, self.gaps = root, cast(list[tuple[Any, ...]], [])
        source = root / "source/src"
        source.mkdir(parents=True)
        (source / "a.cpp").write_bytes(SOURCE)
        self.tree = SourceTree(root / "source")

    def write(self, name: str, content: str) -> None:
        path = AcceptedReview(self.root).attempt / "out" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def ledger(self, *events: dict[str, Any], broken: str = "") -> None:
        AcceptedReview(self.root).publish()
        self.write("claim_ledger/claim-ledger.jsonl", "".join(json.dumps(row) + "\n" for row in events) + broken)
        for name, document in review_documents(events).items():
            atomic_json(AcceptedReview(self.root).attempt / "out" / name, document)

    def club(self, *rows: tuple[dict[str, Any], list[dict[str, Any]]]) -> None:
        self.write("independent_club_verification/report.json", json.dumps({
            "schema": "appsec-review/independent-club-verification/1",
            "propositions": [{"claim_id": row["claim_id"], "state": row["state"], "cwe_id": row["weakness_cwe"]}
                             for row, _ in rows]}))
        self.write("independent_club_verification/preverified-propositions.json", json.dumps({
            "schema": "appsec-review/independent-club-preverified-propositions/1",
            "items": [{"claim": {**row, "state": "proposed"}, "relations": found} for row, found in rows]}))

    def read(self, **options: Any) -> SourceClaims:
        def inputs(artifact: Any) -> list[Any]:
            return list(resolve_artifact_inputs(self.root, artifact))

        context = SimpleNamespace(run_root=self.root, inputs=inputs, require_inputs=inputs,
                                  record_gap=lambda *args, **kwargs: self.gaps.append(args),
                                  config=SimpleNamespace(job_id="job_lean_finding_verification"))
        found = run_claims.read_run_claims(cast(JobContext, context), source_id="run-1", snapshot=SNAPSHOT,
                                           tree=self.tree, **options)
        combine("set", "demo", [found])
        return found


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    known: Entities = {"asr:function:f": ("src/a.cpp", (2, 2), "function"), "asr:source_file:a": ("src/a.cpp", None, None),
                       "asr:binary_function:f": ("build/src/a.cpp", (2, 2), "function")}
    monkeypatch.setattr(run_claims, "_resolve_missing_entity_locations",
                        lambda _ctx, wanted: {key: known[key] for key in wanted if key in known})
    return Run(tmp_path)


def test_ledger_and_club_findings_are_read_in_every_state(run: Run) -> None:
    run.ledger(proposed(claim("one", state="proposed")), moved("one", "supported"), moved("one", "confirmed"),
               proposed(claim("both", state="contradicted")))
    run.club((claim("both", state="confirmed", statement="Club wording."), []), (claim("club", state="not_reachable"), []))
    found = run.read()
    assert found.source.records == 3 and not found.excluded
    assert {row.claim_id: (row.upstream_state, row.statement) for row in found.claims} == {
        "claim-one": ("confirmed", "one overreads."), "claim-both": ("contradicted", "both overreads."),
        "claim-club": ("not_reachable", "club overreads.")}


def test_findings_left_out_by_state_are_listed(run: Run) -> None:
    run.ledger(proposed(claim("one", state="confirmed")), proposed(claim("two", state="contradicted")))
    found = run.read(states=frozenset({"confirmed"}))
    assert [row.claim_id for row in found.claims] == ["claim-one"] and found.source.records == 2
    assert [(row.source_finding_id, row.reason) for row in found.excluded] == [
        ("claim-two", V.ExclusionReason.STATE_NOT_ELIGIBLE)]


def test_only_issues_of_the_filtered_stream_become_claims(run: Run) -> None:
    every_case(run.root).publish()
    found = run.read()
    assert sorted(row.source_finding_id for row in found.claims) == claim_ids(GOES_ON)
    assert sorted(row.source_finding_id for row in found.excluded) == claim_ids(STAYS)


def test_a_ledger_line_that_cannot_be_read_stops_the_intake(run: Run) -> None:
    run.ledger(proposed(claim("one")), broken='{"kind": "claim_pro\n')
    with pytest.raises(ValueError, match="line 2"):
        run.read()


def test_only_the_place_of_the_failure_becomes_a_location(run: Run) -> None:
    run.ledger(proposed(claim("one", "asr:function:f", "asr:source_file:a", "asr:binary_function:f")),
               related(relation("one", "src/entry.cpp:1-1", predicate="attacker_control")),
               related(relation("one", "src/safe.cpp:1-1", kind="contradicts")))
    row, = run.read().claims
    assert [(place.path, place.start_line, place.end_line) for place in row.locations] == [("src/a.cpp", 2, 2)]
    assert row.locations[0].line_sha256 == sha256(b"copy(n);").hexdigest()
    assert V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT not in row.gaps


@pytest.mark.parametrize(("read_from", "stale"), [(SOURCE, False), (b"other text", True)])
def test_evidence_read_from_different_text_is_marked(run: Run, read_from: bytes, stale: bool) -> None:
    run.ledger(proposed(claim("one")), related(
        relation("one", f"src/a.cpp:2-2#b7-15@{sha256(read_from).hexdigest()}")))
    row, = run.read().claims
    assert row.locations and (V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT in row.gaps) is stale


def test_preconditions_stay_part_of_what_is_claimed(run: Run) -> None:
    run.ledger(proposed(claim("one", preconditions=["n is attacker controlled"])))
    row, = run.read().claims
    assert row.statement == "one overreads.\nStated preconditions: n is attacker controlled"


def test_an_index_that_locates_nothing_is_a_recorded_gap(run: Run) -> None:
    run.ledger(proposed(claim("one", "asr:function:unknown")))
    row, = run.read().claims
    assert V.ClaimGap.NO_LOCATION in row.gaps and len(run.gaps) == 1


def test_a_run_is_identified_by_the_tree_it_reviewed() -> None:
    record = {"fingerprint": {"algorithm": "sha256-bounded-tree-v1", "sha256": "d" * 64}}
    found = run_claims.run_snapshot(record, "demo")
    assert (found.content_algorithm, found.content_sha256, found.git_sha) == ("sha256-bounded-tree-v1", "d" * 64, None)
