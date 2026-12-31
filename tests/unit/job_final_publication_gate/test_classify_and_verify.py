"""Classification, bucketing, limitation, and snapshot-verifier unit tests."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.interchange import GapCode, ProducerGap
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.engineering_contracts import (
    FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA, FINAL_PUBLICATION_GATE_SCHEMA,
)
from appsec_review.jobs.job_final_publication_gate import classify as gate_classify
from appsec_review.jobs.job_final_publication_gate import verify as gate_verify
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.lost_jobs import NOT_CHECKED as JOBS_THAT_CAN_BE_LOST
from appsec_review.review.independent_club import AREAS_NOT_CHECKED
from appsec_review.review.models import IntegrityError
from appsec_review.review.provider_outage import NOT_CHECKED
from appsec_review.storage import atomic_json
from tests.unit.review_decision_audit_wiring.helpers import HASH, ROOT, package, verified_document


def test_clean_review_is_publishable_and_not_run_stages_keep_completed_status() -> None:
    doc = verified_document()
    classified = gate_classify.classify(doc)
    assert classified["status"] == "PUBLISHABLE"
    assert classified["package_counts"] == {
        "total": 2, "publishable": 1, "verification_backlog": 1, "withheld": 0, "exact": True,
    }
    kinds = {row["limitation_id"]: row["kind"] for row in classified["limitations"]}
    assert kinds["poc_lane_not_run"] == "not_run"
    assert kinds["attack_chain_composition_not_run"] == "not_run"
    assert kinds["remediation_planning_not_run"] == "not_run"
    assert kinds["remediation_validation_not_run"] == "not_run"
    assert kinds["dossiers_not_run"] == "not_run"
    assert all(kind != "gap" for kind in kinds.values())


def test_withheld_reasons_and_partition_enforcement() -> None:
    doc = verified_document()
    pkg0 = doc["packages"][0]
    pkg0["poc"] = {"status": "compile_verified", "result_id": None}
    pkg0["attack_chains"] = ["chain-" + "1" * 64]
    classified = gate_classify.classify(doc)
    assert classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    assert classified["package_counts"]["withheld"] == 1
    placed0 = next(p for p in classified["packages"] if p["finding_package_id"] == pkg0["finding_package_id"])
    assert placed0["bucket"] == "withheld"
    assert placed0["withheld_reasons"] == ["poc_outcome_unavailable", "attack_chain_unavailable"]
    ids = [row["limitation_id"] for row in classified["limitations"]]
    assert "withheld_packages" in ids

    unpartitioned = verified_document()
    unpartitioned["partition"]["confirmed"] = []
    with pytest.raises(IntegrityError, match="not in the handoff partition"):
        gate_classify.classify(unpartitioned)


def test_package_counts_reject_a_package_in_no_bucket() -> None:
    pkg = {**package(0, "confirmed"), "bucket": "invalid_bucket"}
    with pytest.raises(IntegrityError, match="in no bucket or in more than one"):
        gate_classify.package_counts([pkg])


def test_all_degraded_empty_incomplete_and_scoring_limitations_are_named_gaps() -> None:
    doc = verified_document()
    doc["review"]["status"] = "DEGRADED"
    doc["review"]["review_incomplete"] = True
    doc["accounting"]["gap_ratio"] = 0.25
    doc["accounting"]["incomplete_gap_ratio"] = 0.10
    doc["accounting"]["gaps_by_class"] = {"model_timeout": 2, "zero_class": 0}
    doc["gap_ids"] = ["gap-1", "gap-2"]
    doc["lanes"] = [{
        "lane": "hunt", "outcome": "DEGRADED", "gapped_cells": 2, "gapped_packages": 1, "cells_missing": 1,
        "gap_ratio": 0.40, "review_incomplete": True,
    }]
    doc["coverage"] = {"rows": 4, "summary": {"reviewed": 3, "gapped": 1}, "statement": "1 cell gapped"}
    doc["verification"]["warning"] = "red model reused"
    doc["possible_duplicate_pairs"] = 2
    doc["capabilities"]["poc_generation"] = {
        "enabled": True, "disposition": "GAP", "reason": "missing PoC handoff",
        "gap_count": 0, "omitted_count": 0,
    }
    doc["packages"][0]["ship_block"]["status"] = "ship_blocking_pending_distinct_verification"
    doc["packages"][0]["ship_block"]["reasons"] = ["technical_severity_unrated"]
    doc["packages"][1]["ship_block"]["status"] = "decision_pending"
    doc["packages"][1]["scores"] = []

    classified = gate_classify.classify(doc)
    assert classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    by_id = {row["limitation_id"]: row for row in classified["limitations"]}
    expected_gaps = {
        "review_degraded",
        "review_incomplete",
        "lane_degraded",
        "gaps_recorded",
        "coverage_incomplete",
        "pending_distinct_verification",
        "technical_severity_unrated",
        "decision_pending",
        "findings_without_scores",
        "possible_duplicates",
        "poc_generation_gap",
    }
    assert expected_gaps <= set(by_id)
    assert all(by_id[name]["kind"] == "gap" for name in expected_gaps)
    assert "red model reused" in by_id["pending_distinct_verification"]["statement"]
    assert "whole review 0.250, hunt lane 0.400" in by_id["review_incomplete"]["statement"]
    assert "model_timeout 2" in by_id["gaps_recorded"]["statement"]
    assert "zero_class" not in by_id["gaps_recorded"]["statement"]

    empty = verified_document()
    empty["review"]["status"] = "EMPTY"
    empty["packages"] = []
    empty["partition"] = {"confirmed": [], "supported": []}
    empty_classified = gate_classify.classify(empty)
    assert empty_classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    assert any(
        row["limitation_id"] == "review_empty" and row["kind"] == "gap"
        for row in empty_classified["limitations"]
    )


def test_missing_and_stale_reference_feeds_are_named_limitations() -> None:
    def gap(product: str, reason: str) -> ProducerGap:
        return ProducerGap("0" * 64, str(GapCode.PRODUCER_REPORTED_GAP), f"precompute.{product}", None, reason, False)

    doc = verified_document()
    doc["reference_feed_gaps"] = gate_classify.reference_feed_gaps([
        gap("dependency_advisories", "nvd_feed_unavailable: 62 of 78 dependency advisory fact(s) affected; no snapshot"),
        gap("dependency_advisories", "epss_stale_feed: 62 of 78 dependency advisory fact(s) affected; old snapshot"),
        gap("dependency_advisories", "truncated: 3 package/advisory pair(s) exceeded the fact bound"),
        gap("reference_intelligence", "feed_unavailable: mitre feed is unavailable"),
        gap("control_evidence", "feed_unavailable: not a reference feed"),
    ])
    classified = gate_classify.classify(doc)
    by_id = {row["limitation_id"]: row for row in classified["limitations"]}
    assert classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    missing, stale = by_id["reference_feed_unavailable"], by_id["reference_feed_stale"]
    assert (missing["kind"], missing["count"], stale["kind"], stale["count"]) == ("gap", 2, "gap", 1)
    assert "MITRE feed" in missing["statement"] and "OSV" not in missing["statement"]
    assert "NVD severity (CVSS)" in missing["statement"] and "62 of 78" in missing["statement"]
    assert "EPSS feed" in stale["statement"]


def test_claims_without_a_rating_are_a_named_limitation() -> None:
    def gap(reason: str) -> ProducerGap:
        return ProducerGap("0" * 64, str(GapCode.PRODUCER_REPORTED_GAP), "merge.claims", None, reason, False)

    lane = "claim_scoring_unrated: none of the claims about leads (3) has a rating: refused: 3"
    club = "club_claim_scoring_unrated: none of the claims of the club (2) has a rating: refused: 2"
    ended = "claim_scoring_unfinished: 0 failed and 2 waiting of 5: the review's call budget is used up (2)"
    doc = verified_document()
    doc["unscored_claim_gaps"] = gate_classify.unscored_claim_gaps(
        [gap(lane), gap(club), gap(ended), gap(lane), gap("claim scope: the index did not answer")])
    classified = gate_classify.classify(doc)
    row, = [row for row in classified["limitations"] if row["limitation_id"] == "claims_not_scored"]
    assert classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    assert (row["kind"], row["count"]) == ("gap", 3) and all(text in row["statement"] for text in (lane, club, ended))
    assert "claim scope" not in row["statement"]


def test_packages_without_an_answer_are_counted_and_named() -> None:
    def gap(reason: str, scope: str | None = None) -> ProducerGap:
        return ProducerGap("0" * 64, str(GapCode.PRODUCER_REPORTED_GAP), "step.a", scope, reason, False)

    review, club, owasp = gate_classify.ASKED_PACKAGES
    unanswered = gate_classify.unanswered_packages({
        review: [gap(f"{NOT_CHECKED} (hunt.a)", "pkg-2"), gap(f"{NOT_CHECKED} (verify.a)", "pkg-2"),
                 gap("the model declined", "pkg-3"),
                 gap(f"{NOT_CHECKED} (hunt.a)", "s99"), *(gap(f"{NOT_CHECKED} (hunt.a)", f"r{n:02}") for n in range(24))],
        club: [gap("budget spent", "area:a")],
        # The same control, once for each role without an answer.
        owasp: [gap(f"{role}: {NOT_CHECKED} (component api, control V1)", "row-1") for role in ("worker", "reviewer")]})
    assert {job: len(names) for job, names in unanswered.items()} == {review: 26, owasp: 1}
    doc = verified_document()
    doc["unanswered_packages"] = unanswered
    classified = gate_classify.classify(doc)
    row, = [row for row in classified["limitations"] if row["limitation_id"] == "packages_not_checked"]
    assert classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS" and (row["kind"], row["count"]) == ("gap", 27)
    assert "(inference review 26, OWASP control assessment 1)" in row["statement"]
    assert "inference review: pkg-2, r00" in row["statement"] and "r18 and 6 more; " in row["statement"]
    assert "OWASP control assessment: component api, control V1." in row["statement"]


def test_areas_that_the_club_left_out_are_named_as_not_checked() -> None:
    def gap(reason: str) -> ProducerGap:
        return ProducerGap("0" * 64, str(GapCode.TRUNCATED), "assemble_board", "board_items", reason, False)

    text = "20 of 60 areas were left out by max_areas_per_run = 40 and not checked. 3 file(s) are in none of the checked areas: src/a.c"
    recorded = gate_classify.recorded_gaps(
        lambda job: [gap("something else"), gap(AREAS_NOT_CHECKED + text)] if job == "job_independent_review_club" else [])
    doc = verified_document()
    doc.update(recorded)
    classified = gate_classify.classify(doc)
    row, = [row for row in classified["limitations"] if row["limitation_id"] == "packages_not_checked"]
    assert classified["status"] == "PUBLISHABLE_WITH_LIMITATIONS" and (row["kind"], row["count"]) == ("gap", 20)
    assert row["statement"] == f"Review club: {text}. What is wrong there is unknown, not absent."

    doc["unanswered_packages"] = {"job_independent_review_club": ["area-1", "area-2"]}
    row, = [row for row in gate_classify.classify(doc)["limitations"] if row["limitation_id"] == "packages_not_checked"]
    assert row["count"] == 22 and text in row["statement"] and "2 package(s) were not fully checked" in row["statement"]
    assert not gate_classify.areas_not_checked([gap("something else")])


def test_long_names_never_push_a_count_out_of_the_report() -> None:
    doc = verified_document()
    doc["unanswered_packages"] = {job: [f"{number}-{'n' * 300}" for number in range(9)] for job in gate_classify.ASKED_PACKAGES}
    row, = [row for row in gate_classify.classify(doc)["limitations"] if row["limitation_id"] == "packages_not_checked"]
    assert "(inference review 9, review club 9, OWASP control assessment 9)" in row["statement"]


def test_the_longest_statements_still_satisfy_the_gate_schema() -> None:
    schemas = SchemaSet(ROOT / "docs/schemas/final-report")

    def published(doc) -> tuple[list[str], dict[str, int]]:
        gate = gate_classify.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, doc, gate_classify.classify(doc))
        return (schemas.errors("final-publication-gate", gate),
                {row["limitation_id"]: len(row["statement"]) for row in gate["limitations"]})

    assert published(verified_document())[0] == []
    doc = verified_document()
    doc["jobs_lost"] = [{"job": job, "steps": ["a.b"]} for job in sorted(JOBS_THAT_CAN_BE_LOST)]
    doc["unanswered_packages"] = {job: [f"{number}-{'n' * 60}" for number in range(30)] for job in gate_classify.ASKED_PACKAGES}
    doc["areas_not_checked"] = {"count": 9, "text": f"9 of 60 areas were left out{'n' * 1400}"}
    doc["unscored_claim_gaps"] = [f"claim_scoring_unrated: lane {number}: {'r' * 200}" for number in range(12)]
    doc["lanes"] = [{"lane": f"lane-{number:02}-{'l' * 40}", "outcome": "FAILED", "gapped_cells": 1000, "gapped_packages": 1000,
                     "cells_missing": 1000} for number in range(30)]
    errors, lengths = published(doc)
    assert errors == []
    assert lengths["packages_not_checked"] == lengths["claims_not_scored"] == lengths["lane_degraded"] == 2000
    assert 1500 < lengths["jobs_lost"] <= 2000


def test_load_accepted_gate_rejects_corrupt_missing_wrong_job_and_non_object_documents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "run"
    schemas = SimpleNamespace(errors=lambda _name, _doc: [])

    def raise_value_error(_root, _job_id):
        raise ValueError("bad pointer")

    monkeypatch.setattr(gate_verify, "accepted_handoff", raise_value_error)
    with pytest.raises(IntegrityError, match="cannot be verified: bad pointer"):
        gate_verify.load_accepted_gate(root, schemas)

    monkeypatch.setattr(gate_verify, "accepted_handoff", lambda _root, _job_id: None)
    with pytest.raises(IntegrityError, match="accepted job_final_publication_gate handoff is required"):
        gate_verify.load_accepted_gate(root, schemas)

    wrong_job = AcceptedHandoff("job_final_publication_gate", {"job_id": "other_job"}, "a" * 64, "data/h.json")
    monkeypatch.setattr(gate_verify, "accepted_handoff", lambda _root, _job_id: wrong_job)
    with pytest.raises(IntegrityError, match="accepted job_final_publication_gate handoff is required"):
        gate_verify.load_accepted_gate(root, schemas)

    missing_pub = AcceptedHandoff("job_final_publication_gate", {"job_id": "job_final_publication_gate"}, "a" * 64, "data/h.json")
    monkeypatch.setattr(gate_verify, "accepted_handoff", lambda _root, _job_id: missing_pub)
    with pytest.raises(IntegrityError, match="does not publish a supported gate document"):
        gate_verify.load_accepted_gate(root, schemas)

    gate_list_path = root / "data" / "gate-list.json"
    atomic_json(gate_list_path, ["not-an-object"])
    list_ref = artifact_ref(root, gate_list_path)
    non_object_handoff = AcceptedHandoff(
        "job_final_publication_gate",
        {
            "job_id": "job_final_publication_gate",
            "outputs": {
                "acceptance.publish_handoff": {
                    "schema": FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA,
                    "artifact": list_ref,
                    "item_count": 0,
                }
            },
        },
        "a" * 64,
        "data/h.json",
    )
    monkeypatch.setattr(gate_verify, "accepted_handoff", lambda _root, _job_id: non_object_handoff)
    with pytest.raises(IntegrityError, match="gate document is not a JSON object"):
        gate_verify.load_accepted_gate(root, schemas)
    assert FINAL_PUBLICATION_GATE_SCHEMA.startswith("appsec-review/final-publication-gate/")
