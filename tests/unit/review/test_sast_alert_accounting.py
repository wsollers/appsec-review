"""Focused unit tests for Plan 2 Chunk 1: SAST alert accounting & scanner-blind package assembly."""
from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from appsec_review.observability.triage_reduction import (
    triage_reduction_metrics,
    unavailable_section,
)
from appsec_review.review.excluded_leads import excluded_leads_document
from appsec_review.review.lead_families import (
    ExcludedLead,
    Lead,
    LeadCollection,
    collect_leads,
)
from appsec_review.review.packages import (
    PackageSettings,
    _Assembler,
    ContextEntry,
    GraphSettings,
    assemble_packages,
    publish_packages,
    rank_hunt_candidates,
    select_hunts,
    verify_package_manifest,
)
from appsec_review.review.sast_accounting import (
    build_sast_alert_accounting,
    iter_eligible_alert_pages,
)
from appsec_review.review.issue_stream import RECORDS_FILE, IssueGateWriter, Rating, merge_records, read_records
from appsec_review.review.scope import accept_manifest
from appsec_review.review.team_contracts import (
    SAST_ALERT_ACCOUNTING_SCHEMA,
    SastIncompleteReason,
    SastTerminalDisposition,
    sast_incomplete_disposition,
)
from appsec_review.storage.shared import canonical_json
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.issue_stream_support import (
    FILE_NOT_BUILT, FILE_NOT_PARSED, HIGH_AND_ABOVE, MISSING_FACT, NO_ROUTE_FOUND, NOT_REACHABLE, claim_id, gate_record, lead_id, lead_record,
)
from tests.test_triage_reduction_metrics import (
    Claim as TriageClaim,
    Lead as TriageLead,
    Scenario as TriageScenario,
    build_run as build_triage_run,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_SCHEMA = json.loads(
    (REPO_ROOT / "docs" / "schemas" / "review-package-manifest.schema.json").read_text(encoding="utf-8")
)
PACKAGE_SCHEMA = json.loads(
    (REPO_ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8")
)
UNIT_CONTEXT_SCHEMA = json.loads(
    (REPO_ROOT / "docs" / "schemas" / "review-package-unit-context.schema.json").read_text(encoding="utf-8")
)


def _obs_id(idx: int) -> str:
    return f"asr:tool_observation:{idx:064x}"


def _pkg_id(idx: int) -> str:
    return f"finding_lead-{idx:064x}"


def _make_lead(
    idx: int,
    *,
    family: str = "source_sast",
    scanner: str = "semgrep",
    rule_id: str = "c.lang.security.buf-overflow",
    path: str = "native/src/parse.c",
    start_line: int = 10,
    reported_severity: str = "high",
) -> Lead:
    return Lead(
        observation_id=_obs_id(idx),
        family=family,
        scanner=scanner,
        rule_id=rule_id,
        native_severity="ERROR",
        reported_severity=reported_severity,
        severity_basis="sarif-level",
        message="buffer copy",
        rule_cwe=("CWE-120",),
        path=path,
        start_line=start_line,
        location_exact=True,
        shard_name="semgrep",
        shard_id="semgrep:0001",
        shard_sha256="a" * 64,
        suppression_status="active",
        duplicate_of=None,
    )


@pytest.fixture(scope="module")
def pkg_fixture(tmp_path_factory: pytest.TempPathFactory) -> Any:
    return build_accepted_index_set(tmp_path_factory.mktemp("sast_acct_pkg"), publish_v1_packages=False)


@pytest.fixture(scope="module")
def accepted_scope(pkg_fixture: Any) -> Any:
    return accept_manifest(pkg_fixture.run_root)


def test_pagination_sorts_deterministically_and_resumes_after_cursor_over_650_alerts() -> None:
    rng = random.Random(20260420)
    leads = [_make_lead(i) for i in range(1, 651)]
    shuffled = list(leads)
    rng.shuffle(shuffled)
    expected_ids = [lead.observation_id for lead in sorted(leads, key=lambda x: x.observation_id)]

    for page_size in (256, 64, 100):
        visited: list[str] = []
        cursors: list[str | None] = []
        for page, next_cursor in iter_eligible_alert_pages(shuffled, page_size=page_size):
            assert 1 <= len(page) <= page_size
            visited.extend(item.observation_id for item in page)
            cursors.append(next_cursor)
        assert visited == expected_ids
        assert len(set(visited)) == 650
        assert cursors[-1] is None
        assert all(cursor is not None for cursor in cursors[:-1])

    # Resume strictly after cursor using page-by-page cursor handoff across 650 dict items.
    dict_alerts = [{"lead_id": oid, "idx": idx} for idx, oid in enumerate(expected_ids)]
    rng.shuffle(dict_alerts)
    resumed_ids: list[str] = []
    cursor: str | None = None
    while True:
        pages = list(iter_eligible_alert_pages(dict_alerts, page_size=113, after_id=cursor))
        assert pages
        first_page, next_cursor = pages[0]
        resumed_ids.extend(row["lead_id"] for row in first_page)
        if next_cursor is None:
            break
        cursor = next_cursor
    assert resumed_ids == expected_ids

    # Resuming after final element yields zero pages.
    assert list(iter_eligible_alert_pages(shuffled, page_size=256, after_id=expected_ids[-1])) == []

    with pytest.raises(ValueError, match="page_size"):
        list(iter_eligible_alert_pages(shuffled, page_size=0))
    with pytest.raises(ValueError, match="page_size"):
        list(iter_eligible_alert_pages(shuffled, page_size=True))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="duplicate"):
        list(iter_eligible_alert_pages([leads[0], leads[0]], page_size=10))


def test_accounting_freezes_disjoint_out_of_scope_and_eligible_sets() -> None:
    eligible_leads = (
        _make_lead(1, scanner="semgrep", reported_severity="high"),
        _make_lead(2, scanner="codeql", reported_severity="medium"),
    )
    excluded_leads = (
        ExcludedLead(_make_lead(10, path="third_party/zlib/inflate.c"), "vendored", "third_party/"),
        ExcludedLead(_make_lead(11, path="tests/test_parse.c"), "test", "tests/"),
        ExcludedLead(_make_lead(12, rule_id="style.naming"), "stylistic", "non-security style rule"),
        ExcludedLead(_make_lead(13, path="gen/proto.pb.c"), "generated", "generated output"),
        ExcludedLead(_make_lead(14, path="sdk/client.c"), "sdk", "vendor sdk"),
    )
    collection = LeadCollection(
        leads=eligible_leads, gaps=(), available={}, correlation_audit={},
        correlation_shards=(), non_lead_counts={}, excluded=excluded_leads,
    )
    pkg1 = _pkg_id(1)
    manifest = {
        "admission": [
            {
                "lead_id": eligible_leads[0].observation_id,
                "status": "admitted",
                "effective_severity": "high",
                "reported_severity": "high",
                "assessed_severity": None,
                "reasons": ["reported_severity:high"],
                "residual_coverage": "review_pending",
            },
            {
                "lead_id": eligible_leads[1].observation_id,
                "status": "not_admitted",
                "effective_severity": "medium",
                "reported_severity": "medium",
                "assessed_severity": None,
                "reasons": [],
                "residual_coverage": "outside_admission_policy",
            },
            *(
                {
                    "lead_id": ex.lead.observation_id,
                    "status": "not_admitted",
                    "effective_severity": ex.lead.effective_severity,
                    "reported_severity": ex.lead.reported_severity,
                    "assessed_severity": None,
                    "reasons": [],
                    "residual_coverage": "outside_review_scope",
                    "exclusion": ex.reason,
                    "exclusion_detail": ex.detail,
                }
                for ex in excluded_leads
            ),
            {
                "lead_id": _obs_id(15),
                "scanner": "semgrep",
                "rule_id": "audit.info.metric",
                "status": "excluded",
                "exclusion": "non_lead_observation",
                "residual_coverage": "outside_review_scope",
            },
        ]
    }
    lane_doc = {"lead_accounting": {pkg1: {eligible_leads[0].observation_id: "no_proposal"}}, "proposals": {}}
    result = build_sast_alert_accounting(manifest=manifest, collection=collection, lane_doc=lane_doc)

    assert result["schema"] == SAST_ALERT_ACCOUNTING_SCHEMA
    assert result["eligible_total"] == 2
    assert result["excluded_out_of_scope_total"] == 6
    assert result["excluded_by_reason"] == {
        "generated": 1,
        "non_lead_observation": 1,
        "sdk": 1,
        "stylistic": 1,
        "test": 1,
        "vendored": 1,
    }
    alert_ids = [row["observation_id"] for row in result["alerts"]]
    excl_ids = [row["observation_id"] for row in result["excluded_out_of_scope"]]
    assert alert_ids == sorted(alert_ids)
    assert excl_ids == sorted(excl_ids)
    assert not (set(alert_ids) & set(excl_ids))
    assert result["by_scanner"] == {
        "codeql": {"eligible": 1, "admitted": 0, "by_disposition": {"incomplete:severity_policy": 1}},
        "semgrep": {"eligible": 1, "admitted": 1, "by_disposition": {"reviewed_no_claim": 1}},
    }


def test_accounting_covers_every_terminal_and_incomplete_disposition() -> None:
    # Build 16 distinct eligible alerts covering every terminal and incomplete disposition.
    ids = {name: _obs_id(idx) for idx, name in enumerate((
        "claim_confirmed",
        "cluster_dup_of_claim",
        "claim_dismissed",
        "reviewed_no_claim",
        "cluster_dup_of_no_claim",
        "severity_policy",
        "unassessed_unknown",
        "exploration_cutoff",
        "budget_deferred",
        "package_unlinked",
        "cell_blocked",
        "claim_unresolved",
        "unaccounted",
        "first_check_does_not_look_real",
        "first_check_undecided",
    ), start=101)}

    p_claim = _pkg_id(1)
    p_dismissed = _pkg_id(2)
    p_no_claim = _pkg_id(3)
    p_blocked = _pkg_id(4)
    p_unresolved = _pkg_id(5)
    p_unaccounted = _pkg_id(6)

    def adm(oid: str, status: str = "admitted", residual: str = "review_pending",
            sev: str = "high", **extra: Any) -> dict[str, Any]:
        return {
            "lead_id": oid,
            "scanner": "semgrep",
            "rule_id": "rule.sec",
            "lead_family": "source_sast",
            "effective_severity": sev,
            "reported_severity": sev,
            "assessed_severity": None,
            "status": status,
            "reasons": ["reported_severity:high"] if status == "admitted" else [],
            "residual_coverage": residual,
            **extra,
        }

    manifest = {
        "admission": [
            adm(ids["claim_confirmed"]),
            adm(ids["cluster_dup_of_claim"], package_id=p_claim, canonical_lead_id=ids["claim_confirmed"]),
            adm(ids["claim_dismissed"]),
            adm(ids["reviewed_no_claim"]),
            adm(ids["cluster_dup_of_no_claim"], package_id=p_no_claim, canonical_lead_id=ids["reviewed_no_claim"]),
            adm(ids["severity_policy"], status="not_admitted", residual="outside_admission_policy", sev="low"),
            adm(ids["unassessed_unknown"], status="not_admitted", residual="unassessed_unknown", sev="unknown"),
            adm(ids["exploration_cutoff"], status="not_admitted", residual="exploration_reserve_cutoff", sev="medium"),
            adm(ids["budget_deferred"], status="not_admitted", residual="budget_deferred", sev="medium"),
            adm(ids["package_unlinked"]),
            adm(ids["cell_blocked"]),
            adm(ids["claim_unresolved"]),
            adm(ids["unaccounted"]),
            *(adm(ids[name], status="not_admitted", residual=name, sev="medium") for name in (
                "first_check_does_not_look_real", "first_check_undecided")),
        ]
    }
    lane_doc = {
        "lead_accounting": {
            p_claim: {ids["claim_confirmed"]: "proposal", ids["cluster_dup_of_claim"]: "proposal"},
            p_dismissed: {ids["claim_dismissed"]: "proposal"},
            p_no_claim: {ids["reviewed_no_claim"]: "no_proposal", ids["cluster_dup_of_no_claim"]: "no_proposal"},
            p_blocked: {ids["cell_blocked"]: "blocked"},
            p_unresolved: {ids["claim_unresolved"]: "proposal"},
            p_unaccounted: {ids["unaccounted"]: "unaccounted"},
        },
        "proposals": {
            "claim-dup": [p_claim],
            "claim-dismiss": [p_dismissed],
            "claim-open": [p_unresolved],
        },
    }
    projection_doc = {
        "claims": [
            {"claim_id": "claim-dup", "lane": "lead", "package_id": p_claim, "state": "duplicate",
             "duplicate_of": "claim-canon", "origin_cell_ids": []},
            {"claim_id": "claim-canon", "lane": "lead", "package_id": p_claim, "state": "confirmed",
             "duplicate_of": None, "origin_cell_ids": []},
            {"claim_id": "claim-dismiss", "lane": "lead", "package_id": p_dismissed, "state": "contradicted",
             "duplicate_of": None, "origin_cell_ids": []},
            {"claim_id": "claim-open", "lane": "lead", "package_id": p_unresolved, "state": "insufficient_evidence",
             "duplicate_of": None, "origin_cell_ids": []},
        ],
        "cells": {},
    }

    doc = build_sast_alert_accounting(manifest=manifest, lane_doc=lane_doc, projection_doc=projection_doc)
    by_obs = {row["observation_id"]: row for row in doc["alerts"]}

    assert doc["eligible_total"] == 15
    assert doc["complete_total"] == 5
    assert doc["incomplete_total"] == 10
    assert doc["unaccounted_total"] == 1
    assert doc["all_eligible_complete"] is False

    assert by_obs[ids["claim_confirmed"]]["disposition"] == SastTerminalDisposition.CLAIM.value
    assert by_obs[ids["claim_confirmed"]]["claim_ids"] == ["claim-canon"]
    assert by_obs[ids["claim_confirmed"]]["final_claim_states"] == ["confirmed"]

    dup_claim = by_obs[ids["cluster_dup_of_claim"]]
    assert dup_claim["disposition"] == SastTerminalDisposition.LINKED_DUPLICATE.value
    assert dup_claim["canonical_observation_id"] == ids["claim_confirmed"]
    assert dup_claim["package_id"] == p_claim
    assert dup_claim["claim_ids"] == ["claim-canon"]

    dismissed = by_obs[ids["claim_dismissed"]]
    assert dismissed["disposition"] == SastTerminalDisposition.CLAIM.value
    assert dismissed["suppression_or_rationale"] == "dismissed:contradicted"

    assert by_obs[ids["reviewed_no_claim"]]["disposition"] == SastTerminalDisposition.REVIEWED_NO_CLAIM.value
    dup_no_claim = by_obs[ids["cluster_dup_of_no_claim"]]
    assert dup_no_claim["disposition"] == SastTerminalDisposition.LINKED_DUPLICATE.value
    assert dup_no_claim["canonical_observation_id"] == ids["reviewed_no_claim"]
    assert dup_no_claim["suppression_or_rationale"] == "clustered_with_reviewed_no_claim"

    assert by_obs[ids["severity_policy"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.SEVERITY_POLICY
    )
    assert by_obs[ids["unassessed_unknown"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.UNASSESSED_UNKNOWN
    )
    assert by_obs[ids["exploration_cutoff"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.EXPLORATION_CUTOFF
    )
    assert by_obs[ids["budget_deferred"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.BUDGET_DEFERRED
    )
    assert by_obs[ids["package_unlinked"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.PACKAGE_UNLINKED
    )
    assert by_obs[ids["cell_blocked"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.CELL_BLOCKED
    )
    assert by_obs[ids["claim_unresolved"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.CLAIM_UNRESOLVED
    )
    assert by_obs[ids["unaccounted"]]["disposition"] == sast_incomplete_disposition(
        SastIncompleteReason.UNACCOUNTED
    )
    assert [by_obs[ids[name]]["disposition"] for name in (
        "first_check_does_not_look_real", "first_check_undecided")] == [
        "incomplete:first_check_does_not_look_real", "incomplete:first_check_undecided"]

    # Verify all_eligible_complete becomes True when all eligible alerts have terminal dispositions.
    complete_manifest = {
        "admission": [
            adm(ids["claim_confirmed"]),
            adm(ids["cluster_dup_of_claim"], package_id=p_claim, canonical_lead_id=ids["claim_confirmed"]),
            adm(ids["reviewed_no_claim"]),
        ]
    }
    complete_doc = build_sast_alert_accounting(
        manifest=complete_manifest, lane_doc=lane_doc, projection_doc=projection_doc
    )
    assert complete_doc["all_eligible_complete"] is True
    assert complete_doc["incomplete_total"] == 0
    assert complete_doc["complete_total"] == 3


def test_assemble_packages_cluster_linkage_and_scanner_blind_invariants(
    pkg_fixture: Any, accepted_scope: Any, tmp_path: Path
) -> None:
    manifest_validator = jsonschema.Draft202012Validator(MANIFEST_SCHEMA)
    package_validator = jsonschema.Draft202012Validator(PACKAGE_SCHEMA)
    unit_ctx_validator = jsonschema.Draft202012Validator(UNIT_CONTEXT_SCHEMA)

    default_asm = assemble_packages(accepted_scope)
    explicit_false_asm = assemble_packages(accepted_scope, scanner_blind=False)

    # Byte-identical digest preservation for scanner_blind=False vs default.
    assert default_asm.manifest_bytes == explicit_false_asm.manifest_bytes
    assert default_asm.manifest["content_sha256"] == explicit_false_asm.manifest["content_sha256"]
    assert "scanner_blind" not in default_asm.manifest["settings"]
    assert [(p.package_id, p.sha256, p.body) for p in default_asm.packages] == [
        (p.package_id, p.sha256, p.body) for p in explicit_false_asm.packages
    ]
    assert [(u.unit_key, u.sha256, u.body) for u in default_asm.unit_contexts] == [
        (u.unit_key, u.sha256, u.body) for u in explicit_false_asm.unit_contexts
    ]
    manifest_validator.validate(default_asm.manifest)

    # Verify cluster duplicate linkage on admitted siblings in manifest["admission"].
    admission_by_id = {row["lead_id"]: row for row in default_asm.manifest["admission"]}
    cluster_ids = [pkg_fixture.ids[k] for k in ("sast_critical", "sast_duplicate", "codeql_high")]
    [cluster_pkg] = [
        p for p in default_asm.packages if p.kind == "finding_lead" and pkg_fixture.ids["sast_critical"] in p.lead_ids
    ]
    assert set(cluster_pkg.lead_ids) == set(cluster_ids)
    # In cluster_leads, primary is cluster[0]; the other two siblings carry canonical_lead_id + package_id.
    siblings = [cid for cid in cluster_ids if "canonical_lead_id" in admission_by_id[cid]]
    primaries = [cid for cid in cluster_ids if "canonical_lead_id" not in admission_by_id[cid]]
    assert len(primaries) == 1 and len(siblings) == 2
    for sib in siblings:
        assert admission_by_id[sib]["canonical_lead_id"] == primaries[0]
        assert admission_by_id[sib]["package_id"] == cluster_pkg.package_id

    # Verify excluded_leads_document preserves canonical_lead_id cleanly when present on an unadmitted entry.
    collection = collect_leads(accepted_scope)
    excl_doc = excluded_leads_document(
        collection,
        default_asm,
        run_id=accepted_scope.run_id,
        manifest_sha256=accepted_scope.manifest_sha256,
        policy={},
    )
    assert all("canonical_lead_id" not in row for row in excl_doc["leads"])

    # Verify scanner_blind=True strips scanner observations/leads from Lane B hunts & unit contexts while keeping Lane A.
    blind_asm = assemble_packages(accepted_scope, scanner_blind=True)
    manifest_validator.validate(blind_asm.manifest)
    assert blind_asm.manifest["settings"]["scanner_blind"] is True
    assert blind_asm.manifest["audit"]["lane_b"] == {"status": "passed", "listed_leads": 0}

    # Publish & verify manifest roundtrip on disk.
    out_dir = tmp_path / "runs" / accepted_scope.run_id / "blind-pkgs"
    # Bind inside fixture run_root so verify_package_manifest succeeds with run_root.
    blind_dir = pkg_fixture.run_root / "work" / "blind-packages-test"
    manifest_path = publish_packages(blind_asm, blind_dir)
    verified = verify_package_manifest(manifest_path, run_root=pkg_fixture.run_root)
    assert verified["settings"]["scanner_blind"] is True

    # Lane A finding_lead packages are 100% preserved and byte-identical.
    default_findings = [(p.package_id, p.sha256, p.body) for p in default_asm.packages if p.kind == "finding_lead"]
    blind_findings = [(p.package_id, p.sha256, p.body) for p in blind_asm.packages if p.kind == "finding_lead"]
    assert blind_findings == default_findings

    # Lane B hunt packages: 1 per selected hunt unit, empty lead_menu/lead_ids, zero tool_observation leakage.
    blind_hunts = [p for p in blind_asm.packages if p.kind == "hunt"]
    selected_units = {u["unit_key"] for u in blind_asm.manifest["units"] if u["hunted"]}
    assert len(blind_hunts) == len(selected_units) > 0
    for pkg in blind_hunts:
        assert pkg.lead_ids == ()
        doc = pkg.document()
        package_validator.validate(doc)
        assert doc["lead_menu"] == []
        assert doc["scope"].get("artifact_ids", []) == []
        assert all(not eid.startswith("asr:tool_observation:") for eid in doc["retrieval"]["entity_ids"])
        assert all(not gap["scope"].startswith("asr:tool_observation:") for gap in doc["coverage_gaps"])
        resolved_ctx = pkg.resolved()["context"]
        assert all(
            entry["kind"] != "tool_observation"
            and not entry["id"].startswith("asr:tool_observation:")
            and entry["role"] not in {"bounded_analysis", "corroboration", "duplicate_of"}
            for entry in resolved_ctx
        )

    for uctx in blind_asm.unit_contexts:
        unit_ctx_validator.validate(uctx.document)
        assert all(
            entry["kind"] != "tool_observation" and not entry["id"].startswith("asr:tool_observation:")
            for entry in uctx.document["context"]
        )
        assert all(not eid.startswith("asr:tool_observation:") for eid in uctx.document["entity_ids"])

    # Direct unit_context_document(..., scanner_blind=...) and hunts(..., scanner_blind=...) checks.
    settings = PackageSettings()
    gsettings = GraphSettings()
    assembler_false = _Assembler(accepted_scope, settings, collection, graph_settings=gsettings)
    assembler_true = _Assembler(accepted_scope, settings, collection, graph_settings=gsettings)
    candidates = rank_hunt_candidates(accepted_scope, settings, collection)
    hunted, _ = select_hunts(candidates.ranked, settings.hunt_max_units)
    target_unit = next((r for r in hunted if r.unit.leads), hunted[0])
    hunts_default = assembler_false.hunts(target_unit)
    hunts_false = _Assembler(accepted_scope, settings, collection, graph_settings=gsettings).hunts(
        target_unit, scanner_blind=False
    )
    assert [(p.package_id, p.sha256) for p in hunts_default] == [(p.package_id, p.sha256) for p in hunts_false]
    hunts_blind = assembler_true.hunts(target_unit, scanner_blind=True)
    assert len(hunts_blind) == 1 and hunts_blind[0].lead_ids == ()

    # Direct unit_context_document check with synthetic tool_observation ContextEntry.
    obs_entry = ContextEntry(
        id=_obs_id(999),
        kind="tool_observation",
        role="corroboration",
    )
    uctx_default = assembler_false.unit_context_document(target_unit.unit, [obs_entry])
    uctx_false = assembler_false.unit_context_document(target_unit.unit, [obs_entry], scanner_blind=False)
    assert uctx_default.sha256 == uctx_false.sha256 and uctx_default.body == uctx_false.body
    assert _obs_id(999) in uctx_default.document["entity_ids"]
    uctx_blind = assembler_true.unit_context_document(target_unit.unit, [obs_entry], scanner_blind=True)
    assert _obs_id(999) not in uctx_blind.document["entity_ids"]
    assert uctx_blind.document["context"] == []


@pytest.mark.parametrize(("reached", "disposition"), [
    (NOT_REACHABLE, "set_aside:not_reachable"), (NO_ROUTE_FOUND, "set_aside:no_route_found"),
    (MISSING_FACT, "set_aside:missing_fact"), (FILE_NOT_BUILT, "set_aside:file_not_built"),
    (FILE_NOT_PARSED, "set_aside:file_not_parsed")],
    ids=["proved", "no-route", "missing-fact", "not-built", "not-parsed"])
def test_an_alert_that_the_issue_gate_set_aside_is_neither_complete_nor_lost(tmp_path: Path, reached, disposition) -> None:
    alone, mixed = _pkg_id(1), _pkg_id(2)
    for record in (lead_record("rated_low"), lead_record("no_score", rating=Rating(None, None, reported="high")),
                   gate_record("no_path", package_id=alone, reachability=reached),
                   gate_record("low_claim", package_id=mixed, rating=lead_record("x").rating),
                   gate_record("vetted", package_id=mixed)):
        IssueGateWriter(tmp_path, "lead").add(record)
    merge_records(tmp_path, tmp_path / "out", vetting=HIGH_AND_ABOVE)

    def admitted(name: str, **extra: str) -> dict[str, Any]:
        return {"lead_id": lead_id(name), "scanner": "semgrep", "rule_id": "rule.sec", "status": "admitted",
                "lead_family": "source_sast", "residual_coverage": "review_pending", **extra}

    doc = build_sast_alert_accounting(
        manifest={"admission": [
            {**admitted("rated_low"), "status": "not_admitted", "residual_coverage": "outside_admission_policy"},
            {**admitted("no_score"), "status": "not_admitted", "residual_coverage": "first_check_not_scored"},
            admitted("no_path"), admitted("sibling", package_id=alone, canonical_lead_id=lead_id("no_path")),
            admitted("mixed"), admitted("lost")]},
        lane_doc={"lead_accounting": {
            alone: {lead_id("no_path"): "proposal", lead_id("sibling"): "proposal"},
            mixed: {lead_id("mixed"): "proposal"}, _pkg_id(3): {lead_id("lost"): "proposal"}},
            "proposals": {claim_id("no_path"): [alone], claim_id("low_claim"): [mixed], claim_id("vetted"): [mixed]}},
        projection_doc={"claims": [{"claim_id": claim_id("vetted"), "lane": "lead", "package_id": mixed,
                                    "state": "confirmed", "duplicate_of": None, "origin_cell_ids": []}], "cells": {}},
        gate=read_records(tmp_path / "out" / RECORDS_FILE))

    alerts = {row["observation_id"]: row for row in doc["alerts"]}
    assert {name: alerts[lead_id(name)]["disposition"] for name in (
        "rated_low", "no_score", "no_path", "sibling", "mixed", "lost")} == {
        "rated_low": "set_aside:below_severity", "no_score": "set_aside:not_scored", "no_path": disposition,
        "sibling": disposition, "mixed": "claim", "lost": "incomplete:unaccounted"}
    assert alerts[lead_id("rated_low")]["suppression_or_rationale"] == "not vetted: severity low"
    assert alerts[lead_id("no_path")]["claim_ids"] == [claim_id("no_path")]
    assert (doc["eligible_total"], doc["complete_total"], doc["set_aside_total"], doc["incomplete_total"]) == (6, 1, 4, 1)


def test_an_alert_whose_claim_another_package_vetted_is_linked_to_that_claim(tmp_path: Path) -> None:
    """Two packages propose the same claim, but only one of them has it rated high enough."""
    low, vetting = _pkg_id(1), _pkg_id(2)
    IssueGateWriter(tmp_path, "lead").add(gate_record("shared", package_id=low, rating=lead_record("x").rating))
    IssueGateWriter(tmp_path, "hunt").add(gate_record("shared", lane="hunt", package_id=vetting))
    merge_records(tmp_path, tmp_path / "out", vetting=HIGH_AND_ABOVE)

    def alert(state: str) -> dict[str, Any]:
        doc = build_sast_alert_accounting(
            manifest={"admission": [{"lead_id": lead_id("low"), "scanner": "semgrep", "rule_id": "rule.sec",
                                     "status": "admitted", "lead_family": "source_sast"}]},
            lane_doc={"lead_accounting": {low: {lead_id("low"): "proposal"}}, "proposals": {}},
            projection_doc={"claims": [{"claim_id": claim_id("shared"), "lane": "hunt", "package_id": vetting,
                                        "state": state, "duplicate_of": None, "origin_cell_ids": []}], "cells": {}},
            gate=read_records(tmp_path / "out" / RECORDS_FILE))
        assert doc["unaccounted_total"] == 0
        return doc["alerts"][0]

    confirmed, contradicted = alert("confirmed"), alert("contradicted")
    assert confirmed["disposition"] == contradicted["disposition"] == "claim"
    assert confirmed["claim_ids"] == [claim_id("shared")] and confirmed["final_claim_states"] == ["confirmed"]
    assert contradicted["suppression_or_rationale"] == "dismissed:contradicted"


def test_triage_reduction_metrics_populates_sast_alert_summary(tmp_path: Path) -> None:
    unavail = unavailable_section(["review_handoff_unavailable"])
    assert unavail["sast_alert_summary"] is None

    scenario = TriageScenario(
        leads=[
            TriageLead("L_claim", outcome="proposal"),
            TriageLead("L_no_claim", outcome="no_proposal"),
            TriageLead("L_blocked", outcome="blocked"),
            TriageLead("L_unadm", admitted=False, residual="outside_admission_policy", outcome=None),
            TriageLead("L_excl", admitted=False, residual="outside_review_scope", outcome=None),
        ],
        claims=[TriageClaim("C1", state="confirmed", lead="L_claim")],
        review_incomplete=True,
    )
    run_root = build_triage_run(tmp_path / "triage_run", scenario)
    section = triage_reduction_metrics(run_root)
    assert section["available"] is True
    summary = section["sast_alert_summary"]
    assert summary == {
        "eligible_total": 4,
        "excluded_out_of_scope_total": 1,
        "complete_total": 2,
        "set_aside_total": 0,
        "incomplete_total": 2,
        "unaccounted_total": 0,
        "all_eligible_complete": False,
        "by_disposition": {
            "claim": 1,
            "incomplete:cell_blocked": 1,
            "incomplete:severity_policy": 1,
            "reviewed_no_claim": 1,
        },
    }


def test_end_to_end_real_assembly_into_sast_accounting_and_excluded_leads(
    pkg_fixture: Any, accepted_scope: Any
) -> None:
    collection = collect_leads(accepted_scope)
    asm = assemble_packages(accepted_scope, collection=collection)
    findings = [p for p in asm.packages if p.kind == "finding_lead"]

    # Simulate complete Red + Adjudication outcomes for every finding_lead package:
    # first cluster package proposes a confirmed claim; all other finding_lead packages have no_proposal.
    [cluster_pkg] = [
        p for p in findings if pkg_fixture.ids["sast_critical"] in p.lead_ids
    ]
    lead_accounting: dict[str, dict[str, str]] = {}
    for pkg in findings:
        outcome = "proposal" if pkg.package_id == cluster_pkg.package_id else "no_proposal"
        lead_accounting[pkg.package_id] = {lid: outcome for lid in pkg.lead_ids}

    lane_doc = {
        "lead_accounting": lead_accounting,
        "proposals": {"claim-parse-buf": [cluster_pkg.package_id]},
    }
    projection_doc = {
        "claims": [
            {
                "claim_id": "claim-parse-buf",
                "lane": "lead",
                "package_id": cluster_pkg.package_id,
                "state": "confirmed",
                "duplicate_of": None,
                "origin_cell_ids": [],
            }
        ],
        "cells": {},
    }
    lead_packages_doc = {"packages": [p.document() for p in findings]}
    acct = build_sast_alert_accounting(
        manifest=asm.manifest,
        collection=collection,
        lead_packages_doc=lead_packages_doc,
        lane_doc=lane_doc,
        projection_doc=projection_doc,
    )

    assert acct["eligible_total"] == len(collection.leads)
    assert acct["excluded_out_of_scope_total"] == len(collection.excluded)
    assert acct["unaccounted_total"] == 0
    by_obs = {row["observation_id"]: row for row in acct["alerts"]}

    # Cluster 1 (3 leads -> 1 claim + 2 linked_duplicate)
    c1_ids = [pkg_fixture.ids[k] for k in ("sast_critical", "sast_duplicate", "codeql_high")]
    c1_disps = [by_obs[oid]["disposition"] for oid in c1_ids]
    assert sorted(c1_disps) == ["claim", "linked_duplicate", "linked_duplicate"]

    # Cluster 2 (2 leads -> 1 reviewed_no_claim + 1 linked_duplicate)
    c2_ids = [pkg_fixture.ids[k] for k in ("sast_unknown", "sast_suppressed")]
    c2_disps = [by_obs[oid]["disposition"] for oid in c2_ids]
    assert sorted(c2_disps) == ["linked_duplicate", "reviewed_no_claim"]

    # Unadmitted leads map to incomplete:severity_policy
    for key in ("sast_medium", "sast_low", "dep_low", "ci_medium"):
        assert by_obs[pkg_fixture.ids[key]]["disposition"] == "incomplete:severity_policy"

    # Also verify excluded_leads_document includes canonical_lead_id when present on an unadmitted entry.
    import copy
    synthetic_asm = copy.copy(asm)
    synthetic_manifest = copy.deepcopy(asm.manifest)
    for row in synthetic_manifest["admission"]:
        if row["lead_id"] == pkg_fixture.ids["sast_medium"]:
            row["canonical_lead_id"] = pkg_fixture.ids["sast_critical"]
    object.__setattr__(synthetic_asm, "manifest", synthetic_manifest)
    excl_doc = excluded_leads_document(
        collection,
        synthetic_asm,
        run_id=accepted_scope.run_id,
        manifest_sha256=accepted_scope.manifest_sha256,
        policy={},
    )
    med_rows = [r for r in excl_doc["leads"] if r["lead_id"] == pkg_fixture.ids["sast_medium"]]
    assert len(med_rows) == 1 and med_rows[0]["canonical_lead_id"] == pkg_fixture.ids["sast_critical"]
