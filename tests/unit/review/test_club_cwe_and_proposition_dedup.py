"""Focused unit tests for Independent Review Club CWE refinement and cross-team proposition deduplication."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
import threading
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.guidance.compose import compose_bundle, render_prompt, verify_bundle
from appsec_review.guidance.fragments import estimate_tokens, load_tool_names, parse_task
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_independent_review_club.dissection_scope import DissectionBoardScope
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
)
from appsec_review.jobs.job_independent_review_club.publication import (
    build_and_validate_handoff,
    publish_club_artifacts,
    serialize_club_run_result,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.claims import claim_identity
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independence import ActorRecord, verify_independence
from appsec_review.review.independent_club import (
    BROAD_UMBRELLA_CWE_IDS,
    COHORT_ACCOUNTING_SCHEMA,
    COHORT_ID,
    PROPOSITION_HANDOFF_SCHEMA,
    AreaState,
    BlueChallengeDisposition,
    ComponentBoardItem,
    NeutralVerifierProposition,
    SelectionProvenance,
    claim_ids_by_statement,
    count_places,
    deduplicate_verifier_propositions,
    ids_beside_lanes,
    primary_construct_entities,
    refine_club_proposition_cwe,
)
from appsec_review.review.models import (
    Admissibility,
    EvidenceRelation,
    Predicate,
    RelationKind,
    SecurityPredicate,
)
from appsec_review.storage import file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64


def _sym_id(name: str) -> str:
    return LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": name}).value


def _sink_id(name: str) -> str:
    return LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"sink": name}).value


def _file_id(path: str) -> str:
    return LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path}).value


def _comp_id(name: str) -> str:
    return LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": name}).value


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 6) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT,
        path,
        file_sha,
        0,
        64,
        start_line,
        end_line,
        1,
        2,
        {"tool": "fixture"},
        "exact",
        1.0,
    )


@pytest.mark.parametrize(
    ("raw_cwe", "raw_pred", "neutral_predicate", "expected_cwe", "expected_pred"),
    [
        (
            "CWE-664",
            "use_after_free",
            "parse_route_envelope returns non-owning string views referencing cJSON storage released at scope exit.",
            "CWE-416",
            SecurityPredicate.USE_AFTER_FREE,
        ),
        (
            "CWE-20",
            "memory_corruption",
            "unpack_frame_meta checks only an upper limit on a signed header length before unsigned conversion in memcpy.",
            "CWE-195",
            SecurityPredicate.MEMORY_CORRUPTION,
        ),
        (
            "CWE-20",
            "memory_corruption",
            "evaluate_json_filter populates TypedPredicate union fields by JSON type independently of the mode selector used on read.",
            "CWE-843",
            SecurityPredicate.MEMORY_CORRUPTION,
        ),
        (
            "CWE-664",
            "resource_exhaustion",
            "inflate_frame_block allocates heap buffers directly from untrusted header size fields without bounding against input len",
            "CWE-770",
            SecurityPredicate.RESOURCE_EXHAUSTION,
        ),
        (
            "CWE-74",
            "injection",
            "verify_bundle_signature permits leading hyphen and passes token to gpgv without option terminator.",
            "CWE-88",
            SecurityPredicate.COMMAND_INJECTION,
        ),
        (
            "CWE-362",
            "race_condition",
            "write_stage_snapshot performs a non-atomic lstat check before calling fopen on the staging file.",
            "CWE-367",
            SecurityPredicate.RACE_CONDITION,
        ),
        (
            "CWE-20",
            "memory_corruption",
            "copy_payload_chunk copies attacker-controlled payload bytes into a fixed stack buffer via memcpy causing buffer overflow.",
            "CWE-787",
            SecurityPredicate.MEMORY_CORRUPTION,
        ),
        (
            "CWE-20",
            "out_of_bounds_read",
            "read_tlv_field indexes past packet end without checking remaining buffer length.",
            "CWE-125",
            SecurityPredicate.OUT_OF_BOUNDS_READ,
        ),
    ],
    ids=[
        "parse_route_envelope-uaf",
        "unpack_frame_meta-sign-conv",
        "evaluate_json_filter-type-confusion",
        "inflate_frame_block-resource-alloc",
        "verify_bundle_signature-arg-inj",
        "write_stage_snapshot-toctou",
        "copy_payload_chunk-oob-write",
        "read_tlv_field-oob-read",
    ],
)
def test_refine_club_proposition_cwe_refines_all_live_run_umbrella_propositions(
    raw_cwe: str,
    raw_pred: str,
    neutral_predicate: str,
    expected_cwe: str,
    expected_pred: SecurityPredicate,
) -> None:
    vocab_raw = json.loads((REPO_ROOT / "data" / "reference" / "taxonomy" / "vocabulary.json").read_text(encoding="utf-8"))
    cwe_tag_re = re.compile(vocab_raw["namespaces"]["cwe"]["pattern"])

    cwe_out, pred_out = refine_club_proposition_cwe(raw_cwe, raw_pred, neutral_predicate)
    assert cwe_out == expected_cwe
    assert pred_out is expected_pred
    assert cwe_out not in BROAD_UMBRELLA_CWE_IDS
    assert cwe_tag_re.fullmatch(f"cwe:{cwe_out.split('-', 1)[1]}")


def test_refine_club_proposition_cwe_respects_accepted_cwe_ids_and_preserves_specific_cwes() -> None:
    cwe_sign, pred_sign = refine_club_proposition_cwe(
        "CWE-20",
        "memory_corruption",
        "unpack_frame_meta checks only an upper limit on a signed header length before unsigned conversion in memcpy.",
        accepted_cwe_ids=frozenset({"CWE-787", "CWE-416"}),
    )
    assert (cwe_sign, pred_sign) == ("CWE-787", SecurityPredicate.MEMORY_CORRUPTION)

    cwe_alloc, pred_alloc = refine_club_proposition_cwe(
        "CWE-664",
        "resource_exhaustion",
        "inflate_frame_block allocates heap buffers directly from untrusted header size fields without bounding against input len",
        accepted_cwe_ids=frozenset({"CWE-789"}),
    )
    assert (cwe_alloc, pred_alloc) == ("CWE-789", SecurityPredicate.RESOURCE_EXHAUSTION)

    specific_cases = (
        ("CWE-22", SecurityPredicate.PATH_TRAVERSAL, "open_bundle_entry joins untrusted entry name before fopen."),
        ("CWE-88", SecurityPredicate.COMMAND_INJECTION, "verify_bundle_signature permits leading '-' and '=' for gpgv."),
        ("CWE-367", SecurityPredicate.RACE_CONDITION, "write_stage_snapshot has non-atomic lstat() check before opening."),
        ("CWE-327", SecurityPredicate.CRYPTO_WEAKNESS, "derive_session_mac uses broken MD5 digest over signed union payload."),
        ("CWE-639", SecurityPredicate.AUTHZ_BYPASS, "get_invoice_record fetches tenant record by caller-supplied ID."),
        ("CWE-89", SecurityPredicate.SQL_INJECTION, "lookup_account concatenates filter token into SQL query."),
        ("CWE-78", SecurityPredicate.COMMAND_INJECTION, "run_hook passes unsanitized archive path to /bin/sh -c."),
    )
    accepted_all = frozenset(cwe for cwe, _, _ in specific_cases)
    for spec_cwe, spec_pred, text in specific_cases:
        out_cwe, out_pred = refine_club_proposition_cwe(
            spec_cwe,
            spec_pred,
            text,
            accepted_cwe_ids=accepted_all,
        )
        assert out_cwe == spec_cwe
        assert out_pred is spec_pred


def test_cross_team_dedup_merges_refined_propositions_and_enforces_dual_team_blindness() -> None:
    sym_verify = _sym_id("verify_bundle_signature")
    sink_gpgv = _sink_id("verify_bundle_signature:gpgv")
    sym_snapshot = _sym_id("write_stage_snapshot")
    sym_bundle_entry = _sym_id("open_bundle_entry")
    sink_bundle_fopen = _sink_id("open_bundle_entry:fopen")
    file_bundle = _file_id("src/bundle/verify.c")
    comp_bundle = _comp_id("bundle")

    req_preds = (
        Predicate.AFFECTED_CONSTRUCT,
        Predicate.ATTACKER_INPUT_CONTROL,
        Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        Predicate.SOURCE_TO_SINK_REACHABILITY,
    )
    actor_a = {
        "actor_id": "actor-" + "1" * 64,
        "provider": "copilot",
        "model": "gemini-4-carbon",
        "conversation_id": "conv-team-a",
        "prior_response_sha256": None,
        "cache_key": "cache-a",
    }
    actor_b = {
        "actor_id": "actor-" + "2" * 64,
        "provider": "copilot",
        "model": "gpt-6.3-astra",
        "conversation_id": "conv-team-b",
        "prior_response_sha256": None,
        "cache_key": "cache-b",
    }

    cid_a = claim_identity((sym_verify,), "CWE-88", SecurityPredicate.COMMAND_INJECTION)
    prop_team_a = NeutralVerifierProposition(
        proposition_id="prp_" + "a" * 24,
        claim_id=cid_a,
        area_id="area:bundle_cli",
        component_id="bundle_cli",
        neutral_predicate="verify_bundle_signature permits leading '-' and '=' and passes selector to gpgv.",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        cwe_id="CWE-88",
        required_predicates=req_preds,
        affected_entities=(sym_verify,),
        admitted_evidence_ids=(sym_verify, file_bundle),
        graph_scopes=("scope:bundle_cli",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=(
            "tm_" + "a" * 16,
            "Team A lead prose: option injection into gpgv keyring selector.",
        ),
        origin_actor_records=(actor_a,),
    )

    cid_b_raw = claim_identity((sink_gpgv, sym_verify), "CWE-74", SecurityPredicate.INJECTION)
    prop_team_b = NeutralVerifierProposition(
        proposition_id="prp_" + "b" * 24,
        claim_id=cid_b_raw,
        area_id="area:bundle_service",
        component_id="bundle_service",
        neutral_predicate="verify_bundle_signature permits leading hyphen and passes token to gpgv without option terminator.",
        security_predicate=SecurityPredicate.INJECTION,
        cwe_id="CWE-74",
        required_predicates=req_preds,
        affected_entities=(sink_gpgv, sym_verify),
        admitted_evidence_ids=(sink_gpgv, sym_verify),
        graph_scopes=("scope:bundle_service",),
        disputed_by_embedded_blue=True,
        blue_disposition=BlueChallengeDisposition.NARROWS,
        forbidden_markers=(
            "tm_" + "b" * 16,
            "Team B lead prose: leading hyphen reaches gpgv argv without double-dash.",
        ),
        origin_actor_records=(actor_b,),
    )

    # Second duplicate pair from 2026-12-15-0001: write_stage_snapshot (CWE-367 vs CWE-362).
    snap_a = NeutralVerifierProposition(
        proposition_id="prp_" + "1" * 24,
        claim_id=claim_identity((sym_snapshot,), "CWE-367", SecurityPredicate.RACE_CONDITION),
        area_id="area:bundle_cli",
        component_id="bundle_cli",
        neutral_predicate="write_stage_snapshot performs non-atomic lstat() check before opening target.",
        security_predicate=SecurityPredicate.RACE_CONDITION,
        cwe_id="CWE-367",
        required_predicates=req_preds,
        affected_entities=(sym_snapshot,),
        admitted_evidence_ids=(sym_snapshot,),
        graph_scopes=("scope:bundle_cli",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("Team A snapshot TOCTOU prose.",),
        origin_actor_records=(actor_a,),
    )
    snap_b = NeutralVerifierProposition(
        proposition_id="prp_" + "2" * 24,
        claim_id=claim_identity((sym_snapshot,), "CWE-362", SecurityPredicate.RACE_CONDITION),
        area_id="area:bundle_service",
        component_id="bundle_service",
        neutral_predicate="write_stage_snapshot performs non-atomic lstat check before calling fopen.",
        security_predicate=SecurityPredicate.RACE_CONDITION,
        cwe_id="CWE-362",
        required_predicates=req_preds,
        affected_entities=(sym_snapshot,),
        admitted_evidence_ids=(sym_snapshot, file_bundle),
        graph_scopes=("scope:bundle_service",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("Team B snapshot TOCTOU prose.",),
        origin_actor_records=(actor_b,),
    )

    # Third duplicate pair from 2026-12-15-0001: open_bundle_entry (CWE-22 + CWE-22 with extra sink citation).
    entry_a = NeutralVerifierProposition(
        proposition_id="prp_" + "3" * 24,
        claim_id=claim_identity((sym_bundle_entry,), "CWE-22", SecurityPredicate.PATH_TRAVERSAL),
        area_id="area:bundle_cli",
        component_id="bundle_cli",
        neutral_predicate="open_bundle_entry joins archive member path without traversal canonicalization.",
        security_predicate=SecurityPredicate.PATH_TRAVERSAL,
        cwe_id="CWE-22",
        required_predicates=req_preds,
        affected_entities=(sym_bundle_entry,),
        admitted_evidence_ids=(sym_bundle_entry,),
        graph_scopes=("scope:bundle_cli",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("Team A path traversal prose.",),
        origin_actor_records=(actor_a,),
    )
    entry_b = NeutralVerifierProposition(
        proposition_id="prp_" + "4" * 24,
        claim_id=claim_identity((sink_bundle_fopen, sym_bundle_entry), "CWE-22", SecurityPredicate.PATH_TRAVERSAL),
        area_id="area:bundle_service",
        component_id="bundle_service",
        neutral_predicate="open_bundle_entry passes relative '..' archive entry directly to fopen.",
        security_predicate=SecurityPredicate.PATH_TRAVERSAL,
        cwe_id="CWE-22",
        required_predicates=req_preds,
        affected_entities=(sink_bundle_fopen, sym_bundle_entry),
        admitted_evidence_ids=(sink_bundle_fopen, sym_bundle_entry),
        graph_scopes=("scope:bundle_service",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("Team B path traversal prose.",),
        origin_actor_records=(actor_b,),
    )

    # Said in other words it is no copy: another reader may mean another fault of the function. Each keeps its own evidence.
    for one, other in ((prop_team_a, prop_team_b), (snap_a, snap_b), (entry_a, entry_b)):
        for given in ([one, other], [other, one]):
            apart = {prop.proposition_id: prop for prop in deduplicate_verifier_propositions(given)}
            assert set(apart) == {one.proposition_id, other.proposition_id}
            for mine, its in ((one, other), (other, one)):
                kept = apart[mine.proposition_id]
                assert kept.neutral_predicate == mine.neutral_predicate
                assert kept.same_place_as == (its.proposition_id,)
                assert kept.admitted_evidence_ids == mine.admitted_evidence_ids
                assert kept.origin_actor_records == mine.origin_actor_records
            assert len({prop.claim_id for prop in apart.values()}) == 2

    prop_team_b, snap_b, entry_b = (
        replace(copy, neutral_predicate=f"  {said.neutral_predicate} ".replace(" ", "\n ", 3))
        for copy, said in ((prop_team_b, prop_team_a), (snap_b, snap_a), (entry_b, entry_a)))

    # The issue gate let only the second one through: its proposition stays, so what was challenged is what is published.
    assert [prop.proposition_id for prop in deduplicate_verifier_propositions([snap_a, snap_b])] == [snap_a.proposition_id]
    kept, = deduplicate_verifier_propositions([snap_a, snap_b], order={snap_a.proposition_id: 1})
    assert kept.proposition_id == snap_b.proposition_id
    assert set(kept.admitted_evidence_ids) == {sym_snapshot, file_bundle}

    # Distinct function sharing only a coarse source_file/component MUST NOT merge.
    sym_other_fn = _sym_id("parse_header_magic")
    prop_distinct_fn = NeutralVerifierProposition(
        proposition_id="prp_" + "c" * 24,
        claim_id=claim_identity((sym_other_fn,), "CWE-88", SecurityPredicate.COMMAND_INJECTION),
        area_id="area:bundle_cli",
        component_id="bundle_cli",
        neutral_predicate="parse_header_magic forwards raw flag string to tar helper.",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        cwe_id="CWE-88",
        required_predicates=req_preds,
        affected_entities=(sym_other_fn, file_bundle, comp_bundle),
        admitted_evidence_ids=(sym_other_fn, file_bundle),
        graph_scopes=("scope:bundle_cli",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("Team C distinct function prose.",),
        origin_actor_records=(actor_a,),
    )
    assert primary_construct_entities(prop_distinct_fn.affected_entities) == frozenset({sym_other_fn})

    all_inputs = [prop_team_a, prop_team_b, snap_a, snap_b, entry_a, entry_b, prop_distinct_fn]
    dedup_fwd = deduplicate_verifier_propositions(all_inputs)
    dedup_rev = deduplicate_verifier_propositions(list(reversed(all_inputs)))
    assert dedup_fwd == dedup_rev
    assert len(dedup_fwd) == 4

    merged = next(p for p in dedup_fwd if sym_verify in p.affected_entities)
    assert merged.cwe_id == "CWE-88"
    assert merged.security_predicate is SecurityPredicate.COMMAND_INJECTION
    assert merged.claim_id == cid_a
    assert merged.proposition_id == prop_team_a.proposition_id
    assert all(prop.same_place_as == () and "same_place_as" not in prop.to_dict() for prop in dedup_fwd)
    assert set(merged.admitted_evidence_ids) == {sym_verify, sink_gpgv, file_bundle}
    assert merged.graph_scopes == ("scope:bundle_cli", "scope:bundle_service")
    assert merged.disputed_by_embedded_blue is True
    assert merged.blue_disposition is BlueChallengeDisposition.NARROWS
    assert {r["actor_id"] for r in merged.origin_actor_records} == {actor_a["actor_id"], actor_b["actor_id"]}
    for marker in (*prop_team_a.forbidden_markers, *prop_team_b.forbidden_markers):
        assert marker in merged.forbidden_markers

    merged_snap = next(p for p in dedup_fwd if sym_snapshot in p.affected_entities)
    assert merged_snap.cwe_id == "CWE-367"
    assert {r["actor_id"] for r in merged_snap.origin_actor_records} == {actor_a["actor_id"], actor_b["actor_id"]}

    merged_entry = next(p for p in dedup_fwd if sym_bundle_entry in p.affected_entities)
    assert merged_entry.cwe_id == "CWE-22"
    assert set(merged_entry.admitted_evidence_ids) == {sym_bundle_entry, sink_bundle_fopen}

    merged_dict = merged.to_dict()
    assert merged_dict["forbidden_markers_sha256"] == [sha256_hex(m) for m in merged.forbidden_markers]

    verifier_actor = ActorRecord(
        actor_id="actor-" + "9" * 64,
        provider="anthropic",
        model="claude-opus-4-6",
        conversation_id="conv-blind-verifier",
    )
    origin_actors = [
        ActorRecord(
            actor_id=r["actor_id"],
            provider=r["provider"],
            model=r["model"],
            conversation_id=r["conversation_id"],
            prior_response_sha256=r["prior_response_sha256"],
            cache_key=r["cache_key"],
        )
        for r in merged.origin_actor_records
    ]
    receipt_sha = "f" * 64
    supporting_rels = [
        EvidenceRelation(
            relation_id=f"evrel-{idx:064x}",
            claim_id=merged.claim_id,
            predicate=pred,
            kind=RelationKind.SUPPORTS,
            entity_id=sym_verify,
            entity_kind="symbol",
            admissibility=Admissibility.DIRECT,
            shard_id="gr",
            content_sha256="c" * 64,
            locator="src/bundle/verify.c:10-20",
            complete=True,
            producing_cell_id="cell-verifier",
            retrieval_receipt_sha256=receipt_sha,
        )
        for idx, pred in enumerate(merged.required_predicates, start=1)
    ]

    clean_req_bytes = json.dumps(merged.verifier_view(), sort_keys=True).encode("utf-8")
    ok_clean, gaps_clean = verify_independence(
        verifier_actor,
        origin_actors,
        clean_req_bytes,
        merged.forbidden_markers,
        supporting_rels,
        merged.required_predicates,
        {receipt_sha},
        claim_id=merged.claim_id,
    )
    assert ok_clean is True and gaps_clean == []

    for leaked_prose in (
        b"\nTeam A lead prose: option injection into gpgv keyring selector.",
        b"\nTeam B lead prose: leading hyphen reaches gpgv argv without double-dash.",
    ):
        ok_leak, gaps_leak = verify_independence(
            verifier_actor,
            origin_actors,
            clean_req_bytes + leaked_prose,
            merged.forbidden_markers,
            supporting_rels,
            merged.required_predicates,
            {receipt_sha},
            claim_id=merged.claim_id,
        )
        assert ok_leak is False
        assert any("forbidden_marker" in g.reason for g in gaps_leak)

    reused_b_conv = replace(verifier_actor, conversation_id="conv-team-b")
    ok_conv_b, gaps_conv_b = verify_independence(
        reused_b_conv,
        origin_actors,
        clean_req_bytes,
        merged.forbidden_markers,
        supporting_rels,
        merged.required_predicates,
        {receipt_sha},
        claim_id=merged.claim_id,
    )
    assert ok_conv_b is False
    assert any("conversation_not_fresh" in g.reason for g in gaps_conv_b)


def _read(reader: str, function: str, statement: str) -> NeutralVerifierProposition:
    """What one reader stated about one function."""
    symbol, seen = _sym_id(function), _sink_id(f"seen by {reader}")
    return NeutralVerifierProposition(
        proposition_id="prp_" + sha256_hex(f"{reader} {function} {statement}")[:24],
        claim_id=claim_identity((symbol,), "CWE-787", SecurityPredicate.MEMORY_CORRUPTION),
        area_id=f"area:{reader}", component_id="tiles", neutral_predicate=statement,
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION, cwe_id="CWE-787",
        required_predicates=(Predicate.AFFECTED_CONSTRUCT,), affected_entities=(symbol,), admitted_evidence_ids=(symbol, seen),
        graph_scopes=(), disputed_by_embedded_blue=False, blue_disposition=None, origin_actor_records=({"actor_id": reader},))


def test_readers_who_agree_in_the_same_or_in_other_words_all_keep_their_support() -> None:
    said, in_other_words = "The count is written past the end of sizes.", "sizes has no room for the last count."
    given = [_read("one", "copy_tiles", said), _read("two", "copy_tiles", f" {said}\n"),
             _read("three", "copy_tiles", in_other_words), _read("four", "draw_tiles", said)]
    for order in (given, given[::-1]):
        found = deduplicate_verifier_propositions(order)
        support = {prop.neutral_predicate.strip(): (sorted(actor["actor_id"] for actor in prop.origin_actor_records),
                                                    len(prop.admitted_evidence_ids))
                   for prop in found if _sym_id("copy_tiles") in prop.affected_entities}
        assert support == {said: (["one", "two"], 3), in_other_words: (["three"], 2)}
        assert sorted(actor["actor_id"] for prop in found for actor in prop.origin_actor_records) == ["four", "one", "three", "two"]

        by_id = {prop.proposition_id: prop for prop in found}
        linked = {prop.neutral_predicate.strip(): [by_id[other].neutral_predicate.strip() for other in prop.same_place_as]
                  for prop in found if prop.same_place_as}
        assert linked == {said: [in_other_words], in_other_words: [said]}
        assert (len(found), count_places((prop.proposition_id, prop.same_place_as) for prop in found)) == (3, 2)


def test_only_a_second_statement_gets_a_claim_id_of_its_own() -> None:
    said, *others = given = [_read("one", "copy_tiles", f"Fault {number} of the function.") for number in range(4)]
    alone, = deduplicate_verifier_propositions([said])
    assert alone == said                                                # its ids, its record and what a verifier is asked

    found = {prop.proposition_id: prop for prop in deduplicate_verifier_propositions(given)}
    assert found.keys() == {prop.proposition_id for prop in given}
    claim_ids = {name: prop.claim_id for name, prop in found.items()}
    assert len(set(claim_ids.values())) == 4 and said.claim_id in claim_ids.values()
    assert all(re.fullmatch(r"claim-[0-9a-f]{64}", claim_id) for claim_id in claim_ids.values())
    assert claim_ids == {prop.proposition_id: prop.claim_id for prop in deduplicate_verifier_propositions([*others, said])}
    for prop in given:
        assert found[prop.proposition_id].verifier_view() == {
            **prop.verifier_view(), "claim_id": claim_ids[prop.proposition_id]}      # no verifier hears of the others


def test_a_club_statement_has_the_id_of_a_lane_claim_only_if_it_says_the_same() -> None:
    first, second = ("claim-1", "It writes too far."), ("claim-1", "It reads too far.")
    ids = claim_ids_by_statement([first, second])
    alone = ids_beside_lanes({"claim-2": first[1]})
    assert {claim: alone(ids[claim], claim[1]) for claim in ids} == ids

    for same, other in ((first, second), (second, first)):
        own_id = ids_beside_lanes({"claim-1": same[1].replace(" ", "\n ")})
        assert own_id(ids[same], same[1]) == "claim-1"
        assert own_id(ids[other], other[1]) not in ("claim-1", ids[same])
    neither = ids_beside_lanes({"claim-1": "It frees twice."})
    found = {neither(ids[claim], claim[1]) for claim in ids}
    assert len(found) == 2 and "claim-1" not in found and found > {ids[claim] for claim in ids} - {"claim-1"}


def test_club_manager_end_to_end_refines_cwes_deduplicates_teams_and_validates_schemas(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    run_root = tmp_path / "runs" / "2026-12-15-0001"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    target_root = tmp_path / "target"
    (target_root / "src").mkdir(parents=True, exist_ok=True)

    src_path = "src/bundle_and_route.cpp"
    src_body = (
        "int verify_bundle_signature(const char* key_sel) { return run_gpgv(key_sel); }\n"
        "const char* parse_route_envelope(const char* raw) { return cjson_view_after_free(raw); }\n"
    )
    (target_root / src_path).write_text(src_body, encoding="utf-8")
    src_sha = file_sha256(target_root / src_path)
    loc = _loc(src_path, src_sha, 1, 2)

    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_path}),
        src_path,
        "bundle_and_route.cpp",
        src_body,
        {"path": src_path, "sha256": src_sha, "ownership": "first_party"},
        loc,
    )
    sym_verify_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": "verify_bundle_signature"}),
        "verify_bundle_signature",
        "verify_bundle_signature",
        "int verify_bundle_signature(const char* key_sel)",
        {"function": "verify_bundle_signature"},
        loc,
    )
    sym_parse_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": "parse_route_envelope"}),
        "parse_route_envelope",
        "parse_route_envelope",
        "const char* parse_route_envelope(const char* raw)",
        {"function": "parse_route_envelope"},
        loc,
    )
    comp_a_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "bundle_cli"}),
        "bundle_cli",
        "bundle_cli",
        "component bundle_cli",
        {"component_id": "bundle_cli", "name": "bundle_cli", "root": "src", "ecosystem": "cpp"},
        loc,
    )
    comp_b_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "route_engine"}),
        "route_engine",
        "route_engine",
        "component route_engine",
        {"component_id": "route_engine", "name": "route_engine", "root": "src", "ecosystem": "cpp"},
        loc,
    )

    shards: list[IndexIdentity] = []
    for name, sid, job_name, ents in (
        ("source", "src", "job_source_indexing", [src_ent]),
        ("graph", "gr", "job_code_graph_index", [sym_verify_ent, sym_parse_ent]),
        ("components", "comp", "job_component_inventory", [comp_a_ent, comp_b_ent]),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": sid}],
            tool_identity={"job": job_name},
            parser_identity="test/1",
            normalizer_identity="test/1",
            mapping_identity="test/1",
        )
        db_path = run_root / "data" / "indices" / name / sid / f"{fp}.sqlite"
        builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=sid)
        for ent in ents:
            builder.add_entity(ent)
        builder.add_coverage(f"{name}:{sid}", "complete", None)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                {"job": job_name},
                (),
                sid,
            )
        )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = file_sha256(manifest_path)
    selection = IndexSelection(
        producer_indexes=(
            ("job_source_indexing", "source"),
            ("job_code_graph_index", "graph"),
            ("job_component_inventory", "components"),
        ),
        custody_outputs=(),
    )
    read_view_sha = selection.view_identity(msha)
    shared_entities = (src_ent.identity.value, sym_verify_ent.identity.value, sym_parse_ent.identity.value)
    board_items = (
        ComponentBoardItem(
            area_id="area:bundle_cli",
            component_id="bundle_cli",
            name="bundle_cli",
            ownership="first_party",
            untagged_first_party=False,
            selection_provenance=SelectionProvenance.BLIND_INVENTORY,
            behavior_tags=("func:exec:process-spawn",),
            available_sources=("source", "graph"),
            missing_sources=(),
            shared_boundaries=("gpgv_boundary",),
            pii_metadata=(),
            entity_ids=(comp_a_ent.identity.value, *shared_entities),
            graph_scopes=("gr",),
            source_paths=(src_path,),
            state=AreaState.AVAILABLE,
        ),
        ComponentBoardItem(
            area_id="area:route_engine",
            component_id="route_engine",
            name="route_engine",
            ownership="first_party",
            untagged_first_party=False,
            selection_provenance=SelectionProvenance.BLIND_INVENTORY,
            behavior_tags=("func:data:parse-json",),
            available_sources=("source", "graph"),
            missing_sources=(),
            shared_boundaries=("gpgv_boundary",),
            pii_metadata=(),
            entity_ids=(comp_b_ent.identity.value, *shared_entities),
            graph_scopes=("gr",),
            source_paths=(src_path,),
            state=AreaState.AVAILABLE,
        ),
    )
    scope = DissectionBoardScope(
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        index_selection=selection,
        read_view_sha256=read_view_sha,
        board_items=board_items,
        withheld_items=(),
        behavior_tag_cloud={},
        available_sources=("source", "graph"),
        missing_sources_by_kind={},
        producer_gaps=(),
        binary_evidence_present=False,
        leaked_sast_fields=(),
    )
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=selection,
        read_view_sha256=read_view_sha,
    )

    base_raw = toml_document(REPO_ROOT / "appsec-review.toml")["jobs"][
        "job_independent_review_club"
    ]["settings"]
    settings = replace(parse_independent_club_settings(base_raw), teams=2, max_concurrent_inflight_calls=2)

    sel_lock = threading.Lock()
    sel_counter = 0

    def _fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal sel_counter
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        verify_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol" and "verify_bundle" in str(e.get("name", ""))),
            next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1"),
        )
        parse_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol" and "parse_route" in str(e.get("name", ""))),
            verify_lbl,
        )

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            board = [b["area_id"] for b in (inner.get("available_areas") or [])]
            with sel_lock:
                avail = board[sel_counter % len(board)] if board else "area:bundle_cli"
                sel_counter += 1
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": avail,
                "selection_reason": f"Inspect {avail}.",
                "outside_in_question": "Which caller inputs cross the boundary?",
                "inside_out_question": "Which callee invariants hold?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": f"Reading {direction} for {area_id}.",
                "observation_summary": f"Observed {verify_lbl} and {parse_lbl} in {area_id} ({direction}).",
                "citations": [verify_lbl],
                "strongest_counterevidence": "No option terminator or lifetime copy present.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Bounded static reading.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_blue_challenger":
            props_in = inner.get("propositions") or []
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": int(p["proposition_index"]),
                        "disposition": "narrows" if int(p["proposition_index"]) == 0 else "unresolved",
                        "scope_critique": f"Blue challenge critique on area proposition {p['proposition_index']}.",
                        "alternative_explanation": "Caller may restrict inputs on internal routes only.",
                        "citations": list(p["citations"])[:2] or [verify_lbl],
                    }
                    for p in props_in
                ],
            }
        else:
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            if area_id == "area:bundle_cli":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Team bundle_cli reconciliation private summary narrative.",
                    "propositions": [
                        {
                            "neutral_predicate": (
                                "verify_bundle_signature permits leading hyphen and passes token to gpgv "
                                "without option terminator."
                            ),
                            "security_predicate": "command_injection",
                            "cwe_id": "CWE-88",
                            "affected_entities": [verify_lbl],
                            "citations": [verify_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Team route_engine reconciliation private summary narrative.",
                    "propositions": [
                        {
                            "neutral_predicate": (
                                "verify_bundle_signature permits leading hyphen and passes token to gpgv "
                                "without option terminator."
                            ),
                            "security_predicate": "injection",
                            "cwe_id": "CWE-74",
                            "affected_entities": [verify_lbl],
                            "citations": [verify_lbl],
                            "lead_position": "disagrees_proceed",
                        },
                        {
                            "neutral_predicate": (
                                "parse_route_envelope returns non-owning string views referencing cJSON "
                                "storage released at scope exit."
                            ),
                            "security_predicate": "use_after_free",
                            "cwe_id": "CWE-664",
                            "affected_entities": [parse_lbl],
                            "citations": [parse_lbl],
                            "lead_position": "disagrees_proceed",
                        },
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=64, output_tokens=32, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_fake_infer,
    )
    result = mgr.run()

    assert result.accounting.propositions_emitted == 3
    assert result.accounting.propositions_deduplicated == 1
    assert (result.accounting.verifier_handoffs_emitted, result.accounting.verifier_handoff_places) == (2, 2)
    assert result.metrics_document["totals"]["propositions_deduplicated"] == 1
    assert len(result.verifier_propositions) == 2

    by_cwe = {p.cwe_id: p for p in result.verifier_propositions}
    assert set(by_cwe) == {"CWE-88", "CWE-416"}

    uaf_prop = by_cwe["CWE-416"]
    assert uaf_prop.security_predicate is SecurityPredicate.USE_AFTER_FREE

    arg_prop = by_cwe["CWE-88"]
    assert arg_prop.security_predicate is SecurityPredicate.COMMAND_INJECTION
    assert arg_prop.disputed_by_embedded_blue is True
    assert "Team bundle_cli reconciliation private summary narrative." in arg_prop.forbidden_markers
    assert "Team route_engine reconciliation private summary narrative." in arg_prop.forbidden_markers
    assert len(arg_prop.origin_actor_records) >= 8

    state_doc = serialize_club_run_result(result)
    published_refs = publish_club_artifacts(run_root=run_root, attempt_root=attempt_root, state_doc=state_doc)
    handoff_doc = build_and_validate_handoff(
        repository_root=REPO_ROOT,
        settings=settings,
        published_refs_doc=published_refs,
    )
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    assert schemas.errors("handoff", handoff_doc) == []

    acct_disk = json.loads((run_root / handoff_doc["accounting"]["path"]).read_text(encoding="utf-8"))
    vh_disk = json.loads((run_root / handoff_doc["verifier_handoffs"]["path"]).read_text(encoding="utf-8"))
    assert acct_disk["schema"] == COHORT_ACCOUNTING_SCHEMA
    assert acct_disk["propositions_emitted"] == 3
    assert acct_disk["propositions_deduplicated"] == 1
    assert acct_disk["verifier_handoffs_emitted"] == 2
    assert vh_disk["schema"] == PROPOSITION_HANDOFF_SCHEMA
    assert vh_disk["count"] == 2


def test_reconcile_readings_guidance_instructs_specific_base_cwes_under_max_tokens() -> None:
    task_path = REPO_ROOT / "pipeline" / "guidance" / "tasks" / "independent-review-club" / "reconcile_readings.md"
    tools = load_tool_names(REPO_ROOT)
    parsed = parse_task(task_path.read_text(encoding="utf-8"), tools=tools, expected_id="reconcile_readings")
    assert estimate_tokens(parsed.text) <= parsed.max_tokens

    tax_dir = REPO_ROOT / "data" / "reference" / "taxonomy"
    vocab = load_vocabulary(tax_dir / "vocabulary.json", file_sha256(tax_dir / "vocabulary.json"))
    crosswalk = load_crosswalk(tax_dir / "crosswalk.json", file_sha256(tax_dir / "crosswalk.json"), vocab)
    bundle = compose_bundle(
        REPO_ROOT,
        role="club_team_lead",
        persona="generalist",
        stack="cpp_native_service",
        task="reconcile_readings",
        task_input={"cohort": COHORT_ID},
        capability={"granted_tools": []},
        vocabulary=vocab,
        crosswalk=crosswalk,
        job="independent-review-club",
        binary_evidence=True,
    )
    assert verify_bundle(bundle) == bundle["sha256"]
    rendered = render_prompt(bundle)
    for expected_token in ("CWE-416", "CWE-787", "CWE-125", "CWE-195", "CWE-843", "CWE-88", "CWE-367", "CWE-22", "CWE-770"):
        assert expected_token in rendered
    for umbrella_token in ("CWE-664", "CWE-20", "CWE-74"):
        assert umbrella_token in rendered
