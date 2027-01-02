"""Focused contract tests for lock-free Maildir spool, cooperating stage pools, and reanalysis config."""
from __future__ import annotations

import copy
from dataclasses import replace
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import (
    InferenceSecurityReviewSettings,
    load_config,
    parse_inference_review_settings,
    profile_override_keys,
)
from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
    semantic_club_settings_sha256,
    semantic_club_settings_view,
)
from appsec_review.config.inference_review import semantic_settings_sha256, semantic_settings_view
from appsec_review.review import streaming_pipeline
from appsec_review.review.adjudication import DecidingRow, adjudicate
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.models import (
    Admissibility,
    Claim,
    ClaimState,
    EvidenceRelation,
    Lane,
    Predicate,
    RelationKind,
    SecurityPredicate,
)
from appsec_review.review.streaming_pipeline import (
    AtomicMaildirSpool,
    CooperatingStagePipeline,
    PipelineHandle,
    ReanalysisTicket,
    ReanalysisTriggerReason,
    checks_owed,
    compute_claim_evidence_digest,
    evaluate_reanalysis_eligibility,
    sanitize_reanalysis_questions,
)
from appsec_review.review.verifier_facts import VerifierFacts
from appsec_review.review.verifier_models import UNCHECKED
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
EXPECTED_DEFAULT_SEMANTIC_SHA256 = "4b361ce924ba8eea458bf6a0c26e34c1aa42bb038bd3735e29a0cb930f20974d"


def test_max_reanalysis_bounces_preserves_default_semantic_hashes_and_enables_hybrid_profile() -> None:
    raw_doc = toml_document(REPO_ROOT / "appsec-review.toml")
    raw_isr = copy.deepcopy(raw_doc["jobs"]["job_inference_security_review"]["settings"])
    raw_club = copy.deepcopy(raw_doc["jobs"]["job_independent_review_club"]["settings"])

    default_isr = parse_inference_review_settings(raw_isr)
    assert default_isr.rounds.max_reanalysis_bounces == 0
    assert "max_reanalysis_bounces" not in semantic_settings_view(default_isr)["settings"]["rounds"]
    assert semantic_settings_sha256(default_isr) == EXPECTED_DEFAULT_SEMANTIC_SHA256

    bounced_isr_raw = copy.deepcopy(raw_isr)
    bounced_isr_raw["rounds"]["max_reanalysis_bounces"] = 2
    bounced_isr = parse_inference_review_settings(bounced_isr_raw)
    assert bounced_isr.rounds.max_reanalysis_bounces == 2
    assert semantic_settings_view(bounced_isr)["settings"]["rounds"]["max_reanalysis_bounces"] == 2
    assert semantic_settings_sha256(bounced_isr) != EXPECTED_DEFAULT_SEMANTIC_SHA256

    default_club = parse_independent_club_settings(raw_club)
    assert default_club.max_reanalysis_bounces == 0
    assert "max_reanalysis_bounces" not in semantic_club_settings_view(default_club)["coordination"]
    base_club_sha = semantic_club_settings_sha256(default_club)

    bounced_club_raw = copy.deepcopy(raw_club)
    bounced_club_raw["coordination"]["max_reanalysis_bounces"] = 2
    bounced_club = parse_independent_club_settings(bounced_club_raw)
    assert bounced_club.max_reanalysis_bounces == 2
    assert semantic_club_settings_view(bounced_club)["coordination"]["max_reanalysis_bounces"] == 2
    assert semantic_club_settings_sha256(bounced_club) != base_club_sha

    for bad_val in (-1, 5):
        bad_raw = copy.deepcopy(raw_isr)
        bad_raw["rounds"]["max_reanalysis_bounces"] = bad_val
        with pytest.raises(ValueError, match="max_reanalysis_bounces"):
            parse_inference_review_settings(bad_raw)

    hybrid_doc = toml_document(REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml")
    keys = profile_override_keys(hybrid_doc)
    assert "jobs.job_inference_security_review.settings.rounds.max_reanalysis_bounces" in keys
    assert "jobs.job_independent_review_club.settings.coordination.max_reanalysis_bounces" in keys

    loaded = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    isr_typed = loaded.job("job_inference_security_review").typed_settings
    club_typed = loaded.job("job_independent_review_club").typed_settings
    assert isinstance(isr_typed, InferenceSecurityReviewSettings)
    assert isinstance(club_typed, IndependentClubSettings)
    assert isr_typed.rounds.max_reanalysis_bounces == 2
    assert club_typed.max_reanalysis_bounces == 2


def test_atomic_maildir_spool_lock_free_concurrent_publish_and_claim(tmp_path: Path) -> None:
    spool = AtomicMaildirSpool(tmp_path / "spool", stages=("analysis", "judging"), fsync=False)
    for idx in range(24):
        prio = 0 if idx % 6 == 0 else 1
        spool.publish("analysis", {"idx": idx, "prio": prio}, priority=prio, ticket_key=f"k-{idx}")

    # Priority 0 tickets claim ahead of priority 1 tickets.
    first_four = [spool.claim_next("analysis", worker_id="w0") for _ in range(4)]
    assert all(item is not None and item.payload["prio"] == 0 for item in first_four)
    for claimed in first_four:
        assert claimed is not None
        spool.complete(claimed)

    claimed_indices: list[int] = []
    guard = threading.Lock()

    def _drain_worker(wid: str) -> None:
        while (ticket := spool.claim_next("analysis", worker_id=wid)) is not None:
            idx = int(ticket.payload["idx"])
            spool.complete(ticket, result_payload={"idx": idx, "handled_by": wid})
            with guard:
                claimed_indices.append(idx)

    with PublicationThreadPoolExecutor(max_workers=4, thread_name_prefix="spool-test") as pool:
        futs = [pool.submit(_drain_worker, f"w{i}") for i in range(4)]
        for f in futs:
            f.result()

    # Exact once-only claiming across concurrent workers with zero file locks.
    assert len(claimed_indices) == 20
    done_docs = spool.read_done("analysis")
    assert len(done_docs) == 24
    assert sorted(doc["idx"] for doc in done_docs) == list(range(24))
    assert list((tmp_path / "spool" / "staging").iterdir()) == []
    assert list((tmp_path / "spool" / "analysis_inbox").iterdir()) == []
    assert list((tmp_path / "spool" / "analysis_claimed").iterdir()) == []


def test_cooperating_stage_pipeline_overlaps_fast_discovery_and_bounces_without_deadlock(tmp_path: Path) -> None:
    spool = AtomicMaildirSpool(tmp_path / "pipe_spool", stages=("analysis", "judging"), fsync=False)
    settled: dict[str, tuple[int, int]] = {}
    settled_lock = threading.Lock()
    fast_settled_event = threading.Event()
    release_slow = threading.Event()

    def _on_discovery(item: dict[str, object], handle: PipelineHandle) -> None:
        name = str(item["name"])
        handle.record_transition("discovery_started", name)
        if name == "slow":
            assert fast_settled_event.wait(timeout=5.0), "fast item did not settle before slow discovery finished"
            release_slow.set()
        handle.record_transition("discovery_emitted", name)
        handle.submit_verify_refute(
            {"name": name, "bounce": 0},
            bounce_index=0,
            spool_payload={"name": name, "bounce": 0},
        )

    def _on_reanalysis(item: dict[str, object], handle: PipelineHandle) -> None:
        name = str(item["name"])
        bounce = int(item["bounce"])
        handle.record_transition("reanalysis_completed", name, bounce_index=bounce)
        handle.submit_verify_refute(
            {"name": name, "bounce": bounce},
            bounce_index=bounce,
            spool_payload={"name": name, "bounce": bounce},
        )

    def _on_verify_refute(item: dict[str, object], handle: PipelineHandle) -> None:
        name = str(item["name"])
        bounce = int(item["bounce"])
        handle.record_transition("verify_completed", name, bounce_index=bounce)
        handle.submit_judge_settle(
            {"name": name, "bounce": bounce},
            bounce_index=bounce,
            spool_payload={"name": name, "bounce": bounce, "phase": "judge"},
        )

    def _on_judge_settle(item: dict[str, object], handle: PipelineHandle) -> None:
        name = str(item["name"])
        bounce = int(item["bounce"])
        if name == "fast" and bounce < 2:
            handle.record_transition("reanalysis_bounced", name, bounce_index=bounce + 1)
            handle.submit_reanalysis(
                {"name": name, "bounce": bounce + 1},
                bounce_index=bounce + 1,
                spool_payload={"name": name, "bounce": bounce + 1},
            )
            return
        ts = time.monotonic_ns()
        with settled_lock:
            settled[name] = (bounce, ts)
        handle.record_transition("claim_settled", name, bounce_index=bounce)
        if name == "fast":
            fast_settled_event.set()

    pipeline = CooperatingStagePipeline(
        analysis_workers=2,
        judging_workers=2,
        on_discovery=_on_discovery,
        on_reanalysis=_on_reanalysis,
        on_verify_refute=_on_verify_refute,
        on_judge_settle=_on_judge_settle,
        spool=spool,
    )
    transitions = pipeline.run(
        [{"name": "fast"}, {"name": "slow"}],
        spool_serializer=lambda d: {"name": d["name"], "kind": "discovery"},
    )
    assert release_slow.is_set()
    assert settled["fast"][0] == 2
    assert settled["slow"][0] == 0

    fast_settle_ev = next(ev for ev in transitions if ev.subject_id == "fast" and ev.stage == "claim_settled")
    slow_emit_ev = next(ev for ev in transitions if ev.subject_id == "slow" and ev.stage == "discovery_emitted")
    assert fast_settle_ev.timestamp_ns <= slow_emit_ev.timestamp_ns


def test_reanalysis_eligibility_sanitization_and_unchanged_digest_short_circuit() -> None:
    ent_a = "asr:symbol:" + "1" * 64
    ent_obs = "asr:tool_observation:" + "9" * 64
    claim = Claim(
        claim_id=make_id("claim", 1, {"ent": ent_a}),
        lane=Lane.HUNT,
        package_id="pkg-1",
        affected_entities=(ent_a,),
        weakness_cwe="CWE-78",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        preconditions=(),
        statement="Command reaches exec unguarded.",
    )
    rel_construct = EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"c": claim.claim_id, "p": "ac"}),
        claim_id=claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ent_a,
        entity_kind="symbol",
        admissibility=Admissibility.DIRECT,
        shard_id="s1",
        content_sha256=sha256_hex({"a": 1}),
        locator="src/cmd.c:10",
        complete=True,
        producing_cell_id="cell-" + "a" * 64,
        retrieval_receipt_sha256="b" * 64,
    )
    adj_supported = adjudicate(
        claim,
        [rel_construct],
        verifier_independent=False,
        scope_entities={ent_a},
        existing_claim_ids=set(),
    )
    assert adj_supported.state is ClaimState.SUPPORTED

    dec1 = evaluate_reanalysis_eligibility(
        claim,
        adj_supported,
        [rel_construct],
        bounce_index=0,
        max_reanalysis_bounces=2,
        prior_digests=set(),
    )
    assert dec1.eligible is True
    assert ReanalysisTriggerReason.MISSING_REQUIRED_PREDICATE in dec1.trigger_reasons
    assert Predicate.SOURCE_TO_SINK_REACHABILITY in dec1.missing_predicates

    # Unchanged evidence digest immediately short-circuits bounce 2!
    dec_same = evaluate_reanalysis_eligibility(
        claim,
        adj_supported,
        [rel_construct],
        bounce_index=1,
        max_reanalysis_bounces=2,
        prior_digests={dec1.evidence_digest},
    )
    assert dec_same.eligible is False
    assert dec_same.stop_reason == "unchanged_evidence_digest"

    sanitized = sanitize_reanalysis_questions(
        [
            f"blue_team_refuter cell-{'c' * 64} asked about {ent_obs} and ptc_{'d' * 24} secret-marker",
        ],
        scanner_blind=True,
        extra_markers=("secret-marker",),
    )
    assert len(sanitized) == 1
    assert "blue_team_refuter" not in sanitized[0]
    assert ("cell-" + "c" * 64) not in sanitized[0]
    assert ent_obs not in sanitized[0]
    assert "secret-marker" not in sanitized[0]

    ticket = ReanalysisTicket.build(
        package_id="pkg-1",
        claim_id=claim.claim_id,
        bounce_index=1,
        trigger_reasons=dec1.trigger_reasons,
        missing_predicates=dec1.missing_predicates,
        target_entities=(ent_a, ent_obs),
        prior_evidence_digest=dec1.evidence_digest,
        sanitized_questions=sanitized,
        scanner_blind=True,
    )
    assert ent_obs not in ticket.target_entities
    assert ReanalysisTicket.from_json(ticket.to_json()) == ticket
    assert compute_claim_evidence_digest(claim, [rel_construct]) == dec1.evidence_digest


def test_a_missing_machine_check_alone_does_not_start_another_round() -> None:
    entity = "asr:symbol:" + "1" * 64
    claim = Claim(
        claim_id=make_id("claim", 1, {"ent": entity}), lane=Lane.HUNT, package_id="pkg-1", affected_entities=(entity,),
        weakness_cwe="CWE-120", security_predicate=SecurityPredicate.MEMORY_CORRUPTION, preconditions=(),
        statement="The copy is not bounded.")

    def triggers(outcome: str | None, *points: Predicate) -> tuple[Any, ...]:
        relations = [EvidenceRelation(
            relation_id=make_id("evidence_relation", 1, {"p": point.value}), claim_id=claim.claim_id, predicate=point,
            kind=RelationKind.SUPPORTS, entity_id=entity, entity_kind="symbol", admissibility=Admissibility.DIRECT,
            shard_id="s1", content_sha256=sha256_hex({"p": point.value}), locator="src/put.c:10", complete=True,
            producing_cell_id="cell-" + "a" * 64, retrieval_receipt_sha256="b" * 64) for point in points]
        adjudication = adjudicate(claim, relations, verifier_independent=False, scope_entities={entity},
                                  existing_claim_ids=set())
        assert adjudication.state is ClaimState.SUPPORTED
        if outcome is not None:
            adjudication = replace(adjudication, verifier_panel={"outcome": outcome})
        return evaluate_reanalysis_eligibility(claim, adjudication, relations, bounce_index=0,
                                               max_reanalysis_bounces=2, prior_digests=set()).trigger_reasons

    but_guard = (Predicate.AFFECTED_CONSTRUCT, Predicate.ATTACKER_INPUT_CONTROL, Predicate.SOURCE_TO_SINK_REACHABILITY)
    missing = ReanalysisTriggerReason.MISSING_REQUIRED_PREDICATE
    assert missing not in triggers("confirmed_without_machine_check", *but_guard)
    assert missing in triggers("confirmed_without_machine_check", *but_guard[:2])
    assert missing in triggers("verifiers_disagree", *but_guard) and missing in triggers(None, *but_guard)


def _elastic(slots, *, on_discovery, on_verify_refute=lambda _item, _handle: None, **options) -> CooperatingStagePipeline:
    return CooperatingStagePipeline(
        slots=slots, on_discovery=on_discovery, on_verify_refute=on_verify_refute, **options)


def test_pools_follow_the_free_capacity_up_and_down_and_lose_nothing() -> None:
    allowed = 2
    live = 0
    peaks: dict[int, int] = {2: 0, 6: 0}
    done: list[int] = []
    lock = threading.Lock()

    def on_discovery(item: int, handle: PipelineHandle) -> None:
        nonlocal allowed, live
        with lock:
            live += 1
            peaks[allowed] = max(peaks[allowed], live)
        time.sleep(0.02)
        handle.submit_verify_refute(item)
        with lock:
            live -= 1
            if item == 20:
                allowed = 6

    def on_verify_refute(item: int, _handle: PipelineHandle) -> None:
        with lock:
            done.append(item)

    _elastic(lambda _live, _waiting: allowed, on_discovery=on_discovery, on_verify_refute=on_verify_refute).run(range(80))
    assert sorted(done) == list(range(80))
    assert peaks[2] <= 2 < peaks[6] <= 6


def test_an_elastic_pool_takes_the_most_urgent_unit_first() -> None:
    order: list[tuple[str, int]] = []

    def on_discovery(item: int, handle: PipelineHandle) -> None:
        order.append(("cold", item))
        if item == 0:
            handle.submit_reanalysis(item, bounce_index=1)

    _elastic(lambda _live, _waiting: 1, on_discovery=on_discovery,
             on_reanalysis=lambda item, _handle: order.append(("again", item))).run(range(4))
    assert order == [("cold", 0), ("again", 0), ("cold", 1), ("cold", 2), ("cold", 3)]


def test_new_cold_work_is_added_only_while_a_thread_is_allowed() -> None:
    areas = iter(range(30))
    live = peak = 0
    seen: list[int] = []
    lock = threading.Lock()

    def on_discovery(item: int, handle: PipelineHandle) -> None:
        nonlocal live, peak
        with lock:
            live += 1
            peak = max(peak, live)
            seen.append(item)
        time.sleep(0.01)
        with lock:
            live -= 1

    _elastic(lambda _live, _waiting: 3, on_discovery=on_discovery,
             more_discovery=lambda: next(areas, None)).run([])
    assert sorted(seen) == list(range(30))
    assert 1 < peak <= 3


def test_the_run_stays_open_until_the_last_unit_can_add_no_more_work() -> None:
    # The only source of further work is a unit that is still running when the queue looks empty.
    found: list[str] = []
    late: list[str] = []

    def on_verify_refute(item: str, _handle: PipelineHandle) -> None:
        time.sleep(0.05)
        if item == "first":
            late.append("second")

    _elastic(lambda _live, _waiting: 4,
             on_discovery=lambda item, handle: (found.append(item), handle.submit_verify_refute(item)),
             on_verify_refute=on_verify_refute,
             more_discovery=lambda: late.pop() if late else None).run(["first"])
    assert found == ["first", "second"]


def test_new_cold_work_waits_for_room_while_everything_else_goes_on(monkeypatch) -> None:
    monkeypatch.setattr(streaming_pipeline, "_SUPERVISE_SECONDS", 0.01)
    areas = iter(range(4))
    order: list[tuple[str, int]] = []
    asked: list[int] = []
    finish = threading.Event()

    def room_for_next() -> bool:
        # Nobody tells the lane that there is room again: it has to ask by itself while the last unit still runs.
        asked.append(len(order))
        if len(asked) == 5:
            finish.set()
        return len(asked) > 10

    def on_verify_refute(item: int, handle: PipelineHandle) -> None:
        order.append(("judging", item))
        if item == 0:
            handle.submit_reanalysis(item, bounce_index=1)

    def on_reanalysis(item: int, handle: PipelineHandle) -> None:
        order.append(("again", item))
        handle.submit_gate(item)

    def on_gate(item: int, _handle: PipelineHandle) -> None:
        assert finish.wait(5)
        order.append(("gate", item))
        while item == 0 and len(asked) <= 10:
            time.sleep(0.001)

    _elastic(lambda _live, _waiting: 8, more_discovery=lambda: next(areas, None), room_for_next=room_for_next,
             on_discovery=lambda item, handle: (order.append(("cold", item)), handle.submit_verify_refute(item)),
             on_verify_refute=on_verify_refute, on_reanalysis=on_reanalysis, on_gate=on_gate).run([])
    assert order[:4] == [("cold", 0), ("judging", 0), ("again", 0), ("gate", 0)]
    assert [item for stage, item in order if stage == "cold"] == [0, 1, 2, 3]


def test_without_any_room_cold_work_runs_one_at_a_time_and_none_is_lost() -> None:
    areas = iter(range(6))
    order: list[tuple[str, int]] = []

    _elastic(lambda _live, _waiting: 8, more_discovery=lambda: next(areas, None), room_for_next=lambda: False,
             on_discovery=lambda item, handle: (order.append(("cold", item)), handle.submit_verify_refute(item)),
             on_verify_refute=lambda item, _handle: order.append(("judging", item))).run([])
    assert order == [(stage, item) for item in range(6) for stage in ("cold", "judging")]


@pytest.mark.parametrize("fault", ["unit", "question"])
def test_an_error_ends_the_wait_for_room(fault: str) -> None:
    waiting = threading.Event()

    def room_for_next() -> bool:
        waiting.set()
        if fault == "question":
            raise LookupError("question")
        return False

    def on_discovery(item: int, _handle: PipelineHandle) -> None:
        assert item == 0 and waiting.wait(5)
        if fault == "unit":
            raise LookupError("unit")

    areas = iter(range(3))
    pipeline = _elastic(lambda _live, _waiting: 8, on_discovery=on_discovery, room_for_next=room_for_next,
                        more_discovery=lambda: next(areas, None))
    with pytest.raises(LookupError, match=fault):
        pipeline.run([])
    assert pipeline.aborted and next(areas) == 1


@pytest.mark.parametrize("fault", ["unit", "source"])
def test_an_error_ends_an_elastic_run_and_is_raised(fault: str) -> None:
    started: list[int] = []

    def on_discovery(item: int, _handle: PipelineHandle) -> None:
        started.append(item)
        if fault == "unit" and item == 3:
            raise LookupError("unit")

    def more_discovery() -> None:
        raise LookupError("source")

    pipeline = _elastic(lambda _live, _waiting: 1, on_discovery=on_discovery,
                        more_discovery=more_discovery if fault == "source" else None)
    with pytest.raises(LookupError, match=fault):
        pipeline.run(range(200))
    assert pipeline.aborted
    assert fault == "source" or started == [0, 1, 2, 3]


@pytest.mark.parametrize("options", [
    {"slots": lambda _live, _waiting: 1, "analysis_workers": 1},
    {"analysis_workers": 1, "judging_workers": 1, "more_discovery": lambda: None},
    {"judging_workers": 1},
    {"slots": lambda _live, _waiting: 1, "room_for_next": lambda: True},
], ids=["both", "source-without-slots", "one-number", "room-without-source"])
def test_pool_sizes_are_either_numbers_or_follow_capacity(options: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        CooperatingStagePipeline(on_discovery=lambda *_: None, on_verify_refute=lambda *_: None, **options)


@pytest.mark.parametrize(("change", "owed"), [
    ({}, True),
    ({"panel": ("confirmed", "confirm", "confirm")}, True),
    ({"panel": ("verifiers_undecided", "confirm", "undecided")}, True),
    ({"panel": (UNCHECKED, "confirm", "confirm")}, True),
    ({"panel": ("verifiers_disagree", "confirm", "reject")}, False),
    ({"panel": ("verifiers_confirm_different_faults", "confirm", "confirm")}, False),
    ({"objection": {"verifier": "verifier"}}, False),
    ({"row": DecidingRow.DIRECT_CONTRADICTION}, False),
    ({"handed": True}, False),
    ({"unread": ()}, False),
])
def test_checks_are_owed_once_while_they_can_still_decide_the_claim(change: dict[str, Any], owed: bool) -> None:
    outcome, *results = change.get("panel", ("",))
    adjudication = SimpleNamespace(
        deciding_row=change.get("row", DecidingRow.SUPPORTED), verifier_objection=change.get("objection"),
        verifier_panel={"outcome": outcome, "verifiers": [{"result": item} for item in results]} if results else None)
    facts = VerifierFacts(unread=change.get("unread", ("src/limits.cpp:2 in check",)))
    assert checks_owed(adjudication, facts, handed=change.get("handed", False)) is owed
