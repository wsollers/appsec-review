"""Focused <10s unit regressions for Wave 3 Stream W3-2:
1. BN-W3-03: Elastic ``analysis`` <-> ``judging`` worker slot borrowing in ``StreamingAdjudication``.
2. W2-07: Deterministic review lens & ``build_supply_chain`` persona routing for ``dependency_advisory``
   leads and two-tier SCA contract (supported r6_supported vs confirmed r5_confirmed vs refuted).
3. DU-16: Deterministic ``poc_candidates`` synthesis in ``stages.py`` for ``confirmed`` 1P code findings.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
import hashlib
import itertools
import json
import re
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import PocCandidateSettings, parse_inference_review_settings
from appsec_review.guidance import load_persona_covers, load_registry
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.job import _taxonomy
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    CrossLaneTeamSemaphore,
    PackageWork,
    ReviewContext,
    StreamingAdjudication,
    route,
    run_lane,
)
from appsec_review.jobs.job_poc_generation.candidates import check_against_review, parse_candidates
from appsec_review.retrieval.model import RelationKind as IndexRelation
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationRecord,
    RetrievalCore,
    RetrievalGap,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.adjudication import DecidingRow
from appsec_review.review.budget import JobBudget
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    Admissibility,
    Claim,
    ClaimState,
    EvidenceRelation,
    Lane,
    Predicate,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.review.packages import (
    DEFAULT_SCA_LENS,
    DEFAULT_SCA_PERSONA,
    SCA_TIER_ECOSYSTEM_MISMATCH,
    SCA_TIER_LIBRARY_LINKED,
    SCA_TIER_SYMBOL_REACHABLE,
    SCA_TIER_UNBUILT_OPTIONAL_MODULE,
    SCA_TIER_VERSION_FIXED,
    assemble_packages,
    classify_sca_advisory_tier,
    resolve_sca_review_lens,
)
from appsec_review.review.scope import accept_manifest
from appsec_review.storage import file_sha256
from tests.config_support import toml_document
from tests.fixtures.inference_review.builder import SNAPSHOT, build_accepted_index_set
from tests.unit.review.test_claim_gate import EVERY_SEVERITY, PathJudge
from tests.unit.review.test_issue_gate import gate

REPO_ROOT = Path(__file__).resolve().parents[1]
TURN_SCHEMA = "appsec-review/worker-turn/1"


@pytest.fixture(autouse=True)
def _fast_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def test_streaming_adjudication_analysis_borrows_idle_judging_slots() -> None:
    barrier_reached = threading.Event()
    release = threading.Event()
    lock = threading.Lock()
    active_a = 0
    peak_a = 0

    def on_discovery(_item: int, _handle: Any) -> None:
        nonlocal active_a, peak_a
        with lock:
            active_a += 1
            peak_a = max(peak_a, active_a)
            if active_a >= 18:
                barrier_reached.set()
        try:
            barrier_reached.wait(timeout=1.5)
            release.wait(timeout=1.5)
        finally:
            with lock:
                active_a -= 1

    pipeline = StreamingAdjudication(
        analysis_workers=8,
        judging_workers=16,
        min_reserved=2,
        poll_seconds=0.005,
        on_discovery=on_discovery,
        on_verify_refute=lambda _item, _h: None,
    )

    def _releaser() -> None:
        assert barrier_reached.wait(timeout=1.5)
        release.set()

    t = threading.Thread(target=_releaser)
    t.start()
    pipeline.run(range(24))
    t.join(timeout=2.0)

    assert peak_a >= 18
    assert peak_a <= 22
    assert pipeline.borrowed_analysis_dispatches >= 10
    assert pipeline.peak_active_total <= 24


def test_streaming_adjudication_judging_borrows_all_idle_analysis_slots_in_tail() -> None:
    all_judging_entered = threading.Event()
    release_judging = threading.Event()
    lock = threading.Lock()
    active_j = 0
    peak_j = 0

    def on_discovery(item: int, handle: Any) -> None:
        for sub in range(12):
            handle.submit_verify_refute((item, sub))

    def on_verify_refute(_payload: Any, _handle: Any) -> None:
        nonlocal active_j, peak_j
        with lock:
            active_j += 1
            peak_j = max(peak_j, active_j)
            if active_j >= 22:
                all_judging_entered.set()
        try:
            all_judging_entered.wait(timeout=1.5)
            release_judging.wait(timeout=1.5)
        finally:
            with lock:
                active_j -= 1

    pipeline = StreamingAdjudication(
        analysis_workers=8,
        judging_workers=16,
        min_reserved=2,
        poll_seconds=0.005,
        on_discovery=on_discovery,
        on_verify_refute=on_verify_refute,
    )

    def _releaser() -> None:
        assert all_judging_entered.wait(timeout=1.5)
        release_judging.set()

    t = threading.Thread(target=_releaser)
    t.start()
    pipeline.run(range(2))
    t.join(timeout=2.0)

    assert peak_j >= 22
    assert peak_j <= 24
    assert pipeline.borrowed_judging_dispatches >= 6
    assert pipeline.peak_active_total <= 24


def test_streaming_adjudication_full_load_with_reanalysis_no_starvation_or_deadlock() -> None:
    completed_reanalysis: list[tuple[int, int]] = []
    settled: list[tuple[int, int]] = []
    lock = threading.Lock()

    def on_discovery(pkg_idx: int, handle: Any) -> None:
        time.sleep(0.01)
        for c_idx in range(2):
            handle.submit_verify_refute((pkg_idx, c_idx, 0), bounce_index=0)

    def on_verify_refute(payload: tuple[int, int, int], handle: Any) -> None:
        pkg_idx, c_idx, bounce = payload
        time.sleep(0.01)
        if bounce == 0 and c_idx == 0:
            handle.submit_reanalysis((pkg_idx, c_idx, 1), bounce_index=1)
        else:
            handle.submit_judge_settle((pkg_idx, c_idx, bounce), bounce_index=bounce)

    def on_reanalysis(payload: tuple[int, int, int], handle: Any) -> None:
        pkg_idx, c_idx, bounce = payload
        time.sleep(0.005)
        with lock:
            completed_reanalysis.append((pkg_idx, c_idx))
        handle.submit_verify_refute((pkg_idx, c_idx, bounce), bounce_index=bounce)

    def on_judge_settle(payload: tuple[int, int, int], _handle: Any) -> None:
        pkg_idx, c_idx, _bounce = payload
        with lock:
            settled.append((pkg_idx, c_idx))

    pipeline = StreamingAdjudication(
        analysis_workers=4,
        judging_workers=6,
        min_reserved=2,
        poll_seconds=0.005,
        on_discovery=on_discovery,
        on_reanalysis=on_reanalysis,
        on_verify_refute=on_verify_refute,
        on_judge_settle=on_judge_settle,
    )
    t0 = time.monotonic()
    pipeline.run(range(16))
    elapsed = time.monotonic() - t0

    assert elapsed < 3.0
    assert len(completed_reanalysis) == 16
    assert len(settled) == 32
    assert pipeline.peak_active_total <= 10


def test_classify_sca_advisory_tier_distinguishes_all_tiers() -> None:
    assert resolve_sca_review_lens("dependency_advisory") == DEFAULT_SCA_LENS
    assert resolve_sca_review_lens("source_sast") is None

    eco = classify_sca_advisory_tier(
        advisory_id="CVE-2026-27820",
        lead_message="ruby-lang/zlib gem buffer overflow in Ruby zlib extension",
        lead_advisory={"advisories": [{"advisory_id": "CVE-2026-27820", "package": "zlib", "ecosystem": "rubygems"}]},
        obs_payload={"ecosystem": "rubygems"},
        dep_payloads=[{"name": "zlib", "version": "1.2.11", "ecosystem": "native", "purl": "pkg:generic/zlib@1.2.11"}],
        signal_payloads=[{"reachability": "package_imported", "package_name": "zlib", "package_version": "1.2.11", "ecosystem": "native"}],
    )
    assert eco["tier"] == SCA_TIER_ECOSYSTEM_MISMATCH

    fixed = classify_sca_advisory_tier(
        advisory_id="CVE-2022-37434",
        lead_message="zlib heap overflow before 1.2.12.2",
        lead_advisory={"advisories": [{"advisory_id": "CVE-2022-37434", "package": "zlib", "fixed_version": "1.2.13"}]},
        obs_payload={"fixed_version": "1.2.13"},
        dep_payloads=[{"name": "zlib", "version": "1.3.1", "ecosystem": "native"}],
        signal_payloads=[{"reachability": "package_imported", "package_name": "zlib", "package_version": "1.3.1"}],
    )
    assert fixed["tier"] == SCA_TIER_VERSION_FIXED

    unbuilt = classify_sca_advisory_tier(
        advisory_id="CVE-2023-45853",
        lead_message="MiniZip in zlib through 1.3 has an integer overflow in zipOpenNewFileInZip4_6",
        lead_advisory=None,
        obs_payload=None,
        dep_payloads=[{"name": "zlib", "version": "1.2.11", "ecosystem": "native"}],
        signal_payloads=[{"reachability": "package_imported", "package_name": "zlib", "package_version": "1.2.11"}],
        vendored_paths=frozenset({"third_party/zlib/inflate.c", "third_party/zlib/contrib/minizip/zip.c"}),
        compiled_paths=frozenset({"third_party/zlib/inflate.c", "src/auth.cpp"}),
        executable_names=frozenset({"camera-api"}),
    )
    assert unbuilt["tier"] == SCA_TIER_UNBUILT_OPTIONAL_MODULE

    linked = classify_sca_advisory_tier(
        advisory_id="CVE-2022-37434",
        lead_message="zlib through 1.2.12 has a heap-based buffer over-read in inflate in inflate.c",
        lead_advisory={"advisories": [{"advisory_id": "CVE-2022-37434", "package": "zlib", "fixed_version": "1.2.13"}]},
        obs_payload=None,
        dep_payloads=[{"name": "zlib", "version": "1.2.11", "ecosystem": "native"}],
        signal_payloads=[{
            "reachability": "package_imported",
            "package_name": "zlib",
            "package_version": "1.2.11",
            "affected_symbols": ["inflateGetHeader"],
            "call_sites": [{"path": "src/auth.cpp", "line": 9, "symbol": "zlib.h", "kind": "package_import"}],
        }],
        vendored_paths=frozenset({"third_party/zlib/inflate.c"}),
        compiled_paths=frozenset({"third_party/zlib/inflate.c", "src/auth.cpp"}),
    )
    assert linked["tier"] == SCA_TIER_LIBRARY_LINKED

    sym_reach = classify_sca_advisory_tier(
        advisory_id="CVE-2019-17543",
        lead_message="LZ4 before 1.9.2 has a heap-based buffer overflow in LZ4_write32",
        lead_advisory=None,
        obs_payload=None,
        dep_payloads=[{"name": "lz4", "version": "1.9.1", "ecosystem": "native"}],
        signal_payloads=[{
            "reachability": "symbol_called",
            "package_name": "lz4",
            "package_version": "1.9.1",
            "affected_symbols": ["LZ4_decompress_safe"],
            "call_sites": [{"path": "src/codec.cpp", "line": 14, "symbol": "LZ4_decompress_safe", "kind": "symbol_call"}],
        }],
    )
    assert sym_reach["tier"] == SCA_TIER_SYMBOL_REACHABLE


def _review_library_leads(tmp_path: Path, issue_gate: Any = None) -> SimpleNamespace:
    """Runs the lead lane on a linked, a called, a fixed and a foreign library advisory."""
    fixture = build_accepted_index_set(tmp_path / "sca-e2e", publish_v1_packages=False)
    pointer = json.loads((fixture.run_root / "data/indices/accepted.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture.run_root / pointer["manifest_path"]).read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]

    c_file = fixture.target / "native/src/parse.c"
    c_sha = file_sha256(c_file)
    py_file = fixture.target / "svc/api/handler.py"
    py_sha = file_sha256(py_file)

    obs_linked = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"adv": "ADV-LINKED-01"})
    obs_reach = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"adv": "ADV-REACH-01"})
    obs_fixed = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"adv": "ADV-FIXED-01"})
    obs_eco = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"adv": "ADV-RUBY-01"})

    dep_zlib = LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, SNAPSHOT, {"dep": "zlib-1.2.11"})
    dep_lz4 = LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, SNAPSHOT, {"dep": "lz4-1.9.1"})
    dep_bzip_fixed = LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, SNAPSHOT, {"dep": "bzip2-1.0.8"})

    sig_linked = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"sig": "ADV-LINKED-01"})
    sig_reach = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"sig": "ADV-REACH-01"})
    sig_fixed = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"sig": "ADV-FIXED-01"})
    sig_eco = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"sig": "ADV-RUBY-01"})

    inv_db = fixture.run_root / "data/indices/inventory/w3-sca.sqlite"
    ib = IndexBuilder(inv_db, name="inventory", fingerprint="7" * 64, target_snapshot=SNAPSHOT, shard_id="w3-sca")
    ib.add_entity(EntityRecord(dep_zlib, "dep-zlib", "zlib", "zlib@1.2.11", {
        "dependency_id": "dep-zlib", "name": "zlib", "version": "1.2.11", "ecosystem": "native",
        "purl": "pkg:generic/zlib@1.2.11", "observations": [obs_linked.value, obs_eco.value],
    }))
    ib.add_entity(EntityRecord(dep_lz4, "dep-lz4", "lz4", "lz4@1.9.1", {
        "dependency_id": "dep-lz4", "name": "lz4", "version": "1.9.1", "ecosystem": "native",
        "purl": "pkg:generic/lz4@1.9.1", "observations": [obs_reach.value],
    }))
    ib.add_entity(EntityRecord(dep_bzip_fixed, "dep-bzip2", "bzip2", "bzip2@1.0.8", {
        "dependency_id": "dep-bzip2", "name": "bzip2", "version": "1.0.8", "ecosystem": "native",
        "purl": "pkg:generic/bzip2@1.0.8", "observations": [obs_fixed.value],
    }))

    ib.add_entity(EntityRecord(sig_linked, "sca:ADV-LINKED-01", "SCA zlib", "zlib package_imported", {
        "signal_kind": "sca_reachability", "advisory_id": "CVE-2022-37434", "cve_ids": ["CVE-2022-37434"],
        "package_name": "zlib", "package_version": "1.2.11", "ecosystem": "native", "reachability": "package_imported",
        "affected_symbols": ["inflateGetHeader"], "dependency_ids": ["dep-zlib"],
        "call_sites": [{"path": "native/src/parse.c", "file_sha256": c_sha, "line": 1, "symbol": "zlib.h", "kind": "package_import"}],
    }))
    ib.add_entity(EntityRecord(sig_reach, "sca:ADV-REACH-01", "SCA lz4", "lz4 symbol_called", {
        "signal_kind": "sca_reachability", "advisory_id": "CVE-2019-17543", "cve_ids": ["CVE-2019-17543"],
        "package_name": "lz4", "package_version": "1.9.1", "ecosystem": "native", "reachability": "symbol_called",
        "affected_symbols": ["LZ4_decompress_fast"], "dependency_ids": ["dep-lz4"],
        "call_sites": [{"path": "native/src/parse.c", "file_sha256": c_sha, "line": 2, "symbol": "LZ4_decompress_fast", "kind": "symbol_call"}],
    }))
    ib.add_entity(EntityRecord(sig_fixed, "sca:ADV-FIXED-01", "SCA bzip2", "bzip2 fixed", {
        "signal_kind": "sca_reachability", "advisory_id": "CVE-2019-12900", "cve_ids": ["CVE-2019-12900"],
        "package_name": "bzip2", "package_version": "1.0.8", "ecosystem": "native", "reachability": "package_imported",
        "dependency_ids": ["dep-bzip2"],
        "call_sites": [{"path": "native/src/parse.c", "file_sha256": c_sha, "line": 1, "symbol": "bzlib.h", "kind": "package_import"}],
    }))
    ib.add_entity(EntityRecord(sig_eco, "sca:ADV-RUBY-01", "SCA ruby-zlib", "ruby ecosystem mismatch", {
        "signal_kind": "sca_reachability", "advisory_id": "CVE-2026-27820", "cve_ids": ["CVE-2026-27820"],
        "package_name": "zlib", "package_version": "1.2.11", "ecosystem": "native", "reachability": "package_imported",
        "dependency_ids": ["dep-zlib"],
        "call_sites": [{"path": "native/src/parse.c", "file_sha256": c_sha, "line": 1, "symbol": "zlib.h", "kind": "package_import"}],
    }))
    ib.add_coverage("w3-sca", "complete")
    identities.append(IndexIdentity(
        "inventory", "appsec-review/retrieval-index/2", ib.build(), "7" * 64,
        inv_db.relative_to(fixture.run_root).as_posix(), {"job": "job_dependency_intelligence"}, (), "w3-sca",
    ))

    obs_db = fixture.run_root / "data/indices/observations/w3-adv.sqlite"
    ob = IndexBuilder(obs_db, name="observations", fingerprint="8" * 64, target_snapshot=SNAPSHOT, shard_id="w3-adv")
    for oid, rid, sev, msg, extra in (
        (obs_linked, "CVE-2022-37434", "critical", "zlib through 1.2.12 heap buffer overflow in inflateGetHeader", {"fixed_version": "1.2.13", "dependency_ids": ["dep-zlib"]}),
        (obs_reach, "CVE-2019-17543", "high", "lz4 before 1.9.2 heap overflow in LZ4_decompress_fast", {"fixed_version": "1.9.2", "dependency_ids": ["dep-lz4"]}),
        (obs_fixed, "CVE-2019-12900", "high", "bzip2 before 1.0.8 out-of-bounds write", {"fixed_version": "1.0.8", "dependency_ids": ["dep-bzip2"]}),
        (obs_eco, "CVE-2026-27820", "high", "ruby-lang/zlib gem buffer overflow in Ruby extension", {"ecosystem": "rubygems", "dependency_ids": ["dep-zlib"]}),
    ):
        ob.add_entity(EntityRecord(oid, rid, rid, msg, {
            "record_kind": "finding", "scanner": "native-advisory-lookup", "tool_id": "native-advisory-lookup",
            "observation_class": "dependency_advisory", "category": "dependency",
            "rule_id": rid, "native_rule_id": rid, "severity": sev, "native_severity": sev.upper(),
            "message": msg, "advisory_id": rid, "gaps": [], **extra,
        }))
    ob.add_coverage("w3-adv", "complete")
    identities.append(IndexIdentity(
        "observations", "appsec-review/retrieval-index/2", ob.build(), "8" * 64,
        obs_db.relative_to(fixture.run_root).as_posix(), {"job": "job_dependency_intelligence"}, (), "w3-adv",
    ))

    manifest_path = fixture.run_root / "data/indices/manifests/w3-sca-manifest.json"
    write_manifest(
        manifest_path, run_id=fixture.run_id, target_snapshot=SNAPSHOT, target_root=fixture.target,
        indexes=identities, upstream_manifests=manifest.get("upstream_manifests", ()),
    )
    m_sha = file_sha256(manifest_path)

    scope = accept_manifest(fixture.run_root, manifest_path=manifest_path, manifest_sha256=m_sha)
    collection = collect_leads(scope)
    assembly = assemble_packages(scope, collection=collection)
    target_obs = {obs_linked.value, obs_reach.value, obs_fixed.value, obs_eco.value}
    lead_pkgs = [p for p in assembly.packages if p.lane == "lead" and target_obs.intersection(p.lead_ids)]
    assert len(lead_pkgs) >= 2

    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    ver_profile = replace(base_settings.models["verifier"], provider="anthropic", model="claude-sonnet-4.6")
    settings = replace(
        base_settings,
        models={**base_settings.models, "verifier": ver_profile},
        teams=replace(base_settings.teams, review_teams=2, red_per_team=1, blue_per_team=0, verifier_per_team=1),
        rounds=replace(base_settings.rounds, max_rounds=1, stable_rounds_required=1, selective_followup_enabled=False, max_reanalysis_bounces=0),
        retry=replace(base_settings.retry, max_attempts=1),
    )
    registry = load_registry(REPO_ROOT)
    vocabulary, crosswalk = _taxonomy(REPO_ROOT)
    covers = load_persona_covers(REPO_ROOT, registry)
    role_tools = {name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()}
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    core = RetrievalCore(fixture.run_root.parent, fixture.run_id, manifest_path=manifest_path, manifest_sha256=m_sha)

    conv_seq = itertools.count(1)
    roles: Counter[str] = Counter()

    def infer_fn(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        cid_conv = f"conv-{next(conv_seq)}"
        roles[req.role] += 1
        if req.role == Role.RED_TEAM_ANALYST.value:
            pkg_in = req.task_input.get("package", {})
            leads_in = pkg_in.get("leads") or pkg_in.get("lead_menu") or ()
            no_claim = [
                {"lead": str(ld.get("label") or ld.get("ref") or ld.get("observation_id") or f"L{idx + 1}"), "why": "No direct 1P exploit trace developed."}
                for idx, ld in enumerate(leads_in)
            ] or [{"lead": f"L{idx}", "why": "No direct 1P exploit trace developed."} for idx in range(1, 5)]
            return ModelResult(
                proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": [], "no_claim": no_claim}},
                input_tokens=30, output_tokens=15,
            )
        if req.role == Role.INDEPENDENT_VERIFIER.value:
            ba_ref = next(
                s for s in re.findall(r"asr:build_action:[0-9a-f]{64}", json.dumps(req.task_input))
            )
            if not req.transcript:
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "retrieve",
                        "requests": [
                            {"tool": "find", "parameters": {"identity": dep_lz4.value}},
                            {"tool": "find", "parameters": {"identity": ba_ref}},
                        ],
                    },
                    input_tokens=30, output_tokens=15,
                )
            return ModelResult(
                proposal={"schema": TURN_SCHEMA, "action": "final", "result": {
                    "disposition": "confirmed",
                    "why": "Independently verified vulnerable lz4@1.9.1 call site.",
                    "per_predicate": {
                        "affected_construct": {"stance": "supports", "cites": [dep_lz4.value], "why": "Unpatched lz4@1.9.1 confirmed."},
                        "configuration_enables": {"stance": "supports", "cites": [ba_ref], "why": "Compiled into target."},
                    },
                }},
                input_tokens=30, output_tokens=20,
            )
        if req.role == Role.ADJUDICATION_JUDGE.value:
            sides = req.task_input.get("sides") or {}
            side_letter = next((k for k, v in sides.items() if isinstance(v, dict) and v.get("stance") == "supports"), "A")
            return ModelResult(
                proposal={"schema": TURN_SCHEMA, "action": "final", "result": {
                    "verdict": side_letter, "per_predicate": {}, "reason": "Reachable unpatched lz4 confirmed.",
                }},
                input_tokens=20, output_tokens=10,
            )
        return ModelResult(proposal={"schema": TURN_SCHEMA, "action": "final", "result": {}}, input_tokens=10, output_tokens=10)

    att_root = fixture.run_root / "jobs/job_inference_security_review/default/attempt_0001"
    att_root.mkdir(parents=True, exist_ok=True)
    src_langs = {sf.identity: sf.language for sf in scope.source_files if sf.language}
    ctx = ReviewContext(
        run_root=fixture.run_root, run_id=fixture.run_id, repository_root=REPO_ROOT, settings=settings, core=core, infer=infer_fn,
        attempt_id="attempt_0001", attempt_root=att_root, receipts_root=att_root / "cells",
        budget=JobBudget(att_root / "budget", settings.budgets),
        semaphore=CrossLaneTeamSemaphore.for_run(fixture.run_root, 2, attempt_root=att_root, poll_seconds=0.01),
        vocabulary=vocabulary, crosswalk=crosswalk, covers=covers, role_tools=role_tools, schemas=schemas,
        accepted_cwe_ids=frozenset({"CWE-1395", "CWE-787", "CWE-400"}),
        rule_predicates={}, source_languages=src_langs,
        build_unit_languages={"native-main": ("c",)}, index_names=tuple(sorted({s["name"] for s in core.manifest["indexes"]})),
        available_sources=(), issue_gate=issue_gate,
    )

    works: list[PackageWork] = []
    pkg_docs: dict[str, dict[str, Any]] = {}
    for idx, pkg in enumerate(lead_pkgs):
        doc = pkg.document()
        pkg_docs[pkg.package_id] = doc
        ents = tuple(sorted(set(pkg.resolved()["retrieval"]["entity_ids"])))
        w = PackageWork(
            package_id=pkg.package_id, lane=Lane.LEAD, sha256=pkg.sha256, document=doc,
            rank=(idx, pkg.package_id), basis=sha256_hex({"pkg": pkg.package_id}), entities=ents, unit_key=pkg.unit_key,
        )
        routed = route(ctx, w)
        assert routed["persona"] == DEFAULT_SCA_PERSONA
        assert routed["review_lens"] == DEFAULT_SCA_LENS
        assert routed["persona_basis"] == "lead_family:dependency_advisory"
        assert "cwe:1395" in routed["matched_tags"]
        assert not [g for g in routed["gaps"] if "persona" in g.subject_id]
        works.append(w)

    lead_ledger = att_root / "teams/lead_review/ledger.jsonl"
    lead_ledger.parent.mkdir(parents=True, exist_ok=True)
    lane_doc = run_lane(
        ctx, Lane.LEAD, works, other_lane_count=0, ledger_path=lead_ledger,
        stream="lead_review.teams", signal_dir=att_root / "lanes",
    )
    outcomes = {
        lid: info["outcome"]
        for pkg_acc in lane_doc["lead_accounting"].values()
        for lid, info in pkg_acc.items()
    }
    return SimpleNamespace(
        fixture=fixture, att_root=att_root, works=works, pkg_docs=pkg_docs, ledger=lead_ledger, lane_doc=lane_doc,
        outcomes=outcomes, roles=roles, linked=obs_linked.value, reach=obs_reach.value, fixed=obs_fixed.value, eco=obs_eco.value,
    )


@pytest.mark.parametrize("answer, decision", [
    ("unknown", ("admitted", None)),
    ("not_reachable", ("set_aside", "not_reachable")),
    (RetrievalGap("no answer"), ("rejected", "team_failed")),
])
def test_library_claims_of_both_tiers_pass_the_issue_gate(tmp_path: Path, answer: Any, decision: tuple) -> None:
    """They name no place in the code. Whatever the gate does, their leads count as leads that made a claim."""
    failed = isinstance(answer, RetrievalGap)
    judge = PathJudge({} if failed else {None: answer}, *([answer, answer] if failed else []))
    review = _review_library_leads(tmp_path, gate(tmp_path / "gate", judge, vetting=EVERY_SEVERITY))

    assert judge.where == [(None, None)] * 2
    assert [(row["decision"], row["reason"]) for rows in review.lane_doc["triage"].values() for row in rows] == [decision] * 2
    assert review.outcomes == {
        review.linked: "proposal", review.reach: "proposal", review.fixed: "no_proposal", review.eco: "no_proposal"}
    vetted = decision[0] == "admitted"
    assert len(review.lane_doc["proposals"]) == (2 if vetted else 0)
    assert (review.roles[Role.INDEPENDENT_VERIFIER.value] > 0) is vetted


def test_end_to_end_sca_lens_routing_and_two_tier_adjudication(tmp_path: Path) -> None:
    review = _review_library_leads(tmp_path)
    fixture, att_root, works, pkg_docs = review.fixture, review.att_root, review.works, review.pkg_docs
    lead_ledger, lane_doc, all_lead_outcomes = review.ledger, review.lane_doc, review.outcomes
    assert all_lead_outcomes[review.linked] == "proposal"
    assert all_lead_outcomes[review.reach] == "proposal"
    assert all_lead_outcomes[review.fixed] == "no_proposal"
    assert all_lead_outcomes[review.eco] == "no_proposal"

    proj = project(merge_shards([lead_ledger]).events)
    merged = {
        "proposals": lane_doc["proposals"],
        "independence": lane_doc["independence"],
        "verifier_gaps": lane_doc["verifier_gaps"],
        "scope_entities": {
            cid: sorted({e for w in works if w.package_id in pids for e in w.entities})
            for cid, pids in lane_doc["proposals"].items()
        },
        "scope_resolution": {},
        "rounds": lane_doc["rounds"],
    }
    adj_ledger = att_root / "adjudicate/ledger.jsonl"
    adj_ledger.parent.mkdir(parents=True, exist_ok=True)
    adj_doc = stages.apply_policy(merged, proj, adj_ledger, "adjudicate.apply_policy", package_documents=pkg_docs)

    states_by_stmt = {
        proj.claims[info["claim_id"]].claim.statement: (info["state"], info["deciding_row"])
        for info in adj_doc["adjudications"]
    }
    zlib_entry = next(v for stmt, v in states_by_stmt.items() if "zlib 1.2.11" in stmt)
    lz4_entry = next(v for stmt, v in states_by_stmt.items() if "lz4 1.9.1" in stmt)
    assert zlib_entry == (ClaimState.SUPPORTED.value, DecidingRow.SUPPORTED.value)
    assert lz4_entry == (ClaimState.CONFIRMED.value, DecidingRow.CONFIRMED.value)
    assert not any("bzip2" in stmt or "27820" in stmt for stmt in states_by_stmt)

    c_src_id = fixture.ids["native/src/parse.c"]
    bogus_claim = Claim(
        claim_id=make_id("claim", 1, {"bogus": "fixed-sca"}),
        lane=Lane.LEAD,
        package_id=works[0].package_id,
        affected_entities=(c_src_id,),
        weakness_cwe="CWE-1395",
        security_predicate=SecurityPredicate.SUPPLY_CHAIN_COMPROMISE,
        preconditions=(),
        statement="bzip2 1.0.8 CVE-2019-12900 is vulnerable",
        state=ClaimState.PROPOSED,
        origin_cell_ids=("cell-red-1",),
    )
    bogus_rels = (
        EvidenceRelation(
            relation_id="rel-1", claim_id=bogus_claim.claim_id, predicate=Predicate.AFFECTED_CONSTRUCT,
            kind=RelationKind.SUPPORTS, entity_id=c_src_id, entity_kind=EntityKind.SOURCE_FILE,
            shard_id="src-main", locator="native/src/parse.c:1", content_sha256="1" * 64,
            admissibility=Admissibility.DIRECT, complete=True, producing_cell_id="cell-red-1",
            retrieval_receipt_sha256=None,
        ),
        EvidenceRelation(
            relation_id="rel-2", claim_id=bogus_claim.claim_id, predicate=Predicate.CONFIGURATION_ENABLES,
            kind=RelationKind.SUPPORTS, entity_id=c_src_id, entity_kind=EntityKind.SOURCE_FILE,
            shard_id="src-main", locator="native/src/parse.c:1", content_sha256="1" * 64,
            admissibility=Admissibility.DIRECT, complete=True, producing_cell_id="cell-red-1",
            retrieval_receipt_sha256=None,
        ),
    )
    b_ledger = tmp_path / "bogus.jsonl"
    bw = LedgerWriter(b_ledger, "lead")
    bw.propose_claim(bogus_claim, round=0)
    for r in bogus_rels:
        bw.add_relation(r, round=0)
    bw.seal()
    b_proj = project(merge_shards([b_ledger]).events)
    b_merged = {
        "proposals": {bogus_claim.claim_id: [works[0].package_id]},
        "independence": {bogus_claim.claim_id: [{"verifier_cell_id": "v1", "independent": True}]},
        "verifier_gaps": {},
        "scope_entities": {bogus_claim.claim_id: [c_src_id]},
        "scope_resolution": {},
        "rounds": {},
    }
    b_adj = stages.apply_policy(
        b_merged, b_proj, tmp_path / "bogus_adj.jsonl", "adj",
        sca_tiers={bogus_claim.claim_id: SCA_TIER_VERSION_FIXED},
    )
    assert {x["claim_id"]: x["state"] for x in b_adj["adjudications"]}[bogus_claim.claim_id] == ClaimState.CONTRADICTED.value


def test_stages_poc_candidates_synthesizes_1p_confirmed_and_excludes_iac_and_sca() -> None:
    settings = PocCandidateSettings(accept_partly=True, risk_ratings=("low", "medium", "high", "critical"))
    pkg_code = "finding_lead-" + "a" * 64
    pkg_unrated = "hunt-" + "b" * 64
    pkg_docker = "finding_lead-" + "c" * 64
    pkg_sca = "finding_lead-" + "d" * 64

    cid_code = make_id("claim", 1, {"k": "code-1"})
    cid_hunt = make_id("claim", 1, {"k": "hunt-2"})
    cid_docker = make_id("claim", 1, {"k": "docker-3"})
    cid_sca = make_id("claim", 1, {"k": "sca-4"})

    rel1 = make_id("evidence_relation", 1, {"r": 1})
    rel2 = make_id("evidence_relation", 1, {"r": 2})
    rel3 = make_id("evidence_relation", 1, {"r": 3})
    rel4 = make_id("evidence_relation", 1, {"r": 4})
    rel5 = make_id("evidence_relation", 1, {"r": 5})
    rel6 = make_id("evidence_relation", 1, {"r": 6})

    sym_parse = "asr:symbol:" + "1" * 64
    call_memcpy = "asr:call_site:" + "2" * 64
    route_login = "asr:route:" + "3" * 64
    entry_login = "asr:entry_point:" + "4" * 64
    src_auth = "asr:source_file:" + "5" * 64
    src_docker = "asr:source_file:" + "6" * 64
    dep_zlib = "asr:dependency_package:" + "7" * 64

    findings = [
        {
            "finding_package_id": "finding-" + "1" * 64,
            "sha256": "e" * 64,
            "claim_id": cid_code,
            "state": "confirmed",
            "lane": "lead",
            "proposal_packages": [pkg_code],
            "judge_verdict": "red_correct",
            "judge_convened": True,
            "judge_complete": True,
            "technical_severity": "high",
            "anchor": [sym_parse],
            "weakness_cwe": "CWE-787",
            "security_predicate": "memory_corruption",
            "statement": "parse_frame in app/src/codec.cpp:44 copies untrusted length into a 64-byte stack buffer.",
            "lead_families": ["source_sast"],
            "direct_evidence": [rel1, rel2],
            "direct_evidence_relations": [
                {"relation_id": rel1, "predicate": "source_to_sink_reachability", "entity_id": call_memcpy, "entity_kind": "call_site"},
                {"relation_id": rel2, "predicate": "affected_construct", "entity_id": sym_parse, "entity_kind": "symbol"},
            ],
        },
        {
            "finding_package_id": "finding-" + "2" * 64,
            "sha256": "f" * 64,
            "claim_id": cid_hunt,
            "state": "confirmed",
            "lane": "hunt",
            "proposal_packages": [pkg_unrated],
            "judge_verdict": None,
            "judge_convened": False,
            "judge_complete": True,
            "technical_severity": None,
            "anchor": [route_login],
            "weakness_cwe": "CWE-89",
            "security_predicate": "injection",
            "statement": "POST /api/login in app/auth.py:88 interpolates username directly into SQL query.",
            "lead_families": [],
            "direct_evidence": [rel3, rel4],
            "direct_evidence_relations": [
                {"relation_id": rel3, "predicate": "attacker_controllability", "entity_id": entry_login, "entity_kind": "entry_point"},
                {"relation_id": rel4, "predicate": "affected_construct", "entity_id": src_auth, "entity_kind": "source_file"},
            ],
        },
        {
            "finding_package_id": "finding-" + "3" * 64,
            "sha256": "1" * 64,
            "claim_id": cid_docker,
            "state": "confirmed",
            "lane": "lead",
            "proposal_packages": [pkg_docker],
            "judge_verdict": None,
            "judge_convened": False,
            "judge_complete": True,
            "technical_severity": "medium",
            "anchor": [src_docker],
            "weakness_cwe": None,
            "security_predicate": "insecure_configuration",
            "statement": "app/Dockerfile omits a USER instruction in its runtime stage.",
            "lead_families": ["config_scanner"],
            "direct_evidence": [rel5],
            "direct_evidence_relations": [
                {"relation_id": rel5, "predicate": "configuration_enables", "entity_id": src_docker, "entity_kind": "source_file"},
            ],
        },
        {
            "finding_package_id": "finding-" + "4" * 64,
            "sha256": "2" * 64,
            "claim_id": cid_sca,
            "state": "confirmed",
            "lane": "lead",
            "proposal_packages": [pkg_sca],
            "judge_verdict": None,
            "judge_convened": False,
            "judge_complete": True,
            "technical_severity": "high",
            "anchor": [dep_zlib],
            "weakness_cwe": "CWE-1395",
            "security_predicate": "supply_chain_compromise",
            "statement": "Unpatched zlib 1.2.11 linked into build.",
            "lead_families": ["dependency_advisory"],
            "direct_evidence": [rel6],
            "direct_evidence_relations": [
                {"relation_id": rel6, "predicate": "affected_construct", "entity_id": dep_zlib, "entity_kind": "dependency_package"},
            ],
        },
    ]

    candidates = stages.poc_candidates(findings, [], settings, projection={"claims": [], "relations": {}})
    assert [c["claim_id"] for c in candidates] == [cid_code, cid_hunt]

    parsed = parse_candidates(candidates)
    assert len(parsed) == 2
    assert all(p.poc_basis.usable for p in parsed)

    review_by_pkg = {
        f["finding_package_id"]: {
            "finding_package_id": f["finding_package_id"],
            "sha256": f["sha256"],
            "claim_id": f["claim_id"],
            "state": f["state"],
            "direct_evidence": f["direct_evidence"],
        }
        for f in findings
    }
    assert check_against_review(parsed, review_by_pkg) == []
