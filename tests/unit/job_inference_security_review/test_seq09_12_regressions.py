"""Focused unit regressions for Epoch-3 job_inference_security_review repairs (seq=09..12)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
import threading
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_inference_security_review import teams as team_handler
from appsec_review.jobs.job_inference_security_review import job as review_job_mod
from appsec_review.jobs.job_inference_security_review.job import (
    JOB_ID,
    ReviewTeamSemaphore,
)
from appsec_review.jobs.job_inference_security_review.teams import PackageWork
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    RetrievalCore,
    RetrievalGap,
    write_manifest,
)
from appsec_review.retrieval.core import RetrievalIntegrityError
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.lead_triage import finding_input
from appsec_review.review.lead_triage_settings import TriageSettings
from appsec_review.review.models import GapClass, IntegrityError, Lane, Role
from appsec_review.review.packages import _evidence
from appsec_review.review.references import accepted_feed_pins, load_cwe_reference
from appsec_review.review.scope import accept_manifest
from appsec_review.storage import atomic_json, file_sha256
from tests.fixtures.inference_review.acceptance import JOB, ROOT
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_inference_security_review.test_t173_evidence_and_budgets import (
    evidence_core, review_context,  # noqa: F401
)
from tests.unit.review_decision_audit_consumers.source_permission_fixture import POST_BUILD, SourceRun

_IMPORTED_FIXTURES = (evidence_core, review_context)


def _common_payload_with_exec_ref(exec_path: str) -> dict[str, object]:
    digest = "ab" * 32
    return {
        "schema": "appsec-review/observation/1",
        "observation_class": "source_sast",
        "record_kind": "finding",
        "scanner": "clang-static-analyzer",
        "rule_id": "core.DivideZero",
        "reported_severity": {"value": "high", "native": "warning", "basis": "adapter", "rule": "core.DivideZero"},
        "gap_ids": [],
        "payload_schema": "appsec-review/clang-static-output/1",
        "evidence_refs": [
            {
                "schema": "appsec-review/native-result-reference/1",
                "parser_identity": "clang-static-adapter/5",
                "complete": True,
                "artifact": {"path": f"data/shared/objects/{digest}", "sha256": digest, "size_bytes": 3},
                "selector": {"kind": "json_pointer", "value": "/diagnostics/0"},
                "execution_reference": {"path": exec_path, "sha256": digest, "size_bytes": 3},
                "retention_receipt": {
                    "path": f"data/jobs/job_clang_static_analysis/attempts/attempt_0001/shared/native-output/{digest}.json",
                    "sha256": digest,
                    "size_bytes": 3,
                },
            }
        ],
    }


def test_seq09_review_grant_memoizes_population_and_isolates_caller_mutation(monkeypatch) -> None:
    assert getattr(review_job_mod, '_REVIEW_RETRIEVAL_LIMITS', None) is not None and review_job_mod._REVIEW_RETRIEVAL_LIMITS.timeout_ms == 60_000

    calls: list[tuple[str, ...]] = []
    lock = threading.Lock()
    cold_fills = threading.Barrier(2)
    barrier = threading.Barrier(6)

    def fake_review_population(core, indexes, *, job_id, index_families):
        assert job_id == JOB_ID
        cold_fills.wait(timeout=2)
        with lock:
            calls.append(tuple(indexes))
        return {
            "counts_by_kind": {"source_file": 4},
            "counts_by_index": {name: 2 for name in indexes},
            "binary": {"known_row_count": 0},
        }

    monkeypatch.setattr(team_handler, "review_population", fake_review_population)
    monkeypatch.setattr(team_handler, "populated_review_tools", lambda candidates, indexes, pop: tuple(candidates))

    settings = load_config(ROOT / "appsec-review.toml").job(JOB).typed_settings
    ctx = object.__new__(team_handler.ReviewContext)
    ctx.core = object()
    ctx.settings = settings
    ctx.role_tools = {Role.RED_TEAM_ANALYST.value: ("read_source",)}
    ctx._populations = {}
    ctx._population_lock = threading.Lock()

    def worker(order: tuple[str, ...]):
        barrier.wait(timeout=5)
        _candidates, _tools, pop = ctx.review_grant(Role.RED_TEAM_ANALYST, order)
        pop["counts_by_kind"]["source_file"] = 999
        return pop

    orders = [
        ("observations", "code_graph"),
        ("code_graph", "observations", "observations"),
        ("observations", "code_graph"),
        ("code_graph", "observations"),
        ("observations", "code_graph"),
        ("code_graph", "observations"),
    ]
    with ThreadPoolExecutor(max_workers=6) as pool:
        # Distinct cold index sets can both reach inventory before either returns.
        list(pool.map(lambda indexes: ctx.review_grant(Role.RED_TEAM_ANALYST, indexes),
                      (orders[0], ("source",))))
        list(pool.map(worker, orders))

    assert sorted(calls) == [("code_graph", "observations"), ("source",)]
    _c, _t, clean = ctx.review_grant(Role.RED_TEAM_ANALYST, ("observations", "code_graph"))
    assert clean["counts_by_kind"]["source_file"] == 4


def test_reported_issue_attempts_reuse_grant_counts_but_resolve_their_own_seeds(
    review_context, evidence_core, monkeypatch,
) -> None:
    from appsec_review.inference import ModelResult
    from appsec_review.review.models import CellStatus
    from appsec_review.review.package_view import PackageView

    ctx = review_context
    core, ids = evidence_core
    ctx.settings = replace(ctx.settings, retry=replace(
        ctx.settings.retry, max_attempts=2, retry_on_invalid_output=True, backoff_seconds=(0,)))
    ctx.review_grant(Role.BLUE_TEAM_REFUTER, ctx.index_names)
    monkeypatch.setattr(core, "dataset_inventory", lambda *_: pytest.fail("second inventory walk"))
    attributed = []
    resolve = core.resolve_identities

    def resolve_seeds(seeds, **kwargs):
        attributed.append(tuple(seeds))
        return resolve(seeds, **kwargs)

    monkeypatch.setattr(core, "resolve_identities", resolve_seeds)
    claim = SimpleNamespace(claim_id="claim-" + "c" * 64)
    for role, task, seed in ((Role.BLUE_TEAM_REFUTER, "blue_control", ids["parse_token"]),
                             (Role.INDEPENDENT_VERIFIER, "blind_verifier", ids["run_export_query"])):
        work = PackageWork("package", Lane.LEAD, "a" * 64, {}, (1, "package"), "basis", (seed,), None)
        view = PackageView({}, {"K1": seed}, {}, frozenset(), (), frozenset((seed,)))
        cell = team_handler._cell(ctx, work, {"stack": "generic"}, role=role, persona="generalist",
                                  task=task, kind="reviewer", claim=claim, view=view,
                                  task_input={"claim_id": claim.claim_id, "datasets": [{"row_count": 999}]})
        calls = []

        def respond(request, **_):
            admission = request.task_input["artifact_admission"]
            assert set(admission["seed_receipts"]) == {seed}
            assert admission["seed_receipts"][seed]["content_sha256"]
            index, = (r for r in request.capability_artifact_card["datasets"] if r["name"] == "index/analysis")
            assert index["row_count"] == 3 and index["find_kinds"] == ["symbol"]
            calls.append(request)
            if len(calls) == 1:
                return ModelResult({"action": "invalid"}, 20, 5)
            position = {"stance": "qualifies", "cites": ["K1"], "why": "The package identifies this symbol."}
            result = ({"predicate": "affected_construct", **position} if role == Role.BLUE_TEAM_REFUTER
                      else {"disposition": "insufficient_evidence", "per_predicate": {"affected_construct": position}})
            return ModelResult({"action": "final", "result": result}, 20, 5)

        ctx.infer = respond
        team_handler._run(ctx, cell, team_handler._validator(ctx, role, claim_id=claim.claim_id))
        assert cell.record.status == CellStatus.SUCCEEDED and len(calls) == 2
        assert cell.outcome.result["citations"]["affected_construct"] == [seed]
    assert attributed == [(ids["parse_token"],), (ids["run_export_query"],)]


def test_reported_issue_population_cannot_cross_grant_identity(review_context):
    from tests.review.test_cells import capability

    ctx = review_context
    ctx.review_grant(Role.INDEPENDENT_VERIFIER, ctx.index_names)
    pins = {"run_id": ctx.run_id, "manifest_sha256": ctx.core.manifest_sha256,
            "read_view_sha256": ctx.core.read_view_sha256}
    for changed in ({"run_id": "other-run"}, {"manifest_sha256": "e" * 64},
                    {"read_view_sha256": "f" * 64}, {"indexes": ()}):
        binding = {**pins, "indexes": ctx.index_names, **changed}
        cap = capability(role=Role.INDEPENDENT_VERIFIER, **binding)
        # Both core and capability agree; the job cache still belongs to the original grant.
        other_core = SimpleNamespace(**binding)
        other = replace(ctx, core=other_core, run_id=cap.run_id)
        with pytest.raises(IntegrityError, match="no grant population"):
            other.reported_issue_population(other_core, cap)


def test_seq09_run_team_contains_pre_cell_retrieval_gap_and_propagates_integrity_error(
    tmp_path: Path, monkeypatch
) -> None:
    settings = load_config(ROOT / "appsec-review.toml").job(JOB).typed_settings
    ctx = object.__new__(team_handler.ReviewContext)
    ctx.run_root = None
    ctx._lock, ctx._views, ctx._entity_sets = threading.RLock(), {}, {}
    ctx.settings = settings
    ctx.budget = JobBudget(tmp_path / "budget", settings.budgets)
    ctx.semaphore = SimpleNamespace(acquire=lambda _lane: nullcontext())

    pkg_gap = PackageWork(
        package_id="pkg-gap",
        lane=Lane.LEAD,
        unit_key="src/request.cpp",
        rank=(1, "pkg-gap"),
        sha256="11" * 32,
        basis="22" * 32,
        document={"lead_menu": [{"observation_id": "obs-1"}]},
        entities=("ent-1",),
    )
    pkg_integrity = PackageWork(
        package_id="pkg-integrity",
        lane=Lane.LEAD,
        unit_key="src/session.cpp",
        rank=(2, "pkg-integrity"),
        sha256="33" * 32,
        basis="44" * 32,
        document={"lead_menu": [{"observation_id": "obs-2"}]},
        entities=("ent-2",),
    )

    def fake_route(_ctx, work: PackageWork):
        if work.package_id == "pkg-gap":
            raise RetrievalGap("dataset inventory execution-time budget exceeded")
        raise IntegrityError("corrupt guidance pin")

    monkeypatch.setattr(team_handler, "route", fake_route)

    gap_result = team_handler.run_team(ctx, pkg_gap, launch=True)
    assert gap_result.package_id == "pkg-gap"
    assert [g.gap_class for g in gap_result.gaps] == [GapClass.WORKER_GAP]
    assert gap_result.gaps[0].reason == "team failure: RetrievalGap"

    with pytest.raises(IntegrityError, match="corrupt guidance pin"):
        team_handler.run_team(ctx, pkg_integrity, launch=True)


def test_seq09_observe_shard_caches_provenance_and_still_detects_byte_tampering(
    tmp_path: Path, monkeypatch
) -> None:
    from appsec_review.storage import validation as storage_validation

    run = SourceRun(tmp_path, run_id="2026-11-19-0001")
    built = run.source(POST_BUILD)
    manifest_rel = next(iter(built.accepted.handoff["outputs"].values()))["index_manifest"]["path"]
    manifest_path = run.root / manifest_rel
    shard_file = run.root / built.shard.relative_path
    with storage_validation.validation_scope(run.root) as state:
        core = RetrievalCore(run.root.parent, run.root.name, manifest_path=manifest_path)
        assert core.query_build_security()["results"]
        assert state.digest(shard_file, built.shard.sha256) == built.shard.sha256
        assert state.digest(shard_file, built.shard.sha256) == built.shard.sha256
        assert len(state.aliases) >= 1

    shard_file.chmod(0o644)
    raw = bytearray(shard_file.read_bytes())
    raw[-1] ^= 0xFF
    shard_file.write_bytes(bytes(raw))
    with pytest.raises((RetrievalIntegrityError, ValueError)):
        RetrievalCore(run.root.parent, run.root.name, manifest_path=manifest_path).query_build_security()


@pytest.mark.parametrize(
    ("label", "exec_path"),
    [
        (
            "clang_tidy_attempt",
            f"data/clang-static/cpp-scope-1/attempts/attempt_0002/{'ab' * 32}/execution-0001/tidy/execution.json",
        ),
        (
            "clang_analyze_attempt",
            f"data/clang-static/cpp-scope-1/attempts/attempt_0002/{'cd' * 32}/execution-0002/analyze/execution.json",
        ),
        (
            "artifact_security_nested",
            "data/jobs/job_artifact_security_analysis/attempts/attempt_0001/steps/analyze/tasks/"
            "trivy/containers/smoke-image/0123456789abcdef/execution.json",
        ),
        (
            "codeql_attempt_isolated",
            "data/codeql/attempts/attempt_0002/scopes/codeql-unit-1/queries/cpp/executions/query/receipt.json",
        ),
        (
            "cbmc_execution",
            "data/jobs/job_cbmc_analysis/attempts/attempt_0003/artifacts/cbmc/executions/00020/execution.json",
        ),
    ],
    ids=lambda item: item if "_" in item and "/" not in item else None,
)
def test_seq10_safe_common_admits_attempt_isolated_execution_references(label: str, exec_path: str) -> None:
    payload = {"common": _common_payload_with_exec_ref(exec_path)}
    cleaned = RetrievalCore._safe_payload(payload)
    assert cleaned["common"]["evidence_refs"][0]["execution_reference"]["path"] == exec_path


@pytest.mark.parametrize(
    ("label", "bad_path"),
    [
        ("outside_root_tmp", "tmp/job_cbmc_analysis/execution.json"),
        ("outside_root_out", "out/clang-static/execution.json"),
        ("unscoped_namespace", "unscoped_root/job_artifact_security_analysis/execution.json"),
    ],
    ids=lambda item: item if "_" in item and "/" not in item else None,
)
def test_seq10_safe_common_rejects_unscoped_execution_references(label: str, bad_path: str) -> None:
    payload = {"common": _common_payload_with_exec_ref(bad_path)}
    with pytest.raises(RetrievalIntegrityError, match="outside its allowed namespace"):
        RetrievalCore._safe_payload(payload)


def test_seq11_accepted_feed_pins_resolves_downstream_index_updater_and_checks_lineage(tmp_path: Path) -> None:
    built = build_accepted_index_set(tmp_path)
    accepted_ptr_path = built.run_root / "data" / "indices" / "accepted.json"
    original_ptr = accepted_ptr_path.read_text(encoding="utf-8")
    import json

    ptr_doc = json.loads(original_ptr)
    indexing_sha = ptr_doc["handoff_sha256"]

    doc_job = "job_document_issue_analysis"
    doc_attempt = built.run_root / "data" / "jobs" / doc_job / "attempts" / "attempt_0001"
    doc_handoff = write_fixture_handoff(
        built.run_root,
        doc_attempt / "handoff.json",
        {
            "job_id": doc_job,
            "target_snapshot": built.snapshot,
            "source_fingerprint": built.snapshot,
            "outputs": {"publish.index_set": {"index_manifest": {"path": ptr_doc["manifest_path"], "sha256": ptr_doc["manifest_sha256"]}}},
            "artifacts": [],
            "upstream_handoff_sha256": {"job_review_data_indexing": indexing_sha},
        },
    )
    atomic_json(
        doc_attempt.parent.parent / "latest.json",
        {"handoff_path": doc_handoff.relative_to(built.run_root).as_posix(), "handoff_sha256": file_sha256(doc_handoff)},
    )
    atomic_json(
        accepted_ptr_path,
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": built.run_id,
            "handoff_path": doc_handoff.relative_to(built.run_root).as_posix(),
            "handoff_sha256": file_sha256(doc_handoff),
            "manifest_path": ptr_doc["manifest_path"],
            "manifest_sha256": ptr_doc["manifest_sha256"],
        },
    )

    ref = load_cwe_reference(built.run_root)
    assert ref.source == "mitre_catalog"
    assert ref.gap is None
    assert ref.lookup("CWE-120") is not None

    # Lineage mismatch must fail closed with a named gap rather than silently trusting mismatched pins.
    atomic_json(
        built.run_root / "data" / "jobs" / "job_review_data_indexing" / "latest.json",
        {"handoff_path": ptr_doc["handoff_path"], "handoff_sha256": indexing_sha},
    )
    idx_cur = built.run_root / "jobs" / "job_review_data_indexing" / "default" / "current"
    if idx_cur.is_symlink():
        idx_cur.unlink()
    bad_handoff = write_fixture_handoff(
        built.run_root,
        doc_attempt / "handoff-bad.json",
        {
            "job_id": doc_job,
            "target_snapshot": built.snapshot,
            "source_fingerprint": built.snapshot,
            "outputs": {},
            "artifacts": [],
            "upstream_handoff_sha256": {"job_review_data_indexing": "f" * 64},
        },
    )
    atomic_json(
        accepted_ptr_path,
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": built.run_id,
            "handoff_path": bad_handoff.relative_to(built.run_root).as_posix(),
            "handoff_sha256": file_sha256(bad_handoff),
            "manifest_path": ptr_doc["manifest_path"],
            "manifest_sha256": ptr_doc["manifest_sha256"],
        },
    )
    with pytest.raises(RetrievalIntegrityError, match="does not match the accepted index lineage"):
        accepted_feed_pins(built.run_root)


def test_seq12_post_build_hardening_leads_bind_executable_and_render_triage_context(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "hardening-run"
    target = "snapshot-hardening"
    shard_path = run_root / "data" / "indices" / "build_security" / "shard.sqlite"

    exe_id = LogicalIdentity.derive(EntityKind.EXECUTABLE, target, {"artifact": "smoke_server"})
    obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, target, {"check": "elf.now", "artifact": "smoke_server"})

    builder = IndexBuilder(shard_path, name="build_security", fingerprint="b" * 64, target_snapshot=target, shard_id="bs-1")
    builder.add_entity(
        EntityRecord(
            exe_id,
            "smoke_server",
            "smoke_server",
            "ELF pie_executable",
            {"format": "ELF", "hardening": {"now": False, "pie": True}, "build_root": "data/cpp/build"},
        )
    )
    builder.add_entity(
        EntityRecord(
            obs_id,
            "elf.now",
            "elf.now",
            "FAIL observed ELF now",
            {
                "producer": "deterministic-build-security-rules",
                "check_id": "elf.now",
                "status": "FAIL",
                "rationale": "observed ELF now",
                "build_root": "data/cpp/build",
            },
        )
    )
    builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, obs_id.value, exe_id.value, True, 1.0))
    builder.add_coverage("build_security", "complete", None)
    shard = IndexIdentity(
        "build_security",
        "appsec-review/retrieval-index/2",
        builder.build(),
        "b" * 64,
        shard_path.relative_to(run_root).as_posix(),
        {"job": "job_post_build_security_assessment", "unit": "assess.binary"},
        (),
        "bs-1",
    )
    manifest_path = run_root / "data" / "indices" / "manifest.json"
    target_dir = tmp_path / "target"
    target_dir.mkdir(parents=True, exist_ok=True)
    write_manifest(manifest_path, run_id=run_root.name, target_snapshot=target, target_root=target_dir, indexes=(shard,))
    handoff_path = write_fixture_handoff(
        run_root,
        run_root / "data" / "jobs" / "job_review_data_indexing" / "attempts" / "attempt_0001" / "handoff.json",
        {
            "job_id": "job_review_data_indexing",
            "target_snapshot": target,
            "source_fingerprint": target,
            "outputs": {"publish.inventory_index": {"index_manifest": artifact_ref(run_root, manifest_path)}},
            "artifacts": [artifact_ref(run_root, manifest_path), artifact_ref(run_root, shard_path)],
            "upstream_handoff_sha256": {},
        },
    )
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run_root.name,
            "handoff_path": handoff_path.relative_to(run_root).as_posix(),
            "handoff_sha256": file_sha256(handoff_path),
            "manifest_path": manifest_path.relative_to(run_root).as_posix(),
            "manifest_sha256": file_sha256(manifest_path),
        },
    )

    scope = accept_manifest(run_root)
    leads = collect_leads(scope).leads
    hardening_leads = [lead for lead in leads if lead.family == "post_build_hardening"]
    assert len(hardening_leads) == 1
    lead = hardening_leads[0]
    assert lead.related == ((exe_id.value, "artifact"),)
    assert lead.message == (
        "post-build hardening check elf.now FAILED on ELF executable smoke_server "
        "(now=false; observed ELF now; build_root=data/cpp/build)"
    )

    evidence = _evidence(lead)
    assert evidence["resolution"] == "run_artifact"

    item = finding_input(
        lead,
        settings=TriageSettings(enabled=True),
        reader=lambda _lead: (None, None),
        reference=None,
        impact=None,
    )
    assert item["excerpt_unavailable"] == (
        "compiled binary hardening observation (no source line applies; rate by rule_semantics)"
    )
    assert "smoke_server" in item["message"]
    assert "now=false" in item["message"]


def test_t5279_non_directory_cell_attempts_reuse_cached_population_without_index_rows(
    review_context, evidence_core, monkeypatch,
) -> None:
    from appsec_review.inference import ModelResult
    from appsec_review.review.models import CellStatus
    from appsec_review.review.package_view import PackageView

    ctx = review_context
    core, ids = evidence_core
    ctx.settings = replace(
        ctx.settings,
        retry=replace(ctx.settings.retry, max_attempts=2, retry_on_invalid_output=True, backoff_seconds=(0,)),
    )
    ctx.review_grant(Role.RED_TEAM_ANALYST, ctx.index_names)
    monkeypatch.setattr(core, "dataset_inventory", lambda *_: pytest.fail("unexpected inventory walk"))
    seed = ids["parse_token"]
    work = PackageWork("pkg-non-dir", Lane.LEAD, "a" * 64, {}, (1, "pkg-non-dir"), "e" * 64, (seed,), None)
    view = PackageView({}, {"K1": seed}, {}, frozenset(), (), frozenset((seed,)))
    cell = team_handler._cell(
        ctx,
        work,
        {"stack": "generic"},
        role=Role.RED_TEAM_ANALYST,
        persona="generalist",
        task="lead_red_stack",
        kind="proposer",
        view=view,
        task_input={"package_id": "pkg-non-dir"},
    )
    seen_cards = []

    def respond(request, **_):
        names = [row["name"] for row in request.capability_artifact_card["datasets"]]
        assert not any(name.startswith("index/") for name in names), names
        assert any(name in {"code_graph", "observations", "analysis"} for name in names), names
        seen_cards.append(names)
        if len(seen_cards) == 1:
            return ModelResult({"action": "invalid"}, 15, 5)
        return ModelResult({"action": "final", "result": {"claims": []}}, 15, 5)

    ctx.infer = respond
    team_handler._run(ctx, cell, team_handler._validator(ctx, Role.RED_TEAM_ANALYST))
    assert cell.record.status == CellStatus.SUCCEEDED
    assert len(seen_cards) == 2


def test_t5279_review_admission_retrieval_gap_records_worker_gap_without_integrity_error(
    review_context, evidence_core, monkeypatch,
) -> None:
    import appsec_review.guidance.cards as cards_mod
    from appsec_review.inference import ModelResult
    from appsec_review.review.models import CellStatus
    from appsec_review.review.package_view import PackageView

    ctx = review_context
    _core, ids = evidence_core
    ctx.settings = replace(
        ctx.settings,
        retry=replace(ctx.settings.retry, max_attempts=2, retry_on_timeout=True, backoff_seconds=(0,)),
    )
    ctx.review_grant(Role.HYPOTHESIS_HUNTER, ctx.index_names)
    seed = ids["parse_token"]

    # Case 1: transient RetrievalGap on attempt 1 -> retried cleanly -> SUCCEEDED on attempt 2.
    real_admission = cards_mod.review_admission
    attempts = {"count": 0}

    def flaky_admission(*args, **kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RetrievalGap("dataset inventory execution-time budget exceeded")
        return real_admission(*args, **kwargs)

    monkeypatch.setattr(cards_mod, "review_admission", flaky_admission)
    work = PackageWork("pkg-hunt-flaky", Lane.HUNT, "b" * 64, {}, (1, "pkg-hunt-flaky"), "e" * 64, (seed,), None)
    view = PackageView({}, {"K1": seed}, {}, frozenset(), (), frozenset((seed,)))
    cell = team_handler._cell(
        ctx,
        work,
        {"stack": "generic"},
        role=Role.HYPOTHESIS_HUNTER,
        persona="generalist",
        task="entry_down",
        kind="proposer",
        view=view,
        task_input={"package_id": "pkg-hunt-flaky"},
    )
    ctx.infer = lambda _req, **_: ModelResult({"action": "final", "result": {"claims": []}}, 10, 4)
    team_handler._run(ctx, cell, team_handler._validator(ctx, Role.HYPOTHESIS_HUNTER))
    assert cell.record.status == CellStatus.SUCCEEDED
    assert cell.record.attempts == 2

    # Case 2: persistent RetrievalGap across all attempts -> TIMED_OUT + WORKER_GAP, no IntegrityError.
    monkeypatch.setattr(
        cards_mod,
        "review_admission",
        lambda *_a, **_kw: (_ for _ in ()).throw(RetrievalGap("dataset inventory execution-time budget exceeded")),
    )
    work2 = PackageWork("pkg-hunt-timeout", Lane.HUNT, "c" * 64, {}, (2, "pkg-hunt-timeout"), "e" * 64, (seed,), None)
    cell2 = team_handler._cell(
        ctx,
        work2,
        {"stack": "generic"},
        role=Role.HYPOTHESIS_HUNTER,
        persona="generalist",
        task="entry_down",
        kind="proposer",
        view=view,
        task_input={"package_id": "pkg-hunt-timeout"},
    )
    team_handler._run(ctx, cell2, team_handler._validator(ctx, Role.HYPOTHESIS_HUNTER))
    assert cell2.record.status == CellStatus.TIMED_OUT
    assert [g.gap_class for g in cell2.outcome.gaps] == [GapClass.WORKER_GAP]
    assert [g.reason for g in cell2.outcome.gaps] == ["retrieval_admission_timeout"]

    # Case 3: RetrievalIntegrityError still fails closed.
    monkeypatch.setattr(
        cards_mod,
        "review_admission",
        lambda *_a, **_kw: (_ for _ in ()).throw(RetrievalIntegrityError("shard sha256 mismatch")),
    )
    work3 = PackageWork("pkg-hunt-corrupt", Lane.HUNT, "d" * 64, {}, (3, "pkg-hunt-corrupt"), "e" * 64, (seed,), None)
    cell3 = team_handler._cell(
        ctx,
        work3,
        {"stack": "generic"},
        role=Role.HYPOTHESIS_HUNTER,
        persona="generalist",
        task="entry_down",
        kind="proposer",
        view=view,
        task_input={"package_id": "pkg-hunt-corrupt"},
    )
    with pytest.raises(RetrievalIntegrityError, match="shard sha256 mismatch"):
        team_handler._run(ctx, cell3, team_handler._validator(ctx, Role.HYPOTHESIS_HUNTER))
