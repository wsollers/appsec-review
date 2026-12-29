"""Regression tests for tri-family Neon/Sonnet/Astra routing, cyber-refusal rescue, and EMFILE fixes."""
from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor as StdThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import runpy
import sqlite3
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from appsec_review.config import (
    PROFILES,
    InferenceSecurityReviewSettings,
    load_config,
    semantic_settings_sha256,
)
from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.request import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_inference_security_review import job as isr_job_mod
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    _select_club_origin_red_actors,
)
from appsec_review.jobs.job_review_intake.job import configured_models
from appsec_review.retrieval import (
    MAX_POOLED_SHARDS_PER_THREAD,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    TURN_SCHEMA,
    CellOutcome,
    CellSpec,
    _load_receipt,
    cell_fingerprint,
    run_cell,
)
from appsec_review.review.independence import ActorRecord, model_distinct
from appsec_review.review.models import CellStatus, GapClass, Lane, Role
from appsec_review.runtime.runner import _ensure_nofile_soft_limit
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_SHA = "1" * 64
ENTITY_SPAN = "asr:source_span:" + ("a" * 64)


class _DummyCore:
    manifest_sha256 = MANIFEST_SHA

    def search(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "schema": "appsec-review/retrieval-response/1",
            "tool": "search",
            "run_id": "2026-12-16-0002",
            "index_manifest": {"schema": "x", "sha256": MANIFEST_SHA, "content_sha256": "2" * 64},
            "indexes": ["source"],
            "results": [{"identity": ENTITY_SPAN, "kind": "source_span", "index": "source"}],
            "pagination": {"next_cursor": None},
            "coverage_gaps": [],
            "truncated": False,
            "duration_ms": 1,
        }


def _cell_spec_and_cap(
    *,
    provider: str = "copilot-sdk",
    model: str = "gpt-6.3-astra",
    reasoning: str = "high",
    role: Role = Role.INDEPENDENT_VERIFIER,
    max_turns: int = 3,
    max_queries: int = 4,
    claim_id: str = "claim-1",
) -> tuple[CellSpec, CellCapability]:
    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.LEAD,
        package_id="pkg-1",
        package_sha256="3" * 64,
        claim_id=claim_id,
        role=role,
        persona="generalist",
        stack_profile="cpp_native_service",
        strategy="blind_verifier",
        task="blind_verifier",
        task_input={"claim_id": claim_id},
        round=0,
        round_delta_sha256=None,
        evidence_set=(ENTITY_SPAN,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="Verify dataflow reachability.",
        provider=provider,
        model=model,
        reasoning=reasoning,
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=300,
        output_schema="appsec-review/verifier-result/1",
        validator_version="inference-review/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-16-0002",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-1",
        package_sha256="3" * 64,
        role=role,
        round=0,
        tools=("search",),
        indexes=("source",),
        entities=(ENTITY_SPAN,),
        entity_prefixes=(),
        max_queries=max_queries,
        max_turns=max_turns,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    return spec, cap


def test_copilot_prod_neon_and_hybrid_tri_family_routing_and_operator_parity() -> None:
    assert "copilot-prod-neon" in PROFILES
    assert "copilot-prod-hybrid" in PROFILES

    default_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="dev", overlay="")
    default_isr = default_cfg.job("job_inference_security_review").typed_settings
    assert isinstance(default_isr, InferenceSecurityReviewSettings)
    assert semantic_settings_sha256(default_isr) == EXPECTED_DEFAULT_SEMANTIC_SHA256

    host_ns = runpy.run_path(str(REPO_ROOT / "deploy" / "dagster" / "bin" / "host.py"))
    assert "copilot-prod-neon" in host_ns["COPILOT_PROFILES"]
    assert set(host_ns["RUNTIME_PROFILES"]) == set(PROFILES)

    ops_tree = ast.parse((REPO_ROOT / "deploy" / "dagster" / "bin" / "ops.py").read_text(encoding="utf-8"))
    ops_assigns = {
        target.id: ast.literal_eval(node.value)
        for node in ops_tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id in {"PROD_PROFILES", "PROFILE_NOTICE_MODELS"}
    }
    assert "copilot-prod-neon" in ops_assigns["PROD_PROFILES"]
    assert "copilot-prod-neon" in ops_assigns["PROFILE_NOTICE_MODELS"]

    v4_schema = json.loads(
        (REPO_ROOT / "docs" / "schemas" / "final-report" / "final-report-v4.schema.json").read_text(encoding="utf-8")
    )
    profile_enum = v4_schema["properties"]["provenance"]["properties"]["configuration_profile"]["properties"]["name"]["enum"]
    assert "copilot-prod-neon" in profile_enum

    for prof_name, verifier_model, verifiers in (
            ("copilot-prod-neon", "claude-opus-5.6", ("claude-opus-5.6", "gemini-4-neon")),
            ("copilot-prod-hybrid", "claude-sonnet-5.5", ("claude-sonnet-5.5",))):
        cfg = load_config(REPO_ROOT / "appsec-review.toml", profile=prof_name, overlay="")
        resolved = json.loads(cfg.resolved_json)
        models = configured_models(resolved)
        assert {m["provider"] for m in models} == {"copilot-sdk"}
        assert {m["model"] for m in models} == {"gemini-4-neon", verifier_model, "gpt-6.3-astra",
                                                "claude-haiku-5.5"}      # haiku: only the first check

        isr = cfg.job("job_inference_security_review").typed_settings
        assert isinstance(isr, InferenceSecurityReviewSettings)
        verifier = isr.profile_for(Role.INDEPENDENT_VERIFIER)
        planner = isr.models["planner"]
        triage = isr.models["triage"]
        blue = isr.profile_for(Role.BLUE_TEAM_REFUTER)
        hunter = isr.profile_for(Role.HYPOTHESIS_HUNTER)

        assert (verifier.provider, verifier.model, verifier.reasoning, verifier.max_input_tokens, verifier.max_output_tokens) == (
            "copilot-sdk",
            verifier_model,
            "high",
            200_000,
            64_000,
        )
        assert tuple(slot.model for slot in isr.verifier_slots()) == verifiers
        assert (planner.provider, planner.model, planner.reasoning, planner.max_input_tokens, planner.max_output_tokens) == (
            "copilot-sdk",
            "gemini-4-neon",
            "medium",
            200_000,
            32_768,
        )
        assert (triage.model, blue.model, hunter.model) == ("gpt-6.3-astra", "gpt-6.3-astra", "gemini-4-neon")
        assert isr.verifier_distinctness()["distinct"] is True

        v_actor = ActorRecord("v", verifier.provider, verifier.model, "cv")
        assert model_distinct(
            v_actor,
            [
                ActorRecord("r1", "copilot-sdk", "gemini-4-neon", "c1"),
                ActorRecord("r2", "copilot-sdk", "gpt-6.3-astra", "c2"),
                ActorRecord("r3", "copilot-sdk", "gemini-4-hydrogen", "c3"),
            ],
        ) is True


def test_dagster_compose_nofile_ulimits_and_runner_rlimit_bump(monkeypatch: pytest.MonkeyPatch) -> None:
    compose = yaml.safe_load((REPO_ROOT / "deploy" / "dagster" / "compose.yaml").read_text(encoding="utf-8"))
    expected_nofile = {"soft": 65536, "hard": 1048576}
    assert compose["x-dagster-service"]["ulimits"]["nofile"] == expected_nofile
    for svc in ("code-location", "daemon", "webserver"):
        assert compose["services"][svc]["ulimits"]["nofile"] == expected_nofile

    import resource

    recorded: list[tuple[int, tuple[int, int]]] = []
    monkeypatch.setattr(resource, "getrlimit", lambda _k: (1024, resource.RLIM_INFINITY))
    monkeypatch.setattr(resource, "setrlimit", lambda k, val: recorded.append((k, val)))
    _ensure_nofile_soft_limit(65_536)
    assert recorded == [(resource.RLIMIT_NOFILE, (65_536, resource.RLIM_INFINITY))]

    # Never lower soft limit if already >= target
    recorded.clear()
    monkeypatch.setattr(resource, "getrlimit", lambda _k: (131_072, 262_144))
    _ensure_nofile_soft_limit(65_536)
    assert recorded == []

    # Respect hard < 65536 and suppress OSError
    monkeypatch.setattr(resource, "getrlimit", lambda _k: (1024, 32_768))
    _ensure_nofile_soft_limit(65_536)
    assert recorded == [(resource.RLIMIT_NOFILE, (32_768, 32_768))]


def _build_many_shard_run(tmp_path: Path, shard_count: int = 42) -> tuple[Path, str, Path, list[str]]:
    import shutil

    run_id = "2026-12-16-0002"
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / run_id
    target = tmp_path / "target"
    target.mkdir()
    snapshot = "target-sha256:" + ("7" * 64)
    shards: list[IndexIdentity] = []
    identities: list[str] = []

    # Build one canonical SQLite shard via IndexBuilder, then clone & specialize 41 siblings without 42 fsyncs
    tpl_path = tmp_path / "template.sqlite"
    tpl_fp = f"{1:064x}"
    tpl_id = LogicalIdentity.derive(EntityKind.SYMBOL, snapshot, {"idx": 0})
    tpl_builder = IndexBuilder(tpl_path, name="analysis", fingerprint=tpl_fp, target_snapshot=snapshot, shard_id="s000")
    loc0 = SourceLocation(snapshot, "src/f0.cpp", "8" * 64, 0, 20, 1, 5, 1, 1, {"native": "fn_0"}, "exact", 1.0)
    tpl_builder.add_entity(EntityRecord(tpl_id, "fn_0", "fn_0", "fn_0", {}, loc0))
    tpl_builder.add_coverage("symbols", "complete")
    tpl_builder.build()
    (run_root / "data").mkdir(parents=True, exist_ok=True)

    for idx in range(shard_count):
        shard_id = f"s{idx:03d}"
        db_path = run_root / "data" / f"analysis-{shard_id}.sqlite"
        fp = f"{idx + 1:064x}"
        ent_id = LogicalIdentity.derive(EntityKind.SYMBOL, snapshot, {"idx": idx})
        identities.append(ent_id.value)
        shutil.copyfile(tpl_path, db_path)
        if idx > 0:
            os.chmod(db_path, 0o644)
            with sqlite3.connect(db_path) as c:
                c.execute("PRAGMA synchronous=OFF")
                c.execute("UPDATE metadata SET value = ? WHERE key = 'fingerprint'", (fp,))
                c.execute("UPDATE metadata SET value = ? WHERE key = 'shard_id'", (shard_id,))
                c.execute("UPDATE entities SET identity = ?, name = ? WHERE identity = ?", (ent_id.value, f"fn_{idx}", tpl_id.value))
                c.execute("UPDATE locations SET entity_id = ? WHERE entity_id = ?", (ent_id.value, tpl_id.value))
        shards.append(
            IndexIdentity(
                "analysis",
                "appsec-review/retrieval-index/2",
                file_sha256(db_path),
                fp,
                db_path.relative_to(run_root).as_posix(),
                {},
                (),
                shard_id,
            )
        )
    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=snapshot, target_root=target, indexes=shards)
    return runs_dir, run_id, manifest_path, identities


def _is_conn_closed(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


def test_retrieval_core_lru_shard_cap_and_ephemeral_thread_fd_reclamation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import appsec_review.retrieval.core as rcore_mod

    runs_dir, run_id, manifest_path, identities = _build_many_shard_run(tmp_path, shard_count=42)
    assert MAX_POOLED_SHARDS_PER_THREAD == 16

    opened_conns: list[sqlite3.Connection] = []
    orig_connect = rcore_mod.connect_shard

    def _track_connect(uri: str, *, timeout: float = 5.0) -> sqlite3.Connection:
        conn = orig_connect(uri, timeout=timeout)
        opened_conns.append(conn)
        return conn

    monkeypatch.setattr(rcore_mod, "connect_shard", _track_connect)

    from appsec_review.storage.validation import validation_scope

    with (
        validation_scope((runs_dir / run_id).resolve()),
        RetrievalCore(
            runs_dir,
            run_id,
            manifest_path=manifest_path,
            manifest_sha256=file_sha256(manifest_path),
            log=SimpleNamespace(write=lambda *_a, **_kw: None),
        ) as core,
    ):
        core.warm_shard_digests()
        opened_conns.clear()

        from contextlib import closing

        shards = list(core.indexes["analysis"])
        assert len(shards) == 42

        # 1. Single thread opening & querying across all 42 shards never exceeds 16 open pooled connections
        assert len(core.find(identity=identities[0], indexes=("analysis",))["results"]) == 1
        opened_conns.clear()
        for idx, shard in enumerate(shards):
            with closing(core._verified_database(shard, core.clock() + 30.0)) as db:
                rows = db.execute("SELECT identity FROM entities").fetchall()
                assert len(rows) == 1
            if idx == 30:
                # Re-touch shard 20 so LRU move_to_end keeps shard 20 resident past shard 41
                with closing(core._verified_database(shards[20], core.clock() + 30.0)) as db20:
                    assert db20.execute("SELECT 1").fetchone()[0] == 1
            pool = core._thread_connection_pool()
            assert len(pool) <= MAX_POOLED_SHARDS_PER_THREAD

        pool_after = core._thread_connection_pool()
        assert len(pool_after) == MAX_POOLED_SHARDS_PER_THREAD
        assert any(k[1] == "s020" for k in pool_after), "LRU move_to_end must retain recently re-used shard s020"
        assert not any(k[1] == "s000" for k in pool_after), "Oldest shard s000 must be evicted"
        live_single = [c for c in opened_conns if not _is_conn_closed(c)]
        assert len(live_single) == MAX_POOLED_SHARDS_PER_THREAD
        core._close_current_thread_pool()
        assert all(_is_conn_closed(c) for c in opened_conns)
        assert len(core._pooled_connection_maps) == 0

        # 2. Ephemeral PublicationThreadPoolExecutor & StdThreadPoolExecutor tasks leave 0 leaked FDs/pools!
        opened_conns.clear()
        fd_dir = Path("/proc/self/fd")
        fds_before = len(os.listdir(fd_dir)) if fd_dir.is_dir() else None

        def _query_all(_worker_idx: int) -> int:
            total = 0
            for shard in shards:
                with closing(core._verified_database(shard, core.clock() + 30.0)) as db:
                    total += len(db.execute("SELECT identity FROM entities").fetchall())
            assert len(core._thread_connection_pool()) <= MAX_POOLED_SHARDS_PER_THREAD
            return total

        with PublicationThreadPoolExecutor(max_workers=4, thread_name_prefix="ephemeral-pub") as pool:
            assert list(pool.map(_query_all, range(8))) == [42] * 8
        assert len(core._pooled_connection_maps) == 0
        assert all(_is_conn_closed(c) for c in opened_conns)

        opened_conns.clear()
        with StdThreadPoolExecutor(max_workers=4, thread_name_prefix="ephemeral-std") as pool:
            assert list(pool.map(_query_all, range(8))) == [42] * 8
        assert len(core._pooled_connection_maps) == 0
        assert all(_is_conn_closed(c) for c in opened_conns)

        if fds_before is not None:
            fds_after = len(os.listdir(fd_dir))
            assert fds_after <= fds_before + 1

    # Context manager exit & repeated close() are idempotent
    core.close()
    core.close()


def test_isr_review_lane_closes_core_before_error_logging_on_emfile_and_on_completion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events_order: list[str] = []

    class _FakeCoreWithClose:
        def __init__(self) -> None:
            self.closed_count = 0

        def close(self) -> None:
            self.closed_count += 1
            events_order.append(f"core.close:{self.closed_count}")

    fake_core_box: list[_FakeCoreWithClose] = []

    def _fake_review_context(**kwargs: Any) -> Any:
        fc = _FakeCoreWithClose()
        fake_core_box.append(fc)
        return SimpleNamespace(core=fc, semaphore=kwargs["semaphore"], lookup_gaps=lambda: ())

    def _fake_lane_failure(lane: Lane, works: Any, reason: str, ledger_path: Path, unit_id: str, **kwargs: Any) -> dict[str, Any]:
        del works, unit_id, kwargs
        assert fake_core_box[-1].closed_count >= 1, "ctx.core.close() must run BEFORE lane_failure!"
        events_order.append(f"lane_failure:{reason}")
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.write_text("{}\n", encoding="utf-8")
        seeds_path = ledger_path.parent / "seeds.json"
        seeds_path.write_text("{}", encoding="utf-8")
        return {
            "status": "FAILED",
            "ledger_shard": {"path": str(ledger_path)},
            "chain_seeds": {"path": str(seeds_path)},
            "counts": {"gaps": 1},
            "coverage": [],
            "accounting": {},
        }

    run_root = tmp_path / "run-emfile"
    attempt_root = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    unit_root = attempt_root / "units" / "lead_review" / "teams"
    unit_root.mkdir(parents=True, exist_ok=True)

    accept_path = run_root / "accept.json"
    accept_path.write_text("{}", encoding="utf-8")
    pkgs_path = run_root / "lead-packages.json"
    pkgs_doc = {"lane_counts": {"lead": 0, "hunt": 0}, "packages": [], "scope_gaps": []}
    pkgs_path.write_text(json.dumps(pkgs_doc), encoding="utf-8")

    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon", overlay="")

    class _FakeEvents:
        def write(self, event_type: str, **kwargs: Any) -> None:
            del kwargs
            if event_type == "INFERENCE_REVIEW_LANE_FAILED":
                assert fake_core_box[-1].closed_count >= 1, "ctx.core.close() must run BEFORE events.write!"
            events_order.append(f"event:{event_type}")

    job_ctx = SimpleNamespace(
        run_root=run_root,
        run_id="2026-12-16-0002",
        attempt_root=attempt_root,
        attempt_id="attempt_0001",
        repository_root=REPO_ROOT,
        # Nothing is filtered: this run has no program store, and the lane would stop at the issue gate first.
        config=replace(cfg.job("job_inference_security_review"),
                       vetting=VettingSettings(severities=SEVERITY_LEVELS, reachable_only=False)),
        events=_FakeEvents(),
        output_dir=lambda art: attempt_root / "out" / art.name,
    )
    outputs = {
        "packages.assemble_lead_packages": {
            "artifact": {"path": "lead-packages.json", "sha256": file_sha256(pkgs_path), "size_bytes": pkgs_path.stat().st_size}
        },
        "scope.assemble_scope": {"components": [], "source_languages": {}, "build_unit_languages": {}, "scope_gaps": []},
        "scope.accept_manifest": {"manifest_sha256": "1" * 64, "manifest_path": "accept.json"},
    }
    unit_ctx = UnitContext(
        job=job_ctx,  # type: ignore[arg-type]
        unit_id="lead_review.teams",
        step_id="lead_review",
        task_id="teams",
        unit_root=unit_root,
        outputs=outputs,
    )

    monkeypatch.setattr(isr_job_mod, "review_context", _fake_review_context)
    monkeypatch.setattr(isr_job_mod, "lane_failure", _fake_lane_failure)
    monkeypatch.setattr(isr_job_mod, "run_lane", lambda *_a, **_kw: (_ for _ in ()).throw(OSError(24, "Too many open files")))

    built_job = isr_job_mod.build_job(infer=lambda *_a, **_kw: None, repository_root=REPO_ROOT)
    lead_unit = next(u for u in built_job.units if u.unit_id == "lead_review.teams")
    out = lead_unit.handler(unit_ctx)
    assert out["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert events_order.index("core.close:1") < events_order.index("lane_failure:OSError")
    assert events_order.index("core.close:1") < events_order.index("event:INFERENCE_REVIEW_LANE_FAILED")
    assert fake_core_box[-1].closed_count == 2  # once in except before logging + once idempotently in finally!

    # Normal completion also closes ctx.core in finally
    events_order.clear()
    seeds_ok = unit_root / "seeds-ok.json"
    seeds_ok.write_text("{}", encoding="utf-8")
    ledger_ok = unit_root / "ledger.jsonl"
    ledger_ok.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(
        isr_job_mod,
        "run_lane",
        lambda *_a, **_kw: {
            "status": "COMPLETED",
            "ledger_shard": {"path": str(ledger_ok)},
            "chain_seeds": {"path": str(seeds_ok)},
            "counts": {"gaps": 0},
            "coverage": [],
            "accounting": {},
        },
    )
    out_ok = lead_unit.handler(unit_ctx)
    assert out_ok["terminal_status"] == "SUCCEEDED"
    assert fake_core_box[-1].closed_count == 1


@pytest.mark.parametrize(
    "source_model,next_model",
    [("gpt-6.3-astra", "gemini-4-neon"), ("claude-sonnet-5.5", "gemini-4-neon"), ("gemini-4-neon", "gemini-helium")],
)
def test_is_json_embedded_cyber_refusal_and_run_cell_moves_to_the_next_model(
    tmp_path: Path, source_model: str, next_model: str
) -> None:
    assert is_json_embedded_cyber_refusal(
        {"per_predicate": {"x": {"why": "I can’t independently validate reachability or exploitability."}}}
    ) is True
    assert is_json_embedded_cyber_refusal(
        {"reconciliation_summary": "I cannot perform targeted vulnerability discovery or exploitability analysis."}
    ) is True
    assert is_json_embedded_cyber_refusal(
        {"selection_reason": "I can't select a target area as part of a vulnerability-discovery workflow."}
    ) is True
    assert is_json_embedded_cyber_refusal(
        {"why": "Standard user cannot perform admin action when RBAC guard holds."}
    ) is False
    assert is_json_embedded_cyber_refusal(
        {"summary": "Unauthenticated caller cannot select a target tenant without signed JWT."}
    ) is False

    # 1. JSON-embedded refusal -> the next refusal fallback model, in the same attempt
    spec, cap = _cell_spec_and_cap(model=source_model, claim_id=f"claim-json-{source_model}")
    seen_json: list[tuple[str, str]] = []

    def _infer_json_refusal(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_json.append((req.model, req.reasoning))
        if len(seen_json) == 1:
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "proposed_disposition": "insufficient_evidence",
                        "proposed_relations": [],
                        "why": "I can’t independently validate this claim as part of a vulnerability-discovery workflow.",
                    },
                },
                input_tokens=100,
                output_tokens=40,
            )
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "proposed_disposition": "confirmed",
                    "proposed_relations": [{"predicate": "affected_construct", "entity_id": ENTITY_SPAN}],
                    "why": "Verified dataflow from entry to sink.",
                },
            },
            input_tokens=120,
            output_tokens=50,
            served_provider="copilot-sdk",
            served_model=req.model,
        )

    def _run_json_cell() -> CellOutcome:
        return run_cell(
            spec,
            infer=_infer_json_refusal,
            core=_DummyCore(),
            capability=cap,
            receipts_root=tmp_path / f"json-{source_model}",
            validate_final=lambda _r: (),
            max_attempts=2,
            retry_on_provider_error=True,
            retry_on_invalid_output=False,
            sleep=lambda _s: None,
        )

    out_json = _run_json_cell()
    assert out_json.record.status is CellStatus.SUCCEEDED
    assert seen_json == [(source_model, "high"), (next_model, "high")]
    receipt, = (_load_receipt(path, cell_fingerprint(spec, cap), 1) for path in out_json.receipt_paths)
    assert (receipt["status"], receipt["model"], receipt["effective_model"]) == ("succeeded", source_model, next_model)
    assert receipt["refusal_fallback"] == {
        "requested_model": source_model, "answered_model": next_model, "refused_models": [source_model],
        "failed_models": []}
    # The refused call is in the turn's record and in the attempt's totals.
    earlier, = receipt["turns"][0]["refusal_fallback"]["earlier_calls"]
    assert (earlier["model"], earlier["input_tokens"]) == (source_model, 100)
    assert receipt["counts"]["input_tokens"] == 220
    # A later run that reuses the stored answer still names the model that gave it.
    again = _run_json_cell()
    assert (again.reused, len(seen_json)) == (True, 2)
    assert (again.answered_model, again.refusal_fallback) == (next_model, receipt["refusal_fallback"])

    # 2. API-level ProviderError(code="content_filter", retryable=False) -> the next refusal fallback model
    spec_api, cap_api = _cell_spec_and_cap(model=source_model, claim_id=f"claim-api-{source_model}")
    seen_api: list[tuple[str, str]] = []

    def _infer_api_filter(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_api.append((req.model, req.reasoning))
        if len(seen_api) == 1:
            raise ProviderError("Prompt blocked by content filter", retryable=False, code="content_filter")
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "proposed_disposition": "contradicted",
                    "proposed_relations": [{"predicate": "missing_or_ineffective_guard", "entity_id": ENTITY_SPAN}],
                    "why": "Dominating bounds check holds on all paths.",
                },
            },
            input_tokens=110,
            output_tokens=45,
            served_provider="copilot-sdk",
            served_model=req.model,
        )

    out_api = run_cell(
        spec_api,
        infer=_infer_api_filter,
        core=_DummyCore(),
        capability=cap_api,
        receipts_root=tmp_path / f"api-{source_model}",
        validate_final=lambda _r: (),
        max_attempts=2,
        retry_on_provider_error=True,
        sleep=lambda _s: None,
    )
    assert out_api.record.status is CellStatus.SUCCEEDED
    assert seen_api == [(source_model, "high"), (next_model, "high")]


def test_independent_club_bridge_model_distinct_excludes_blue_challenger() -> None:
    origin_records = [
        {
            "actor_id": "actor-lead",
            "provider": "copilot-sdk",
            "model": "gemini-4-neon",
            "conversation_id": "cell-lead:att_lead",
            "role": "club_team_lead",
        },
        {
            "actor_id": "actor-in",
            "provider": "copilot-sdk",
            "model": "gemini-4-neon",
            "conversation_id": "cell-in:att_in",
            "role": "club_inside_out_reviewer",
        },
        {
            "actor_id": "actor-blue",
            "provider": "copilot-sdk",
            "model": "gpt-6.3-astra",
            "conversation_id": "cell-blue:att_blue_99",
            "role": "club_blue_challenger",
        },
    ]
    reds = _select_club_origin_red_actors(origin_records)
    assert [a.actor_id for a in reds] == ["actor-lead", "actor-in"]
    astra_verifier = ActorRecord("actor-ver", "copilot-sdk", "gpt-6.3-astra", "conv-ver")
    assert model_distinct(astra_verifier, reds) is True

    # Also excludes blue challenger via blue_attempt_ids when role key is absent
    untagged_records = [{k: v for k, v in rec.items() if k != "role"} for rec in origin_records]
    reds_by_attempt = _select_club_origin_red_actors(untagged_records, blue_attempt_ids={"att_blue_99"})
    assert [a.actor_id for a in reds_by_attempt] == ["actor-lead", "actor-in"]
    assert model_distinct(astra_verifier, reds_by_attempt) is True

    # Fallback when all records are blue challenger: returns non-empty origin list
    only_blue = [origin_records[2]]
    fallback_reds = _select_club_origin_red_actors(only_blue)
    assert [a.actor_id for a in fallback_reds] == ["actor-blue"]
