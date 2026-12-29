"""Wave-22 Chunk 69 focused unit tests: parallel attack-chain challenges and post-build case pools."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time
import uuid
from types import MappingProxyType
from typing import Any, Callable, Mapping

import pytest

from appsec_review.config import JobConfig, StepConfig, load_config
from appsec_review.config.attack_chains import AttackChainSettings
from appsec_review.config.inference_review import JOB_ID as INFERENCE_JOB_ID, ModelProfileSettings
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.guidance.compose import load_registry
import appsec_review.guidance.workers as worker_guidance_mod
from appsec_review.inference import ModelRequest, ModelResult
import appsec_review.inference.execution as execution_mod
import appsec_review.jobs.job_post_build_security_assessment.peelf_dissection as peelf_mod
from appsec_review.jobs.artifacts import BUILD_SECURITY_DOCUMENTS
from appsec_review.jobs.job_inference_security_review import chains
from appsec_review.jobs.job_inference_security_review.job import _taxonomy, load_persona_covers
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import ReviewContext
from appsec_review.jobs.job_post_build_security_assessment import build_job
from appsec_review.jobs.job_post_build_security_assessment import job as postbuild_job_mod
from appsec_review.jobs.job_post_build_security_assessment.job import JOB_ID as POST_BUILD_JOB_ID
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore, retrieval_caller
from appsec_review.review import attack_chains as policy
from appsec_review.review.budget import JobBudget
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.identity import make_id
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    ChainStatus,
    Claim,
    ClaimState,
    ContinuityDimension,
    Lane,
    SecurityPredicate,
)
from appsec_review.review.native_continuity import NativeLinkFacts, UnitLinkFacts
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.storage import atomic_json, file_sha256
from tests.review.finding_links_support import link_plausible
from tests.unit.job_post_build_security_assessment.test_handlers import (
    _make_ctx as _make_postbuild_ctx,
    _publish_cpp_handoff,
    _write_elf64_with_dep,
)

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / SCHEMA_DIRECTORY)
RUN_ID = "2026-12-16-0069"
SNAPSHOT = "target-sha256:" + "9" * 64
PRODUCER = "job_native_continuity/native-export/1"


@pytest.fixture(autouse=True)
def _fast_unit_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)

    real_uuid4 = uuid.uuid4

    def _deterministic_uuid4() -> uuid.UUID:
        caller_locals = sys._getframe(1).f_locals
        req_hash = caller_locals.get("request_hash")
        if req_hash:
            return uuid.UUID(hashlib.sha256(str(req_hash).encode("utf-8")).hexdigest()[:32])
        return real_uuid4()

    monkeypatch.setattr(execution_mod, "uuid4", _deterministic_uuid4)


class _ConcurrencyTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0
        self.max_concurrent = 0
        self.calls = 0
        self.threads: set[int] = set()

    def enter(self) -> None:
        tid = threading.get_ident()
        with self._lock:
            self.calls += 1
            self.active += 1
            self.threads.add(tid)
            if self.active > self.max_concurrent:
                self.max_concurrent = self.active

    def exit(self) -> None:
        with self._lock:
            self.active -= 1


def _turn_final(result: Mapping[str, Any]) -> ModelResult:
    return ModelResult(
        proposal={"schema": TURN_SCHEMA, "action": "final", "result": dict(result)},
        input_tokens=110,
        output_tokens=40,
    )


def _all_checks(
    edges: list[Mapping[str, Any]],
    *,
    cites_by_dim: Mapping[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for edge_idx, edge in enumerate(edges):
        for ob in edge["obligations"]:
            dim = ob["dimension"]
            cites = list((cites_by_dim or {}).get(dim, ()))
            stance = "defeated" if cites else ("holds" if ob["evidence"] else "unresolved")
            checks.append({"edge_index": edge_idx, "dimension": dim, "stance": stance, "cites": cites})
    return checks


def _build_multi_chain_env(
    root: Path,
    *,
    infer_fn: Callable[..., ModelResult],
    target_root: Path | None = None,
) -> tuple[ReviewContext, dict[str, str], tuple[Claim, Claim, Claim], Path, Any, list[dict[str, Any]]]:
    run_root = root / "runs" / RUN_ID
    target = target_root if target_root is not None else (root / "target")
    target.mkdir(parents=True, exist_ok=True)
    sources = ("src/frame.cpp", "src/session.cpp", "src/dispatch.cpp")
    for rel in sources:
        src_file = target / rel
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_file.write_text("int handle(char *p) { return p[0]; }\n", encoding="utf-8")

    analysis_path = run_root / "data" / "indices" / "analysis.sqlite"
    builder = IndexBuilder(
        analysis_path,
        name="analysis",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="symbols",
    )
    entities: dict[str, str] = {}
    for key, sym_name, src_path in (
        ("leak", "read_frame_ptr", "src/frame.cpp"),
        ("corrupt", "overwrite_session_slot", "src/session.cpp"),
        ("exec", "invoke_dispatch_hook", "src/dispatch.cpp"),
    ):
        identity = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": sym_name})
        entities[key] = identity.value
        loc = SourceLocation(
            SNAPSHOT, src_path, file_sha256(target / src_path), 0, 32, 1, 1, 1, 1, {"symbol": sym_name}, "pinned", 1.0
        )
        builder.add_entity(EntityRecord(identity, sym_name, sym_name, sym_name, {}, loc))
    builder.add_coverage("symbols", "complete")
    indexes = [
        IndexIdentity(
            "analysis",
            "appsec-review/retrieval-index/2",
            builder.build(),
            "1" * 64,
            analysis_path.relative_to(run_root).as_posix(),
            {"job_id": "job_cpp_symbol_index", "rule_id": "clangd-symbols/1"},
            (),
            "symbols",
        )
    ]

    links_path = run_root / "data" / "indices" / "links.sqlite"
    links_builder = IndexBuilder(links_path, name="links", fingerprint="2" * 64, target_snapshot=SNAPSHOT)
    for key in ("leak", "corrupt", "exec"):
        parsed = LogicalIdentity.parse(entities[key])
        links_builder.add_entity(EntityRecord(parsed, parsed.value, "symbol", "", {}))
    contra_payload = {
        "schema": policy.FACT_SCHEMA,
        "dimension": ContinuityDimension.PRIVILEGE.value,
        "observed_scope": SNAPSHOT,
        "values": {
            "principal_out": "sandbox_worker",
            "principal_in": "root_supervisor",
            "provided": ["read"],
            "required": ["cap_sys_admin"],
        },
    }
    SCHEMAS.validate("chain-continuity-fact", contra_payload)
    links_builder.add_relation(
        RelationRecord(RelationKind.SUPPORTS, entities["corrupt"], entities["exec"], True, 1.0, payload=contra_payload)
    )
    links_builder.add_coverage("continuity", "complete")
    indexes.append(
        IndexIdentity(
            "links",
            "appsec-review/retrieval-index/2",
            links_builder.build(),
            "2" * 64,
            links_path.relative_to(run_root).as_posix(),
            {"job_id": "job_native_continuity", "rule_id": "native-export/1"},
        )
    )

    manifest_path = run_root / "data" / "indices" / "manifest.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=indexes)
    core = RetrievalCore(
        run_root.parent, RUN_ID, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path)
    )
    with retrieval_caller(job_id=INFERENCE_JOB_ID, caller_kind="test_setup"):
        traced = core.trace(identity=entities["corrupt"], relations=("SUPPORTS",), depth=1, limit=5)
    entities["contra_rel"] = str(traced["results"][0]["relation_id"])

    compile_rows = [
        {
            "argv_sha256": ch * 64,
            "tool_kind": "compiler",
            "tool": "clang++",
            "inputs": [{"workspace_path": src, "sha256": hashlib.sha256(src.encode()).hexdigest(), "mapping": "exact-workspace-path"}],
            "outputs": [{"workspace_path": obj, "sha256": hashlib.sha256(obj.encode()).hexdigest(), "mapping": "exact-workspace-path"}],
        }
        for src, obj, ch in (
            ("src/frame.cpp", "build/frame.o", "a"),
            ("src/session.cpp", "build/session.o", "b"),
            ("src/dispatch.cpp", "build/dispatch.o", "c"),
        )
    ]
    link_rows = [
        {
            "command_sha256": "d" * 64,
            "output_path": "build/gateway_daemon",
            "receipt": "execution-capture:1",
            "input_paths": ["build/frame.o", "build/session.o", "build/dispatch.o"],
        }
    ]
    native_facts = NativeLinkFacts(
        [
            UnitLinkFacts.from_rows(
                "build-unit-gateway",
                compile_rows,
                link_rows,
                compile_database={"path": "data/build/compile.json", "sha256": "3" * 64},
                link_database={"path": "data/build/link.json", "sha256": "4" * 64},
            )
        ]
    )

    base_settings = load_config(ROOT / "appsec-review.toml").job(INFERENCE_JOB_ID).typed_settings
    models = dict(base_settings.models)
    models["default"] = ModelProfileSettings(
        provider="copilot-sdk", model="gpt-6.3-astra", reasoning="high",
        max_input_tokens=64000, max_output_tokens=8000, max_queries=8, max_turns=2, timeout_seconds=60,
    )
    models["verifier"] = ModelProfileSettings(
        provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=64000, max_output_tokens=8000, max_queries=8, max_turns=2, timeout_seconds=60,
    )
    settings = replace(
        base_settings,
        models=models,
        rounds=replace(base_settings.rounds, max_attack_chains=6),
        attack_chains=AttackChainSettings(
            max_links=6, max_expansions=100, max_candidates_per_composition=8,
            max_evidence_per_obligation=8, continuity_producers=(PRODUCER,),
            derived_continuity=("same_native_executable",),
        ),
    )

    vocabulary, crosswalk = _taxonomy(ROOT)
    registry = load_registry(ROOT)
    attempt_root = run_root / "jobs" / INFERENCE_JOB_ID / "default" / "attempt_0001"
    receipts_root = attempt_root / "cells"
    ctx = ReviewContext(
        run_root=run_root,
        run_id=RUN_ID,
        repository_root=ROOT,
        settings=settings,
        core=core,
        infer=infer_fn,
        receipts_root=receipts_root,
        budget=JobBudget(attempt_root / "budget", settings.budgets),
        semaphore=ReviewTeamSemaphore.for_run(run_root, 1),
        vocabulary=vocabulary,
        crosswalk=crosswalk,
        covers=load_persona_covers(ROOT, registry),
        role_tools={name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()},
        schemas=SCHEMAS,
        accepted_cwe_ids=frozenset({"CWE-125", "CWE-120", "CWE-787"}),
        rule_predicates={},
        source_languages={rel: "C++" for rel in sources},
        build_unit_languages={"build-unit-gateway": ("C++",)},
        index_names=tuple(sorted({item.name for item in indexes})),
        available_sources=(),
        native_continuity=native_facts,
    )

    claim_leak = Claim(
        claim_id=make_id("claim", 1, {"name": "leak"}), lane=Lane.HUNT, package_id="pkg-frame",
        affected_entities=(entities["leak"],), weakness_cwe="CWE-125",
        security_predicate=SecurityPredicate.OUT_OF_BOUNDS_READ, preconditions=(),
        statement="OOB frame read discloses heap pointer.",
    )
    claim_corrupt = Claim(
        claim_id=make_id("claim", 1, {"name": "corrupt"}), lane=Lane.HUNT, package_id="pkg-session",
        affected_entities=(entities["corrupt"],), weakness_cwe="CWE-120",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION, preconditions=(),
        statement="Session slot overflow overwrites callback struct.",
    )
    claim_exec = Claim(
        claim_id=make_id("claim", 1, {"name": "exec"}), lane=Lane.HUNT, package_id="pkg-dispatch",
        affected_entities=(entities["exec"],), weakness_cwe="CWE-787",
        security_predicate=SecurityPredicate.CODE_INJECTION, preconditions=(),
        statement="Dispatch hook executes attacker-controlled pointer.",
    )

    base_shard = attempt_root / "units" / "adjudicated.jsonl"
    writer = LedgerWriter(base_shard, "adjudicate.apply_policy")
    adjudications: list[dict[str, Any]] = []
    for claim_obj in (claim_leak, claim_corrupt, claim_exec):
        adj_id = make_id("adjudication", 1, {"claim_id": claim_obj.claim_id})
        writer.propose_claim(claim_obj)
        writer.transition(claim_obj.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="supported", adjudication_id=adj_id)
        writer.transition(claim_obj.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="confirmed", adjudication_id=adj_id)
        adjudications.append(
            {"claim_id": claim_obj.claim_id, "state": "confirmed", "adjudication_id": adj_id, "counted_relation_ids": [], "predicates": []}
        )
    writer.seal()
    base_proj = project(merge_shards([base_shard]).events)
    return ctx, entities, (claim_leak, claim_corrupt, claim_exec), base_shard, base_proj, adjudications


def test_parallel_attack_chains_concurrency_and_byte_identical_to_serial(tmp_path: Path) -> None:
    shared_target = tmp_path / "shared_target"

    def _execute_flow(mode_root: Path, *, slots: Any) -> dict[str, Any]:
        holder: dict[str, Any] = {}
        refuter_tracker = _ConcurrencyTracker()
        verifier_tracker = _ConcurrencyTracker()

        def scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
            _ = timeout_seconds
            task = request.task_input["task"]
            payload = request.task_input["input"]
            if task == "chain_composer":
                leak_id, corrupt_id, exec_id = holder["claim_ids"]
                ents = holder["entities"]
                return _turn_final(
                    {
                        "candidates": [
                            {
                                "objective": "Alpha: leak frame pointer into session corruption",
                                "component_claim_ids": [leak_id, corrupt_id],
                                "edges": [{"output_entity": ents["leak"], "input_entity": ents["corrupt"]}],
                                "prerequisites": ["open framing socket"],
                                "rationale": "Candidate alpha",
                            },
                            {
                                "objective": "Beta: corrupt session slot into privileged dispatch hook",
                                "component_claim_ids": [corrupt_id, exec_id],
                                "edges": [{"output_entity": ents["corrupt"], "input_entity": ents["exec"]}],
                                "prerequisites": ["authenticated session"],
                                "rationale": "Candidate beta",
                            },
                            {
                                "objective": "Gamma: full three-step leak to session corruption to code execution",
                                "component_claim_ids": [leak_id, corrupt_id, exec_id],
                                "edges": [
                                    {"output_entity": ents["leak"], "input_entity": ents["corrupt"]},
                                    {"output_entity": ents["corrupt"], "input_entity": ents["exec"]},
                                ],
                                "prerequisites": ["multi-packet session"],
                                "rationale": "Candidate gamma",
                            },
                        ],
                        "gaps": [],
                    }
                )

            chain_doc = payload["chain"]
            chain_id = chain_doc["chain_id"]
            order_index = holder["chain_order"].index(chain_id)
            delay_s = 0.12 + (2 - order_index) * 0.02
            tracker = refuter_tracker if task == "chain_refuter" else verifier_tracker
            tracker.enter()
            try:
                time.sleep(delay_s)
                has_contra_edge = any(
                    edge["output_entity"] == holder["entities"]["corrupt"]
                    and edge["input_entity"] == holder["entities"]["exec"]
                    for edge in chain_doc["edges"]
                )
                if task == "chain_refuter" and has_contra_edge and len(chain_doc["edges"]) == 1:
                    checks = _all_checks(
                        chain_doc["edges"],
                        cites_by_dim={ContinuityDimension.PRIVILEGE.value: [holder["entities"]["contra_rel"]]},
                    )
                else:
                    checks = _all_checks(chain_doc["edges"])
                return _turn_final(
                    {"chain_id": chain_id, "checks": checks, "gaps": [f"{task}:note:{order_index}"]}
                )
            finally:
                tracker.exit()

        ctx, entities, claims_tuple, base_shard, base_proj, adjudications = _build_multi_chain_env(
            mode_root, infer_fn=scripted_infer, target_root=shared_target
        )
        holder["entities"] = entities
        holder["claim_ids"] = tuple(c.claim_id for c in claims_tuple)

        attempt_root = ctx.receipts_root.parent
        out_dir = attempt_root / "out" / "attack_chains"
        unit_dir = attempt_root / "units" / "attack_chains"
        compose_shard = unit_dir / "compose.jsonl"
        refute_shard = unit_dir / "refute.jsonl"
        verify_shard = unit_dir / "verify.jsonl"

        seeds = [
            {
                "seed": {"steps": [{"proposal_id": "p1"}, {"proposal_id": "p2"}, {"proposal_id": "p3"}]},
                "proposal_claims": {
                    "p1": claims_tuple[0].claim_id,
                    "p2": claims_tuple[1].claim_id,
                    "p3": claims_tuple[2].claim_id,
                },
            }
        ]
        composed = chains.compose(
            ctx,
            base_proj,
            adjudications,
            seeds=seeds,
            out_dir=unit_dir / "proposals",
            ledger_path=compose_shard,
            stream="attack_chains.compose_candidates",
            links=link_plausible,
            component_severities={
                claims_tuple[0].claim_id: "critical",
                claims_tuple[1].claim_id: "high",
                claims_tuple[2].claim_id: "high",
            },
            component_units={
                claims_tuple[0].claim_id: "unit:frame",
                claims_tuple[1].claim_id: "unit:session",
                claims_tuple[2].claim_id: "unit:dispatch",
            },
        )
        holder["chain_order"] = [item["chain_id"] for item in composed["candidates"]]
        assert len(holder["chain_order"]) == 3

        refuted = chains.challenge(
            ctx, composed, None, kind="refuter", out_dir=out_dir,
            ledger_path=refute_shard, stream="attack_chains.refute_edges", slots=slots,
        )
        verified = chains.challenge(
            ctx, composed, refuted, kind="weakest_link_verifier", out_dir=out_dir,
            ledger_path=verify_shard, stream="attack_chains.verify_weakest_links", slots=slots,
        )

        merged = merge_shards([base_shard, compose_shard, refute_shard, verify_shard])
        final_proj = project(merged.events)
        manifest = chains.verify_publication(
            ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
        )
        return {
            "refuter_max_concurrent": refuter_tracker.max_concurrent,
            "verifier_max_concurrent": verifier_tracker.max_concurrent,
            "refuter_calls": refuter_tracker.calls,
            "verifier_calls": verifier_tracker.calls,
            "refuted_doc": refuted,
            "verified_doc": verified,
            "manifest": manifest,
            "manifest_bytes": (out_dir / "manifest.json").read_bytes(),
            "chain_files": {
                item["chain_id"]: (ctx.run_root / item["artifact"]["path"]).read_bytes()
                for item in manifest["items"]
            },
            "refute_ledger_bytes": refute_shard.read_bytes(),
            "verify_ledger_bytes": verify_shard.read_bytes(),
            "projection_sha256": final_proj.sha256(),
        }

    serial = _execute_flow(tmp_path / "serial", slots=None)
    parallel = _execute_flow(tmp_path / "parallel", slots=lambda live, waiting: 4)

    assert serial["refuter_max_concurrent"] == 1
    assert serial["verifier_max_concurrent"] == 1
    assert parallel["refuter_calls"] == 3
    assert parallel["verifier_calls"] == 3
    assert parallel["refuter_max_concurrent"] >= 2
    assert parallel["verifier_max_concurrent"] >= 2

    statuses = {item["chain_id"]: item["status"] for item in parallel["manifest"]["items"]}
    assert ChainStatus.REFUTED.value in statuses.values()
    assert ChainStatus.QUALIFIED_SUPPORTED.value in statuses.values()

    assert parallel["manifest_bytes"] == serial["manifest_bytes"]
    assert parallel["chain_files"] == serial["chain_files"]
    assert parallel["refuted_doc"] == serial["refuted_doc"]
    assert parallel["verified_doc"] == serial["verified_doc"]
    assert parallel["refute_ledger_bytes"] == serial["refute_ledger_bytes"]
    assert parallel["verify_ledger_bytes"] == serial["verify_ledger_bytes"]
    assert parallel["projection_sha256"] == serial["projection_sha256"]


def test_chains_single_candidate_fast_path_runs_inline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caller_tid = threading.get_ident()
    observed_tids: list[int] = []
    holder: dict[str, Any] = {}

    def pool_forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("single-candidate challenge must execute inline without spawning a thread pool")

    monkeypatch.setattr("appsec_review.runtime.work_batches.PublicationThreadPoolExecutor", pool_forbidden)

    def single_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        task = request.task_input["task"]
        payload = request.task_input["input"]
        if task == "chain_composer":
            leak_id, corrupt_id, _exec_id = holder["claim_ids"]
            ents = holder["entities"]
            return _turn_final(
                {
                    "candidates": [
                        {
                            "objective": "Single candidate chain",
                            "component_claim_ids": [leak_id, corrupt_id],
                            "edges": [{"output_entity": ents["leak"], "input_entity": ents["corrupt"]}],
                            "prerequisites": [],
                            "rationale": "Single",
                        }
                    ],
                    "gaps": [],
                }
            )
        observed_tids.append(threading.get_ident())
        chain_doc = payload["chain"]
        return _turn_final({"chain_id": chain_doc["chain_id"], "checks": _all_checks(chain_doc["edges"]), "gaps": []})

    ctx, entities, claims_tuple, base_shard, base_proj, adjudications = _build_multi_chain_env(
        tmp_path, infer_fn=single_infer
    )
    holder["entities"] = entities
    holder["claim_ids"] = tuple(c.claim_id for c in claims_tuple)
    out_dir = ctx.receipts_root.parent / "out" / "attack_chains"
    unit_dir = ctx.receipts_root.parent / "units" / "attack_chains"

    composed = chains.compose(
        ctx, base_proj, adjudications[:2], out_dir=unit_dir / "proposals",
        ledger_path=unit_dir / "compose.jsonl", stream="compose", links=link_plausible,
    )
    refuted = chains.challenge(
        ctx, composed, None, kind="refuter", out_dir=out_dir,
        ledger_path=unit_dir / "refute.jsonl", stream="refute",
    )
    verified = chains.challenge(
        ctx, composed, refuted, kind="weakest_link_verifier", out_dir=out_dir,
        ledger_path=unit_dir / "verify.jsonl", stream="verify",
    )
    final_proj = project(
        merge_shards([base_shard, unit_dir / "compose.jsonl", unit_dir / "refute.jsonl", unit_dir / "verify.jsonl"]).events
    )
    manifest = chains.verify_publication(ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID)
    assert len(manifest["items"]) == 1
    assert observed_tids == [caller_tid, caller_tid]


def _postbuild_config() -> JobConfig:
    base = load_config(ROOT / "appsec-review.toml").job(POST_BUILD_JOB_ID)
    model = {
        **dict(base.settings["model"]),
        "enabled": True,
        "provider": "fixture",
        "model": "fixture",
        "reasoning": "medium",
        "max_input_tokens": 32000,
        "max_output_tokens": 1000,
        "timeout_seconds": 10,
        "retries": 0,
    }
    return replace(base, settings=MappingProxyType({**dict(base.settings), "model": MappingProxyType(model)}))


def _seed_three_postbuild_cases(run_root: Path, target_root: Path) -> dict[str, str]:
    target_root.mkdir(parents=True, exist_ok=True)
    case_specs = [
        ("unit-alpha", ("alpha_srv", "alpha_cli"), "-fno-stack-protector"),
        ("unit-beta", ("beta_daemon",), "-fstack-protector-strong"),
        ("unit-gamma", ("gamma_worker",), "-O0"),
    ]
    projects: dict[str, Any] = {}
    for case_idx, (case_id, binaries, extra_flag) in enumerate(case_specs):
        case_dir = run_root / "data" / "cpp" / "projects" / case_id
        (case_dir / "source" / "src").mkdir(parents=True, exist_ok=True)
        (case_dir / "build").mkdir(parents=True, exist_ok=True)
        (case_dir / "analysis" / "binary").mkdir(parents=True, exist_ok=True)

        protected_rows: list[dict[str, Any]] = []
        outputs_meta: list[dict[str, Any]] = []
        pinned_records: list[dict[str, Any]] = []

        for bin_idx, bin_name in enumerate(binaries):
            src_rel = f"src/{bin_name}.cpp"
            src_file = case_dir / "source" / src_rel
            src_file.write_text(
                f"int {bin_name}_entry(int x) {{ return x + {case_idx * 10 + bin_idx}; }}\n",
                encoding="utf-8",
            )
            src_sha = file_sha256(src_file)
            obj_rel = f"build/{bin_name}.o"
            obj_file = case_dir / obj_rel
            _write_elf64_with_dep(obj_file, executable=False)
            exe_rel = f"build/{bin_name}"
            exe_file = case_dir / exe_rel
            _write_elf64_with_dep(exe_file, executable=True)
            exe_file.write_bytes(exe_file.read_bytes() + f"::{case_id}:{bin_name}".encode("utf-8"))
            exe_sha = file_sha256(exe_file)
            obj_sha = file_sha256(obj_file)

            protected_rows.append(
                {
                    "working_directory": "/workspace/build",
                    "argv": [
                        "/usr/bin/clang++", "-O2", "-g", extra_flag,
                        "-c", f"/workspace/{src_rel}", "-o", f"/workspace/{obj_rel}",
                    ],
                    "start": "2026-12-16T00:00:01Z",
                    "end": "2026-12-16T00:00:02Z",
                    "exit_status": 0,
                    "environment": {"LANG": "C"},
                    "inputs": [{"workspace_path": f"source/{src_rel}", "sha256": src_sha, "mapping": "exact-workspace-path"}],
                    "outputs": [{"workspace_path": obj_rel, "sha256": obj_sha, "mapping": "exact-workspace-path"}],
                }
            )
            protected_rows.append(
                {
                    "working_directory": "/workspace/build",
                    "argv": [
                        "/usr/bin/clang++", extra_flag,
                        f"/workspace/{obj_rel}", "-o", f"/workspace/{exe_rel}",
                    ],
                    "start": "2026-12-16T00:00:02Z",
                    "end": "2026-12-16T00:00:03Z",
                    "exit_status": 0,
                    "environment": {"LANG": "C"},
                    "inputs": [{"workspace_path": obj_rel, "sha256": obj_sha, "mapping": "exact-workspace-path"}],
                    "outputs": [{"workspace_path": exe_rel, "sha256": exe_sha, "mapping": "exact-workspace-path"}],
                }
            )
            outputs_meta.append(
                {"path": obj_rel, "kind": "object", "sha256": obj_sha, "size_bytes": obj_file.stat().st_size}
            )
            outputs_meta.append(
                {"path": exe_rel, "kind": "executable", "sha256": exe_sha, "size_bytes": exe_file.stat().st_size}
            )
            pinned_records.append(
                {
                    "sha256": exe_sha,
                    "symbols": [f"{bin_name}_entry T 1000 20"],
                    "metadata": f"ELF 64-bit LSB executable {bin_name}",
                }
            )

        protected_doc_path = case_dir / "protected-compile-commands.json"
        atomic_json(
            protected_doc_path,
            {"schema": "appsec-review/protected-compile-commands/1", "rows": protected_rows},
        )
        atomic_json(case_dir / "analysis" / "binary" / "records.json", pinned_records)

        exec_path = case_dir / "execution.json"
        atomic_json(
            exec_path,
            {
                "started_at": "2026-12-16T00:00:00Z",
                "completed_at": "2026-12-16T00:00:05Z",
                "exit_code": 0,
                "image_id": "sha256:" + "11" * 32,
                "image_digest": "sha256:" + "22" * 32,
            },
        )
        comp_db = case_dir / "compile-database.json"
        atomic_json(comp_db, [])
        projects[case_id] = {
            "terminal_status": "SUCCEEDED",
            "profile": "cmake",
            "mapping": {"root": case_id, "source_dir": ".", "build_dir": "build", "build_system": "cmake"},
            "compile_database": {"path": comp_db.relative_to(run_root).as_posix(), "sha256": file_sha256(comp_db)},
            "build_receipt": {
                "terminal_status": "SUCCEEDED",
                "workspace": f"data/cpp/projects/{case_id}",
                "recipe": {"build_dir": "build"},
                "protected_compile_commands": {
                    "path": protected_doc_path.relative_to(run_root).as_posix(),
                    "sha256": file_sha256(protected_doc_path),
                },
                "execution": {"path": exec_path.relative_to(run_root).as_posix(), "sha256": file_sha256(exec_path)},
                "image": {"image_tag": "1.0.0", "image_id": "sha256:" + "11" * 32, "image_digest": "sha256:" + "22" * 32},
            },
            "outputs": outputs_meta,
            "gaps": [],
        }

    cpp_sha = _publish_cpp_handoff(run_root, target_root, projects)
    return {"job_cpp_compiled_analysis": cpp_sha}


def test_post_build_three_cases_parallel_inspection_and_inference_byte_identical_to_serial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.jobs.artifacts import BUILD_SECURITY

    real_publish = worker_guidance_mod.publish_worker_guidance
    shared_target = tmp_path / "shared_postbuild_target"

    def _run_mode(mode_root: Path, *, serial: bool) -> dict[str, Any]:
        with peelf_mod._DISSECTION_CACHE_LOCK:
            peelf_mod._DISSECTION_CACHE.clear()
        run_root = mode_root / "runs" / "2026-10-08-9100"
        pins = _seed_three_postbuild_cases(run_root, shared_target)

        inspection_tracker = _ConcurrencyTracker()
        inference_tracker = _ConcurrencyTracker()
        scratch_lock = threading.Lock()
        active_scratches: set[Path] = set()
        seen_scratches: set[Path] = set()
        guidance_calls: list[int] = []

        def tracked_publish(*args: Any, **kwargs: Any) -> tuple[str, str]:
            guidance_calls.append(threading.get_ident())
            return real_publish(*args, **kwargs)

        monkeypatch.setattr(worker_guidance_mod, "publish_worker_guidance", tracked_publish)
        real_step_workers = postbuild_job_mod._configured_step_workers
        if serial:
            monkeypatch.setattr(postbuild_job_mod, "_configured_step_workers", lambda _u, *, default=1: 1)

        class FakePeelfExec(ContainerExecutor):
            def _docker_bind_source(self, path: Path) -> Path:
                return path

        case_jitter = {"unit-alpha": 0.16, "unit-beta": 0.14, "unit-gamma": 0.12}

        def peelf_factory(catalog: Any, root: Path) -> ContainerExecutor:
            img_id = "sha256:" + "ef" * 32

            def runner_fn(argv: tuple[str, ...], _timeout: int) -> CommandOutcome:
                if argv[1:3] == ("image", "inspect"):
                    return CommandOutcome(0, img_id.encode("utf-8"), b"")
                if "run" in argv:
                    mounts = [argv[i + 1] for i, v in enumerate(argv) if v == "--mount"]
                    scr_spec = next(m for m in mounts if "dst=/scratch" in m)
                    scratch = Path(scr_spec.split("src=", 1)[1].split(",dst=")[0])
                    out_name = Path(argv[argv.index("--output") + 1]).name
                    target_arg = next(a for a in argv if a.startswith("/target/target_"))
                    bin_label = target_arg.removeprefix("/target/target_")
                    if "--dissect" in argv:
                        doc: dict[str, Any] = {
                            "schema": "peelf_dissection/1",
                            "architecture": "x86-64",
                            "functions": [
                                {
                                    "symbol": f"{bin_label}_entry",
                                    "virtual_address": "0x1000",
                                    "size": 32,
                                    "posture": {
                                        "stack_frame_bytes": 64,
                                        "has_stack_canary": False,
                                        "dangerous_callees": [],
                                    },
                                    "locals": [],
                                    "cfg_summary": {
                                        "block_count": 1, "edge_count": 0, "cyclomatic_complexity": 1,
                                        "loop_headers": [], "guard_branches": [],
                                    },
                                }
                            ],
                            "errors": [],
                        }
                    elif "--trace-to" in argv:
                        doc = {"schema": "peelf_trace/1", "architecture": "x86-64", "traces": [], "errors": []}
                    else:
                        delay_s = (
                            0.16 if bin_label.startswith("alpha_")
                            else 0.14 if bin_label.startswith("beta_")
                            else 0.12
                        )
                        inspection_tracker.enter()
                        with scratch_lock:
                            assert scratch not in active_scratches, f"concurrent collision on scratch {scratch}"
                            active_scratches.add(scratch)
                            seen_scratches.add(scratch)
                        try:
                            time.sleep(delay_s)
                        finally:
                            with scratch_lock:
                                active_scratches.discard(scratch)
                            inspection_tracker.exit()
                        doc = {
                            "schema_version": 1,
                            "binary": {"architecture": "x86-64"},
                            "imports": [{"name": "strcpy"}],
                            "symbols": [
                                {"name": f"{bin_label}_entry", "virtual_address": 0x1000, "size": 32, "type": 2, "dynamic": False}
                            ],
                            "clr": {"present": False, "assembly_ref_count": 0, "pinvoke_count": 0, "pinvoke_imports": []},
                            "rtti": {"present": False, "class_count": 0, "orphan_vtable_count": 0, "total_vtable_slots": 0, "classes": [], "orphan_vtables": []},
                        }
                    (scratch / out_name).write_text(json.dumps(doc), encoding="utf-8")
                    return CommandOutcome(0, b"", b"")
                return CommandOutcome(0, b"", b"")

            return FakePeelfExec(catalog, root, runner=runner_fn)

        def delayed_infer(request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
            _ = timeout_seconds
            case_id = str(request.summary["case_id"])
            delay_s = case_jitter.get(case_id, 0.12)
            inference_tracker.enter()
            try:
                time.sleep(delay_s)
                exe_artifacts = [a for a in request.summary["artifacts"] if a.get("kind") != "object"]
                primary = exe_artifacts[0]
                return ModelResult(
                    {
                        "schema": postbuild_job_mod.INFERENCE_PROPOSAL_SCHEMA,
                        "observations": [
                            {
                                "claim": f"{case_id} executable hardening posture reviewed",
                                "check_id": "elf.pie",
                                "evidence_ids": [primary["sha256"]],
                            }
                        ],
                    },
                    input_tokens=48,
                    output_tokens=20,
                    cache_tokens=0,
                )
            finally:
                inference_tracker.exit()

        ctx = _make_postbuild_ctx(
            run_root, shared_target, pins, attempt_id="attempt_0001", config=_postbuild_config()
        )
        try:
            outcome = build_job(infer=delayed_infer, executor_factory=peelf_factory).handler(ctx)
        finally:
            monkeypatch.setattr(postbuild_job_mod, "_configured_step_workers", real_step_workers)
        assert outcome["status"] in ("SUCCEEDED", "COMPLETED_WITH_GAPS")

        docs_dir = ctx.output_dir(BUILD_SECURITY_DOCUMENTS)
        published_docs = {p.name: p.read_bytes() for p in sorted(docs_dir.iterdir()) if p.is_file()}
        shards_dir = ctx.output_dir(BUILD_SECURITY)
        published_shards = {p.name: file_sha256(p) for p in sorted(shards_dir.iterdir()) if p.is_file()}
        event_rows = [
            {k: v for k, v in json.loads(line).items() if k != "time"}
            for line in ctx.events.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        gap_rows = [
            {k: v for k, v in asdict(row).items() if k != "emitted_at"}
            for row in iter_instance_gaps(ctx.attempt_root)
        ]
        return {
            "outputs": outcome["outputs"],
            "published_docs": published_docs,
            "published_shards": published_shards,
            "event_rows": event_rows,
            "gap_rows": gap_rows,
            "inspection_max_concurrent": inspection_tracker.max_concurrent,
            "inference_max_concurrent": inference_tracker.max_concurrent,
            "inspection_calls": inspection_tracker.calls,
            "inference_calls": inference_tracker.calls,
            "inference_threads": set(inference_tracker.threads),
            "distinct_scratches": len(seen_scratches),
            "guidance_calls": guidance_calls,
        }

    serial = _run_mode(tmp_path / "serial", serial=True)
    parallel = _run_mode(tmp_path / "parallel", serial=False)

    assert serial["inspection_max_concurrent"] == 1
    assert serial["inference_max_concurrent"] == 1
    assert parallel["inspection_calls"] == 4
    assert parallel["inference_calls"] == 3
    assert parallel["distinct_scratches"] == 4
    assert parallel["inspection_max_concurrent"] >= 2
    assert parallel["inference_max_concurrent"] >= 2
    assert len(parallel["guidance_calls"]) == 1
    assert parallel["guidance_calls"][0] not in parallel["inference_threads"]

    assert set(parallel["published_docs"]) == set(serial["published_docs"])
    for doc_name, serial_bytes in serial["published_docs"].items():
        assert parallel["published_docs"][doc_name] == serial_bytes, f"byte mismatch in {doc_name}"

    assert parallel["published_shards"] == serial["published_shards"]
    assert parallel["outputs"] == serial["outputs"]
    assert parallel["gap_rows"] == serial["gap_rows"]

    stage_events = [(row["event"], row.get("case_id")) for row in parallel["event_rows"] if "case_id" in row]
    serial_stage_events = [(row["event"], row.get("case_id")) for row in serial["event_rows"] if "case_id" in row]
    assert stage_events == serial_stage_events
    for event_name in (
        "BUILD_COMMAND_PROVENANCE_CAPTURED",
        "BUILD_ARTIFACTS_INSPECTED",
        "BUILD_SECURITY_CHECKS_COMPLETED",
        "BUILD_SECURITY_INFERENCE_COMPLETED",
        "BUILD_SECURITY_SHARD_PUBLISHED",
    ):
        assert [cid for ev, cid in stage_events if ev == event_name] == [
            "unit-alpha",
            "unit-beta",
            "unit-gamma",
        ]
