"""Focused unit tests for multi-finding attack-chain composition, refutation, verification and publication."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping

import pytest

from appsec_review.config import load_config
from appsec_review.config.attack_chains import AttackChainSettings
from appsec_review.config.inference_review import JOB_ID, ModelProfileSettings
from appsec_review.guidance.compose import load_registry
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review import chains, stages
from appsec_review.jobs.job_inference_security_review.job import _taxonomy, load_persona_covers
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import ReviewContext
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
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review import attack_chains as policy
from appsec_review.review.budget import JobBudget
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.finding_severity import resolve_finding_chain_severity
from appsec_review.review.identity import make_id
from appsec_review.review.independence import model_distinct
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    ChainStatus,
    Claim,
    ClaimState,
    ContinuityDimension,
    IntegrityError,
    Lane,
    Role,
    SecurityPredicate,
)
from appsec_review.review.native_continuity import NativeLinkFacts, UnitLinkFacts
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.storage import file_sha256
from tests.review.finding_links_support import link_plausible

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / SCHEMA_DIRECTORY)
RUN_ID = "2026-12-15-0001"
SNAPSHOT = "target-sha256:" + "8" * 64
PRODUCER = "job_native_continuity/native-export/1"


@pytest.fixture(autouse=True)
def _fast_unit_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def _compile_row(source: str, obj: str, tag: str) -> dict[str, Any]:
    return {
        "argv_sha256": tag * 64,
        "tool_kind": "compiler",
        "tool": "clang++",
        "inputs": [
            {
                "workspace_path": source,
                "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                "mapping": "exact-workspace-path",
            }
        ],
        "outputs": [
            {
                "workspace_path": obj,
                "sha256": hashlib.sha256(obj.encode("utf-8")).hexdigest(),
                "mapping": "exact-workspace-path",
            }
        ],
    }


def _native_link_facts() -> NativeLinkFacts:
    compile_rows = [
        _compile_row("src/request.cpp", "build/obj/request.o", "b"),
        _compile_row("src/session.cpp", "build/obj/session.o", "c"),
        _compile_row("src/isolated_tool.cpp", "build/obj/isolated_tool.o", "d"),
    ]
    link_rows = [
        {
            "command_sha256": "e" * 64,
            "output_path": "build/smoke_server",
            "receipt": "execution-capture:1",
            "input_paths": ["build/obj/request.o", "build/obj/session.o"],
        },
        {
            "command_sha256": "f" * 64,
            "output_path": "build/isolated_tool",
            "receipt": "execution-capture:2",
            "input_paths": ["build/obj/isolated_tool.o"],
        },
    ]
    unit = UnitLinkFacts.from_rows(
        "build-unit-native",
        compile_rows,
        link_rows,
        compile_database={"path": "data/build/compile-commands.json", "sha256": "3" * 64},
        link_database={"path": "data/build/link-commands.json", "sha256": "4" * 64},
    )
    return NativeLinkFacts([unit])


def _build_environment(
    tmp_path: Path,
    *,
    right_source: str = "src/session.cpp",
    with_contradicting_privilege: bool = False,
    continuity_producers: tuple[str, ...] = (),
    derived_continuity: tuple[str, ...] = ("same_native_executable",),
    with_native_facts: bool = True,
    max_attack_chains: int = 4,
    infer_fn: Callable[..., ModelResult],
) -> tuple[ReviewContext, dict[str, str], tuple[Claim, Claim], Path, Projection, list[dict[str, Any]]]:
    run_root = tmp_path / "runs" / RUN_ID
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)
    for rel in ("src/request.cpp", right_source):
        src_file = target / rel
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_file.write_text("int f(char *buf) { return buf[0]; }\n", encoding="utf-8")

    analysis_path = run_root / "data" / "indices" / "analysis.sqlite"
    analysis_builder = IndexBuilder(
        analysis_path, name="analysis", fingerprint="1" * 64, target_snapshot=SNAPSHOT, shard_id="symbols"
    )
    entities: dict[str, str] = {}
    for key, sym_name, src_path, line in (
        ("leak", "read_header_frame", "src/request.cpp", 1),
        ("overflow", "copy_session_state", right_source, 1),
    ):
        identity = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": sym_name})
        entities[key] = identity.value
        src_sha = file_sha256(target / src_path)
        loc = SourceLocation(SNAPSHOT, src_path, src_sha, 0, 32, line, line, 1, 1, {"symbol": sym_name}, "pinned", 1.0)
        analysis_builder.add_entity(EntityRecord(identity, sym_name, sym_name, sym_name, {}, loc))
    analysis_builder.add_coverage("symbols", "complete")
    indexes = [
        IndexIdentity(
            "analysis",
            "appsec-review/retrieval-index/2",
            analysis_builder.build(),
            "1" * 64,
            analysis_path.relative_to(run_root).as_posix(),
            {"job_id": "job_cpp_symbol_index", "rule_id": "clangd-symbols/1"},
            (),
            "symbols",
        )
    ]

    contra_relation_id = ""
    if with_contradicting_privilege:
        links_path = run_root / "data" / "indices" / "links.sqlite"
        links_builder = IndexBuilder(links_path, name="links", fingerprint="2" * 64, target_snapshot=SNAPSHOT)
        for key in ("leak", "overflow"):
            parsed = LogicalIdentity.parse(entities[key])
            links_builder.add_entity(EntityRecord(parsed, parsed.value, "symbol", "", {}))
        payload = {
            "schema": policy.FACT_SCHEMA,
            "dimension": ContinuityDimension.PRIVILEGE.value,
            "observed_scope": SNAPSHOT,
            "values": {
                "principal_out": "unauthenticated_worker",
                "principal_in": "privileged_session_daemon",
                "provided": ["read"],
                "required": ["admin_write"],
            },
        }
        SCHEMAS.validate("chain-continuity-fact", payload)
        rel_record = RelationRecord(
            RelationKind.SUPPORTS, entities["leak"], entities["overflow"], True, 1.0, payload=payload
        )
        links_builder.add_relation(rel_record)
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
    if with_contradicting_privilege:
        from appsec_review.retrieval.core import retrieval_caller

        with retrieval_caller(job_id=JOB_ID, caller_kind="test_setup"):
            traced = core.trace(identity=entities["leak"], relations=("SUPPORTS",), depth=1, limit=5)
        contra_relation_id = str(traced["results"][0]["relation_id"])
    entities["contra_rel"] = contra_relation_id

    base_settings = load_config(ROOT / "appsec-review.toml").job(JOB_ID).typed_settings
    models = dict(base_settings.models)
    models["default"] = ModelProfileSettings(
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=64000,
        max_output_tokens=8000,
        max_queries=8,
        max_turns=2,
        timeout_seconds=60,
    )
    models["verifier"] = ModelProfileSettings(
        provider="copilot-sdk",
        model="gemini-4-carbon",
        reasoning="high",
        max_input_tokens=64000,
        max_output_tokens=8000,
        max_queries=8,
        max_turns=2,
        timeout_seconds=60,
    )
    settings = replace(
        base_settings,
        models=models,
        rounds=replace(base_settings.rounds, max_attack_chains=max_attack_chains),
        attack_chains=AttackChainSettings(
            max_links=6,
            max_expansions=100,
            max_candidates_per_composition=8,
            max_evidence_per_obligation=8,
            continuity_producers=continuity_producers,
            derived_continuity=derived_continuity,
        ),
    )

    vocabulary, crosswalk = _taxonomy(ROOT)
    registry = load_registry(ROOT)
    receipts_root = run_root / "data" / "jobs" / JOB_ID / "cells"
    ctx = ReviewContext(
        run_root=run_root,
        run_id=RUN_ID,
        repository_root=ROOT,
        settings=settings,
        core=core,
        infer=infer_fn,
        receipts_root=receipts_root,
        budget=JobBudget(run_root / "data" / "jobs" / JOB_ID / "budget", settings.budgets),
        semaphore=ReviewTeamSemaphore.for_run(run_root, 2),
        vocabulary=vocabulary,
        crosswalk=crosswalk,
        covers=load_persona_covers(ROOT, registry),
        role_tools={name: tuple(value.get("tools", ())) for name, value in registry["roles"].items()},
        schemas=SCHEMAS,
        accepted_cwe_ids=frozenset({"CWE-125", "CWE-120", "CWE-787"}),
        rule_predicates={},
        source_languages={"src/request.cpp": "C++", right_source: "C++"},
        build_unit_languages={"build-unit-native": ("C++",)},
        index_names=tuple(sorted({item.name for item in indexes})),
        available_sources=(),
        native_continuity=_native_link_facts() if with_native_facts else None,
        _native_continuity_loaded=not with_native_facts,
    )

    leak_claim = Claim(
        claim_id=make_id("claim", 1, {"name": "leak"}),
        lane=Lane.HUNT,
        package_id="pkg-req",
        affected_entities=(entities["leak"],),
        weakness_cwe="CWE-125",
        security_predicate=SecurityPredicate.OUT_OF_BOUNDS_READ,
        preconditions=(),
        statement="Out-of-bounds read leaks pointer material from request frame.",
    )
    overflow_claim = Claim(
        claim_id=make_id("claim", 1, {"name": "overflow"}),
        lane=Lane.HUNT,
        package_id="pkg-sess",
        affected_entities=(entities["overflow"],),
        weakness_cwe="CWE-120",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        preconditions=(),
        statement="Stack buffer overflow corrupts session handler control state.",
    )

    base_shard = run_root / "data" / "check" / "adjudicated.jsonl"
    writer = LedgerWriter(base_shard, "adjudicate.apply_policy")
    adjudications: list[dict[str, Any]] = []
    for claim_obj in (leak_claim, overflow_claim):
        adj_id = make_id("adjudication", 1, {"claim_id": claim_obj.claim_id})
        writer.propose_claim(claim_obj)
        writer.transition(claim_obj.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="supported", adjudication_id=adj_id)
        writer.transition(claim_obj.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="confirmed", adjudication_id=adj_id)
        adjudications.append(
            {
                "claim_id": claim_obj.claim_id,
                "state": "confirmed",
                "adjudication_id": adj_id,
                "counted_relation_ids": [],
                "predicates": [],
            }
        )
    writer.seal()
    projection = project(merge_shards([base_shard]).events)
    return ctx, entities, (leak_claim, overflow_claim), base_shard, projection, adjudications


def _final(result: Mapping[str, Any]) -> ModelResult:
    return ModelResult(
        proposal={"schema": TURN_SCHEMA, "action": "final", "result": dict(result)},
        input_tokens=120,
        output_tokens=45,
    )


def _all_checks(edges: list[Mapping[str, Any]], *, cites_by_dim: Mapping[str, list[str]] | None = None) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for edge_idx, edge in enumerate(edges):
        for ob in edge["obligations"]:
            dim = ob["dimension"]
            cites = list((cites_by_dim or {}).get(dim, ()))
            stance = "defeated" if cites else ("holds" if ob["evidence"] else "unresolved")
            checks.append({"edge_index": edge_idx, "dimension": dim, "stance": stance, "cites": cites})
    return checks


def test_full_three_step_chain_lifecycle_verifies_and_elevates_severity(tmp_path: Path) -> None:
    observed_requests: list[Any] = []
    composer_rationale = "SECRET_COMPOSER_RATIONALE_MARKER_DO_NOT_LEAK"
    composer_objective = "Bypass ASLR with frame leak to achieve control-flow hijack in smoke_server"
    composer_prereq = "Attacker can send multi-frame session packets"
    refuter_caveat = "REFUTER_INTERNAL_CAVEAT_MARKER"

    holder: dict[str, Any] = {}

    def scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        observed_requests.append(request)
        task = request.task_input["task"]
        payload = request.task_input["input"]
        if task == "chain_composer":
            leak_id, overflow_id = holder["leak_id"], holder["overflow_id"]
            return _final(
                {
                    "candidates": [
                        {
                            "objective": composer_objective,
                            "component_claim_ids": [leak_id, overflow_id],
                            "edges": [
                                {
                                    "output_entity": holder["entities"]["leak"],
                                    "input_entity": holder["entities"]["overflow"],
                                }
                            ],
                            "prerequisites": [composer_prereq],
                            "rationale": composer_rationale,
                        }
                    ],
                    "gaps": [],
                }
            )
        if task == "chain_refuter":
            chain_doc = payload["chain"]
            return _final(
                {
                    "chain_id": chain_doc["chain_id"],
                    "checks": _all_checks(chain_doc["edges"]),
                    "gaps": [refuter_caveat],
                }
            )
        if task == "chain_weakest_link_verifier":
            serialized = json.dumps(payload, sort_keys=True)
            assert composer_rationale not in serialized
            assert composer_objective not in serialized
            assert composer_prereq not in serialized
            assert refuter_caveat not in serialized
            assert "composer" not in payload["chain"]
            chain_doc = payload["chain"]
            return _final(
                {
                    "chain_id": chain_doc["chain_id"],
                    "checks": _all_checks(chain_doc["edges"]),
                    "gaps": [],
                }
            )
        raise AssertionError(f"unexpected task {task}")

    ctx, entities, (leak_claim, overflow_claim), base_shard, base_proj, adjudications = _build_environment(
        tmp_path, infer_fn=scripted_infer
    )
    holder.update(leak_id=leak_claim.claim_id, overflow_id=overflow_claim.claim_id, entities=entities)

    attempt_root = ctx.run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    ctx.receipts_root = attempt_root / "cells"
    scores_file = attempt_root / "out" / "scores_and_findings" / "scores.json"
    scores_file.parent.mkdir(parents=True, exist_ok=True)
    scores_file.write_text(
        json.dumps(
            {
                "scores": [
                    {
                        "score_id": "score-1",
                        "claim_id": leak_claim.claim_id,
                        "provider": "application_risk_matrix/3",
                        "technical_severity": "high",
                    },
                    {
                        "score_id": "score-2",
                        "claim_id": overflow_claim.claim_id,
                        "provider": "application_risk_matrix/3",
                        "technical_severity": "high",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    out_dir = attempt_root / "out" / "attack_chains"
    unit_dir = attempt_root / "units" / "compose_candidates"
    compose_shard = unit_dir / "compose.jsonl"
    refute_shard = unit_dir / "refute.jsonl"
    verify_shard = unit_dir / "verify.jsonl"

    seeds = [
        {
            "seed": {"steps": [{"proposal_id": "p1"}, {"proposal_id": "p2"}]},
            "proposal_claims": {"p1": leak_claim.claim_id, "p2": overflow_claim.claim_id},
        },
        {"seed": {"steps": [{"proposal_id": "bad"}]}, "proposal_claims": {}},
    ]
    composed = chains.compose(
        ctx,
        base_proj,
        adjudications,
        seeds=seeds,
        out_dir=unit_dir / "proposals",
        ledger_path=compose_shard,
        stream="attack_chains.compose_candidates",
        component_units={leak_claim.claim_id: "unit:http_front", overflow_claim.claim_id: "unit:session_core"},
        links=link_plausible,
    )
    refuted = chains.challenge(
        ctx,
        composed,
        None,
        kind="refuter",
        out_dir=out_dir,
        ledger_path=refute_shard,
        stream="attack_chains.refute_edges",
    )
    verified = chains.challenge(
        ctx,
        composed,
        refuted,
        kind="weakest_link_verifier",
        out_dir=out_dir,
        ledger_path=verify_shard,
        stream="attack_chains.verify_weakest_links",
    )

    assert len(observed_requests) == 3
    merged = merge_shards([base_shard, compose_shard, refute_shard, verify_shard])
    final_proj = project(merged.events)

    all_chain_cells = {
        **composed["expected_cells"],
        **refuted["expected_cells"],
        **verified["expected_cells"],
    }
    assert len(all_chain_cells) == 3
    stripped = stages.base_review_projection(final_proj, all_chain_cells)
    assert stripped.cells == {}
    assert stages.verify_receipts(final_proj, ctx.receipts_root) == 3

    manifest = chains.verify_publication(
        ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
    )
    counts = manifest["accounting"]
    assert counts["proposed"] == 1
    assert counts["admitted"] == 1
    assert counts["assessed"] == 1
    assert counts["capped"] == 0
    assert counts["rejected"] == 0
    assert counts["deduplicated"] == 0
    assert counts["seeds_received"] == 2
    assert counts["seeds_rejected"] == 1
    assert counts["proposed"] == counts["admitted"] + counts["rejected"] + counts["deduplicated"]
    assert counts["admitted"] == counts["assessed"] + counts["capped"]

    [item] = manifest["items"]
    assert item["status"] == ChainStatus.QUALIFIED_SUPPORTED.value
    assert item["component_claim_ids"] == [leak_claim.claim_id, overflow_claim.claim_id]
    assert item["composed_severity"] == "critical"
    crossing_kinds = {c["crossing_kind"] for c in item["chain_boundary_crossings"]}
    assert {"privilege_boundary", "cross_unit"} <= crossing_kinds

    chain_view = final_proj.attack_chains[item["chain_id"]]
    verifier_challenge = next(c for c in chain_view.challenges if c.kind == "weakest_link_verifier")
    refuter_challenge = next(c for c in chain_view.challenges if c.kind == "refuter")
    assert verifier_challenge.independent is True
    assert model_distinct(verifier_challenge.actor, [chain_view.proposal.composer, refuter_challenge.actor])

    elevated = resolve_finding_chain_severity(
        leak_claim.claim_id,
        standalone_severity="medium",
        chain_records=manifest["items"],
    )
    assert elevated.standalone_severity == "medium"
    assert elevated.composed_severity == "critical"
    assert elevated.effective_severity == "critical"
    assert elevated.chain_elevated is True
    assert elevated.attack_chain_ids == (item["chain_id"],)


def test_refuter_contradicting_continuity_fact_transitions_chain_to_refuted(tmp_path: Path) -> None:
    holder: dict[str, Any] = {}

    def scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        task = request.task_input["task"]
        payload = request.task_input["input"]
        if task == "chain_composer":
            return _final(
                {
                    "candidates": [
                        {
                            "objective": "Escalate across worker to daemon session store",
                            "component_claim_ids": [holder["leak_id"], holder["overflow_id"]],
                            "edges": [
                                {
                                    "output_entity": holder["entities"]["leak"],
                                    "input_entity": holder["entities"]["overflow"],
                                }
                            ],
                            "prerequisites": [],
                            "rationale": "Hypothesis before privilege check",
                        }
                    ],
                    "gaps": [],
                }
            )
        chain_doc = payload["chain"]
        cites = (
            {ContinuityDimension.PRIVILEGE.value: [holder["entities"]["contra_rel"]]}
            if task == "chain_refuter"
            else None
        )
        return _final(
            {
                "chain_id": chain_doc["chain_id"],
                "checks": _all_checks(chain_doc["edges"], cites_by_dim=cites),
                "gaps": [],
            }
        )

    ctx, entities, (leak_claim, overflow_claim), base_shard, base_proj, adjudications = _build_environment(
        tmp_path,
        with_contradicting_privilege=True,
        continuity_producers=(PRODUCER,),
        derived_continuity=("same_native_executable",),
        infer_fn=scripted_infer,
    )
    holder.update(leak_id=leak_claim.claim_id, overflow_id=overflow_claim.claim_id, entities=entities)

    out_dir = ctx.run_root / "data" / "jobs" / JOB_ID / "refuted_out"
    compose_shard = out_dir / "compose.jsonl"
    refute_shard = out_dir / "refute.jsonl"
    verify_shard = out_dir / "verify.jsonl"

    composed = chains.compose(
        ctx,
        base_proj,
        adjudications,
        out_dir=out_dir / "proposals",
        ledger_path=compose_shard,
        stream="compose",
        component_severities={leak_claim.claim_id: "critical", overflow_claim.claim_id: "high"},
        links=link_plausible,
    )
    refuted = chains.challenge(
        ctx, composed, None, kind="refuter", out_dir=out_dir, ledger_path=refute_shard, stream="refute"
    )
    verified = chains.challenge(
        ctx,
        composed,
        refuted,
        kind="weakest_link_verifier",
        out_dir=out_dir,
        ledger_path=verify_shard,
        stream="verify",
    )

    final_proj = project(merge_shards([base_shard, compose_shard, refute_shard, verify_shard]).events)
    manifest = chains.verify_publication(
        ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
    )
    [item] = manifest["items"]
    assert item["status"] == ChainStatus.REFUTED.value
    assert item["composed_severity"] is None
    assert any("privilege:contradicted" in lim for lim in item["limitations"])

    non_elevated = resolve_finding_chain_severity(
        leak_claim.claim_id,
        standalone_severity="medium",
        chain_records=manifest["items"],
    )
    assert non_elevated.composed_severity is None
    assert non_elevated.effective_severity == "medium"
    assert non_elevated.chain_elevated is False


def test_deduplication_rejection_and_accounting_exactness(tmp_path: Path) -> None:
    holder: dict[str, Any] = {}

    def scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        task = request.task_input["task"]
        payload = request.task_input["input"]
        if task == "chain_composer":
            leak_id, overflow_id = holder["leak_id"], holder["overflow_id"]
            valid_edge = {
                "output_entity": holder["entities"]["leak"],
                "input_entity": holder["entities"]["overflow"],
            }
            return _final(
                {
                    "candidates": [
                        {
                            "objective": "Chain leak into session buffer overflow",
                            "component_claim_ids": [leak_id, overflow_id],
                            "edges": [valid_edge],
                            "prerequisites": ["session active"],
                            "rationale": "Primary candidate",
                        },
                        {
                            "objective": "Chain leak into session buffer overflow",
                            "component_claim_ids": [leak_id, overflow_id],
                            "edges": [valid_edge],
                            "prerequisites": ["alternate prerequisite wording"],
                            "rationale": "Duplicate semantic identity with different prose",
                        },
                        {
                            "objective": "Invalid reversed edge direction",
                            "component_claim_ids": [overflow_id, leak_id],
                            "edges": [
                                {
                                    "output_entity": holder["entities"]["overflow"],
                                    "input_entity": holder["entities"]["leak"],
                                }
                            ],
                            "prerequisites": [],
                            "rationale": "Should be rejected because overflow -> leak is not an admitted pair",
                        },
                    ],
                    "gaps": [],
                }
            )
        chain_doc = payload["chain"]
        return _final(
            {
                "chain_id": chain_doc["chain_id"],
                "checks": _all_checks(chain_doc["edges"]),
                "gaps": [],
            }
        )

    ctx, entities, (leak_claim, overflow_claim), base_shard, base_proj, adjudications = _build_environment(
        tmp_path, infer_fn=scripted_infer
    )
    holder.update(leak_id=leak_claim.claim_id, overflow_id=overflow_claim.claim_id, entities=entities)

    out_dir = ctx.run_root / "data" / "jobs" / JOB_ID / "accounting_out"
    compose_shard = out_dir / "compose.jsonl"
    refute_shard = out_dir / "refute.jsonl"
    verify_shard = out_dir / "verify.jsonl"

    composed = chains.compose(
        ctx, base_proj, adjudications, out_dir=out_dir / "proposals", ledger_path=compose_shard, stream="compose",
        links=link_plausible,
    )
    refuted = chains.challenge(
        ctx, composed, None, kind="refuter", out_dir=out_dir, ledger_path=refute_shard, stream="refute"
    )
    verified = chains.challenge(
        ctx,
        composed,
        refuted,
        kind="weakest_link_verifier",
        out_dir=out_dir,
        ledger_path=verify_shard,
        stream="verify",
    )

    final_proj = project(merge_shards([base_shard, compose_shard, refute_shard, verify_shard]).events)
    manifest = chains.verify_publication(
        ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
    )
    assert manifest["accounting"] == {
        "proposed": 3,
        "admitted": 1,
        "assessed": 1,
        "capped": 0,
        "rejected": 1,
        "deduplicated": 1,
        "seeds_received": 0,
        "seeds_rejected": 0,
    }
    assert len(manifest["items"]) == 1


def test_max_attack_chains_cap_marks_excess_candidates_capped_and_verifies(tmp_path: Path) -> None:
    holder: dict[str, Any] = {}

    def scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        task = request.task_input["task"]
        payload = request.task_input["input"]
        if task == "chain_composer":
            leak_id, overflow_id = holder["leak_id"], holder["overflow_id"]
            edge = {
                "output_entity": holder["entities"]["leak"],
                "input_entity": holder["entities"]["overflow"],
            }
            return _final(
                {
                    "candidates": [
                        {
                            "objective": "First objective admitted for assessment",
                            "component_claim_ids": [leak_id, overflow_id],
                            "edges": [edge],
                            "prerequisites": [],
                            "rationale": "First",
                        },
                        {
                            "objective": "Second distinct objective exceeding max_attack_chains",
                            "component_claim_ids": [leak_id, overflow_id],
                            "edges": [edge],
                            "prerequisites": [],
                            "rationale": "Second",
                        },
                    ],
                    "gaps": [],
                }
            )
        chain_doc = payload["chain"]
        return _final(
            {
                "chain_id": chain_doc["chain_id"],
                "checks": _all_checks(chain_doc["edges"]),
                "gaps": [],
            }
        )

    ctx, entities, (leak_claim, overflow_claim), base_shard, base_proj, adjudications = _build_environment(
        tmp_path, max_attack_chains=1, infer_fn=scripted_infer
    )
    holder.update(leak_id=leak_claim.claim_id, overflow_id=overflow_claim.claim_id, entities=entities)

    out_dir = ctx.run_root / "data" / "jobs" / JOB_ID / "cap_out"
    compose_shard = out_dir / "compose.jsonl"
    refute_shard = out_dir / "refute.jsonl"
    verify_shard = out_dir / "verify.jsonl"

    composed = chains.compose(
        ctx, base_proj, adjudications, out_dir=out_dir / "proposals", ledger_path=compose_shard, stream="compose",
        links=link_plausible,
    )
    refuted = chains.challenge(
        ctx, composed, None, kind="refuter", out_dir=out_dir, ledger_path=refute_shard, stream="refute"
    )
    verified = chains.challenge(
        ctx,
        composed,
        refuted,
        kind="weakest_link_verifier",
        out_dir=out_dir,
        ledger_path=verify_shard,
        stream="verify",
    )

    final_proj = project(merge_shards([base_shard, compose_shard, refute_shard, verify_shard]).events)
    all_chain_cells = {
        **composed["expected_cells"],
        **refuted["expected_cells"],
        **verified["expected_cells"],
    }
    assert stages.base_review_projection(final_proj, all_chain_cells).cells == {}
    assert stages.verify_receipts(final_proj, ctx.receipts_root) == 3

    manifest = chains.verify_publication(
        ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
    )
    assert manifest["accounting"] == {
        "proposed": 2,
        "admitted": 2,
        "assessed": 1,
        "capped": 1,
        "rejected": 0,
        "deduplicated": 0,
        "seeds_received": 0,
        "seeds_rejected": 0,
    }
    by_disp = {item["disposition"]: item for item in manifest["items"]}
    assert by_disp["assessed"]["status"] == ChainStatus.QUALIFIED_SUPPORTED.value
    assert by_disp["capped"]["status"] == ChainStatus.INSUFFICIENT_EVIDENCE.value


@pytest.mark.parametrize("scenario", ["single_claim", "zero_continuity", "separate_executables"])
def test_fast_path_skips_composer_and_makes_zero_model_calls(tmp_path: Path, scenario: str) -> None:
    def forbid_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        raise AssertionError(f"fast-path scenario {scenario} must not invoke model cell {request}")

    ctx, _entities, _claims, base_shard, base_proj, adjudications = _build_environment(
        tmp_path,
        right_source="src/isolated_tool.cpp" if scenario == "separate_executables" else "src/session.cpp",
        derived_continuity=() if scenario == "zero_continuity" else ("same_native_executable",),
        with_native_facts=(scenario != "zero_continuity"),
        infer_fn=forbid_infer,
    )
    selected_adj = adjudications[:1] if scenario == "single_claim" else adjudications

    out_dir = ctx.run_root / "data" / "jobs" / JOB_ID / f"fast_{scenario}"
    compose_shard = out_dir / "compose.jsonl"
    refute_shard = out_dir / "refute.jsonl"
    verify_shard = out_dir / "verify.jsonl"

    composed = chains.compose(
        ctx, base_proj, selected_adj, out_dir=out_dir / "proposals", ledger_path=compose_shard, stream="compose",
        links=link_plausible,
    )
    refuted = chains.challenge(
        ctx, composed, None, kind="refuter", out_dir=out_dir, ledger_path=refute_shard, stream="refute"
    )
    verified = chains.challenge(
        ctx,
        composed,
        refuted,
        kind="weakest_link_verifier",
        out_dir=out_dir,
        ledger_path=verify_shard,
        stream="verify",
    )

    assert composed["expected_cells"] == refuted["expected_cells"] == verified["expected_cells"] == {}
    assert composed["exploration"]["expanded"] == 0
    final_proj = project(merge_shards([base_shard, compose_shard, refute_shard, verify_shard]).events)
    manifest = chains.verify_publication(
        ctx.run_root, final_proj, verified["attack_chain_manifest"], SCHEMAS, RUN_ID
    )
    assert manifest["items"] == []
    assert manifest["accounting"]["proposed"] == 0
    assert manifest["accounting"]["admitted"] == 0


def test_two_verifiers_each_check_the_weakest_link(tmp_path: Path) -> None:
    holder: dict[str, Any] = {}
    asked: list[Any] = []

    def scripted_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        _ = timeout_seconds
        task, payload = request.task_input["task"], request.task_input["input"]
        if task == "chain_composer":
            return _final({"candidates": [{
                "objective": "Reach the session store", "component_claim_ids": [holder["leak"], holder["overflow"]],
                "edges": [{"output_entity": holder["entities"]["leak"], "input_entity": holder["entities"]["overflow"]}],
                "prerequisites": [], "rationale": "both steps connect"}], "gaps": []})
        if task == "chain_weakest_link_verifier":
            asked.append(request)
        return _final({"chain_id": payload["chain"]["chain_id"], "checks": _all_checks(payload["chain"]["edges"]), "gaps": []})

    ctx, entities, (leak, overflow), base_shard, base_proj, adjudications = _build_environment(tmp_path, infer_fn=scripted_infer)
    holder.update(leak=leak.claim_id, overflow=overflow.claim_id, entities=entities)
    models = dict(ctx.settings.models)
    models["verifier"] = replace(models["verifier"], model="claude-opus-5.6")
    models["verifier_second"] = replace(models["verifier"], model="gemini-4-neon")
    ctx.settings = replace(ctx.settings, models=models, verification=replace(
        ctx.settings.verification, independent_verifiers=("verifier", "verifier_second")))
    attempt = ctx.run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    ctx.receipts_root = attempt / "cells"
    units, out_dir = attempt / "units" / "chains", attempt / "out" / "attack_chains"
    composed = chains.compose(
        ctx, base_proj, adjudications,
        seeds=[{"seed": {"steps": [{"proposal_id": "p1"}, {"proposal_id": "p2"}]},
                "proposal_claims": {"p1": leak.claim_id, "p2": overflow.claim_id}}],
        out_dir=units / "proposals", ledger_path=units / "compose.jsonl", stream="attack_chains.compose_candidates",
        component_units={leak.claim_id: "unit:front", overflow.claim_id: "unit:core"}, links=link_plausible)
    refuted = chains.challenge(ctx, composed, None, kind="refuter", out_dir=out_dir, ledger_path=units / "refute.jsonl",
                               stream="attack_chains.refute_edges")
    verified = chains.challenge(ctx, composed, refuted, kind="weakest_link_verifier", out_dir=out_dir,
                                ledger_path=units / "verify.jsonl", stream="attack_chains.verify_weakest_links")

    assert sorted(request.model for request in asked) == ["claude-opus-5.6", "gemini-4-neon"]
    assert len({json.dumps(request.task_input["input"], sort_keys=True) for request in asked}) == 1
    assert len(verified["expected_cells"]) == 2 and verified["work_accounting"]["done"] == 2
    final = project(merge_shards([base_shard, *(units / f"{name}.jsonl" for name in ("compose", "refute", "verify"))]).events)
    assert stages.verify_receipts(final, ctx.receipts_root) == 4
    manifest = chains.verify_publication(ctx.run_root, final, verified["attack_chain_manifest"], SCHEMAS, RUN_ID)
    [item] = manifest["items"]
    checks = [c for c in final.attack_chains[item["chain_id"]].challenges if c.kind == "weakest_link_verifier"]
    assert len(checks) == 2 and all(check.independent for check in checks)
    assert item["status"] == ChainStatus.QUALIFIED_SUPPORTED.value


def test_a_chain_names_the_missing_machine_check_and_not_a_missing_confirmation() -> None:
    guard, reach = "missing_or_ineffective_guard", "source_to_sink_reachability"

    def missing(outcome: str | None, *points: str, state: str = "supported") -> tuple[str, ...]:
        record: dict[str, Any] = {"state": state, "predicates": [
            {"predicate": item, "required": True, "outcome": "unresolved" if item in points else "satisfied"}
            for item in (guard, reach)]}
        if outcome is not None:
            record["verifier_panel"] = {"outcome": outcome}
        return chains._missing_points(record)

    unchecked = "confirmed_without_machine_check"
    assert missing(unchecked) == missing(unchecked, guard) == ("machine_check_of_missing_guard",)
    assert missing(unchecked, guard, reach) == ("machine_check_of_missing_guard", reach)
    assert missing("verifiers_disagree", guard) == (guard,)
    assert missing(None) == missing("verifiers_disagree") == ("independent_confirmation",)
    assert missing("confirmed", state="confirmed") == ()
