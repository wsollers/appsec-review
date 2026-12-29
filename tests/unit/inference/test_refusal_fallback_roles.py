"""Rules that need a different model for another role use the model that answered, not the configured one."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_inference_security_review import chains, teams
from appsec_review.jobs.job_inference_security_review.teams import PackageWork, TeamResult
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.ledger import merge_shards, project
from appsec_review.review.models import Lane, Role
from appsec_review.review.package_view import PackageView
from tests.review.finding_links_support import link_plausible
from tests.unit.job_inference_security_review import test_w6_verifier_promotion_and_chains as verifier_env
from tests.unit.jobs import test_parallel_chains_and_postbuild_cases as chain_env

NEON, HYDROGEN = "gemini-4-neon", "gemini-4-hydrogen"


def _refusal() -> ProviderError:
    return ProviderError("The model returned no content because the response was blocked by content filtering.",
                         retryable=False, code="content_filter")


@pytest.mark.parametrize("refuter_refused", [False, True])
def test_a_chain_verifier_is_independent_by_the_models_that_answered(tmp_path, refuter_refused):
    known: dict[str, Any] = {}

    def infer(request, *, timeout_seconds):
        task = request.task_input["task"]
        refused = task == "chain_weakest_link_verifier" or (task == "chain_refuter" and refuter_refused)
        if refused and request.model != NEON:
            raise _refusal()
        if task == "chain_composer":
            first, second, _ = (claim.claim_id for claim in known["claims"])
            return chain_env._turn_final({"candidates": [{
                "objective": "Two steps", "component_claim_ids": [first, second],
                "edges": [{"output_entity": known["entities"]["leak"], "input_entity": known["entities"]["corrupt"]}],
                "prerequisites": [], "rationale": "Example"}], "gaps": []})
        chain = request.task_input["input"]["chain"]
        return chain_env._turn_final({"chain_id": chain["chain_id"], "checks": chain_env._all_checks(chain["edges"]),
                                      "gaps": []})

    ctx, known["entities"], known["claims"], base, projection, adjudications = chain_env._build_multi_chain_env(
        tmp_path, infer_fn=infer)
    out, units = ctx.receipts_root.parent / "out", ctx.receipts_root.parent / "units"
    composed = chains.compose(ctx, projection, adjudications[:2], out_dir=units / "proposals",
                              ledger_path=units / "compose.jsonl", stream="compose", links=link_plausible)
    refuted = chains.challenge(ctx, composed, None, kind="refuter", out_dir=out,
                               ledger_path=units / "refute.jsonl", stream="refute")
    verified = chains.challenge(ctx, composed, refuted, kind="weakest_link_verifier", out_dir=out,
                                ledger_path=units / "verify.jsonl", stream="verify")
    final = project(merge_shards([base, *(units / f"{name}.jsonl" for name in ("compose", "refute", "verify"))]).events)
    chains.verify_publication(ctx.run_root, final, verified["attack_chain_manifest"], chain_env.SCHEMAS, chain_env.RUN_ID)
    [first_check], [last_check] = refuted["challenges"], verified["challenges"]
    assert first_check["actor"]["model"] == (NEON if refuter_refused else "gpt-6.3-astra")
    assert (last_check["actor"]["model"], last_check["independent"]) == (NEON, not refuter_refused)


def test_a_claim_verifier_is_distinct_by_the_model_that_answered(tmp_path):
    """The verifier is configured on another model than the claim's author; the one that takes over is not."""
    verdict = {"schema": "appsec-review/verifier-compact/1", "disposition": "confirmed",
               "per_predicate": {name: {"stance": "supports", "cites": ["A1"]} for name in (
                   "affected_construct", "attacker_input_control", "source_to_sink_reachability",
                   "missing_or_ineffective_guard")},
               "why": "Shown by A1.", "evidence_requests": []}
    asked: list[str] = []

    def infer(request, *, timeout_seconds):
        asked.append(request.model)
        if request.model != NEON:
            raise _refusal()
        if asked.count(NEON) == 1:
            return ModelResult({"schema": TURN_SCHEMA, "action": "retrieve", "requests": [
                {"tool": "find", "parameters": {"identity": entity}}]}, input_tokens=80, output_tokens=24)
        return chain_env._turn_final(verdict)

    ctx, entities, claims, *_ = verifier_env._build_env(
        tmp_path, infer_fn=infer, same_model_verifier_with_fallback=True)
    entity = entities["span_a"]
    try:
        claim = replace(claims[1], affected_entities=(entity,))
        work = PackageWork(package_id=claim.package_id, lane=Lane.HUNT, sha256="5" * 64, document={},
                           rank=(1, claim.package_id), basis="basis-1", entities=(entity,), unit_key="unit:header")
        view = PackageView({"excerpts": [{"label": "A1"}]}, {"A1": entity}, {}, frozenset(), (), frozenset({entity}))
        author = teams._cell(ctx, work, {"stack": "generic"}, role=Role.HYPOTHESIS_HUNTER, persona="generalist",
                             task="sink_up", kind="red", task_input={"package": {}}, view=view)
        assert author.spec.model == NEON
        verifier = teams._cell(
            ctx, work, {"stack": "generic"}, role=Role.INDEPENDENT_VERIFIER, persona="generalist",
            task=teams.VERIFIER_TASK, kind="verifier", claim=claim, view=view,
            task_input={"claim": {"claim_id": claim.claim_id, "affected": [{"label": "A1"}]},
                        "package": {"excerpts": ["A1"]}},
            origin_red_actors=(teams._actor(author),))
        assert verifier.spec.model == HYDROGEN
        teams._run(ctx, verifier, teams._validator(ctx, Role.INDEPENDENT_VERIFIER, claim_id=claim.claim_id),
                   capture=True)
        assert (asked, verifier.outcome.answered_model) == ([HYDROGEN, NEON, NEON], NEON)
        result = TeamResult(work.package_id, work.lane, work.unit_key)
        teams._review(ctx, {"claim": claim, "cells": [author], "narratives": []}, (), verifier, result)
        [row] = result.independence[claim.claim_id]
        assert row["verifier_model_distinct"] is False
    finally:
        ctx.core.close()
