"""Focused unit regressions for WireCodec Python-local holding & reconstitution and P0 cap checks."""
from __future__ import annotations

import json

from appsec_review.inference.errors import ModelTokenCapExceeded
from appsec_review.inference.execution import Execution
from appsec_review.inference.request import ModelRequest, ModelResult, ReviewModelRequest, plan_prompt, review_user_text
from appsec_review.inference.wire_codec import encode_request_for_wire


def test_owasp_wire_codec_strips_routing_bloat_and_reconstitutes_references() -> None:
    canon_row = "f" * 64
    canon_oid = canon_row + ":fn_login"
    canon_subj = "asr:symbol:" + ("a" * 64)
    canon_ev_id = "e" * 64
    canon_exp = "asr:source_file:" + ("b" * 64)
    canon_ref = {
        "schema": "appsec-review/owasp-evidence-reference/1",
        "component_id": "component:0001",
        "source_identity": "asr:ast_node:" + ("c" * 64),
        "content_sha256": "d" * 64,
        "locator": {"kind": "source", "path": "src/auth.cpp", "lines": [10, 25], "file_sha256": "1" * 64, "source_custody": None},
        "publication": {"index": "source", "manifest_sha256": "2" * 64, "sha256": "3" * 64, "shard_id": "default"},
    }
    routing_bloat = [
        {
            "assignment_id": f"tag:{i:064x}",
            "content_sha256": f"{i + 1:064x}",
            "identity": f"asr:tag_assignment:{i + 2:064x}",
            "tag": "role:auth" if i == 0 else f"noise:{i}",
            "classifies_component": i == 0,
            "usage": "routing_only",
        }
        for i in range(80)
    ]
    task_input = {
        "mode": "assessment",
        "evidence": {canon_ev_id: {"category": "source", "excerpt": "bool login() { return true; }", "reference": canon_ref}},
        "components": {"component:0001": {"roles": ["service"], "routing_context": routing_bloat, "graph_context": [{"raw": "x" * 4000}], "limitations": ["lim"] * 50}},
        "retrieval_manifest": {"sha256": "9" * 64},
        "packages": [{
            "row_id": canon_row,
            "component": {"component_id": "component:0001"},
            "control": {"id": "V2.1.1", "text": "Verify authentication."},
            "evidence_ids": [canon_ev_id],
            "expansion_identities": [canon_exp],
            "proof_obligations": [
                {"obligation_id": canon_oid, "subject_id": canon_subj, "supported": True, "evidence_ids": [canon_ev_id]},
                {"obligation_id": canon_row + ":coverage", "subject_id": "cov", "supported": False},
            ],
        }],
        "contract": {
            "schema": "appsec-review/owasp-assessment-turn/1",
            "expected_supported_obligations": {canon_row: [canon_oid]},
            "citation": "Copy a complete typed reference...",
            "final": {"schema": "appsec-review/owasp-assessment-turn/1"},
        },
    }
    req = ReviewModelRequest(
        schema="appsec-review/owasp-assessment-turn/1",
        role="control_assessor",
        persona="general",
        stack_profile="owasp",
        guidance_bundle_sha256="0" * 64,
        guidance_text="Assess controls.",
        task_input=task_input,
        transcript=(),
        provider="copilot-sdk",
        model="gemini-4-carbon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
    )
    before_bytes = len(review_user_text(req).encode("utf-8"))
    wire_req, codec = encode_request_for_wire(req)
    wire_txt = review_user_text(wire_req)
    after_bytes = len(wire_txt.encode("utf-8"))

    assert after_bytes < before_bytes * 0.25
    assert "routing_only" not in wire_txt
    assert canon_ev_id not in wire_txt
    assert canon_row not in wire_txt

    # Reconstitute compact final reply citing ["E1"]
    model_reply = {
        "schema": "appsec-review/owasp-assessment-turn/1",
        "action": "final",
        "results": [{
            "row_id": "R1",
            "obligations": [{
                "obligation_id": "O1",
                "outcome": "not_satisfied",
                "rationale": "Missing check.",
                "supporting": [],
                "contradictory": ["E1"],
            }],
        }],
    }
    restored = codec.reconstitute(model_reply)
    assert restored["results"][0]["row_id"] == canon_row
    ob = restored["results"][0]["obligations"][0]
    assert ob["obligation_id"] == canon_oid
    assert ob["subject_id"] == canon_subj
    assert ob["contradictory"] == [canon_ref]

    # Reconstitute retrieve request citing "X1"
    ret_reply = {"schema": "appsec-review/owasp-assessment-turn/1", "action": "retrieve", "requests": [{"source_identity": "X1"}]}
    restored_ret = codec.reconstitute(ret_reply)
    assert restored_ret["requests"] == [{"source_identity": canon_exp, "locator": None}]


def test_lead_triage_and_plan_inventory_wire_compaction() -> None:
    lid = "lead-" + ("7" * 64)
    treq = ReviewModelRequest(
        schema="appsec-review/lead-triage-result/1",
        role="lead_triager",
        persona="generalist",
        stack_profile="generic",
        guidance_bundle_sha256="0" * 64,
        guidance_text="Triage.",
        task_input={"findings": [{"lead_id": lid, "file_sha256": "8" * 64, "message": "sql"}], "answer": {"lead_ids": [lid]}},
        transcript=(),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=64_000,
        max_output_tokens=16_000,
    )
    w_treq, tcodec = encode_request_for_wire(treq)
    assert lid not in review_user_text(w_treq)
    restored = tcodec.reconstitute({"schema": "appsec-review/lead-triage-result/1", "items": [{"lead_id": "L1", "severity": "high"}]})
    assert restored["items"][0]["lead_id"] == lid

    preq = ModelRequest(
        schema="appsec-review/target-analysis-proposal/2",
        persona="generalist",
        role="analysis_planner",
        guidance="Plan.",
        summary={"evidence_inventory": [{"path": "CMakeLists.txt", "sha256": "9" * 64, "size_bytes": 120}]},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=("CMakeLists.txt",),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=64_000,
        max_output_tokens=16_000,
    )
    w_preq, _ = encode_request_for_wire(preq)
    assert "sha256" not in json.dumps(plan_prompt(w_preq)["catalog_summary"]["evidence_inventory"])
    assert preq.summary["evidence_inventory"][0]["sha256"] == "9" * 64


def test_execution_uses_peak_input_tokens_not_continuation_sum() -> None:
    req = ModelRequest(
        schema="s",
        persona="p",
        role="r",
        guidance="g",
        summary={},
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gemini-4-carbon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
    )
    # 2 internal continuation sub-calls: peak 160K <= 200K cap, sum 320K (kept for billing!)
    engine = Execution(timeout_seconds=60, max_calls=2)
    res = engine.call(
        lambda _r, **_: ModelResult(
            proposal={"schema": "s"},
            input_tokens=320_000,
            output_tokens=20_000,
            peak_input_tokens=160_000,
        ),
        req,
        timeout_seconds=30,
    )
    assert res.input_tokens == 320_000

    # Genuine single-turn prompt overflow (peak 210K > 200K) still raises ModelTokenCapExceeded!
    try:
        engine.call(
            lambda _r, **_: ModelResult(
                proposal={"schema": "s"},
                input_tokens=210_000,
                output_tokens=1_000,
                peak_input_tokens=210_000,
            ),
            req,
            timeout_seconds=30,
        )
    except ModelTokenCapExceeded as exc:
        assert exc.dimension == "input" and exc.tokens == 210_000
    else:
        raise AssertionError("Expected ModelTokenCapExceeded when peak_input_tokens > max_input_tokens")
