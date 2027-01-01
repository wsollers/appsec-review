"""Focused <10s unit regressions for global LLM response contracts, enum meanings, and core remediation."""
from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

import pytest

from appsec_review.config import load_config
from appsec_review.inference import (
    ModelOutputError,
    ModelRequest,
    ReviewModelRequest,
    build_remediation_envelope,
    compile_request_response_contract,
    describe_enum_value,
    describe_enum_values,
    extract_output_fault_diagnostics,
    parse_model_payload,
    resolve_response_remediation_attempts,
)
from appsec_review.inference.request import plan_prompt, review_prompt
from appsec_review.runtime import execution_safety as safety

ROOT = Path(__file__).resolve().parents[3]


def test_every_non_upstream_schema_enum_has_explicit_semantic_meanings() -> None:
    """Enforce that zero schema enums under docs/schemas/ lack per-value semantic meanings."""
    schema_root = ROOT / "docs" / "schemas"
    checked_enums = 0
    checked_values = 0

    for sp in sorted(schema_root.rglob("*.json")):
        rel = sp.relative_to(schema_root).as_posix()
        if "upstream/" in rel or rel.endswith("spdx-2.3.schema.json"):
            continue
        doc = json.loads(sp.read_text(encoding="utf-8"))

        def walk(node: object, path: str = "$") -> None:
            nonlocal checked_enums, checked_values
            if isinstance(node, dict):
                enum_vals = node.get("enum")
                if isinstance(enum_vals, list) and enum_vals:
                    checked_enums += 1
                    meanings = describe_enum_values(
                        enum_vals,
                        field_path=path,
                        schema_id=rel,
                        schema_description=str(node.get("description") or ""),
                        x_enum_descriptions=node.get("x_enum_descriptions"),
                    )
                    expected_keys = {
                        "null" if v is None else ("true" if v is True else "false" if v is False else str(v))
                        for v in enum_vals
                    }
                    assert set(meanings.keys()) == expected_keys, f"Missing enum keys in {rel}:{path}"
                    for tok, desc in meanings.items():
                        checked_values += 1
                        assert isinstance(desc, str) and len(desc.strip()) >= 15, (
                            f"Insufficient semantic description for {rel}:{path}:{tok} -> {desc!r}"
                        )
                        assert desc.strip().lower() != tok.strip().lower(), (
                            f"Enum meaning merely echoed raw token for {rel}:{path}:{tok}"
                        )
                for k, v in node.items():
                    if k != "enum":
                        walk(v, f"{path}.{k}")
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    walk(item, f"{path}[{idx}]")

        walk(doc)

    assert checked_enums >= 500
    assert checked_values >= 2500
    # Verify field-scoped disambiguation works (judge side A vs STRIDE S/D)
    assert "Side A" in describe_enum_value("A", field_path="judge_side", schema_id="judge-result-compact")
    assert "Spoofing" in describe_enum_value("S", field_path="stride_letter", schema_id="threat-model-report")


@pytest.mark.parametrize(
    "kind,schema,role,output_schema",
    [
        ("model", "appsec-review/target-analysis-proposal/2", "analysis_planner", ""),
        ("model", "appsec-review/build-image-repair/3", "build_engineer_native", ""),
        ("model", "appsec-review/build-security-inference-proposal/1", "build_security_assessor", ""),
        ("model", "appsec-review/native-dependency-resolution-proposal/1", "native_dependency_resolver", ""),
        ("model", "appsec-review/native-component-curation/1", "native_sbom_investigator", ""),
        ("model", "appsec-review/native-metadata-plan/1", "native_sbom_investigator", ""),
        ("model", "appsec-review/native-metadata-proposal/1", "native_sbom_investigator", ""),
        ("model", "appsec-review/unit-purpose-proposal/1", "unit_purpose", ""),
        ("review", "appsec-review/owasp-assessment-turn/1", "control_assessor", ""),
        ("review", "appsec-review/owasp-review-stage/1", "independent_reviewer", ""),
        ("review", "appsec-review/lead-triage-result/1", "lead_triager", ""),
        ("review", "appsec-review/pre-vetting-score-result/1", "pre_vetting_scorer", ""),
        ("review", "appsec-review/hunt-plan/1", "campaign_planner", ""),
        ("review", "appsec-review/bounded-comparison-answer/1", "bounded_comparator", ""),
        ("review", "appsec-review/worker-turn/1", "red_discoverer", "appsec-review/red-compact/1"),
        ("review", "appsec-review/worker-turn/1", "hypothesis_hunter", "appsec-review/red-compact/1"),
        ("review", "appsec-review/worker-turn/1", "blue_team_refuter", "appsec-review/blue-compact/1"),
        ("review", "appsec-review/worker-turn/1", "independent_verifier", "appsec-review/verifier-compact/1"),
        ("review", "appsec-review/worker-turn/1", "adjudication_judge", "appsec-review/judge-result-compact/1"),
        ("review", "appsec-review/worker-turn/1", "chain_composer", "chain-composer-result.schema.json"),
        ("review", "appsec-review/worker-turn/1", "chain_challenger", "chain-challenge-result.schema.json"),
        ("review", "appsec-review/worker-turn/1", "club_team_lead", "appsec-review/club-lead-selection/1"),
        ("review", "appsec-review/worker-turn/1", "club_reviewer_outside_in", "appsec-review/club-reviewer-observation/1"),
        ("review", "appsec-review/worker-turn/1", "club_team_lead", "appsec-review/club-lead-reconciliation/1"),
        ("review", "appsec-review/worker-turn/1", "club_team_lead", "appsec-review/club-lead-remaining-claims/1"),
        ("review", "appsec-review/worker-turn/1", "club_blue_challenger", "appsec-review/club-blue-challenge/1"),
        ("review", "appsec-review/worker-turn/1", "poc_writer", "appsec-review/poc-writer-answer/1"),
        ("review", "appsec-review/worker-turn/1", "remediation_writer", "appsec-review/remediation-plan/1"),
        ("review", "appsec-review/worker-turn/1", "remediation_reviewer", "appsec-review/remediation-validation/1"),
    ],
)
def test_every_llm_caller_receives_upfront_format_enum_meanings_and_relations(
    kind: str, schema: str, role: str, output_schema: str
) -> None:
    if kind == "model":
        summary = {"allowed_values": {"role": ["service"], "asset": ["credentials"]}}
        req = ModelRequest(
            schema=schema,
            persona="generalist",
            role=role,
            guidance="Follow rules.",
            summary=summary,
            allowed_scanners=(),
            allowed_build_systems=("cmake",),
            allowed_components=("comp-1",),
            allowed_paths=("src/main.cpp",),
            allowed_build_units=("unit-1",),
            allowed_image_profiles=("native",),
            provider="copilot-sdk",
            model="gemini-4-neon",
            reasoning="high",
            max_input_tokens=32_000,
            max_output_tokens=8_000,
        )
        rendered = plan_prompt(req)
    else:
        t_in: dict[str, object] = {"output_schema": output_schema} if output_schema else {}
        if schema == "appsec-review/owasp-review-stage/1":
            t_in["review_stage"] = "assess"
        elif role == "bounded_comparator":
            t_in = {
                "task": "compare_approved_question",
                "question": {"question_id": "Q1"},
                "evidence": [],
                "capability_limits": {"max_queries": 0, "max_turns": 1},
            }
        req = ReviewModelRequest(
            schema=schema,
            role=role,
            persona="generalist",
            stack_profile="generic",
            guidance_bundle_sha256="a" * 64,
            guidance_text="Follow rules.",
            task_input=t_in,
            transcript=(),
            provider="copilot-sdk",
            model="gemini-4-neon",
            reasoning="high",
            max_input_tokens=32_000,
            max_output_tokens=8_000,
        )
        rendered = review_prompt(req, include_guidance=True)

    contract = rendered["response_contract"]
    assert contract["response_schema"] == schema
    assert contract["closed_json_object_only"] is True
    assert isinstance(contract["expected_format"], dict) and contract["expected_format"]
    assert isinstance(contract["relational_invariants"], list) and len(contract["relational_invariants"]) >= 1
    for field_name, enum_spec in contract["enumerated_fields"].items():
        assert isinstance(enum_spec["allowed"], list) and enum_spec["allowed"], f"Empty allowed set on {field_name}"
        assert isinstance(enum_spec["meanings"], dict) and enum_spec["meanings"], f"Missing meanings on {field_name}"
        for val in enum_spec["allowed"]:
            tok = "null" if val is None else ("true" if val is True else "false" if val is False else str(val))
            assert tok in enum_spec["meanings"] and len(enum_spec["meanings"][tok]) >= 15


def test_parse_model_payload_retains_rejected_output_and_json_decode_line_col() -> None:
    malformed_cpp = (
        '{"schema": "appsec-review/worker-turn/1", "action": "final", '
        '"result": {"functions": [{"name": "poc_test", "source": "void poc_test() { printf("bad"); }"}]}}'
    )
    with pytest.raises(ModelOutputError) as exc_info:
        parse_model_payload(malformed_cpp, "appsec-review/worker-turn/1")

    err = exc_info.value
    assert err.failure_class == "no_json_object"
    assert err.rejected_output == malformed_cpp
    diag = extract_output_fault_diagnostics(err, expected_schema="appsec-review/worker-turn/1")
    assert diag.fault_cause == "json_parse_error"
    assert diag.previous_response == malformed_cpp
    assert any("JSONDecodeError" in r or "json_decode_error" in r for r in diag.fault_reasons)

    req = ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="poc_writer",
        persona="",
        stack_profile="",
        guidance_bundle_sha256="b" * 64,
        guidance_text="Rules",
        task_input={"output_schema": "appsec-review/poc-writer-answer/1"},
        transcript=(),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=32_000,
        max_output_tokens=8_000,
        repair_errors=diag.fault_reasons,
        rejected_output=diag.previous_response,
        remediation_attempt=2,
    )
    prompt = review_prompt(req, include_guidance=True)
    repair = prompt["repair"]
    assert repair["state"] == "response_remediation"
    assert repair["attempt"] == 2
    assert repair["max_attempts"] == 3
    assert repair["fault_cause"] == "json_parse_error"
    assert repair["previous_response"] == malformed_cpp
    assert "result.decline.status" in repair["expected_response_contract"]["enumerated_fields"]


def test_resolve_response_remediation_attempts_honors_toml_custom_values_and_safety_scope(tmp_path: Path) -> None:
    assert resolve_response_remediation_attempts() == 3
    assert resolve_response_remediation_attempts(1) == 1
    assert resolve_response_remediation_attempts(5) == 5
    assert resolve_response_remediation_attempts(0) == 0

    raw = (ROOT / "appsec-review.toml").read_text(encoding="utf-8").replace(
        "response_remediation_attempts = 3", "response_remediation_attempts = 5", 1
    )
    custom_toml = tmp_path / "appsec-review.toml"
    custom_toml.write_text(raw, encoding="utf-8")
    loaded = load_config(custom_toml)
    assert loaded.turn_limits.response_remediation_attempts == 5
    assert resolve_response_remediation_attempts(settings=loaded) == 5

    run_root = tmp_path / "run-custom"
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "resolved-configuration.json").write_text(loaded.resolved_json.decode("utf-8"), encoding="utf-8")
    assert resolve_response_remediation_attempts(run_root=run_root) == 5

    policy = safety.policy(
        str(uuid4()),
        {"source_commit": "a" * 40, "target_commit": "b" * 40, "configuration": {"profile": "dev"}},
    )
    with safety.AdmissionGuardian(policy, tmp_path, resolved_config_sha256="c" * 64), safety.safety_scope(policy):
        assert resolve_response_remediation_attempts(5) == 0


def test_layout_dfd_svg_diagram_is_deterministic_and_up_to_date() -> None:
    import importlib.util

    script_path = ROOT / "scripts" / "render-llm-response-remediation-flow.py"
    svg_path = ROOT / "docs" / "assets" / "llm-response-remediation-flow.svg"
    spec = importlib.util.spec_from_file_location("render_llm_rem_flow", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rendered = mod.render()
    assert svg_path.is_file()
    assert svg_path.read_text(encoding="utf-8") == rendered
    for outcome in ("STARTED", "SUCCEEDED", "EXHAUSTED"):
        assert f"Logs REMEDIATION_{outcome}" in rendered
    assert "Remediation loop (3 attempts by default)" in rendered
