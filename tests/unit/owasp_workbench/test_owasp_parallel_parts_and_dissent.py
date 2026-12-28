"""Focused unit tests for OWASP Gemini part right-sizing, parallel part execution, per-part Astra rescue, and strict polarity dissent."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config import load_config
from appsec_review.config.owasp import OwaspSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench import assessment, build_finding_packages, deterministic_join
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA, investigate, prepare_guidance, run_batch
from appsec_review.owasp_workbench.engine import extract_verified_control_gaps
from appsec_review.owasp_workbench.obligations import PROCEDURES
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile

ROOT = Path(__file__).resolve().parents[3]


def _hybrid_config():
    return load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")


def _make_boundary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    sources: Mapping[str, str],
    *,
    languages: Mapping[str, str],
    max_source_lines: int = 800,
) -> SimpleNamespace:
    snapshot = "target-sha256:" + "a" * 64
    run_id = "2026-12-16-0072"
    component = Component("component:0001", ".", "asr:component:" + "b" * 64)
    rows: list[dict[str, Any]] = []
    entities: dict[str, dict[str, Any]] = {}
    files: list[SourceFile] = []
    encoded = {path: content.encode("utf-8") for path, content in sources.items()}
    for path, raw in sorted(encoded.items()):
        file_sha = sha256(raw).hexdigest()
        identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": path, "sha": file_sha}).value
        lang = languages[path]
        location = {
            "path": path,
            "file_sha256": file_sha,
            "start_byte": 0,
            "end_byte": len(raw),
            "start_line": 1,
            "end_line": len(raw.splitlines()),
            "producer_location": None,
        }
        row = {
            "identity": identity,
            "kind": "source_file",
            "index": "source",
            "shard_id": "default",
            "payload": {"language": lang},
            "location": location,
        }
        rows.append(row)
        entities[identity] = row
        files.append(SourceFile(path, identity, lang))

    comp_row = {
        "identity": component.identity,
        "kind": "component",
        "index": "components",
        "shard_id": "default",
        "payload": {"root": ".", "component_id": component.component_id},
        "location": None,
    }
    rows.append(comp_row)
    entities[component.identity] = comp_row
    shards = tuple(
        {"name": name, "shard_id": "default", "sha256": "c" * 64, "producer": {"job": "job_target_catalog"}}
        for name in ("source", "analysis", "components")
    )

    def indexed(selected_shards: Any, *, kinds: Any = (), limit: int = 1000) -> Any:
        allowed = {(item["name"], str(item.get("shard_id", "default"))) for item in selected_shards}
        matched = [
            row
            for row in rows
            if (row["index"], str(row.get("shard_id", "default"))) in allowed and (not kinds or row["kind"] in kinds)
        ]
        matched.sort(key=lambda row: (row["index"], str(row.get("shard_id", "default")), row["identity"]))
        return iter(matched[:limit])

    scope = SimpleNamespace(
        run_id=run_id,
        run_root=tmp_path,
        manifest_sha256="d" * 64,
        target_snapshot=snapshot,
        components=(component,),
        build_units=(),
        shards=shards,
        source_files=tuple(files),
        store=SimpleNamespace(entities=indexed),
        verify=lambda: None,
        manifest_path=tmp_path / "manifest.json",
    )
    core = SimpleNamespace(
        run_id=run_id,
        run_root=tmp_path,
        target_root=tmp_path / "target",
        manifest_sha256=scope.manifest_sha256,
        manifest={"target_snapshot": snapshot},
    )
    resolver = owasp_evidence.EvidenceResolver(core, scope, max_source_lines=max_source_lines)

    def lookup_entity(identity: str) -> dict[str, Any]:
        if identity not in entities:
            raise ValueError("outside accepted original records")
        return deepcopy(entities[identity])

    def read_bytes(
        run_root: Path, target_root: Path, *, target_snapshot: str, path: str, sha256: str, native: Any, limit: int
    ) -> bytes:
        assert run_root == core.run_root and target_snapshot == snapshot
        raw = encoded[path]
        if len(raw) > limit:
            raise ValueError("source exceeds excerpt verification bound")
        return raw

    monkeypatch.setattr(resolver, "_entity", lookup_entity)
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", read_bytes)
    return SimpleNamespace(resolver=resolver, files=files, component=component, scope=scope, run_id=run_id, snapshot=snapshot)


def _build_sql_package(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    function_count: int,
    safe_functions: set[int] | None = None,
) -> tuple[SimpleNamespace, OwaspSettings, dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    config = _hybrid_config()
    raw_settings = deepcopy(dict(config.job("job_owasp_control_assessment").settings))
    typed: OwaspSettings = config.job("job_owasp_control_assessment").typed_settings
    worker_profile = dict(raw_settings["model"])
    reviewer_profile = dict(raw_settings["models"][typed.reviewer_profile])

    safe_idx = safe_functions or set()
    fn_blocks = []
    for idx in range(function_count):
        if idx in safe_idx:
            fn_blocks.append(
                f"def query_fn_{idx:02d}(db, user_id):\n"
                f"    return db.execute('SELECT col_{idx:02d} FROM items WHERE id = ?', (user_id,))\n"
            )
        else:
            fn_blocks.append(
                f"def query_fn_{idx:02d}(db, user_id):\n"
                f"    return db.execute('SELECT col_{idx:02d} FROM items WHERE id = ' + user_id)\n"
            )
    boundary = _make_boundary(
        monkeypatch,
        tmp_path,
        {"app/queries.py": "\n".join(fn_blocks)},
        languages={"app/queries.py": "Python"},
        max_source_lines=typed.max_source_lines,
    )
    selected, gaps = owasp_evidence.component_evidence(boundary.resolver, "component:0001", boundary.files, typed)
    assert gaps == []

    rule = next(item for item in PROCEDURES if item.control == "V1.2.4" and item.language == "python")
    control_identity = f"{rule.family}:{rule.version}:{rule.control}"
    comp_ref = boundary.resolver.materialize(boundary.component.identity, component_id="component:0001")["reference"]
    row = {
        "row_id": f"row-sql-{function_count:02d}",
        "target_id": boundary.snapshot,
        "project_id": "proj-1",
        "component_id": "component:0001",
        "run_id": boundary.run_id,
        "standard": "ASVS",
        "version": "5.0.0",
        "profile": "L2",
        "control_identity": control_identity,
        "control_id": "V1.2.4",
        "evidence_mode": "static_source",
        "required_tools": ["find", "read_excerpt"],
    }
    control = {
        "control_identity": control_identity,
        "family": "ASVS",
        "id": "V1.2.4",
        "version": "5.0.0",
        "title": "SQL Injection Prevention",
        "text": rule.control_text,
    }
    batch = {
        "batch_id": f"batch-sql-{function_count:02d}",
        "fingerprint": "7" * 64,
        "row_ids": [row["row_id"]],
        "required_tools": ["find", "read_excerpt"],
        "assignment": {"role": "control_assessor", "persona": "api_web"},
    }
    classifications = [
        {"component_id": "component:0001", "roles": ["application_api_server"], "evidence": [comp_ref], "limitations": []}
    ]
    packages = list(
        build_finding_packages(
            batch,
            [row],
            [control],
            classifications,
            selected,
            retrieval_manifest={"sha256": boundary.scope.manifest_sha256},
            assessment_mode="assessment",
            max_subjects=typed.max_subjects_per_control,
            max_evidence=typed.max_evidence_per_component,
            max_evidence_bytes=200_000,
        )
    )
    guidance = prepare_guidance(ROOT, tmp_path, batch, typed.review_flow)
    for pkg in packages:
        pkg["guidance"] = guidance["control_assessor"]
        pkg["guidance_by_role"] = guidance
    applicability = {
        **row,
        "outcome": "applicable",
        "assessment_mode": "assessment",
        "evidence": [comp_ref],
        "gaps": [],
    }
    return boundary, typed, worker_profile, reviewer_profile, batch, packages, applicability


def _wire_turn_for_outcomes(
    request: Any,
    *,
    outcome_for_obligation: Mapping[str, str] | str,
    rationale_prefix: str | None = None,
) -> ModelResult:
    wire_req, codec = encode_request_for_wire(request)
    prefix = rationale_prefix or f"{request.role}:{request.model}"
    wire_rows = []
    raw_pkgs = request.task_input["packages"]
    for raw_pkg, wpkg in zip(raw_pkgs, wire_req.task_input["packages"], strict=True):
        raw_supported = [ob["obligation_id"] for ob in raw_pkg["proof_obligations"] if ob.get("supported")]
        obl_items = []
        for real_oid, wob in zip(raw_supported, wpkg["proof_obligations"], strict=True):
            oid = wob["obligation_id"]
            verdict = (
                outcome_for_obligation
                if isinstance(outcome_for_obligation, str)
                else outcome_for_obligation[real_oid]
            )
            decisive = list(wob["decisive_evidence_ids"])[:1]
            if verdict == "not_satisfied":
                obl_items.append({
                    "obligation_id": oid,
                    "outcome": "not_satisfied",
                    "rationale": f"{prefix} confirmed unparameterized SQL concatenation.",
                    "supporting": [],
                    "contradictory": decisive,
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [{"mechanism": "sql_string_concatenation", "severity": "high", "ship_blocking": True}],
                    "limitations": [],
                })
            elif verdict == "satisfied":
                obl_items.append({
                    "obligation_id": oid,
                    "outcome": "satisfied",
                    "rationale": f"{prefix} verified parameterized query placeholder binding.",
                    "supporting": decisive,
                    "contradictory": [],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [],
                    "limitations": [],
                })
            else:
                obl_items.append({
                    "obligation_id": oid,
                    "outcome": "cannot_verify",
                    "rationale": f"{prefix} could not establish decisive static proof.",
                    "supporting": [],
                    "contradictory": [],
                    "assumptions": [],
                    "evidence_requests": ["Obtain decisive caller/driver configuration evidence."],
                    "hypotheses": [],
                    "limitations": [],
                })
        wire_rows.append({"row_id": wpkg["row_id"], "obligations": obl_items})
    wire_proposal = {"schema": TURN_SCHEMA, "action": "final", "results": wire_rows}
    proposal = codec.reconstitute(wire_proposal)
    return ModelResult(
        proposal,
        input_tokens=1600,
        output_tokens=200,
        cache_tokens=0,
        raw_response=json.dumps(wire_proposal),
        served_provider=request.provider,
        served_model=request.model,
    )


def test_16_obligation_gemini_row_runs_4_parts_concurrently_and_rescues_only_failed_part2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    boundary, typed, worker_profile, reviewer_profile, batch, packages, applicability = _build_sql_package(
        monkeypatch, tmp_path, function_count=16
    )
    supported_ids = [ob["obligation_id"] for ob in packages[0]["proof_obligations"] if ob.get("supported")]
    assert len(supported_ids) == 16
    # Default max_obligations_per_part is 12, which Gemini right-sizes to <= 4 (4 parts x 4 obligations).
    assert typed.max_obligations_per_part == 12
    assert worker_profile["model"] == "gemini-4-neon"
    assert reviewer_profile["model"] == "gpt-6.3-astra"

    state_lock = threading.Lock()
    in_flight = 0
    max_concurrent = 0
    two_concurrent = threading.Event()
    observed_calls: list[tuple[str, str, int, int, tuple[str, ...]]] = []

    def concurrent_part2_timeout_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        nonlocal in_flight, max_concurrent
        wire_req, _codec = encode_request_for_wire(request)
        part_obl_ids = tuple(
            wob["obligation_id"]
            for wpkg in wire_req.task_input["packages"]
            for wob in wpkg["proof_obligations"]
        )
        # Every Gemini primary and Astra rescue part must carry <= 4 obligations!
        if request.role == "control_assessor":
            assert len(part_obl_ids) == 4

        with state_lock:
            in_flight += 1
            if in_flight > max_concurrent:
                max_concurrent = in_flight
            if in_flight >= 2:
                two_concurrent.set()
            observed_calls.append(
                (request.role, request.model, len(request.transcript), len(part_obl_ids), part_obl_ids)
            )
        try:
            if request.role == "control_assessor" and str(request.model).startswith("gemini-"):
                # Hold briefly until at least 2 parts are concurrently in-flight, and let part3 finish ahead of part0.
                two_concurrent.wait(timeout=1.5)
                if ":part0" in request.cell_id:
                    threading.Event().wait(0.03)
                if ":part2" in request.cell_id:
                    # Reproduce exact 2026-12-16-0002 pattern: Turn 0 retrieve succeeds, Turn 1 final times out!
                    if not request.transcript:
                        src_id = boundary.files[0].identity
                        return ModelResult(
                            {
                                "schema": TURN_SCHEMA,
                                "action": "retrieve",
                                "requests": [{"source_identity": src_id, "locator": None}],
                            },
                            input_tokens=1500,
                            output_tokens=60,
                            cache_tokens=0,
                            served_provider=request.provider,
                            served_model=request.model,
                        )
                    raise ModelTimeout("Gemini Turn-1 synthesis timed out on part2")

            if ":rescue" in request.cell_id:
                assert ":part2:rescue" in request.cell_id
                assert request.model == "gpt-6.3-astra"
                assert request.transcript == ()

            return _wire_turn_for_outcomes(
                request,
                outcome_for_obligation="not_satisfied",
                rationale_prefix=f"{request.role}:{request.model}:{request.cell_id}",
            )
        finally:
            with state_lock:
                in_flight -= 1

    # 1. Validation pass: 4 parts execute concurrently; Parts #0, #1, #3 succeed on Carbon; ONLY Part #2 rescues on Astra.
    val_result = run_batch(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        fallback_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=concurrent_part2_timeout_infer,
        independent=False,
        attempt_id="attempt_0001",
    )
    assert max_concurrent >= 2, f"expected parallel part execution (max_concurrent >= 2), got {max_concurrent}"
    assert val_result["terminal_state"] == "succeeded"
    assert val_result["worker"]["status"] == "succeeded"
    assert len(val_result["worker"]["parts"]) == 4
    assert [p["status"] for p in val_result["worker"]["parts"]] == ["succeeded", "succeeded", "succeeded", "succeeded"]

    # Verify ONLY Part #2 rescued on Astra while Parts #0, #1, #3 preserved Carbon's proposals in canonical 0..15 order!
    merged_obligations = val_result["worker"]["proposal"]["results"][0]["obligations"]
    assert [item["obligation_id"] for item in merged_obligations] == supported_ids
    for idx, item in enumerate(merged_obligations):
        part_idx = idx // 4
        if part_idx in {0, 1, 3}:
            assert "control_assessor:gemini-4-neon:" in item["rationale"]
            assert f":part{part_idx}" in item["rationale"]
            assert ":rescue" not in item["rationale"]
        else:
            assert part_idx == 2
            assert "control_assessor:gpt-6.3-astra:" in item["rationale"]
            assert ":part2:rescue" in item["rationale"]

    rescue_attempts = [att for att in val_result["worker"]["attempts"] if att.get("rescue")]
    assert len(rescue_attempts) == 1
    assert rescue_attempts[0]["part"] == 2
    assert rescue_attempts[0]["requested_model"] == "gpt-6.3-astra"
    assert rescue_attempts[0]["outcome"] == "succeeded"

    # 2. Multi-part independent reviewer ALSO executes concurrently when len(parts) > 1 (e.g. max_obligations_per_part=8 -> 2 parts on Astra).
    reviewer_max_concurrent = 0
    reviewer_in_flight = 0
    reviewer_two = threading.Event()
    reviewed_by: dict[str, set[str]] = {"gpt-6.3-astra": set(), "gemini-4-neon": set()}

    def concurrent_reviewer_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        nonlocal reviewer_in_flight, reviewer_max_concurrent
        assert request.role == "independent_reviewer"
        reviewed_by[request.model].update(
            item["obligation_id"] for row in request.task_input["packages"] for item in row["proof_obligations"]
            if item["supported"])
        with state_lock:
            reviewer_in_flight += 1
            if reviewer_in_flight > reviewer_max_concurrent:
                reviewer_max_concurrent = reviewer_in_flight
            if reviewer_in_flight >= 2:
                reviewer_two.set()
        try:
            reviewer_two.wait(timeout=1.5)
            return _wire_turn_for_outcomes(request, outcome_for_obligation="not_satisfied")
        finally:
            with state_lock:
                reviewer_in_flight -= 1

    reviewer_settings = replace(typed, max_obligations_per_part=8)
    verified = run_batch(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        settings=reviewer_settings,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        fallback_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=concurrent_reviewer_infer,
        independent=True,
        worker_result=val_result["worker"],
        validation_retrieval=val_result["metrics"].get("retrieval"),
        attempt_id="attempt_0001",
        unit_id="verification.independent_review",
    )
    # Part #2 was answered by Astra, so the assessor's model reviews its four obligations.
    assert reviewed_by == {"gpt-6.3-astra": {*supported_ids[:8], *supported_ids[12:]},
                           "gemini-4-neon": set(supported_ids[8:12])}
    assert len(verified["independent_review"]["parts"]) == 3
    assert reviewer_max_concurrent >= 2
    assert verified["terminal_state"] == "succeeded"
    verified_row = verified["results"][0]
    assert verified_row["status"] == "not_satisfied"
    assert verified_row["verification_status"] == "independently_assessed"
    assert verified_row["disagreements"] == []
    assert [ob["obligation"]["obligation_id"] for ob in verified_row["obligations"] if ob["obligation"].get("supported")] == supported_ids

    joined = deterministic_join([applicability], [verified_row])["results"]
    gap_summary = extract_verified_control_gaps(boundary.run_id, "assessment", joined, resolver=boundary.resolver)
    assert gap_summary["verified_gaps_indexed"] == 1

    # 3. Same-run non-whole_job resume reuses all 4 part receipts (3 Carbon + 1 Astra rescue) with 0 model calls!
    reused_calls: list[str] = []
    reused_inv = investigate(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        role="control_assessor",
        profile=worker_profile,
        fallback_profile=reviewer_profile,
        settings=typed,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: reused_calls.append(req.model),  # type: ignore[arg-type,return-value]
        attempt_id="attempt_0002",
    )
    assert reused_calls == []
    assert reused_inv["status"] == "reused"
    assert [p["status"] for p in reused_inv["parts"]] == ["reused", "reused", "reused", "reused"]
    assert [ob["obligation_id"] for ob in reused_inv["proposal"]["results"][0]["obligations"]] == supported_ids

    # 4. Single-part investigate (len(parts) == 1) takes the inline fast-path without instantiating PublicationThreadPoolExecutor.
    def forbid_pool(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("PublicationThreadPoolExecutor must not be instantiated when len(parts) <= 1")

    monkeypatch.setattr(assessment, "PublicationThreadPoolExecutor", forbid_pool)
    single_pkg = deepcopy(packages[0])
    single_pkg["proof_obligations"] = [
        ob for ob in single_pkg["proof_obligations"] if not ob.get("supported")
    ] + [next(ob for ob in single_pkg["proof_obligations"] if ob.get("supported"))]
    single_inv = investigate(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=[single_pkg],
        role="control_assessor",
        profile=worker_profile,
        fallback_profile=reviewer_profile,
        settings=typed,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: _wire_turn_for_outcomes(req, outcome_for_obligation="not_satisfied"),
        attempt_id="attempt_0003",
    )
    assert single_inv["status"] == "succeeded"
    assert len(single_inv["parts"]) == 1


def test_polarity_dissent_independent_confirmation_and_cannot_verify_unresolved_without_pollution(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    boundary, typed, worker_profile, reviewer_profile, batch, packages, applicability = _build_sql_package(
        monkeypatch, tmp_path, function_count=4, safe_functions={2, 3}
    )
    typed = replace(typed, cannot_verify_review_share=1.0)
    supported_ids = [ob["obligation_id"] for ob in packages[0]["proof_obligations"] if ob.get("supported")]
    assert len(supported_ids) == 4
    single_pkg = deepcopy(packages[0])
    single_pkg["proof_obligations"] = [
        single_pkg["proof_obligations"][0],
        *[ob for ob in single_pkg["proof_obligations"] if not ob.get("supported")],
    ]
    oid0 = supported_ids[0]

    def _eval_single(tag: str, worker_verdict: str, reviewer_verdict: str) -> dict[str, Any]:
        sub_root = tmp_path / tag
        sub_guidance = prepare_guidance(ROOT, sub_root, batch, typed.review_flow)
        pkg = deepcopy(single_pkg)
        pkg["guidance"] = sub_guidance["control_assessor"]
        pkg["guidance_by_role"] = sub_guidance
        res = run_batch(
            repository_root=ROOT,
            run_root=sub_root,
            batch=batch,
            packages=[pkg],
            settings=typed,
            worker_profile=worker_profile,
            reviewer_profile=reviewer_profile,
            resolver=boundary.resolver,
            infer=lambda req, **_kw: _wire_turn_for_outcomes(
                req,
                outcome_for_obligation=worker_verdict if req.role == "control_assessor" else reviewer_verdict,
            ),
            independent=True,
            attempt_id="attempt_0001",
        )
        [joined_row] = deterministic_join([applicability], res["results"])["results"]
        return joined_row

    # 1. Opposing concrete polarities ("not_satisfied" vs "satisfied" and "satisfied" vs "not_satisfied") -> "dissent"
    opposing_ns_s = _eval_single("opposing_ns_s", "not_satisfied", "satisfied")
    assert opposing_ns_s["obligations"][0]["disposition"] == "dissent"
    assert opposing_ns_s["verification_status"] == "dissent"
    assert len(opposing_ns_s["disagreements"]) == 1
    assert opposing_ns_s["disagreements"][0]["worker"] == "not_satisfied"
    assert opposing_ns_s["disagreements"][0]["reviewer"] == "satisfied"
    assert extract_verified_control_gaps(boundary.run_id, "assessment", [opposing_ns_s], resolver=boundary.resolver)["verified_gaps_indexed"] == 0

    opposing_s_ns = _eval_single("opposing_s_ns", "satisfied", "not_satisfied")
    assert opposing_s_ns["obligations"][0]["disposition"] == "dissent"
    assert opposing_s_ns["obligations"][0]["final_outcome"] == "cannot_verify"
    assert opposing_s_ns["verification_status"] == "dissent"
    assert len(opposing_s_ns["disagreements"]) == 1

    # 2. Matching concrete verdicts ("not_satisfied", "not_satisfied") -> "independently_assessed"
    confirmed_ns = _eval_single("confirmed_ns", "not_satisfied", "not_satisfied")
    assert confirmed_ns["obligations"][0]["disposition"] == "independently_assessed"
    assert confirmed_ns["verification_status"] == "independently_assessed"
    assert confirmed_ns["disagreements"] == []
    assert confirmed_ns["lead_eligible"] is True
    assert extract_verified_control_gaps(boundary.run_id, "assessment", [confirmed_ns], resolver=boundary.resolver)["verified_gaps_indexed"] == 1

    # 3. Every "cannot_verify" pairing records "unresolved" (never false "dissent"!)
    for tag, w_out, r_out in (
        ("cv_ns_cv", "not_satisfied", "cannot_verify"),
        ("cv_s_cv", "satisfied", "cannot_verify"),
        ("cv_cv_ns", "cannot_verify", "not_satisfied"),
        ("cv_cv_s", "cannot_verify", "satisfied"),
        ("cv_cv_cv", "cannot_verify", "cannot_verify"),
    ):
        row_out = _eval_single(tag, w_out, r_out)
        assert row_out["obligations"][0]["disposition"] == "unresolved", (tag, row_out["obligations"][0])
        assert row_out["verification_status"] == "unresolved", (tag, row_out["verification_status"])
        assert row_out["disagreements"] == [], (tag, row_out["disagreements"])
        assert extract_verified_control_gaps(boundary.run_id, "assessment", [row_out], resolver=boundary.resolver)["verified_gaps_indexed"] == 0

    # 4. Mixed 4-obligation row: confirmed violation + sibling "cannot_verify" stays "independently_assessed" without false "dissent" pollution!
    mixed_root = tmp_path / "mixed_no_pollution"
    mixed_guidance = prepare_guidance(ROOT, mixed_root, batch, typed.review_flow)
    mixed_pkg = deepcopy(packages[0])
    mixed_pkg["guidance"] = mixed_guidance["control_assessor"]
    mixed_pkg["guidance_by_role"] = mixed_guidance
    worker_map = {
        supported_ids[0]: "not_satisfied",
        supported_ids[1]: "not_satisfied",
        supported_ids[2]: "satisfied",
        supported_ids[3]: "cannot_verify",
    }
    reviewer_map = {
        supported_ids[0]: "not_satisfied",
        supported_ids[1]: "cannot_verify",
        supported_ids[2]: "cannot_verify",
        supported_ids[3]: "satisfied",
    }
    mixed_res = run_batch(
        repository_root=ROOT,
        run_root=mixed_root,
        batch=batch,
        packages=[mixed_pkg],
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: _wire_turn_for_outcomes(
            req,
            outcome_for_obligation=worker_map if req.role == "control_assessor" else reviewer_map,
        ),
        independent=True,
        attempt_id="attempt_0001",
    )
    [mixed_joined] = deterministic_join([applicability], mixed_res["results"])["results"]
    supported_disps = [
        ob["disposition"] for ob in mixed_joined["obligations"] if ob["obligation"].get("supported")
    ]
    assert supported_disps == ["independently_assessed", "unresolved", "unresolved", "unresolved"]
    assert mixed_joined["disagreements"] == []
    assert mixed_joined["control_status"] == "not_satisfied"
    assert mixed_joined["verification_status"] == "independently_assessed"
    assert extract_verified_control_gaps(boundary.run_id, "assessment", [mixed_joined], resolver=boundary.resolver)["verified_gaps_indexed"] == 1


def test_gemini_part_cap_preserves_non_gemini_and_smaller_explicit_overrides(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    boundary, typed, worker_profile, reviewer_profile, batch, packages, _app = _build_sql_package(
        monkeypatch, tmp_path, function_count=8
    )
    eight_settings = replace(typed, max_obligations_per_part=8)
    two_settings = replace(typed, max_obligations_per_part=2)

    # Non-Gemini profile keeps max_obligations_per_part = 8 (1 part of 8 obligations).
    astra_inv = investigate(
        repository_root=ROOT,
        run_root=tmp_path / "astra_8",
        batch=batch,
        packages=[{k: v for k, v in packages[0].items() if k not in {"guidance", "guidance_by_role"}}],
        role="control_assessor",
        profile=reviewer_profile,
        settings=eight_settings,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: _wire_turn_for_outcomes(req, outcome_for_obligation="not_satisfied"),
        attempt_id="attempt_0001",
    )
    assert len(astra_inv["parts"]) == 1

    # Gemini profile caps 8 -> 4 (2 parts of 4 obligations).
    gemini_inv = investigate(
        repository_root=ROOT,
        run_root=tmp_path / "gemini_8_to_4",
        batch=batch,
        packages=[{k: v for k, v in packages[0].items() if k not in {"guidance", "guidance_by_role"}}],
        role="control_assessor",
        profile=worker_profile,
        fallback_profile=reviewer_profile,
        settings=eight_settings,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: _wire_turn_for_outcomes(req, outcome_for_obligation="not_satisfied"),
        attempt_id="attempt_0001",
    )
    assert len(gemini_inv["parts"]) == 2

    # Explicit override < 4 (e.g. 2) on Gemini is preserved (4 parts of 2 obligations).
    gemini_two_inv = investigate(
        repository_root=ROOT,
        run_root=tmp_path / "gemini_2",
        batch=batch,
        packages=[{k: v for k, v in packages[0].items() if k not in {"guidance", "guidance_by_role"}}],
        role="control_assessor",
        profile=worker_profile,
        fallback_profile=reviewer_profile,
        settings=two_settings,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: _wire_turn_for_outcomes(req, outcome_for_obligation="not_satisfied"),
        attempt_id="attempt_0001",
    )
    assert len(gemini_two_inv["parts"]) == 4
