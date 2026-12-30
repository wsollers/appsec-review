"""Focused unit regressions for OWASP Carbon->Astra timeout rescue, subject-scoped package context slimming, and Dagster cell worker clamping."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import tomllib
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config import load_config
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.jobs.artifacts import OWASP_CONTROL_GAPS, OWASP_DOCUMENTS, OWASP_MODEL_RECEIPTS, OWASP_WORKBENCH
from appsec_review.jobs.job_owasp_control_assessment import job as owasp_job
from appsec_review.owasp_workbench import build_finding_packages, deterministic_join
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA, investigate, prepare_guidance, run_batch
from appsec_review.owasp_workbench.engine import batch_requires_independent_review, extract_verified_control_gaps
from appsec_review.owasp_workbench.obligations import PROCEDURES
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile
from appsec_review.storage import canonical_json

ROOT = Path(__file__).resolve().parents[3]
PRODUCES = (OWASP_MODEL_RECEIPTS, OWASP_WORKBENCH, OWASP_DOCUMENTS, OWASP_CONTROL_GAPS)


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
    run_id = "2026-12-16-0099"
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


def _wire_adverse_result(request: Any) -> ModelResult:
    wire_req, codec = encode_request_for_wire(request)
    wire_rows = []
    for wpkg in wire_req.task_input["packages"]:
        obl_items = []
        for wob in wpkg["proof_obligations"]:
            obl_items.append({
                "obligation_id": wob["obligation_id"],
                "outcome": "not_satisfied",
                "rationale": f"{request.role} ({request.model}) confirmed unparameterized SQL concatenation.",
                "supporting": [],
                "contradictory": list(wob["decisive_evidence_ids"])[:1],
                "assumptions": [],
                "evidence_requests": [],
                "hypotheses": [{"mechanism": "sql_string_concatenation", "severity": "high", "ship_blocking": True}],
                "limitations": [],
            })
        wire_rows.append({"row_id": wpkg["row_id"], "obligations": obl_items})
    wire_proposal = {"schema": TURN_SCHEMA, "action": "final", "results": wire_rows}
    proposal = codec.reconstitute(wire_proposal)
    return ModelResult(
        proposal,
        input_tokens=1800,
        output_tokens=220,
        cache_tokens=0,
        raw_response=json.dumps(wire_proposal),
        served_provider=request.provider,
        served_model=request.model,
    )


def test_copilot_prod_hybrid_sets_owasp_control_assessor_reasoning_to_medium() -> None:
    profile_doc = tomllib.loads((ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8"))
    owasp_profile = profile_doc["jobs"]["job_owasp_control_assessment"]["settings"]
    assert owasp_profile["model"]["model"] == "gemini-4-neon"
    assert owasp_profile["model"]["reasoning"] == "medium"
    assert owasp_profile["models"]["reviewer"]["model"] == "gpt-6.3-astra"
    assert owasp_profile["models"]["reviewer"]["reasoning"] == "high"

    config = _hybrid_config()
    resolved_owasp = json.loads(config.resolved_json)["jobs"]["job_owasp_control_assessment"]["settings"]
    assert resolved_owasp["model"]["reasoning"] == "medium"
    assert resolved_owasp["models"]["reviewer"]["reasoning"] == "high"
    typed = config.job("job_owasp_control_assessment").typed_settings
    assert isinstance(typed, OwaspSettings)
    assert typed.review_flow is ReviewFlow.DIRECT


def test_control_assessor_dual_timeout_rescues_onto_astra_and_verifies_not_satisfied_blindly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    config = _hybrid_config()
    raw_settings = deepcopy(dict(config.job("job_owasp_control_assessment").settings))
    typed: OwaspSettings = config.job("job_owasp_control_assessment").typed_settings
    worker_profile = dict(raw_settings["model"])
    reviewer_profile = dict(raw_settings["models"][typed.reviewer_profile])
    assert (worker_profile["model"], worker_profile["retries"]) == ("gemini-4-neon", 2)
    assert reviewer_profile["model"] == "gpt-6.3-astra"

    boundary = _make_boundary(
        monkeypatch,
        tmp_path,
        {
            "app/catalog.py": (
                "def get_wallet(db, user_id):\n"
                "    return db.execute('SELECT balance FROM wallets WHERE uid = ' + user_id)\n\n"
                "def get_profile(db, handle):\n"
                "    return db.execute('SELECT bio FROM profiles WHERE handle = ' + handle)\n"
            )
        },
        languages={"app/catalog.py": "Python"},
        max_source_lines=typed.max_source_lines,
    )
    selected, gaps = owasp_evidence.component_evidence(
        boundary.resolver, "component:0001", boundary.files, typed
    )
    assert gaps == []

    rule = next(item for item in PROCEDURES if item.control == "V1.2.4" and item.language == "python")
    control_identity = f"{rule.family}:{rule.version}:{rule.control}"
    comp_ref = boundary.resolver.materialize(boundary.component.identity, component_id="component:0001")["reference"]
    row = {
        "row_id": "row-sql-rescue",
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
        "batch_id": "batch-rescue-01",
        "fingerprint": "1" * 64,
        "row_ids": ["row-sql-rescue"],
        "required_tools": ["find", "read_excerpt"],
        "assignment": {"role": "control_assessor", "persona": "api_web"},
    }
    classifications = [{"component_id": "component:0001", "roles": ["application_api_server"], "evidence": [comp_ref], "limitations": []}]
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

    observed_requests: list[Any] = []

    def timeout_carbon_succeed_astra(request: Any, *, timeout_seconds: int) -> ModelResult:
        observed_requests.append(request)
        if request.role == "control_assessor" and str(request.model).startswith("gemini-"):
            raise ModelTimeout("Copilot call timed out")
        assert request.model == ("gpt-6.3-astra" if request.role == "control_assessor" else "gemini-4-neon")
        assert request.transcript == ()
        assert "worker" not in request.task_input
        return _wire_adverse_result(request)

    # 1. Validation step (independent=False): Gemini fails initial + retry -> rescues onto Astra!
    val_result = run_batch(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=timeout_carbon_succeed_astra,
        independent=False,
        attempt_id="attempt_0001",
    )
    assert val_result["terminal_state"] == "succeeded"
    assert val_result["worker"]["status"] == "succeeded"
    assert val_result["worker"]["proposal"] is not None
    assert len(observed_requests) == 4
    assert [(req.model, req.reasoning) for req in observed_requests] == [
        ("gemini-4-neon", "medium"),
        ("gemini-4-neon", "low"),
        ("gemini-4-hydrogen", "high"),
        ("gpt-6.3-astra", "high"),
    ]
    assert observed_requests[3].cell_id.endswith(":rescue")
    assert [att["outcome"] for att in val_result["worker"]["attempts"]] == ["timeout", "timeout", "timeout", "succeeded"]
    assert val_result["worker"]["attempts"][3].get("rescue") is True
    assert batch_requires_independent_review(val_result) is True

    # 2. The rescue wrote the answer on the reviewer's model, so the assessor's model reviews it, blinded.
    verified_batch = run_batch(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=timeout_carbon_succeed_astra,
        independent=True,
        worker_result=val_result["worker"],
        validation_retrieval=val_result["metrics"].get("retrieval"),
        attempt_id="attempt_0001",
        unit_id="verification.independent_review",
    )
    assert len(observed_requests) == 5
    rescue_req, reviewer_req = observed_requests[3], observed_requests[4]
    assert rescue_req.role == "control_assessor"
    assert reviewer_req.role == "independent_reviewer"
    assert rescue_req.guidance_bundle_sha256 != reviewer_req.guidance_bundle_sha256
    assert rescue_req.cell_id != reviewer_req.cell_id
    rescue_sha = val_result["worker"]["attempts"][3]["request_sha256"]
    reviewer_sha = verified_batch["independent_review"]["attempts"][0]["request_sha256"]
    assert rescue_sha != reviewer_sha

    assert verified_batch["terminal_state"] == "succeeded"
    verified_row = verified_batch["results"][0]
    assert verified_row["status"] == "not_satisfied"
    assert verified_row["execution_completion"] == "succeeded"
    assert verified_row["verification_status"] == "independently_assessed"
    assert verified_row["disagreements"] == []
    assert verified_row["lead_eligible"] is True
    assert not any("timeout" in g.lower() or g.startswith(("worker:", "reviewer:")) for g in verified_row["gaps"])

    joined = deterministic_join(
        [{**row, "outcome": "applicable", "assessment_mode": "assessment", "evidence": [comp_ref], "gaps": []}],
        [verified_row],
    )["results"]
    gap_doc = extract_verified_control_gaps(boundary.run_id, "assessment", joined, resolver=boundary.resolver)
    assert gap_doc["verified_gaps_indexed"] == 1

    # 3. Also verify multi-part rescue (Part 0 succeeds on Gemini, Part 1 times out twice on Gemini -> Astra rescues Part 1)
    split_settings = replace(typed, max_obligations_per_part=1)
    multi_pkg = deepcopy(packages[0])
    second_ob = deepcopy(multi_pkg["proof_obligations"][0])
    second_ob["obligation_id"] = "row-sql-rescue:second"
    second_ob["subject_id"] = "2" * 64
    multi_pkg["proof_obligations"] = [multi_pkg["proof_obligations"][0], second_ob]

    part_calls: list[tuple[str, str]] = []

    def part1_timeout_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        part_calls.append((request.model, request.cell_id))
        if str(request.model).startswith("gemini-") and ":part1" in request.cell_id:
            raise ModelTimeout("Part 1 timed out on Gemini")
        return _wire_adverse_result(request)

    multi_inv = investigate(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=[multi_pkg],
        role="control_assessor",
        profile=worker_profile,
        fallback_profile=reviewer_profile,
        settings=split_settings,
        resolver=boundary.resolver,
        infer=part1_timeout_infer,
        attempt_id="attempt_0002",
    )
    assert multi_inv["status"] == "succeeded"
    assert multi_inv["proposal"] is not None
    returned_ob_ids = {ob["obligation_id"] for ob in multi_inv["proposal"]["results"][0]["obligations"]}
    assert returned_ob_ids == {multi_pkg["proof_obligations"][0]["obligation_id"], "row-sql-rescue:second"}
    assert [m for m, _ in part_calls] == [
        "gemini-4-neon",      # part0 succeeds
        "gemini-4-neon",      # part1 retry 0 (medium) timeout
        "gemini-4-neon",      # part1 retry 1 (low) timeout
        "gemini-4-hydrogen",  # part1 retry 2 (high) failover timeout
        "gpt-6.3-astra",      # part1 rescue succeeds (1 attempt, 0 retries)
    ]

    # 4. Same-run non-whole_job resume reuses the verified rescue receipt without re-timing-out on Carbon
    reuse_calls: list[str] = []
    reused_batch = run_batch(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=lambda req, **_kw: reuse_calls.append(req.model),  # type: ignore[arg-type,return-value]
        independent=True,
        attempt_id="attempt_0003",
    )
    assert reuse_calls == []
    assert reused_batch["worker"]["status"] == "reused"
    assert reused_batch["independent_review"]["status"] == "reused"
    assert reused_batch["terminal_state"] == "succeeded"

    # 5. In a fresh run, if fallback ALSO times out, rescue executes 1 attempt (0 retries) and seals failed
    exhausted_root = tmp_path / "exhausted_run"
    exhausted_guidance = prepare_guidance(ROOT, exhausted_root, batch, typed.review_flow)
    exhausted_pkgs = deepcopy(packages)
    for epkg in exhausted_pkgs:
        epkg["guidance"] = exhausted_guidance["control_assessor"]
        epkg["guidance_by_role"] = exhausted_guidance
    both_timeout_calls: list[str] = []

    def always_timeout_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        both_timeout_calls.append(request.model)
        raise ModelTimeout("Both Carbon and Astra timed out")

    exhausted = run_batch(
        repository_root=ROOT,
        run_root=exhausted_root,
        batch=batch,
        packages=exhausted_pkgs,
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=always_timeout_infer,
        independent=True,
        attempt_id="attempt_0001",
    )
    assert both_timeout_calls == ["gemini-4-neon", "gemini-4-neon", "gemini-4-hydrogen", "gpt-6.3-astra"]
    assert exhausted["terminal_state"] == "failed"
    assert exhausted["worker"]["proposal"] is None
    assert exhausted["independent_review"]["status"] == "not_dispatched"
    assert exhausted["results"][0]["status"] == "cannot_verify"

    # 6. The rescue is for timeouts: a refusal that every fallback model repeats doesn't go on to it
    refused_calls: list[str] = []

    def always_refuse_infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        refused_calls.append(request.model)
        raise ProviderError("The response was blocked by content filtering.", retryable=False, code="content_filter")

    refused = run_batch(
        repository_root=ROOT,
        run_root=exhausted_root,
        batch=batch,
        packages=exhausted_pkgs,
        settings=typed,
        worker_profile=worker_profile,
        reviewer_profile=reviewer_profile,
        resolver=boundary.resolver,
        infer=always_refuse_infer,
        independent=True,
        attempt_id="attempt_0002",
    )
    assert refused_calls == ["gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "claude-opus-5.5"]
    assert (refused["terminal_state"], refused["results"][0]["status"]) == ("failed", "cannot_verify")
    assert ("worker: ProviderError: no model answered: refused by gemini-4-neon, gemini-helium, "
            "gemini-4-hydrogen, claude-opus-5.5") in refused["results"][0]["gaps"]


def test_subject_scoped_context_slims_multi_batch_finding_packages_and_retains_subject_records(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    sources = {
        f"svc/mod_{idx:02d}.py": (
            f"def route_{idx:02d}(db, param):\n"
            f"    return db.execute('SELECT * FROM tbl_{idx:02d} WHERE k = ' + param)\n"
        )
        for idx in range(12)
    }
    languages = {path: "Python" for path in sources}
    boundary = _make_boundary(monkeypatch, tmp_path, sources, languages=languages)
    typed = _hybrid_config().job("job_owasp_control_assessment").typed_settings
    selected, gaps = owasp_evidence.component_evidence(
        boundary.resolver, "component:0001", boundary.files, typed
    )
    assert gaps == []

    classifying_tags = [
        {
            "identity": f"asr:tag_assignment:cls-{idx:04d}",
            "kind": "tag_assignment",
            "index": "tags",
            "name": tag,
            "tag": tag,
            "basis": "derived" if tag.startswith("target:") else "declared",
            "classifies_component": True,
            "subject": {"kind": "component", "component_id": "component:0001", "logical_id": boundary.component.identity},
            "evidence": [],
            "context": {"family": "code_facts"},
            "usage": "routing_only",
        }
        for idx, tag in enumerate(("target:web-api", "mechanism:http", "role:auth", "role:storage"))
    ]
    heavy_prov = {
        "graph_producer": {"name": "codeql-export", "export_pack_sha256": "e" * 64, "rule_version": "graph-normalize/2"},
        "graph_upstream": [{"index": "codeql-graph-export", "sha256": "f" * 64, "shard_id": "unit:sink_sites"}],
        "index_producer": {"job": "job_code_graph_index", "scope_id": "codeql-unit-heavy", "note": "p" * 400},
    }
    span_tags = []
    graph_records = []
    for f_idx in range(20):
        fpath = f"svc/mod_{f_idx:02d}.py" if f_idx < 12 else f"cpp/unmapped_{f_idx:02d}.cpp"
        flang = "python" if f_idx < 12 else "cpp"
        fn_name = f"route_{f_idx:02d}" if f_idx < 12 else f"native_fn_{f_idx:02d}"
        sym_id = f"asr:symbol:{f_idx:064x}"
        sink_id = f"asr:sink_site:{f_idx:064x}"
        for sub in range(12):
            line_no = 2 if sub == 0 else 50 + sub * 10
            span_tags.append({
                "identity": f"asr:tag_assignment:{f_idx:02d}-{sub:02d}",
                "assignment_id": f"tag:{f_idx:02d}-{sub:02d}",
                "kind": "tag_assignment",
                "index": "tags",
                "name": "func:storage:sql",
                "tag": "func:storage:sql",
                "basis": "invoked",
                "classifies_component": False,
                "subject": {"kind": "source_span", "component_id": "component:0001", "path": fpath},
                "evidence": [{
                    **heavy_prov,
                    "path": fpath,
                    "span": {"start_line": line_no, "end_line": line_no},
                    "location": {"path": fpath, "start_line": line_no, "end_line": line_no, "file_sha256": "1" * 64},
                }],
                "context": {"family": "code_facts"},
                "usage": "routing_only",
            })
        graph_records.extend([
            {
                "identity": sink_id,
                "kind": "sink_site",
                "index": "graph",
                "usage": "routing_only",
                "evidence": [],
                "context": {
                    "family": "sink_site",
                    "scope": {"language": flang, "scope_id": f"scope-{flang}"},
                    "result": {
                        "enclosing_function": {"display": fn_name, "symbol": sym_id},
                        "operand": {"location": {"path": fpath, "start_line": 2, "end_line": 2, "file_sha256": "1" * 64}},
                        "detail": "g" * 300,
                    },
                },
            },
            {
                "identity": f"asr:guard_fact:{f_idx:064x}",
                "kind": "guard_fact",
                "index": "graph",
                "usage": "routing_only",
                "evidence": [],
                "context": {
                    "family": "guard_fact",
                    "scope": {"language": flang},
                    "result": {"sink": {"sink_class": "sql", "sink_site": sink_id}, "detail": "g" * 300},
                },
            },
            {
                "identity": f"asr:call_site:caller-{f_idx:064x}",
                "kind": "call_site",
                "index": "graph",
                "usage": "routing_only",
                "evidence": [],
                "context": {
                    "family": "call_site",
                    "scope": {"language": flang},
                    "result": {
                        "caller": {"display": f"dispatch_{f_idx:02d}", "symbol": f"asr:symbol:caller-{f_idx:056x}"},
                        "callee": {"display": fn_name, "symbol": sym_id},
                        "detail": "g" * 300,
                    },
                },
            },
            *(
                [
                    {
                        "identity": f"asr:noise:{f_idx:02d}:{n_idx:02d}",
                        "kind": "call_site",
                        "index": "graph",
                        "usage": "routing_only",
                        "evidence": [],
                        "context": {
                            "family": "call_site",
                            "scope": {"language": "cpp"},
                            "result": {
                                "caller": {"display": f"unrelated_cpp_{f_idx}_{n_idx}", "symbol": None},
                                "callee": {"display": "memcpy", "symbol": None},
                                "detail": "n" * 400,
                            },
                        },
                    }
                    for n_idx in range(9)
                ]
            ),
        ])

    comp_ref = boundary.resolver.materialize(boundary.component.identity, component_id="component:0001")["reference"]
    classification = {
        "component_id": "component:0001",
        "roles": ["application_api_server", "storage"],
        "evidence": [comp_ref],
        "routing_context": [*classifying_tags, *span_tags],
        "graph_context": graph_records,
        "limitations": [],
    }

    rule = next(item for item in PROCEDURES if item.control == "V1.2.4" and item.language == "python")
    control_id = f"{rule.family}:{rule.version}:{rule.control}"
    control = {
        "control_identity": control_id,
        "family": "ASVS",
        "id": "V1.2.4",
        "version": "5.0.0",
        "title": "SQL",
        "text": rule.control_text,
    }

    unscoped_batches: dict[str, list[dict[str, Any]]] = {}
    scoped_batches: dict[str, list[dict[str, Any]]] = {}
    for idx in range(12):
        target_path = f"svc/mod_{idx:02d}.py"
        ev_for_mod = [ev for ev in selected if ev["reference"]["locator"]["path"] == target_path]
        row = {
            "row_id": f"row-{idx:02d}",
            "target_id": boundary.snapshot,
            "project_id": "proj-1",
            "component_id": "component:0001",
            "run_id": boundary.run_id,
            "standard": "ASVS",
            "version": "5.0.0",
            "profile": "L2",
            "control_identity": control_id,
            "control_id": "V1.2.4",
            "evidence_mode": "static_source",
            "required_tools": ["find", "read_excerpt"],
        }
        batch = {
            "batch_id": f"batch-{idx:02d}",
            "row_ids": [row["row_id"]],
            "required_tools": ["find", "read_excerpt"],
            "assignment": {"role": "control_assessor", "persona": "api_web"},
        }
        raw_pkgs = list(
            build_finding_packages(
                batch,
                [row],
                [control],
                [classification],
                ev_for_mod,
                retrieval_manifest={"sha256": boundary.scope.manifest_sha256},
                assessment_mode="assessment",
                max_subjects=8,
                max_evidence=400,
                max_evidence_bytes=200_000,
            )
        )
        unscoped_batches[batch["batch_id"]] = raw_pkgs
        scoped_batches[batch["batch_id"]] = [owasp_job.scope_package_context(p) for p in raw_pkgs]

    unscoped_bytes = len(canonical_json({"schema": "appsec-review/finding-package-set/1", "batches": unscoped_batches}))
    scoped_bytes = len(canonical_json({"schema": "appsec-review/finding-package-set/1", "batches": scoped_batches}))
    assert scoped_bytes * 8 < unscoped_bytes, f"expected >8x slimming, got {unscoped_bytes} -> {scoped_bytes}"

    for idx in range(12):
        pkg = scoped_batches[f"batch-{idx:02d}"][0]
        rc_ids = {r["identity"] for r in pkg["routing_context"]}
        gc_ids = {g["identity"] for g in pkg["graph_context"]}
        assert {r["identity"] for r in classifying_tags} <= rc_ids
        assert f"asr:tag_assignment:{idx:02d}-00" in rc_ids
        other_idx = (idx + 1) % 12
        assert f"asr:tag_assignment:{other_idx:02d}-00" not in rc_ids
        assert f"asr:sink_site:{idx:064x}" in gc_ids
        assert f"asr:guard_fact:{idx:064x}" in gc_ids
        assert f"asr:call_site:caller-{idx:064x}" in gc_ids
        assert not any(gid.startswith("asr:noise:") for gid in gc_ids)

    unmapped_priority_gc = [
        {
            "identity": f"asr:priority:{idx:04d}",
            "kind": "priority_item",
            "index": "priority",
            "usage": "routing_only",
            "context": {"rank": 100 - idx, "score": float(idx)},
        }
        for idx in range(80)
    ]
    sample_pkg = deepcopy(unscoped_batches["batch-00"][0])
    sample_pkg["routing_context"] = list(classifying_tags)
    sample_pkg["graph_context"] = unmapped_priority_gc
    fallback_pkg = owasp_job.scope_package_context(sample_pkg)
    assert len(fallback_pkg["graph_context"]) == 32
    assert fallback_pkg["graph_context"][0]["identity"] == "asr:priority:0079"
    assert len(fallback_pkg["graph_context"]) <= owasp_job.FALLBACK_CONTEXT_ROWS

    # Also verify the batching.build_packages job unit writes slimmed finding-packages.json on disk
    from appsec_review.owasp_workbench import load_catalogs, select_profiles
    raw_cfg = deepcopy(dict(_hybrid_config().job("job_owasp_control_assessment").settings))
    catalogs = load_catalogs(ROOT, raw_cfg["standards"])
    selection = select_profiles(catalogs, asvs_level=2, masvs_profile="L2")
    unit_rows = []
    unit_batches = []
    for idx in range(12):
        r = {
            "row_id": f"row-{idx:02d}",
            "target_id": boundary.snapshot,
            "project_id": "proj-1",
            "component_id": "component:0001",
            "run_id": boundary.run_id,
            "standard": "ASVS",
            "version": "5.0.0",
            "profile": "L2",
            "control_identity": control_id,
            "control_id": "V1.2.4",
            "evidence_mode": "static_source",
            "required_tools": ["find", "read_excerpt"],
        }
        b = {
            "batch_id": f"batch-{idx:02d}",
            "row_ids": [r["row_id"]],
            "required_tools": ["find", "read_excerpt"],
            "assignment": {"role": "control_assessor", "persona": "api_web"},
        }
        unit_rows.append(r)
        unit_batches.append(b)
    unit_outputs = {
        "standards_selection.select_profiles": {"selection": selection},
        "characterization.load_inputs": {
            "evidence": selected,
            "retrieval_manifest": {"sha256": boundary.scope.manifest_sha256},
            "assessment_mode": "assessment",
        },
        "characterization.classify_components": {"classifications": [classification]},
        "applicability.build_matrix": {"rows": unit_rows},
        "batching.partition_work": {"work": {"batches": unit_batches}},
    }

    def _out_file(art: Any, name: str = "") -> Path:
        d = tmp_path / "unit_out" / art.name
        d.mkdir(parents=True, exist_ok=True)
        return d / name if name else d

    pkg_unit = SimpleNamespace(
        job=SimpleNamespace(
            config=SimpleNamespace(settings=raw_cfg),
            repository_root=ROOT,
            run_root=tmp_path,
            attempt_root=tmp_path / "attempts" / "attempt_0001",
            attempt_id="attempt_0001",
            output_file=_out_file,
        ),
        unit_id="batching.build_packages",
        output=unit_outputs.__getitem__,
    )
    pkg_handler = next(u.handler for u in owasp_job.build_job().units if u.unit_id == "batching.build_packages")
    pkg_res = pkg_handler(pkg_unit)
    written_fp = tmp_path / pkg_res["artifact"]["path"]
    parsed_fp = json.loads(written_fp.read_text(encoding="utf-8"))
    unscoped_rc_gc = sum(
        len(canonical_json(pkg["routing_context"])) + len(canonical_json(pkg["graph_context"]))
        for pkgs in unscoped_batches.values()
        for pkg in pkgs
    )
    written_rc_gc = sum(
        len(canonical_json(pkg["routing_context"])) + len(canonical_json(pkg["graph_context"]))
        for pkgs in parsed_fp["batches"].values()
        for pkg in pkgs
    )
    assert written_rc_gc * 5 < unscoped_rc_gc, f"expected >5x rc+gc slimming in finding-packages.json, got {unscoped_rc_gc} -> {written_rc_gc}"
    assert all(
        not any(g["identity"].startswith("asr:noise:") for g in parsed_fp["batches"][f"batch-{idx:02d}"][0]["graph_context"])
        for idx in range(12)
    )


def test_an_explicit_worker_count_fixes_the_call_threads_of_a_dagster_cell(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests.unit.owasp_workbench.test_owasp_dynamic_batches_and_parallel_reviewer import (
        _build_turn_response,
        _make_unit,
        _prepare_batches_and_context,
    )

    observed_limits: list[int | None] = []
    real_pool = owasp_job._part_pool

    def spy_pool(limit: int | None, prefix: str) -> Any:
        observed_limits.append(limit)
        return real_pool(limit, prefix)

    monkeypatch.setattr(owasp_job, "_part_pool", spy_pool)
    outcome_by_batch = {f"batch-{pos:02d}": "cannot_verify" for pos in range(6)}

    ctx, outputs, _batches, boundary = _prepare_batches_and_context(
        monkeypatch,
        tmp_path / "dagster_clamp",
        batch_count=6,
        review_flow="direct",
        orchestration={"system": "dagster"},
        compact_guidance=True,
    )
    monkeypatch.setattr(owasp_job, "_resolver", lambda _u, _r=boundary.resolver: _r)

    built = owasp_job.build_job(
        infer=lambda req, **_kw: _build_turn_response(req, outcome_by_batch=outcome_by_batch),
        max_workers=12,
    )
    handlers = {u.unit_id: u.handler for u in built.units}
    res = handlers["validation.cell_01"](_make_unit(ctx, "validation.cell_01", outputs))
    assert res["failed_batch_count"] == 0
    # One pool for the assessor's model, one for the early reviews on the reviewer's model.
    assert observed_limits == [owasp_job.DEFAULT_DYNAMIC_POOL_WORKERS] * 2
