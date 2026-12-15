"""Regression tests for ``copilot-prod-hybrid`` OWASP bounds, direct-flow caller context, and 200K batching."""
from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tomllib
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config, profile_override_keys
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.inference import ModelResult
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.jobs.job_owasp_control_assessment.job import _effective_max_batch_size
from appsec_review.owasp_workbench import evidence as owasp_evidence
from appsec_review.owasp_workbench.assessment import accept_obligations, estimate_tokens, prepare_guidance, run_batch
from appsec_review.owasp_workbench.batching import plan_parts
from appsec_review.owasp_workbench.engine import build_finding_packages, deterministic_join, extract_verified_control_gaps
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.scope import Component, SourceFile

ROOT = Path(__file__).resolve().parents[3]


def _hybrid_config():
    return load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")


def _make_boundary(monkeypatch, tmp_path: Path, sources: dict[str, str], *, languages: dict[str, str], max_source_lines: int):
    snapshot = "target-sha256:" + "a" * 64
    run_id = "2026-12-15-9999"
    component = Component("component:0001", ".", "asr:component:" + "b" * 64)
    rows, entities, files = [], {}, []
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

    def indexed(selected_shards, *, kinds=(), limit=1000):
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

    def lookup_entity(identity: str):
        if identity not in entities:
            raise ValueError("outside accepted original records")
        return deepcopy(entities[identity])

    def read_bytes(run_root, target_root, *, target_snapshot, path, sha256: str, native, limit):
        assert run_root == core.run_root and target_root == core.target_root and target_snapshot == snapshot
        raw = encoded[path]
        if len(raw) > limit:
            raise ValueError("source exceeds excerpt verification bound")
        return raw

    monkeypatch.setattr(resolver, "_entity", lookup_entity)
    monkeypatch.setattr(owasp_evidence, "read_source_bytes", read_bytes)
    return SimpleNamespace(resolver=resolver, files=files, entities=entities, scope=scope, run_id=run_id, snapshot=snapshot)


def _build_480_line_economy_cpp() -> str:
    lines: list[str] = [f"// economy module header line {idx}" for idx in range(1, 25)]
    # Line 25..28: storage_host() input-entry helper
    lines.extend([
        'std::string storage_host() {',
        '  const char *raw = std::getenv("CAMERA_STORAGE_HOST");',
        '  return raw ? std::string(raw) : std::string("127.0.0.1");',
        '}',
    ])
    while len(lines) < 304:
        lines.append(f"// intermediate economy accounting helper comment {len(lines) + 1} " + ("x" * 32))
    # Lines 305..314: caller function with outbound HTTP sink at exact line 310!
    lines.extend([
        'bool forward_checkout_post(const std::string &path, const std::string &payload) {',
        '  const std::string host = storage_host();',
        '  if (payload.empty()) {',
        '    return true;',
        '  }',
        '  httplib::Client client(host.c_str(), 8080);',
        '  auto res = client.Post(path.c_str(), payload, "application/json");',
        '  return static_cast<bool>(res);',
        '}',
        '',
    ])
    while len(lines) < 324:
        lines.append(f"// route dispatch preamble line {len(lines) + 1}")
    # Lines 325..480 (156 lines > 120): large entrypoint like src/request.cpp:handle_request
    lines.append("int handle_request(int client_fd, char *buf, size_t cap) {")
    lines.append("  ssize_t n = recv(client_fd, buf, cap, 0);")
    lines.append("  if (n <= 0) { return -1; }")
    while len(lines) < 478:
        lines.append(f"  int stage_{len(lines) + 1} = static_cast<int>(n) + {len(lines)}; (void)stage_{len(lines) + 1};")
    lines.append('  return forward_checkout_post("/v1/checkout", std::string(buf, static_cast<size_t>(n))) ? 200 : 502;')
    lines.append("}")
    assert len(lines) == 480
    assert "std::string storage_host()" in lines[24]
    assert "httplib::Client client" in lines[309]
    text = "\n".join(lines) + "\n"
    assert len(text) > 16_000
    return text


def _build_480_line_identity_py() -> str:
    lines: list[str] = ["import os", "import urllib.request", ""]
    while len(lines) < 24:
        lines.append(f"# identity service configuration note {len(lines) + 1} " + ("y" * 34))
    # Line 25+: route operation and environment host helper
    lines.extend([
        '@app.post("/v1/token/exchange")',
        "def exchange_token(request):",
        '    upstream = os.environ.get("CAMERA_STORAGE_HOST", "127.0.0.1")',
    ])
    while len(lines) < 309:
        lines.append(f"    step_{len(lines) + 1} = len(upstream) + {len(lines)}  # padding " + ("z" * 24))
    # Line 310: outbound HTTP sink inside module
    lines.append('    return urllib.request.urlopen(f"http://{upstream}/internal/exchange", timeout=5).read()')
    while len(lines) < 480:
        lines.append(f"# trailing identity module line {len(lines) + 1} " + ("w" * 34))
    assert len(lines) == 480
    assert lines[24] == '@app.post("/v1/token/exchange")'
    assert "urllib.request.urlopen" in lines[309]
    text = "\n".join(lines) + "\n"
    assert len(text) > 16_000
    return text


def test_copilot_prod_hybrid_resolves_owasp_bounds_and_direct_flow() -> None:
    profile_doc = tomllib.loads((ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8"))
    override_keys = set(profile_override_keys(profile_doc))
    for expected_key in (
        "jobs.job_owasp_control_assessment.settings.review_flow",
        "jobs.job_owasp_control_assessment.settings.max_turns",
        "jobs.job_owasp_control_assessment.settings.max_queries",
        "jobs.job_owasp_control_assessment.settings.max_source_lines",
        "jobs.job_owasp_control_assessment.settings.max_evidence_per_component",
        "jobs.job_owasp_control_assessment.settings.max_subjects_per_control",
    ):
        assert expected_key in override_keys

    config = _hybrid_config()
    owasp_job = config.job("job_owasp_control_assessment")
    typed = owasp_job.typed_settings
    assert isinstance(typed, OwaspSettings)
    assert typed.review_flow is ReviewFlow.DIRECT
    assert typed.max_source_lines >= 600
    assert typed.max_evidence_per_component >= 400
    assert typed.max_subjects_per_control >= 32
    assert typed.max_queries >= 24
    assert typed.max_turns == 4

    resolved_owasp = json.loads(config.resolved_json)["jobs"]["job_owasp_control_assessment"]["settings"]
    assert resolved_owasp["review_flow"] == "direct"
    assert resolved_owasp["model"]["model"] == "gemini-4-carbon"
    assert resolved_owasp["model"]["max_input_tokens"] == 200_000
    assert resolved_owasp["models"]["reviewer"]["model"] == "gpt-6.3-astra"
    assert resolved_owasp["models"]["reviewer"]["max_input_tokens"] == 256_000

    for bad_key, bad_val in (
        ("max_source_lines", "600"),
        ("max_evidence_per_component", True),
        ("max_subjects_per_control", -1),
        ("unlisted_owasp_knob", 10),
    ):
        with pytest.raises(ValueError):
            profile_override_keys({"jobs": {"job_owasp_control_assessment": {"settings": {bad_key: bad_val}}}})


def test_480_line_economy_cpp_and_handle_request_not_truncated_or_omitted_in_direct_flow(
    monkeypatch, tmp_path: Path
) -> None:
    config = _hybrid_config()
    raw_settings = config.job("job_owasp_control_assessment").settings
    typed: OwaspSettings = config.job("job_owasp_control_assessment").typed_settings
    cpp_source = _build_480_line_economy_cpp()
    boundary = _make_boundary(
        monkeypatch,
        tmp_path,
        {"app/src/economy.cpp": cpp_source},
        languages={"app/src/economy.cpp": "C++"},
        max_source_lines=typed.max_source_lines,
    )

    selected, gaps = owasp_evidence.component_evidence(
        boundary.resolver, "component:0001", boundary.files, typed
    )
    assert not any("exceeds max_source_lines" in gap for gap in gaps), gaps
    assert not any("character cap" in gap for gap in gaps), gaps
    assert not any("evidence cap reached" in gap for gap in gaps), gaps

    by_subject = {item["source_subject"]["name"]: item for item in selected}
    assert {"storage_host", "forward_checkout_post", "handle_request"} <= set(by_subject)
    assert by_subject["storage_host"]["reference"]["locator"]["lines"] == [25, 28]
    assert by_subject["handle_request"]["reference"]["locator"]["lines"] == [325, 480]
    assert not by_subject["handle_request"]["truncated"]

    full_file = boundary.resolver.materialize(
        boundary.files[0].identity, component_id="component:0001", locator=None, max_lines=typed.max_source_lines
    )
    assert full_file["reference"]["locator"]["lines"] == [1, 480]
    assert full_file["truncated"] is False
    assert "CAMERA_STORAGE_HOST" in full_file["excerpt"]
    assert "httplib::Client client(host.c_str(), 8080);" in full_file["excerpt"]

    rule = next(item for item in PROCEDURES if item.control == "V1.3.3" and item.language == "c-cpp")
    control_identity = f"{rule.family}:{rule.version}:{rule.control}"
    row = {
        "row_id": "row-v1-3-3",
        "target_id": boundary.snapshot,
        "project_id": "proj-camera",
        "component_id": "component:0001",
        "run_id": boundary.run_id,
        "standard": "ASVS",
        "version": "5.0.0",
        "profile": "L2",
        "control_identity": control_identity,
        "control_id": "V1.3.3",
        "evidence_mode": "static_source",
        "required_tools": ["find", "read_excerpt"],
    }
    control = {
        "control_identity": control_identity,
        "family": "ASVS",
        "id": "V1.3.3",
        "version": "5.0.0",
        "title": "Sanitization and Sandboxing",
        "text": rule.control_text,
    }
    batch = {
        "batch_id": "batch-economy-direct",
        "fingerprint": "f" * 64,
        "row_ids": ["row-v1-3-3"],
        "required_tools": ["find", "read_excerpt"],
        "assignment": {"role": "control_assessor", "persona": "api_web"},
    }
    comp_ref = boundary.resolver.materialize(component_id="component:0001", identity="asr:component:" + "b" * 64)["reference"]
    classifications = [{"component_id": "component:0001", "roles": ["network"], "evidence": [comp_ref], "limitations": []}]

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
            max_evidence_bytes=(int(raw_settings["model"]["max_input_tokens"]) * 4) // 2,
        )
    )
    guidance = prepare_guidance(ROOT, tmp_path, batch, typed.review_flow)
    for pkg in packages:
        pkg["guidance"] = guidance["control_assessor"]
        pkg["guidance_by_role"] = guidance

    pkg_paths_and_spans = [
        (rec.get("source_subject", {}).get("name"), rec["reference"]["locator"]["lines"])
        for rec in packages[0]["evidence_references"]
    ]
    assert ("storage_host", [25, 28]) in pkg_paths_and_spans
    assert ("forward_checkout_post", [305, 313]) in pkg_paths_and_spans

    def direct_wire_infer(request, *, timeout_seconds: int):
        wire_req, codec = encode_request_for_wire(request)
        wire_pkgs = wire_req.task_input["packages"]
        assert len(wire_pkgs) == 1
        wire_obs = wire_pkgs[0]["proof_obligations"]
        obl_payload = []
        for wob in wire_obs:
            decisive = list(wob["decisive_evidence_ids"])
            if wob.get("function") == "storage_host" or "storage_host" in str(wob.get("subject", "")):
                assert len(decisive) >= 2, f"expected primary + caller sink in decisive_evidence_ids, got {wob}"
            obl_payload.append({
                "obligation_id": wob["obligation_id"],
                "outcome": "not_satisfied",
                "rationale": "storage_host reads raw CAMERA_STORAGE_HOST and forward_checkout_post passes it to httplib::Client.",
                "supporting": [],
                "contradictory": decisive,
                "assumptions": [],
                "evidence_requests": [],
                "hypotheses": [{"mechanism": "unvalidated_env_outbound_host", "severity": "medium", "ship_blocking": False}],
                "limitations": [],
            })
        wire_proposal = {
            "schema": "appsec-review/owasp-assessment-turn/1",
            "action": "final",
            "results": [{"row_id": wire_pkgs[0]["row_id"], "obligations": obl_payload}],
        }
        proposal = codec.reconstitute(wire_proposal)
        raw_json = json.dumps(wire_proposal)
        return ModelResult(
            proposal,
            input_tokens=4200,
            output_tokens=320,
            cache_tokens=0,
            raw_response=raw_json,
            served_provider=request.provider,
            served_model=request.model,
        )

    batch_result = run_batch(
        repository_root=ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        settings=typed,
        worker_profile=raw_settings["model"],
        reviewer_profile=raw_settings["models"][typed.reviewer_profile],
        resolver=boundary.resolver,
        infer=direct_wire_infer,
        independent=True,
        attempt_id="attempt_0001",
    )

    verified_row = batch_result["results"][0]
    assert verified_row["status"] == "not_satisfied"
    assert verified_row["verification_status"] == "independently_assessed"
    assert verified_row["disagreements"] == []
    assert verified_row["lead_eligible"] is True

    joined = deterministic_join(
        [{**row, "outcome": "applicable", "assessment_mode": "assessment", "evidence": [comp_ref], "gaps": []}],
        [verified_row],
    )["results"]
    gap_doc = extract_verified_control_gaps(boundary.run_id, "assessment", joined, resolver=boundary.resolver)
    assert gap_doc["verified_gaps_indexed"] == 1
    assert gap_doc["gaps_by_verdict"]["not_satisfied"] == 1


def test_480_line_python_route_module_not_truncated_or_omitted(monkeypatch, tmp_path: Path) -> None:
    typed: OwaspSettings = _hybrid_config().job("job_owasp_control_assessment").typed_settings
    py_source = _build_480_line_identity_py()
    boundary = _make_boundary(
        monkeypatch,
        tmp_path,
        {"app/identity.py": py_source},
        languages={"app/identity.py": "Python"},
        max_source_lines=typed.max_source_lines,
    )

    selected, gaps = owasp_evidence.component_evidence(
        boundary.resolver, "component:0001", boundary.files, typed
    )
    assert gaps == []
    assert len(selected) == 1
    module_ev = selected[0]
    assert module_ev["source_subject"]["kind"] == "module"
    assert module_ev["reference"]["locator"]["lines"] == [1, 480]
    assert module_ev["truncated"] is False

    rule = next(item for item in PROCEDURES if item.control == "V8.2.1" and item.language == "python")
    control = {"family": "ASVS", "version": "5.0.0", "id": "V8.2.1", "text": rule.control_text}
    row = {
        "row_id": "row-v8-2-1",
        "control_identity": "ASVS:5.0.0:V8.2.1",
        "component_id": "component:0001",
        "run_id": boundary.run_id,
        "target_id": boundary.snapshot,
        "evidence_mode": "static_source",
    }
    obligations = instantiate(control, row, selected, max_subjects=typed.max_subjects_per_control)
    supported = [item for item in obligations if item.get("supported")]
    assert len(supported) == 1
    package = {
        "control": control,
        "component": {"component_id": "component:0001"},
        "evidence_references": selected,
        "proof_obligations": obligations,
    }
    proposal = {
        "obligations": [{
            "obligation_id": supported[0]["obligation_id"],
            "subject_id": supported[0]["subject_id"],
            "outcome": "not_satisfied",
            "rationale": "exchange_token executes without any consumer permission guard in module scope.",
            "supporting": [],
            "contradictory": [module_ev["reference"]],
            "assumptions": [],
            "evidence_requests": [],
            "hypotheses": [{"mechanism": "missing_function_level_authz", "severity": "high", "ship_blocking": True}],
            "limitations": [],
        }]
    }
    accepted_obs = accept_obligations(package, proposal, boundary.resolver)
    assert accepted_obs[0]["outcome"] == "not_satisfied"
    assert accepted_obs[0]["gaps"] == []


def test_hybrid_caps_retain_200_subjects_and_32_subjects_per_control(monkeypatch, tmp_path: Path) -> None:
    typed: OwaspSettings = _hybrid_config().job("job_owasp_control_assessment").typed_settings
    cpp_fns: list[str] = []
    for idx in range(32):
        cpp_fns.append(
            f'const char *env_entry_{idx:02d}() {{\n  return std::getenv("CONF_VAR_{idx:02d}");\n}}'
        )
    for idx in range(168):
        cpp_fns.append(
            f"int check_err_{idx:03d}(int v) {{\n  if (v < 0) {{ return -1; }}\n  return v;\n}}"
        )
    sources = {
        f"src/mod_{chunk:02d}.cpp": "\n\n".join(cpp_fns[chunk * 20:(chunk + 1) * 20]) + "\n"
        for chunk in range(10)
    }
    languages = {path: "C++" for path in sources}
    boundary = _make_boundary(
        monkeypatch, tmp_path, sources, languages=languages, max_source_lines=typed.max_source_lines
    )

    selected, gaps = owasp_evidence.component_evidence(
        boundary.resolver, "component:0001", boundary.files, typed
    )
    assert len(selected) == 200
    assert not any("complete recognized subjects omitted" in gap for gap in gaps), gaps

    rule = next(item for item in PROCEDURES if item.control == "V1.3.3" and item.language == "c-cpp")
    control = {"family": "ASVS", "version": "5.0.0", "id": "V1.3.3", "text": rule.control_text}
    row = {
        "row_id": "row-32",
        "control_identity": "ASVS:5.0.0:V1.3.3",
        "component_id": "component:0001",
        "run_id": boundary.run_id,
        "target_id": boundary.snapshot,
        "evidence_mode": "static_source",
    }
    obligations = instantiate(control, row, selected, max_subjects=typed.max_subjects_per_control)
    supported = [item for item in obligations if item.get("supported")]
    assert len(supported) == 32
    assert not any("omitted by max_subjects_per_control" in str(item.get("reason", "")) for item in obligations)


def test_hybrid_batch_sizing_and_part_planning_respect_200k_input_tokens() -> None:
    config = _hybrid_config()
    raw_settings = config.job("job_owasp_control_assessment").settings
    typed: OwaspSettings = config.job("job_owasp_control_assessment").typed_settings
    budget = int(raw_settings["model"]["max_input_tokens"])
    assert budget == 200_000

    effective_batch = _effective_max_batch_size(raw_settings)
    assert 1 <= effective_batch <= int(raw_settings["max_batch_size"])

    # Build a synthetic worst-case 12-package batch where each package cites heavy 480-line excerpts
    # so the unsplit batch exceeds 200,000 tokens and verify plan_parts splits cleanly below 200,000.
    heavy_excerpt = "\n".join(
        f"  const char *line_{line_no:03d} = getenv(\"HEAVY_INPUT_{line_no:03d}\"); // " + ("p" * 80)
        for line_no in range(1, 481)
    )
    packages = []
    for pkg_idx in range(12):
        ev_refs = []
        obls = []
        for sub_idx in range(3):
            ev_id = f"ev-{pkg_idx:02d}-{sub_idx:02d}"
            src_id = f"asr:source_file:{pkg_idx:02d}{sub_idx:02d}" + ("0" * 60)
            ref = {
                "schema": "appsec-review/owasp-evidence-reference/1",
                "run_id": "2026-12-15-9999",
                "target_snapshot": "target-sha256:" + "a" * 64,
                "component_id": "component:0001",
                "build_unit_id": None,
                "environment": "unestablished",
                "source_identity": src_id,
                "entity_kind": "source_file",
                "publication": {"manifest_sha256": "d" * 64, "index": "source", "shard_id": "default", "sha256": "c" * 64},
                "locator": {"kind": "source", "path": f"src/heavy_{pkg_idx}_{sub_idx}.cpp", "file_sha256": "e" * 64, "lines": [1, 480], "source_custody": None},
                "content_sha256": "f" * 64,
            }
            ev_refs.append({
                "evidence_id": ev_id,
                "reference": ref,
                "category": "source",
                "excerpt": heavy_excerpt,
                "redaction": {"rule": "secret-redaction/1", "applied": False},
                "truncated": False,
                "limitations": [],
                "source_subject": {"kind": "function", "name": f"fn_{pkg_idx}_{sub_idx}", "lines": [1, 480], "language": "c-cpp", "complete": True, "outside_lines": 0},
            })
            obls.append({
                "obligation_id": f"row-{pkg_idx:02d}:obl-{sub_idx:02d}",
                "subject_id": f"{pkg_idx:02d}{sub_idx:02d}" + ("1" * 60),
                "supported": True,
                "material": True,
                "evidence_ids": [ev_id],
                "subject": {"language": "c-cpp", "name": f"input entry in fn_{pkg_idx}_{sub_idx}", "locator": ref["locator"]},
            })
        packages.append({
            "schema": "appsec-review/finding-package/1",
            "row_id": f"row-{pkg_idx:02d}",
            "batch_id": "batch-heavy",
            "package_id": f"pkg-{pkg_idx:02d}",
            "control": {"identity": "ASVS:5.0.0:V1.3.3", "id": "V1.3.3", "family": "ASVS", "version": "5.0.0", "title": "Input", "text": "Verify input."},
            "component": {"target_id": "t", "project_id": "p", "component_id": "component:0001", "roles": ["network"], "evidence": []},
            "evidence_references": ev_refs,
            "proof_obligations": obls,
            "routing_context": [],
            "graph_context": [],
            "limitations": [],
        })

    parts = plan_parts(
        packages,
        estimate=lambda view: estimate_tokens(view) + 4096,
        budget=budget,
        max_supported_obligations=typed.max_obligations_per_part,
    )
    assert len(parts) > 1
    for part in parts:
        assert part.dispatch is True
        assert part.estimate <= budget
        supported_in_part = sum(
            1 for pkg in part.packages for ob in pkg["proof_obligations"] if ob.get("supported")
        )
        assert 1 <= supported_in_part <= typed.max_obligations_per_part
