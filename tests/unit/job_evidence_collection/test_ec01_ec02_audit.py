"""Focused audit regressions for EC-01 (all 20 native scanner adapters) and EC-02/EC-03."""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
import hashlib
from itertools import permutations
import json
from pathlib import Path
import random
import sqlite3

import pytest

from appsec_review.jobs.job_evidence_collection import job as ec_job
from appsec_review.jobs.job_evidence_collection.adapters import ADAPTERS
from appsec_review.jobs.job_evidence_collection.evidence import (
    EvidenceBounds,
    build_envelope,
    corroborate_sast_records,
)
from appsec_review.provenance import json_selector, retain_native_output, select_native
from appsec_review.runtime.units import Unit, UnitExecutor
from appsec_review.storage import canonical_json

from .support import FakeExecutor, ROOT, attempt_scope, make_unit_context


EXPECTED_TOOLS = (
    "tool-blint",
    "tool-checkov",
    "tool-cppcheck",
    "tool-gitleaks",
    "tool-gosec",
    "tool-grype",
    "tool-hadolint",
    "tool-mobsfscan",
    "tool-opengrep",
    "tool-osv-scanner",
    "tool-phpcs",
    "tool-phpstan",
    "tool-pmd",
    "tool-psalm",
    "tool-semgrep",
    "tool-shellcheck",
    "tool-spotbugs",
    "tool-syft",
    "tool-trivy",
    "tool-zizmor",
)


def test_all_twenty_registered_adapters_are_accounted_for() -> None:
    assert tuple(sorted(ADAPTERS)) == EXPECTED_TOOLS


@pytest.mark.parametrize("tool_id", EXPECTED_TOOLS)
@pytest.mark.parametrize(
    "bad_kind,payload",
    [
        ("empty_bytes", b""),
        ("empty_object", b"{}"),
        ("error_object", b'{"error":"scanner failed"}'),
        ("truncated", b'{"results":[{"id":'),
        ("nan_constant", b"[NaN]"),
    ],
)
def test_ec01_malformed_and_error_documents_never_parse_as_clean_zero_findings(
    tool_id: str, bad_kind: str, payload: bytes
) -> None:
    if tool_id in {"tool-cppcheck", "tool-spotbugs"} and bad_kind == "truncated":
        payload = b"<BugCollection><BugInstance" if tool_id == "tool-spotbugs" else b"<results version='2'><errors>"
    try:
        records = ADAPTERS[tool_id].parse(payload)
    except ValueError:
        return
    assert any(rec.get("coverage_gap") for rec in records), f"{tool_id} accepted {bad_kind} without gap"


@pytest.mark.parametrize(
    "tool_id,bad_payload",
    [
        ("tool-gitleaks", b"[{}]"),
        ("tool-gitleaks", b'[{"error":"gitleaks failed"}]'),
        ("tool-semgrep", b'{"results":[{}]}'),
        ("tool-semgrep", b'{"runs":[]}'),
        ("tool-semgrep", b'{"results":[],"errors":"fatal string"}'),
        ("tool-semgrep", b'{"results":[],"errors":[123]}'),
        ("tool-opengrep", b'{"results":[{"extra":{"message":"missing check_id"}}]}'),
        ("tool-opengrep", b'{"runs":[{"tool":{},"results":[{}]}]}'),
        ("tool-gosec", b'{"Issues":[{}]}'),
        ("tool-mobsfscan", b'{"results":{"rule_without_body":{}}}'),
        ("tool-mobsfscan", b'{"results":{"rule_a":{"files":"not-a-list"}}}'),
        ("tool-shellcheck", b"[{}]"),
        ("tool-shellcheck", b'{"comments":[{"error":"shellcheck failed"}]}'),
        ("tool-phpcs", b'{"files":{"/target/a.php":{"error":"parse failed"}}}'),
        ("tool-phpcs", b'{"files":{"/target/a.php":{"messages":[{}]}}}'),
        ("tool-phpstan", b'{"files":{"/target/a.php":{"error":"fatal"}}}'),
        ("tool-phpstan", b'{"files":{"/target/a.php":{"messages":[{}]}}}'),
        ("tool-psalm", b"[{}]"),
        ("tool-psalm", b'[{"error":"psalm crashed"}]'),
        ("tool-spotbugs", b"<WrongRoot/>"),
        ("tool-spotbugs", b"<BugCollection><BugInstance priority='1'/></BugCollection>"),
        ("tool-cppcheck", b"<WrongRoot/>"),
        ("tool-cppcheck", b'<results version="2"/>'),
        ("tool-cppcheck", b'<results version="2"><errors><error msg="missing id"/></errors></results>'),
        ("tool-pmd", b'{"files":[{"filename":"A.java","violations":[{}]}]}'),
        ("tool-pmd", b'{"files":[],"configurationErrors":[{"msg":"bad ruleset"}]}'),
        ("tool-syft", b'{"artifacts":[{}]}'),
        ("tool-osv-scanner", b'{"results":[{}]}'),
        ("tool-osv-scanner", b'{"results":[{"packages":[{"vulnerabilities":[{}]}]}]}'),
        ("tool-grype", b'{"matches":[{}]}'),
        ("tool-grype", b'{"matches":[{"vulnerability":{}}]}'),
        ("tool-hadolint", b"[{}]"),
        ("tool-hadolint", b'[{"error":"hadolint failed"}]'),
        ("tool-checkov", b"[]"),
        ("tool-checkov", b'{"results":{}}'),
        ("tool-checkov", b'{"results":{"failed_checks":[{}]}}'),
        ("tool-trivy", b'{"Results":[{"Misconfigurations":[{}]}]}'),
        ("tool-zizmor", b"[{}]"),
        ("tool-zizmor", b'[{"error":"zizmor failed"}]'),
        ("tool-blint", b'{"findings":[{}],"analyzed":["app"]}'),
    ],
)
def test_ec01_element_level_malformed_shapes_fail_closed_across_all_twenty_adapters(
    tool_id: str, bad_payload: bytes
) -> None:
    with pytest.raises(ValueError):
        ADAPTERS[tool_id].parse(bad_payload)


@pytest.mark.parametrize(
    "tool_id,diagnostic_payload,expected_fragment",
    [
        ("tool-gosec", b'{"Issues":[],"GolangErrors":{"pkg/auth":["could not import crypto"]}}', "could not import"),
        ("tool-gosec", b'{"Issues":[],"Golang errors":{"pkg/auth":[{"line":2,"error":"bad syntax"}]}}', "bad syntax"),
        ("tool-phpstan", b'{"totals":{"errors":1,"file_errors":0},"files":{},"errors":["Autoloader missing"]}', "Autoloader missing"),
        ("tool-phpstan", b'{"totals":{"errors":2,"file_errors":0},"files":{}}', "totals.errors=2"),
        ("tool-phpstan", b'{"totals":{"errors":0,"file_errors":1},"files":{}}', "totals.file_errors=1"),
        ("tool-phpcs", b'{"totals":{"errors":1,"warnings":0},"files":{}}', "totals"),
        ("tool-semgrep", b'{"results":[],"errors":["fatal engine error"]}', "fatal engine error"),
        (
            "tool-semgrep",
            b'{"runs":[{"tool":{"driver":{"name":"semgrep"}},"results":[],"invocations":[{"executionSuccessful":false}]}]}',
            "executionSuccessful=false",
        ),
        ("tool-spotbugs", b'<BugCollection><Errors errors="1"/></BugCollection>', "SpotBugs reported"),
        ("tool-cppcheck", b'<results version="2"><errors><error id="syntaxError" file0="/target/a.c"/></errors></results>', "syntaxError"),
        ("tool-pmd", b'{"files":[],"processingErrors":[{"msg":"ParseException"}]}', "ParseException"),
        ("tool-checkov", b'[{"results":{"passed_checks":[],"parsing_errors":["/target/main.tf"]}}]', "could not parse"),
        ("tool-checkov", b'[{"results":{"passed_checks":[]},"error":"runner crashed"}]', "runner crashed"),
        ("tool-blint", b'{"findings":[],"analyzed":[]}', "no per-binary analysis report"),
    ],
)
def test_ec01_native_diagnostic_payloads_emit_explicit_coverage_gaps(
    tool_id: str, diagnostic_payload: bytes, expected_fragment: str
) -> None:
    records = ADAPTERS[tool_id].parse(diagnostic_payload)
    gaps = [rec["coverage_gap"] for rec in records if rec.get("gap_only") and rec.get("coverage_gap")]
    assert gaps and any(expected_fragment in gap for gap in gaps)


@pytest.mark.parametrize(
    "tool_id,empty_payload",
    [
        ("tool-gitleaks", b"[]"),
        ("tool-semgrep", b'{"results":[],"errors":[]}'),
        ("tool-opengrep", b'{"results":[],"errors":[]}'),
        ("tool-opengrep", b'{"runs":[{"tool":{"driver":{"name":"opengrep"}},"results":[]}]}'),
        ("tool-gosec", b'{"Issues":[],"GolangErrors":{}}'),
        ("tool-gosec", b'{"Issues":[],"Golang errors":{}}'),
        ("tool-mobsfscan", b'{"results":{}}'),
        ("tool-shellcheck", b"[]"),
        ("tool-shellcheck", b'{"comments":[]}'),
        ("tool-phpcs", b'{"totals":{"errors":0,"warnings":0},"files":{}}'),
        ("tool-phpcs", b'{"files":[]}'),
        ("tool-phpstan", b'{"totals":{"errors":0,"file_errors":0},"files":{},"errors":[]}'),
        ("tool-phpstan", b'{"files":[]}'),
        ("tool-psalm", b"[]"),
        ("tool-spotbugs", b"<BugCollection></BugCollection>"),
        ("tool-spotbugs", b'<BugCollection><Errors errors="0" missingClasses="0"/></BugCollection>'),
        ("tool-cppcheck", b'<results version="2"><errors/></results>'),
        ("tool-pmd", b'{"files":[],"processingErrors":[],"configurationErrors":[]}'),
        ("tool-syft", b'{"artifacts":[]}'),
        ("tool-osv-scanner", b'{"results":[]}'),
        ("tool-osv-scanner", b'{"results":[{"source":{"path":"/target/package-lock.json"},"packages":null}]}'),
        ("tool-grype", b'{"matches":[]}'),
        ("tool-hadolint", b"[]"),
        ("tool-checkov", b'{"results":{"failed_checks":[],"passed_checks":[]}}'),
        (
            "tool-checkov",
            b'{"passed":0,"failed":0,"skipped":0,"parsing_errors":0,"resource_count":0,"checkov_version":"3.3.19"}',
        ),
        ("tool-trivy", b'{"Results":[]}'),
        ("tool-trivy", b'{"SchemaVersion":2,"ArtifactName":"/scratch/inputs","ArtifactType":"filesystem"}'),
        ("tool-zizmor", b"[]"),
        ("tool-blint", b'{"findings":[],"analyzed":["app"]}'),
    ],
)
def test_ec01_valid_empty_native_outputs_parse_cleanly(tool_id: str, empty_payload: bytes) -> None:
    assert ADAPTERS[tool_id].parse(empty_payload) == []


def test_ec01_psalm_native_issue_fields_resolve_rule_path_and_lines(tmp_path: Path) -> None:
    payload = json.dumps([
        {
            "severity": "error",
            "line_from": 14,
            "line_to": 16,
            "type": "TaintedSql",
            "message": "Detected tainted SQL",
            "file_name": "src/db.php",
            "file_path": "/target/src/db.php",
            "cwe": 89,
        }
    ]).encode("utf-8")
    (parsed,) = ADAPTERS["tool-psalm"].parse(payload)
    assert parsed["rule_id"] == "TaintedSql"
    assert parsed["path"] == "/target/src/db.php"
    assert (parsed["start_line"], parsed["end_line"]) == (14, 16)
    assert parsed["category"] == "source_sast"


def test_ec01_malformed_and_diagnostic_outputs_record_producer_gaps_in_job_execution(tmp_path: Path) -> None:
    cases = [
        ("gosec_err", "tool-gosec", "source_sast.gosec_scan", {"main.go": "package main\n"}, b'{"Issues":[],"GolangErrors":{"main":["loader failed"]}}', 0, "PARTIAL"),
        ("spotbugs_wrong_root", "tool-spotbugs", "source_sast.spotbugs_scan", {"App.java": "class App {}\n"}, b"<WrongRoot/>", 0, "FAILED"),
        ("psalm_empty_obj", "tool-psalm", "source_sast.psalm_scan", {"app.php": "<?php\n"}, b"{}", 0, "FAILED"),
    ]
    for name, tool_id, unit_id, files, raw_payload, code, expected_terminal in cases:
        case_dir = tmp_path / name
        unit, catalog, _ = make_unit_context(
            case_dir,
            unit_id=unit_id,
            target_files=files,
            settings_override={"tool_retries": 0},
        )
        if tool_id == "tool-spotbugs":
            catalog = replace(catalog, artifacts=({"path": "build/app.jar", "artifact_kind": "built"},))

        class CustomExecutor(FakeExecutor):
            def execute(self, request):
                res = super().execute(request)
                adapter = ADAPTERS[request.tool_id]
                if adapter.output_file:
                    out_file = request.scratch_root / adapter.output_file.removeprefix("/scratch/")
                    out_file.write_bytes(raw_payload)
                else:
                    (self.run_root / res.stdout_path).write_bytes(raw_payload)
                return replace(res, exit_code=code)

        scan_unit = Unit(
            unit_id,
            lambda u, tid=tool_id, cat=catalog: ec_job._execute_tool(
                u, ADAPTERS[tid], cat, lambda ctx: CustomExecutor(ROOT, ctx.job.run_root, []), None
            ),
        )
        norm_id = unit_id.replace("_scan", "_normalize")
        idx_id = unit_id.replace("_scan", "_index")
        norm_unit = Unit(norm_id, lambda u, s=unit_id: ec_job._normalize_tool(u, s), (unit_id,))
        idx_unit = Unit(idx_id, lambda u, n=norm_id: ec_job._build_producer_shard(u, n), (norm_id,))

        with attempt_scope(unit):
            exec_res = UnitExecutor((scan_unit, norm_unit, idx_unit)).execute(unit.job)
        scan_out = exec_res["outputs"][unit_id]
        idx_out = exec_res["outputs"][idx_id]
        assert scan_out["terminal_status"] == expected_terminal
        assert scan_out["gaps"], f"{name} produced empty gaps"
        gaps_jsonl = unit.job.attempt_root / "gaps.jsonl"
        assert gaps_jsonl.is_file()
        recorded = [json.loads(line) for line in gaps_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert recorded and all(entry["schema"] == "appsec-review/producer-gap/1" for entry in recorded)
        with closing(sqlite3.connect(unit.job.run_root / idx_out["artifact"]["path"])) as db:
            cov_status, cov_gap = db.execute("SELECT status, gap FROM coverage").fetchone()
        assert cov_status in {"partial", "unavailable"}
        assert cov_gap


def test_ec02_late_critical_corroborated_finding_survives_5000_low_noise_items(tmp_path: Path) -> None:
    unit, _, _ = make_unit_context(tmp_path)
    run_root = unit.job.run_root
    scratch = unit.unit_root / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    raw_semgrep = scratch / "semgrep.json"
    raw_opengrep = scratch / "opengrep.json"
    exec_json = scratch / "execution.json"
    exec_json.write_text("{}", encoding="utf-8")
    exec_ref = {
        "path": exec_json.relative_to(run_root).as_posix(),
        "sha256": hashlib.sha256(b"{}").hexdigest(),
        "size_bytes": 2,
    }
    raw_semgrep.write_text(json.dumps({"results": list(range(5001))}), encoding="utf-8")
    raw_opengrep.write_text(json.dumps({"results": [0]}), encoding="utf-8")
    with attempt_scope(unit):
        ret_sg = retain_native_output(
            run_root, raw_semgrep, parser_identity="undeclared", complete=True,
            native_result_count=5001, execution_reference=exec_ref,
        )
        ret_og = retain_native_output(
            run_root, raw_opengrep, parser_identity="undeclared", complete=True,
            native_result_count=1, execution_reference=exec_ref,
        )

    semgrep_obs = [
        {
            "tool_id": "tool-semgrep",
            "rule_id": f"noise-low-{i}",
            "severity": "LOW",
            "category": "source_sast",
            "message": f"low noise {i}",
            "path": "src/noise.py",
            "start_line": i * 10 + 1,
            "end_line": i * 10 + 1,
            "_native_refs": [select_native(ret_sg, json_selector("results", i)).as_dict()],
        }
        for i in range(5000)
    ]
    semgrep_obs.append({
        "tool_id": "tool-semgrep",
        "rule_id": "semgrep.sqli.cwe-89",
        "severity": "CRITICAL",
        "category": "source_sast",
        "message": "SQL injection sink",
        "path": "src/z_auth.py",
        "start_line": 60000,
        "end_line": 60001,
        "rule_mapping": {"cwe": "CWE-89"},
        "dataflow_trace": {
            "source_location": {"path": "src/z_auth.py", "start_line": 59990, "end_line": 59990, "label": "req.args"},
            "intermediate_vars": [],
            "sink_location": {"path": "src/z_auth.py", "start_line": 60000, "end_line": 60001, "label": "db.execute"},
        },
        "_native_refs": [select_native(ret_sg, json_selector("results", 5000)).as_dict()],
    })
    opengrep_obs = [{
        "tool_id": "tool-opengrep",
        "rule_id": "opengrep.sqli.cwe-564",
        "severity": "HIGH",
        "category": "source_sast",
        "message": "Corroborating SQL injection",
        "path": "src/z_auth.py",
        "start_line": 60001,
        "end_line": 60002,
        "rule_mapping": {"cwe": "CWE-564"},
        "_native_refs": [select_native(ret_og, json_selector("results", 0)).as_dict()],
    }]

    cataloged = {"src/noise.py", "src/z_auth.py"}
    sg_env = build_envelope(
        tool={"id": "tool-semgrep"},
        target_fingerprint="f" * 64,
        applicability={"applicable": True},
        coverage_scope={"kind": "source_files"},
        gaps=(),
        raw_artifacts=(),
        parser_identity="undeclared",
        observations=semgrep_obs,
        cataloged_paths=cataloged,
        terminal_status="SUCCEEDED",
        run_root=run_root,
    )
    # Default per-tool max_records=5000 must still retain the CRITICAL finding rather than dropping #5001!
    assert sg_env["record_count"] == 5000
    assert sg_env["records"][0]["severity"] == "CRITICAL"
    assert sg_env["records"][0]["location"]["path"] == "src/z_auth.py"
    assert sg_env["telemetry"]["omitted_record_count"] == 1

    og_env = build_envelope(
        tool={"id": "tool-opengrep"},
        target_fingerprint="f" * 64,
        applicability={"applicable": True},
        coverage_scope={"kind": "source_files"},
        gaps=(),
        raw_artifacts=(),
        parser_identity="undeclared",
        observations=opengrep_obs,
        cataloged_paths=cataloged,
        terminal_status="SUCCEEDED",
        run_root=run_root,
    )

    corroborated = corroborate_sast_records(
        {"tool-semgrep": sg_env, "tool-opengrep": og_env},
        target_fingerprint="f" * 64,
        max_findings_per_scope=5000,
    )
    assert corroborated["cluster_count"] == 5000
    top = corroborated["clusters"][0]
    assert top["severity"] == "CRITICAL"
    assert top["cwe_family"] == "CWE-89"
    assert top["corroborating_scanners"] == ["tool-opengrep", "tool-semgrep"]
    assert top["corroboration_count"] == 2
    assert top["dataflow_trace"] is not None


def test_ec03_dedup_and_representative_selection_are_strictly_order_independent(tmp_path: Path) -> None:
    unit, _, _ = make_unit_context(tmp_path)
    run_root = unit.job.run_root
    scratch = unit.unit_root / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    raw = scratch / "output.json"
    raw.write_text(json.dumps({"results": list(range(8))}), encoding="utf-8")
    exec_json = scratch / "execution.json"
    exec_json.write_text("{}", encoding="utf-8")
    with attempt_scope(unit):
        retained = retain_native_output(
            run_root,
            raw,
            parser_identity="undeclared",
            complete=True,
            native_result_count=8,
            execution_reference={
                "path": exec_json.relative_to(run_root).as_posix(),
                "sha256": hashlib.sha256(b"{}").hexdigest(),
                "size_bytes": 2,
            },
        )
    refs = [[select_native(retained, json_selector("results", idx)).as_dict()] for idx in range(8)]

    # Bridge cluster at lines 1, 4, 6 with mixed severities, trace, language, and rule_mapping,
    # plus exact duplicates and truncated/unresolved items to test gap & representative determinism.
    bridge_obs = [
        {
            "tool_id": "tool-semgrep",
            "rule_id": "a-low-signal",
            "severity": "INFO",
            "category": "source_sast",
            "message": "low confidence signal at line 1",
            "path": "src/bridge.java",
            "start_line": 1,
            "end_line": 1,
            "rule_mapping": {"cwe": "CWE-89"},
            "_native_refs": refs[0],
        },
        {
            "tool_id": "tool-pmd",
            "rule_id": "SqlInjection",
            "severity": "MEDIUM",
            "category": "source_sast",
            "message": "medium SQL signal at bridge line 4",
            "path": "src/bridge.java",
            "start_line": 4,
            "end_line": 4,
            "language": "Java",
            "_native_refs": refs[1],
        },
        {
            "tool_id": "tool-opengrep",
            "rule_id": "z-critical-sqli",
            "severity": "CRITICAL",
            "category": "source_sast",
            "message": "critical tainted SQL execution at line 6",
            "path": "src/bridge.java",
            "start_line": 6,
            "end_line": 6,
            "rule_mapping": {"cwe": "CWE-564", "owasp": "A03"},
            "dataflow_trace": {
                "source_location": {"path": "src/bridge.java", "start_line": 1, "end_line": 1, "label": "input"},
                "intermediate_vars": [],
                "sink_location": {"path": "src/bridge.java", "start_line": 6, "end_line": 6, "label": "stmt.execute"},
            },
            "_native_refs": refs[2],
        },
        {
            "tool_id": "tool-opengrep",
            "rule_id": "z-critical-sqli",
            "severity": "CRITICAL",
            "category": "source_sast",
            "message": "critical tainted SQL execution at line 6",
            "path": "src/bridge.java",
            "start_line": 6,
            "end_line": 6,
            "rule_mapping": {"cwe": "CWE-564", "owasp": "A03"},
            "dataflow_trace": {
                "source_location": {"path": "src/bridge.java", "start_line": 1, "end_line": 1, "label": "input"},
                "intermediate_vars": [],
                "sink_location": {"path": "src/bridge.java", "start_line": 6, "end_line": 6, "label": "stmt.execute"},
            },
            "_native_refs": refs[3],
        },
    ]

    envelope_blobs: set[bytes] = set()
    first_env = None
    for perm in permutations(bridge_obs):
        env = build_envelope(
            tool={"id": "tool-semgrep"},
            target_fingerprint="f" * 64,
            applicability={"applicable": True},
            coverage_scope={"kind": "source_files"},
            gaps=("initial",),
            raw_artifacts=(),
            parser_identity="undeclared",
            observations=list(perm),
            cataloged_paths={"src/bridge.java"},
            terminal_status="PARTIAL",
            run_root=run_root,
        )
        if first_env is None:
            first_env = env
        envelope_blobs.add(canonical_json(env))
    assert len(envelope_blobs) == 1
    assert first_env is not None and first_env["record_count"] == 1
    rep = first_env["records"][0]
    assert rep["severity"] == "CRITICAL"
    assert rep["native_rule_id"] == "z-critical-sqli"
    assert rep["message"] == "critical tainted SQL execution at line 6"
    assert rep["language"] == "Java"
    assert rep["location"] == {"path": "src/bridge.java", "start_line": 1, "end_line": 6}
    assert rep["corroborating_scanners"] == ["tool-opengrep", "tool-pmd", "tool-semgrep"]
    assert len(rep["common"]["evidence_refs"]) == 4

    # Also verify shuffled multi-record inputs across build_envelope and corroborate_sast_records
    mixed_obs = [
        *bridge_obs,
        {
            "tool_id": "tool-semgrep",
            "rule_id": "non-cwe-rule",
            "severity": "HIGH",
            "category": "source_sast",
            "message": "alpha message",
            "path": "src/bridge.java",
            "start_line": 30,
            "end_line": 30,
            "_native_refs": refs[4],
        },
        {
            "tool_id": "tool-semgrep",
            "rule_id": "non-cwe-rule",
            "severity": "HIGH",
            "category": "source_sast",
            "message": "beta message",
            "path": "src/bridge.java",
            "start_line": 30,
            "end_line": 30,
            "_native_refs": refs[5],
        },
        {
            "tool_id": "tool-semgrep",
            "rule_id": "trunc-rule",
            "severity": "LOW",
            "category": "source_sast",
            "message": "x" * 200,
            "path": "src/unlisted.java",
            "start_line": 1,
            "end_line": 1,
            "_native_refs": refs[6],
        },
    ]
    rng = random.Random(20261216)
    shuffled_envelopes: set[bytes] = set()
    shuffled_corroborated: set[bytes] = set()
    for _ in range(20):
        sample = list(mixed_obs)
        rng.shuffle(sample)
        env = build_envelope(
            tool={"id": "tool-semgrep"},
            target_fingerprint="f" * 64,
            applicability={"applicable": True},
            coverage_scope={"kind": "source_files"},
            gaps=("initial",),
            raw_artifacts=(),
            parser_identity="undeclared",
            observations=sample,
            cataloged_paths={"src/bridge.java"},
            terminal_status="PARTIAL",
            run_root=run_root,
            bounds=EvidenceBounds(max_records=50, max_field_bytes=64, max_total_bytes=65536),
        )
        shuffled_envelopes.add(canonical_json(env))

        # Feed per-observation singletons in shuffled order into corroborate_sast_records
        per_tool: dict[str, dict[str, object]] = {}
        for item in sample:
            single = build_envelope(
                tool={"id": item["tool_id"]},
                target_fingerprint="f" * 64,
                applicability={"applicable": True},
                coverage_scope={"kind": "source_files"},
                gaps=(),
                raw_artifacts=(),
                parser_identity="undeclared",
                observations=[item],
                cataloged_paths={"src/bridge.java"},
                terminal_status="SUCCEEDED",
                run_root=run_root,
                bounds=EvidenceBounds(max_records=50, max_field_bytes=64, max_total_bytes=65536),
            )
            bucket = per_tool.setdefault(str(item["tool_id"]), {"records": []})
            assert isinstance(bucket["records"], list)
            bucket["records"].extend(single["records"])
        corr = corroborate_sast_records(per_tool, target_fingerprint="f" * 64, max_findings_per_scope=50)
        shuffled_corroborated.add(canonical_json(corr))

    assert len(shuffled_envelopes) == 1
    assert len(shuffled_corroborated) == 1
