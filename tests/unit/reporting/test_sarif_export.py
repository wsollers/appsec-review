"""Focused unit tests for deterministic SARIF 2.1.0 export (codeFlows, fixes, taxa, radar tags)."""
from __future__ import annotations

from pathlib import Path
import pytest

from appsec_review.reporting.sarif_contracts import (
    SARIF_DOCUMENT_NAME,
    SARIF_RESULT_NAME,
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
)
from appsec_review.reporting.sarif_export import export_sarif_bundle, validate_sarif_log
from appsec_review.reporting.sarif import build_sarif_log


@pytest.mark.parametrize("change", [
    {"severity": None}, {"severity": "urgent"}, {"path": None}, {"line": None},
    {"line": 0}, {"line": True}, {"path": "../outside.py"}, {"end_line": 1},
])
def test_invalid_records_are_explicit_gaps_without_erasing_valid_siblings(change):
    invalid = {**_sample_findings()[1], **change}
    with pytest.raises(ValueError):
        build_sarif_log([invalid])
    bundle = export_sarif_bundle([invalid, _sample_findings()[0]])
    assert bundle.result["terminal_status"] == "COMPLETED_WITH_GAPS"
    total, gap = (row["reason"] for row in bundle.gaps)
    assert total.startswith("SARIF leaves out 1 finding because 1 has ")
    assert gap.startswith("sarif_record_omitted:F-HARD-002:")
    assert [row["properties"]["finding_id"] for row in bundle.sarif_log["runs"][0]["results"]] == ["F-SQLI-001"]


def test_findings_that_sarif_leaves_out_are_counted_by_what_they_lack():
    first, second = _sample_findings()[:2]
    changes = ({"severity": None}, {"severity": "urgent"}, {"path": None}, {"line": 0}, {"end_line": 1})
    broken = [{**second, "finding_id": f"F-{number}", **change} for number, change in enumerate(changes)]
    reasons = [row["reason"] for row in export_sarif_bundle([first, *broken]).gaps]
    assert reasons[0] == (
        "SARIF leaves out 5 findings because 2 have no severity; 1 has another reason, which its own gap names; "
        "1 has no line number; 1 has no source path")
    assert sorted(reason.split(":")[1] for reason in reasons[1:]) == [f"F-{number}" for number in range(5)]


def test_a_severity_that_is_not_final_says_so_in_the_result_and_in_a_rule_of_its_own():
    final = _sample_findings()[1]
    note = "Severity before vetting: high, rated by a model; not a final rating."
    other = {**final, "finding_id": "F-NOT-FINAL", "severity_basis": "rating_before_vetting",
             "location_basis": "cited_evidence", "severity_note": note}
    run = export_sarif_bundle([final, other]).sarif_log["runs"][0]
    plain, marked = run["results"]
    rules = [run["tool"]["driver"]["rules"][row["ruleIndex"]] for row in (plain, marked)]
    assert marked["level"] == plain["level"] and marked["ruleId"] == plain["ruleId"] + "-not-final"
    assert marked["message"]["text"].endswith(note) and "not a final rating" not in plain["message"]["text"]
    assert "not a final rating" in rules[1]["shortDescription"]["text"] and "not a final" not in str(rules[0])
    assert (marked["properties"]["severity_basis"], marked["properties"]["location_basis"]) == (
        "rating_before_vetting", "cited_evidence")
    assert "severity_basis" not in plain["properties"]
    alone = export_sarif_bundle([final]).sarif_log["runs"][0]
    assert alone["results"][0]["message"] == plain["message"] and alone["tool"]["driver"]["rules"] == [rules[0]]


def test_absent_reachability_and_bare_digits_do_not_become_security_claims():
    finding = {**_sample_findings()[1], "cwe": ["250", 89, "release 2026", "CWE-78"]}
    log, _ = build_sarif_log([finding])
    result = log["runs"][0]["results"][0]
    assert result["properties"]["reachability"] == "unknown"
    assert result["properties"]["cwe"] == ["CWE-78"]
    result["locations"][0]["physicalLocation"]["region"]["startLine"] = 0
    with pytest.raises(ValueError, match="primary physicalLocation"):
        validate_sarif_log(log)


@pytest.mark.parametrize("case", ["optional", "declared-gap", "missing-record", "invalid-flow"])
def test_optional_capabilities_never_reclassify_required_export_gaps(tmp_path, case):
    finding = _sample_findings()[1]
    limitations = [
        {"finding_id": finding["finding_id"], "capability": "codeFlows", "reason": "ordered path unavailable"},
        {"finding_id": finding["finding_id"], "capability": "fixes", "reason": "qualified exact fix unavailable"},
    ]
    if case == "missing-record":
        finding["path"] = None
    if case == "invalid-flow":
        finding["taint_path_timeline"] = [{"path": "src/a.c", "line": 0}]
    # An existing required gap with an omission-like name must not be filtered by its prefix.
    upstream = ["sarif_fix_omitted:required certified patch missing"] if case == "declared-gap" else []
    first = export_sarif_bundle([finding], upstream_gaps=upstream,
                                optional_capability_limitations=limitations, output_dir=tmp_path)
    second = export_sarif_bundle([finding], upstream_gaps=upstream,
                                 optional_capability_limitations=[*reversed(limitations), limitations[0]])
    assert first.sarif_bytes == second.sarif_bytes == (tmp_path / SARIF_DOCUMENT_NAME).read_bytes()
    assert first.sarif_log["runs"][0]["properties"]["optional_capability_limitations"] == limitations
    expected_gaps = {"optional": 0, "declared-gap": 1}.get(case, 2)  # one for the record and one for the total
    assert len(first.gaps) == expected_gaps
    assert first.result["terminal_status"] == ("COMPLETED_WITH_GAPS" if expected_gaps else "SUCCEEDED")
    assert first.telemetry["reporting.sarif_results_total"] == int(case not in {"missing-record", "invalid-flow"})
    if upstream:
        assert first.gaps[0]["reason"] == upstream[0]
    elif expected_gaps:
        assert first.gaps[1]["reason"].startswith("sarif_record_omitted:F-HARD-002:")


@pytest.mark.parametrize("change", [
    {"finding_id": "not-supplied"}, {"capability": "locations"}, {"reason": "x" * 301}, {"extra": "unbounded"},
], ids=["identity", "required-capability", "reason-bound", "fields"])
def test_optional_capability_metadata_is_bounded_to_supplied_findings(change):
    limitation = {"finding_id": "F-HARD-002", "capability": "fixes", "reason": "no qualified fix", **change}
    with pytest.raises(ValueError, match="invalid optional SARIF"):
        export_sarif_bundle(_sample_findings(), optional_capability_limitations=[limitation])


def test_optional_capability_metadata_rejects_conflicting_reasons():
    limitation = {"finding_id": "F-HARD-002", "capability": "fixes", "reason": "no qualified fix"}
    with pytest.raises(ValueError, match="conflicting optional SARIF"):
        export_sarif_bundle(_sample_findings(), optional_capability_limitations=[
            limitation, {**limitation, "reason": "a different reason"}])


def _sample_findings() -> list[dict]:
    return [
        {
            "finding_id": "F-SQLI-001",
            "title": "SQL Injection via Unvalidated Order Filter",
            "description": "User-supplied sort key flows into raw SQL ORDER BY clause.",
            "severity": "critical",
            "cwe": ["CWE-89"],
            "path": "src/orders/repository.py",
            "line": 77,
            "end_line": 79,
            "symbol": "query_orders",
            "taint_path_timeline": [
                {
                    "path": "src/orders/routes.py",
                    "line": 21,
                    "symbol": "get_orders",
                    "role": "source",
                    "taint_transform": "request.args['sort']",
                },
                {
                    "path": "src/orders/validator.py",
                    "line": 39,
                    "symbol": "check_sort",
                    "role": "guard",
                    "guard_status": "bypassed_case_folding",
                },
                {
                    "path": "src/orders/repository.py",
                    "line": 77,
                    "symbol": "query_orders",
                    "role": "sink",
                    "taint_transform": "string concatenation into SQL",
                },
            ],
            "remediation": {
                "validation_status": "in_memory_patch_and_syntax_verified",
                "description": "Map sort parameter through closed column allowlist",
                "unified_diff": (
                    "--- a/src/orders/repository.py\n"
                    "+++ b/src/orders/repository.py\n"
                    "@@ -76,3 +76,4 @@\n"
                    " def query_orders(conn, sort_key):\n"
                    "-    sql = f'SELECT id, total FROM orders ORDER BY {sort_key}'\n"
                    "+    col = ALLOWED_COLUMNS[sort_key]\n"
                    "+    sql = f'SELECT id, total FROM orders ORDER BY {col}'\n"
                    "     return conn.execute(sql)\n"
                ),
            },
        },
        {
            "finding_id": "F-HARD-002",
            "title": "Container Runs as Root UID 0",
            "severity": "medium",
            "cwe": "CWE-250",
            "radar_domain": "container_deployment_hardening",
            "path": "Dockerfile",
            "line": 14,
            "remediation": {
                "validation_status": "manual_design_required",
                "unified_diff": "--- a/Dockerfile\n+++ b/Dockerfile\n@@ -14,1 +14,2 @@\n+USER 10001\n CMD [\"app\"]\n",
            },
        },
    ]


def test_sarif_export_codeflows_validated_fixes_taxa_and_determinism(tmp_path: Path) -> None:
    findings = _sample_findings()
    first = export_sarif_bundle(findings, run_id="run-001", output_dir=tmp_path / "out1")
    second = export_sarif_bundle(list(reversed(findings)), run_id="run-001", output_dir=tmp_path / "out2")
    assert first.sarif_bytes == second.sarif_bytes
    assert first.sarif_sha256 == second.sarif_sha256
    assert (tmp_path / "out1" / SARIF_DOCUMENT_NAME).read_bytes() == first.sarif_bytes
    assert (tmp_path / "out1" / SARIF_RESULT_NAME).is_file()

    log = first.sarif_log
    assert log["$schema"] == SARIF_SCHEMA_URI
    assert log["version"] == SARIF_VERSION == "2.1.0"
    assert first.result["terminal_status"] == "SUCCEEDED"
    assert first.telemetry["reporting.sarif_results_total"] == 2
    assert first.telemetry["reporting.sarif_codeflows_emitted"] == 1
    assert first.telemetry["reporting.sarif_fixes_emitted"] == 1

    run = log["runs"][0]
    by_id = {r["properties"]["finding_id"]: r for r in run["results"]}

    sqli = by_id["F-SQLI-001"]
    assert sqli["level"] == "error"
    assert sqli["properties"]["radar_domain"]["domain_id"] == "injection_interpreters"
    assert "CWE-89" in sqli["properties"]["cwe"]
    assert any(o.startswith("A05:2025") for o in sqli["properties"]["owasp_2025"])
    assert len(sqli["taxa"]) >= 2

    # Verify codeFlows -> threadFlows
    tfls = sqli["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(tfls) == 3
    assert [t["kinds"] for t in tfls] == [["acquire"], ["branch"], ["danger"]]
    assert [t["executionOrder"] for t in tfls] == [1, 2, 3]
    assert tfls[0]["location"]["physicalLocation"]["artifactLocation"]["uri"] == "src/orders/routes.py"
    assert tfls[2]["location"]["physicalLocation"]["region"]["startLine"] == 77

    # Verify validated fix emitted on F-SQLI-001, unvalidated fix withheld on F-HARD-002
    assert len(sqli["fixes"]) == 1
    fix_change = sqli["fixes"][0]["artifactChanges"][0]
    assert fix_change["artifactLocation"]["uri"] == "src/orders/repository.py"
    assert fix_change["replacements"][0]["deletedRegion"] == {"startLine": 76, "endLine": 78}
    assert "ALLOWED_COLUMNS" in fix_change["replacements"][0]["insertedContent"]["text"]

    hard = by_id["F-HARD-002"]
    assert "fixes" not in hard
    assert hard["properties"]["radar_domain"]["domain_id"] == "container_deployment_hardening"


def test_sarif_export_records_strict_producer_gaps_and_rejects_invalid_log() -> None:
    bundle = export_sarif_bundle(
        _sample_findings(),
        run_id="run-gaps",
        upstream_gaps=["cpp_compile_db_missing"],
    )
    assert bundle.result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert len(bundle.gaps) == 1
    assert bundle.gaps[0]["schema"] == "appsec-review/producer-gap/1"

    tampered = dict(bundle.sarif_log)
    tampered["version"] = "2.0.0"
    with pytest.raises(ValueError, match="2.1.0"):
        validate_sarif_log(tampered)
