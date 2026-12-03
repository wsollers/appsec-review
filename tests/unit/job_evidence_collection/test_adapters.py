"""Code-level unit tests for all 20 static tool adapters in adapters.py."""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path
import pytest

from appsec_review.jobs.job_evidence_collection.adapters import (
    ADAPTERS,
    Applicability,
    ScanCatalog,
    _collect_blint,
    _gosec_args,
    _json,
    _list_records,
    _trivy_stderr_gaps,
    adapter_registry,
    checkov_unreported_inputs,
    semgrep_rule_languages,
    semgrep_unscanned_inputs,
)
from .support import EMPTY_REPORTS


def _cat(
    *paths: str,
    languages: dict[str, str | None] | None = None,
    artifacts: tuple[dict[str, object], ...] = (),
    target_root: Path | None = None,
    compile_commands: tuple[dict[str, object], ...] = (),
) -> ScanCatalog:
    langs = languages or {}
    files = tuple(
        {
            "path": path,
            "language": langs.get(path),
            "sha256": hashlib.sha256(path.encode("utf-8")).hexdigest(),
        }
        for path in paths
    )
    return ScanCatalog("f" * 64, "h" * 64, files, (), artifacts, target_root, compile_commands)


def test_every_registered_adapter_has_applicability_argv_exit_parser_and_fixture_manifest(monkeypatch) -> None:
    def forbidden(value):
        raise AssertionError("supplied adapter source must not be fingerprinted")

    monkeypatch.setattr(inspect, "getsource", forbidden)
    registry = adapter_registry()
    assert len(registry) == 20 and set(registry) == set(ADAPTERS)
    catalog = _cat(
        "main.py",
        "main.go",
        "app.php",
        "run.sh",
        "MainActivity.java",
        "native.cpp",
        "Dockerfile",
        "main.tf",
        ".github/workflows/ci.yml",
        "package-lock.json",
        "build/App.class",
        artifacts=(
            {"path": "bin/libapp.so", "kind": "elf"},
            {"path": "build/app.jar", "kind": "jar"},
        ),
    )
    for adapter in registry.values():
        selection = adapter.applicability(catalog)
        assert selection.applicable and selection.reason and selection.coverage_kind
        argv = adapter.argv(f"/bin/{adapter.tool_id}", selection)
        assert argv[0] == f"/bin/{adapter.tool_id}"
        assert adapter.accepted_exit_codes
        payload = (
            b"<BugCollection/>"
            if adapter.tool_id == "tool-spotbugs"
            else b"<results><errors/></results>"
            if adapter.tool_id == "tool-cppcheck"
            else json.dumps(EMPTY_REPORTS[adapter.tool_id]).encode()
        )
        assert isinstance(adapter.parse(payload), list)
        assert adapter.adapter_identity == "undeclared"
        assert adapter.parser_identity == {
            "tool-syft": "syft-package-observations/2",
            "tool-cppcheck": "cppcheck-xml-diagnostics/1",
            "tool-zizmor": "zizmor-json-observations/1",
            "tool-checkov": "checkov-json-observations/1",
        }.get(adapter.tool_id, "undeclared")

    manifest_path = Path(__file__).resolve().parents[3] / "containers" / "fixtures" / "static-tool-cases.json"
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert set(document["cases"]) == set(registry)


def test_low_level_decoders_semgrep_languages_and_list_records_edge_cases(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="scanner output is empty"):
        _json(b"   ")
    with pytest.raises(json.JSONDecodeError):
        _json(b"{not-json")

    rule_a = tmp_path / "a.yml"
    rule_a.write_text("rules:\n  - id: r1\n    languages: [python, javascript]\n", encoding="utf-8")
    rule_b = tmp_path / "b.yml"
    rule_b.write_text("rules:\n  - id: r2\n    languages:\n      - go\n      - c\n", encoding="utf-8")
    langs = semgrep_rule_languages([rule_a, rule_b])
    assert langs == frozenset({"python", "javascript", "go", "c"})
    assert semgrep_rule_languages([tmp_path / "missing.yml"]) is None

    unscanned_gaps, unscanned_na = semgrep_unscanned_inputs(
        json.dumps({"paths": {"scanned": ["/target/a.py"], "skipped": []}}).encode("utf-8"),
        ("a.py", "b.py", "c.rb"),
        langs,
        lambda p: p.removeprefix("/target/"),
    )
    assert len(unscanned_gaps) == 1 and "b.py" in unscanned_gaps[0]
    assert len(unscanned_na) == 1 and unscanned_na[0][0] == "c.rb"

    missing_scanned, _ = semgrep_unscanned_inputs(b"{}", ("a.py",), langs, lambda p: p)
    assert "did not report scanned paths" in missing_scanned[0]

    # _list_records supports both list and {"findings": [...]} shapes
    list_doc = json.dumps({
        "findings": [{
            "id": "unpinned-uses",
            "severity": "High",
            "description": "unpinned action",
            "file": ".github/workflows/ci.yml",
            "line": 9,
            "endLine": 10,
        }]
    }).encode("utf-8")
    (ziz_rec,) = ADAPTERS["tool-zizmor"].parse(list_doc)
    assert ziz_rec["rule_id"] == "unpinned-uses"
    assert ziz_rec["path"] == ".github/workflows/ci.yml" and ziz_rec["start_line"] == 9
    with pytest.raises(ValueError, match="requires results"):
        _list_records(b"{}", "configuration")


def test_gitleaks_semgrep_opengrep_gosec_and_mobsfscan_adapters() -> None:
    # gitleaks
    assert not ADAPTERS["tool-gitleaks"].applicability(_cat()).applicable
    (gl,) = ADAPTERS["tool-gitleaks"].parse(
        json.dumps([{
            "RuleID": "generic-api-key",
            "Description": "Secret-named literal",
            "StartLine": 6,
            "EndLine": 7,
            "File": "/target/src/config.cpp",
            "Secret": "REDACTED",
        }]).encode()
    )
    assert (gl["path"], gl["start_line"], gl["end_line"], gl["severity"]) == ("/target/src/config.cpp", 6, 7, "UNKNOWN")

    # semgrep + opengrep applicability, gaps, and rule_mapping
    empty_cat = _cat("README.md")
    assert not ADAPTERS["tool-semgrep"].applicability(empty_cat).applicable
    assert not ADAPTERS["tool-opengrep"].applicability(empty_cat).applicable

    mixed_cat = _cat("App.kt", "main.cpp", "Main.java", "script.rb")
    sg_sel = ADAPTERS["tool-semgrep"].applicability(mixed_cat)
    assert sg_sel.applicable and "script.rb" in sg_sel.files
    og_sel = ADAPTERS["tool-opengrep"].applicability(mixed_cat)
    assert og_sel.files == ("Main.java", "main.cpp")
    assert any("Kotlin" in gap for gap in og_sel.gaps)

    sg_payload = json.dumps({
        "results": [
            {
                "check_id": "rules-sei-cert.c.appsec-review.sei-cert.c.msc30-c.rand-call",
                "path": "main.cpp",
                "start": {"line": 2},
                "end": {"line": 2},
                "extra": {"message": "MSC30-C", "severity": "WARNING", "metadata": {"cert": "MSC30-C"}},
            },
            {
                "check_id": "appsec-review.python-eval",
                "path": "m.py",
                "start": {"line": 1},
                "end": {"line": 1},
                "extra": {"message": "eval", "severity": "ERROR"},
            },
        ],
        "errors": [{"level": "error", "rule_id": "bad-rule", "message": "Rule parse error"}],
        "paths": {"skipped": [{"path": "big.c", "reason": "exceeded_size_limit"}]},
    }).encode()
    for tool_id in ("tool-semgrep", "tool-opengrep"):
        recs = ADAPTERS[tool_id].parse(sg_payload)
        assert recs[0]["rule_id"] == "appsec-review.sei-cert.c.msc30-c.rand-call"
        assert recs[0]["rule_mapping"] == {"cert": "MSC30-C"}
        assert "rule_mapping" not in recs[1]
        assert [r["coverage_gap"] for r in recs if r.get("gap_only")] == [
            "engine reported error for bad-rule: Rule parse error",
            "engine skipped big.c: exceeded_size_limit",
        ]

    # gosec package-dir argv & line-range parsing
    go_sel = ADAPTERS["tool-gosec"].applicability(_cat("main.go", "pkg/sub/util.go"))
    go_argv = _gosec_args("/bin/gosec", go_sel)
    assert go_argv[-2:] == ("/target", "/target/pkg/sub")
    (gs,) = ADAPTERS["tool-gosec"].parse(
        json.dumps({
            "Issues": [{
                "rule_id": "G204",
                "severity": "HIGH",
                "details": "Subprocess launched",
                "file": "/target/pkg/sub/util.go",
                "line": "15-18",
            }]
        }).encode()
    )
    assert (gs["rule_id"], gs["start_line"], gs["end_line"]) == ("G204", "15-18", 1)

    # mobsfscan applicability & parser
    assert not ADAPTERS["tool-mobsfscan"].applicability(_cat("main.py")).applicable
    mobile_cat = _cat("src/MainActivity.kt")
    mob_sel = ADAPTERS["tool-mobsfscan"].applicability(mobile_cat)
    assert mob_sel.applicable
    (mob,) = ADAPTERS["tool-mobsfscan"].parse(
        json.dumps({
            "results": {
                "android_kotlin_webview": {
                    "metadata": {"severity": "WARNING", "description": "Insecure WebView"},
                    "files": [{"file_path": "/target/src/MainActivity.kt", "match_lines": [10, 14]}],
                }
            }
        }).encode()
    )
    assert (mob["rule_id"], mob["start_line"], mob["end_line"]) == ("android_kotlin_webview", 10, 14)


def test_cppcheck_compile_database_validation_and_pmd_shellcheck_php_spotbugs_parsers(tmp_path: Path) -> None:
    # Cppcheck compile_commands edge cases: multiple DBs, broken JSON, outside directory, missing source
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.cpp").write_text("int main(){}\n", encoding="utf-8")
    multi_cat = _cat(
        "compile_commands.json",
        "sub/compile_commands.json",
        "src/a.cpp",
        target_root=tmp_path,
        compile_commands=({"path": "compile_commands.json"}, {"path": "sub/compile_commands.json"}),
    )
    multi_sel = ADAPTERS["tool-cppcheck"].applicability(multi_cat)
    assert multi_sel.coverage_kind == "cpp_source_without_build_context"
    assert any("multiple compile_commands.json" in g for g in multi_sel.gaps)

    # Outside directory falls back to source mode or is filtered during prerequisite sanitization
    (tmp_path / "compile_commands.json").write_text("not-json", encoding="utf-8")
    outside_cat = _cat(
        "compile_commands.json",
        "src/a.cpp",
        target_root=tmp_path,
        compile_commands=({"path": "compile_commands.json"},),
    )
    outside_sel = ADAPTERS["tool-cppcheck"].applicability(outside_cat)
    assert outside_sel.coverage_kind == "cpp_source_without_build_context"
    assert any("invalid or exceeded" in g for g in outside_sel.gaps)

    # Valid compile DB accepted
    (tmp_path / "compile_commands.json").write_text(
        json.dumps([{"directory": str(tmp_path), "file": "src/a.cpp", "command": "c++ -c src/a.cpp"}]),
        encoding="utf-8",
    )
    ok_sel = ADAPTERS["tool-cppcheck"].applicability(outside_cat)
    assert ok_sel.coverage_kind == "cpp_compile_database"
    assert "--project=/inputs/compile_commands.json" in ADAPTERS["tool-cppcheck"].argv("/bin/cppcheck", ok_sel)

    # Unsafe parent path rejected in argv
    with pytest.raises(ValueError, match="catalog path is unsafe"):
        ADAPTERS["tool-cppcheck"].argv(
            "/bin/cppcheck",
            Applicability(True, "x", ("../escape.cpp",), "cpp_source_without_build_context"),
        )

    # Cppcheck XML parser separates findings from missingIncludeSystem coverage gaps
    cpp_records = ADAPTERS["tool-cppcheck"].parse(
        b"<results><errors>"
        b"<error id='nullPointer' severity='error' msg='null deref'><location file='/target/src/a.cpp' line='4'/></error>"
        b"<error id='missingIncludeSystem' severity='information' msg='no header'><location file='/target/src/a.cpp' line='1'/></error>"
        b"<error id='deallocuse' severity='error' msg='used after free' cwe='416'><location file='/target/src/a.cpp' line='9'/></error>"
        b"</errors></results>"
    )
    assert cpp_records[0]["rule_id"] == "nullPointer" and "rule_mapping" not in cpp_records[0]
    assert cpp_records[1]["gap_only"] is True
    # The raw ``cwe`` attribute reaches the lead as rule_mapping.cwe so correlation and routing can use it.
    assert cpp_records[2]["rule_mapping"] == {"cwe": "CWE-416"}

    # PMD processingErrors -> gap_only; configurationErrors -> raises ValueError
    pmd_records = ADAPTERS["tool-pmd"].parse(
        json.dumps({
            "files": [{
                "filename": "/target/Main.java",
                "violations": [{"rule": "R1", "description": "desc", "priority": 4, "beginline": 2, "endline": 3}],
                "processingErrors": [{"msg": "Lexical error"}],
            }],
            "configurationErrors": [],
        }).encode()
    )
    assert pmd_records[0]["severity"] == "LOW"
    assert pmd_records[1]["gap_only"] is True and "PMD could not process" in pmd_records[1]["coverage_gap"]
    with pytest.raises(ValueError, match="tool-pmd output parser failed: ValueError"):
        ADAPTERS["tool-pmd"].parse(json.dumps({"files": [], "configurationErrors": [{"msg": "bad"}]}).encode())

    # ShellCheck list form + SC1071 non-shell classification
    sc_records = ADAPTERS["tool-shellcheck"].parse(
        json.dumps([
            {"file": "/target/build.bat", "line": 1, "endLine": 1, "level": "error", "code": 1071, "message": "not sh"},
            {"file": "/target/run.sh", "line": 3, "endLine": 3, "level": "warning", "code": 2086, "message": "quote"},
        ]).encode()
    )
    assert sc_records[0]["not_applicable_input"] == "/target/build.bat"
    assert sc_records[1]["rule_id"] == 2086

    # phpcs, phpstan, psalm, spotbugs
    (phpcs_rec,) = ADAPTERS["tool-phpcs"].parse(
        json.dumps({
            "files": {"/target/app.php": {"messages": [{"source": "Squiz.PHP.Eval", "type": "ERROR", "message": "eval", "line": 8}]}}
        }).encode()
    )
    assert phpcs_rec["rule_id"] == "Squiz.PHP.Eval" and phpcs_rec["start_line"] == 8

    (phpstan_rec,) = ADAPTERS["tool-phpstan"].parse(
        json.dumps({
            "files": {"/target/app.php": {"messages": [{"identifier": "argument.type", "message": "bad arg", "line": 11}]}}
        }).encode()
    )
    assert phpstan_rec["rule_id"] == "argument.type"

    (psalm_rec,) = ADAPTERS["tool-psalm"].parse(
        json.dumps([{
            "id": "TaintedHtml",
            "severity": "error",
            "message": "tainted",
            "file": "/target/app.php",
            "line": 5,
        }]).encode()
    )
    assert psalm_rec["rule_id"] == "TaintedHtml" and psalm_rec["start_line"] == 5

    # SpotBugs applicability (source-only Java is not applicable; .class is applicable)
    java_src_only = ADAPTERS["tool-spotbugs"].applicability(_cat("src/Main.java"))
    assert not java_src_only.applicable
    # SpotBugs applicability
    sb_records = ADAPTERS["tool-spotbugs"].parse(
        b"<BugCollection><BugInstance type='SQL_INJECTION' priority='1' category='SECURITY'>"
        b"<LongMessage>sql</LongMessage><SourceLine sourcepath='src/Main.java' start='12' end='14'/>"
        b"</BugInstance></BugCollection>"
    )
    assert (sb_records[0]["rule_id"], sb_records[0]["severity"], sb_records[0]["start_line"]) == (
        "SQL_INJECTION",
        "1",
        "12",
    )


def test_syft_osv_grype_hadolint_checkov_trivy_and_blint_adapters(tmp_path: Path) -> None:
    # Syft retains package version, purl, language, type, and location selector
    (syft_rec,) = ADAPTERS["tool-syft"].parse(
        json.dumps({
            "artifacts": [{
                "name": "express",
                "version": "4.18.2",
                "type": "npm",
                "purl": "pkg:npm/express@4.18.2",
                "language": "javascript",
                "locations": [{"path": "/target/package-lock.json"}],
            }]
        }).encode()
    )
    assert (syft_rec["package"], syft_rec["version"], syft_rec["purl"], syft_rec["path"]) == (
        "express",
        "4.18.2",
        "pkg:npm/express@4.18.2",
        "/target/package-lock.json",
    )

    # OSV-Scanner parses advisory + UNKNOWN default severity (advisory DB lookup happens downstream)
    (osv_rec,) = ADAPTERS["tool-osv-scanner"].parse(
        json.dumps({
            "results": [{
                "source": {"path": "/target/package-lock.json"},
                "packages": [{
                    "package": {"name": "lodash"},
                    "vulnerabilities": [{
                        "id": "GHSA-1111",
                        "summary": "prototype pollution",
                    }],
                }],
            }]
        }).encode()
    )
    assert (osv_rec["advisory"], osv_rec["package"], osv_rec["severity"]) == ("GHSA-1111", "lodash", "UNKNOWN")

    # Grype
    (grype_rec,) = ADAPTERS["tool-grype"].parse(
        json.dumps({
            "matches": [{"artifact": {"name": "openssl"}, "vulnerability": {"id": "CVE-2024-0001", "severity": "Critical"}}]
        }).encode()
    )
    assert grype_rec["advisory"] == "CVE-2024-0001" and grype_rec["severity"] == "Critical"

    # Hadolint
    (hado_rec,) = ADAPTERS["tool-hadolint"].parse(
        json.dumps([{"code": "DL3008", "level": "warning", "message": "pin apt", "file": "/target/Dockerfile", "line": 3}]).encode()
    )
    assert hado_rec["rule_id"] == "DL3008"

    # Checkov applicability, unreported inputs, and parse errors
    ckv_adapter = ADAPTERS["tool-checkov"]
    planned = Applicability(
        True,
        "planned",
        ("CMakePresets.json", "Dockerfile", "infra/main.tf", "sub/deep/main.tf"),
        "checkov_typed_configuration",
    )
    ckv_argv = ckv_adapter.argv("/opt/checkov", planned)
    assert "--framework" not in ckv_argv
    ckv_report = json.dumps([
        {
            "check_type": "dockerfile",
            "results": {
                "passed_checks": [{"check_id": "CKV_1", "file_path": "/target/Dockerfile", "file_line_range": [1, 2]}],
                "failed_checks": [],
            },
        },
        {
            "check_type": "terraform",
            "results": {
                "passed_checks": [{"check_id": "CKV_2", "file_path": "/infra/main.tf", "file_line_range": [1, 2]}],
                "failed_checks": [{
                    "check_id": "CKV_3",
                    "check_name": "bad tf",
                    "severity": "HIGH",
                    "file_path": "/sub/deep/main.tf",
                    "file_line_range": [3, 5],
                }],
            },
        },
    ]).encode()
    assert checkov_unreported_inputs(ckv_report, planned.files) == ["CMakePresets.json"]
    empty_ckv = json.dumps({
        "passed": 0, "failed": 0, "skipped": 0,
        "parsing_errors": 0, "resource_count": 0, "checkov_version": "3.3.19",
    }).encode()
    assert ckv_adapter.parse(empty_ckv) == []
    assert checkov_unreported_inputs(empty_ckv, planned.files) == list(planned.files)
    with pytest.raises(ValueError, match="requires results"):
        checkov_unreported_inputs(b'{"passed":0}', planned.files)
    nonzero_summary = json.dumps({
        "passed": 1, "failed": 0, "skipped": 0,
        "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.3.19",
    }).encode()
    with pytest.raises(ValueError, match="requires results"):
        checkov_unreported_inputs(nonzero_summary, planned.files)
    with pytest.raises(ValueError, match="output parser failed"):
        ckv_adapter.parse(nonzero_summary)
    ckv_parsed = ckv_adapter.parse(ckv_report)
    assert len(ckv_parsed) == 1 and ckv_parsed[0]["rule_id"] == "CKV_3"

    broken_ckv = json.dumps({"check_type": "cloudformation", "results": {"parsing_errors": ["/../target/bad.yaml"]}}).encode()
    assert checkov_unreported_inputs(broken_ckv, ("bad.yaml",)) == []
    assert ckv_adapter.parse(broken_ckv)[0]["gap_only"] is True

    # Trivy misconfigurations + stderr_gaps
    trivy_records = ADAPTERS["tool-trivy"].parse(
        json.dumps({
            "Results": [{
                "Target": "Dockerfile",
                "Misconfigurations": [{
                    "ID": "DS002",
                    "Severity": "HIGH",
                    "Message": "root user",
                    "CauseMetadata": {"StartLine": 1, "EndLine": 1},
                }],
            }]
        }).encode()
    )
    assert [r["rule_id"] for r in trivy_records] == ["DS002"]
    assert _trivy_stderr_gaps(b"ok\n") == []
    assert len(_trivy_stderr_gaps(b"WARN failed to download checks bundle\n")) == 1

    # Blint collector + parser + applicability
    assert not ADAPTERS["tool-blint"].applicability(_cat("main.py")).applicable
    blint_sel = ADAPTERS["tool-blint"].applicability(
        _cat("main.py", artifacts=({"path": "bin/libapp.so", "artifact_kind": "built"},))
    )
    assert blint_sel.applicable and blint_sel.files == ("bin/libapp.so",)

    scratch = tmp_path / "blint-scratch"
    scratch.mkdir()
    _collect_blint(scratch)
    empty_blint = ADAPTERS["tool-blint"].parse((scratch / "blint-report.json").read_bytes())
    assert any("no per-binary analysis report" in r.get("coverage_gap", "") for r in empty_blint)

    (scratch / "libapp.so-metadata.json").write_text(
        '{"file_path": "/target/bin/libapp.so", "has_nx": false}', encoding="utf-8"
    )
    (scratch / "reviews.json").write_text('{"reviews": [{"exe_name": "/target/bin/libapp.so"}]}', encoding="utf-8")
    (scratch / "findings.json").write_text(
        json.dumps({"findings": [{"id": "BLINT-1", "severity": "high", "title": "nx disabled", "filename": "/target/bin/libapp.so"}]}),
        encoding="utf-8",
    )
    _collect_blint(scratch)
    blint_recs = ADAPTERS["tool-blint"].parse((scratch / "blint-report.json").read_bytes())
    assert [r["rule_id"] for r in blint_recs] == ["BLINT-1"]

    truncated_blint = ADAPTERS["tool-blint"].parse(
        json.dumps({"findings": [], "analyzed": [{"report": "a-metadata.json"}], "truncated": True}).encode()
    )
    assert any("truncated" in r.get("coverage_gap", "") for r in truncated_blint)


def test_safe_catalog_file_cppcheck_and_semgrep_skip_edge_branches(tmp_path: Path) -> None:
    from appsec_review.jobs.job_evidence_collection.adapters import _safe_catalog_file

    target = tmp_path / "t"
    target.mkdir()
    (target / "main.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (target / "compile_commands.json").write_text("{not-json", encoding="utf-8")

    no_root_cat = _cat("main.c", target_root=None)
    assert _safe_catalog_file(no_root_cat, "main.c", limit=1024) is None

    rooted_cat = _cat(
        "main.c",
        target_root=target,
        compile_commands=({"path": "compile_commands.json"},),
    )
    assert _safe_catalog_file(rooted_cat, "/abs/path.c", limit=1024) is None
    assert _safe_catalog_file(rooted_cat, "../escape.c", limit=1024) is None
    assert _safe_catalog_file(rooted_cat, "missing.c", limit=1024) is None
    assert _safe_catalog_file(rooted_cat, "main.c", limit=2) is None
    assert _safe_catalog_file(rooted_cat, "main.c", limit=1024) is not None

    invalid_cc = ADAPTERS["tool-cppcheck"].applicability(rooted_cat)
    assert invalid_cc.applicable and any("invalid or exceeded" in g for g in invalid_cc.gaps)

    ambig_cat = _cat(
        "main.c",
        target_root=target,
        compile_commands=({"path": "a/compile_commands.json"}, {"path": "b/compile_commands.json"}),
    )
    ambig_cc = ADAPTERS["tool-cppcheck"].applicability(ambig_cat)
    assert ambig_cc.applicable and any("multiple compile_commands.json" in g for g in ambig_cc.gaps)

    semgrep_skip = ADAPTERS["tool-semgrep"].parse(
        json.dumps({
            "results": [],
            "errors": [{"level": "warn", "path": "/target/a.py", "message": "parse err"}],
            "paths": {
                "skipped": [
                    {"path": "/target/big.py", "reason": "max_target_bytes"},
                ]
            },
        }).encode()
    )
    assert len(semgrep_skip) == 2
    assert all(r.get("gap_only") is True for r in semgrep_skip)


def _zizmor_rust_finding(
    *,
    ident: str = "excessive-permissions",
    desc: str = "overly broad permissions",
    severity: str = "Medium",
    ignored: bool = False,
    path: str = "/target/.github/workflows/ci.yml",
    use_given_path: bool = False,
    start_row: int = 8,
    start_col: int = 2,
    end_row: int = 51,
    end_col: int = 35,
    extra_locations: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    local_key = {"given_path": path} if use_given_path else {"verbatim_path": path}
    primary = {
        "symbolic": {
            "key": {"Local": local_key},
            "annotation": "default permissions used due to no permissions: block",
            "route": {"components": [{"Key": "jobs"}, {"Key": "build"}]},
            "feature_kind": "Normal",
            "kind": "Primary",
        },
        "concrete": {
            "location": {
                "start_point": {"row": start_row, "column": start_col},
                "end_point": {"row": end_row, "column": end_col},
                "offset_span": {"start": 91, "end": 1672},
            },
            "feature": "build:\n",
            "comments": [],
        },
    }
    locations = [*(extra_locations or []), primary]
    return {
        "ident": ident,
        "desc": desc,
        "url": f"https://docs.zizmor.sh/audits/#{ident}",
        "determinations": {"confidence": "Medium", "severity": severity, "persona": "Regular"},
        "locations": locations,
        "ignored": ignored,
        "fixes": [],
    }


def _retain_and_build_envelope(
    tmp_path: Path,
    *,
    tool_id: str,
    raw_bytes: bytes,
    parsed_records: list[dict[str, object]],
    catalog: ScanCatalog,
) -> tuple[Path, dict[str, object]]:
    from appsec_review.jobs.job_evidence_collection.evidence import build_envelope
    from appsec_review.provenance import retain_native_output, select_native
    from .support import attempt_scope, make_unit_context

    adapter = ADAPTERS[tool_id]
    unit, _, _ = make_unit_context(tmp_path)
    run_root = unit.job.run_root
    scratch = unit.unit_root / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    raw_file = scratch / "output.json"
    raw_file.write_bytes(raw_bytes)
    exec_file = scratch / "execution.json"
    exec_file.write_text("{}", encoding="utf-8")
    with attempt_scope(unit):
        retained = retain_native_output(
            run_root,
            raw_file,
            parser_identity=adapter.parser_identity,
            complete=True,
            native_result_count=len(parsed_records),
            execution_reference={
                "path": exec_file.relative_to(run_root).as_posix(),
                "sha256": hashlib.sha256(b"{}").hexdigest(),
                "size_bytes": 2,
            },
        )
    observations = [
        {**rec, "_native_refs": [select_native(retained, rec["_native_selector"]).as_dict()]}
        for rec in parsed_records
    ]
    selection = adapter.applicability(catalog)
    source_hashes = {str(f["path"]): str(f["sha256"]) for f in catalog.files}
    envelope = build_envelope(
        tool={"id": tool_id, "version": "1.0"},
        target_fingerprint=catalog.source_fingerprint,
        applicability={"applicable": selection.applicable, "reason": selection.reason},
        coverage_scope={"kind": selection.coverage_kind, "paths": list(selection.files), "path_count": len(selection.files)},
        gaps=[],
        raw_artifacts=[raw_file],
        parser_identity=adapter.parser_identity,
        observations=observations,
        cataloged_paths=[str(f["path"]) for f in catalog.files],
        terminal_status="SUCCEEDED",
        run_root=run_root,
        source_hashes=source_hashes,
    )
    return run_root, envelope


def test_zizmor_native_rust_json_schema_primary_spans_provenance_and_malformed_rejection(tmp_path: Path) -> None:
    from copy import deepcopy
    from appsec_review.provenance import verify_native_reference

    related_loc = {
        "symbolic": {
            "key": {"Local": {"verbatim_path": "/foreign/related.yml"}},
            "annotation": "this job",
            "feature_kind": "Normal",
            "kind": "Related",
        },
        "concrete": None,
    }
    hidden_loc = {
        "symbolic": {
            "key": {"Local": {"verbatim_path": "/target/.github/workflows/codeql.yml"}},
            "annotation": "action step",
            "feature_kind": "Normal",
            "kind": "Hidden",
        },
        "concrete": {
            "location": {
                "start_point": {"row": 20, "column": 4},
                "end_point": {"row": 25, "column": 10},
                "offset_span": {"start": 400, "end": 520},
            }
        },
    }

    ignored_entry = _zizmor_rust_finding(ident="artipacked", severity="Low", ignored=True)
    ci_finding = _zizmor_rust_finding(
        ident="excessive-permissions",
        desc="overly broad permissions",
        severity="Medium",
        path="/target/.github/workflows/ci.yml",
        start_row=8,
        start_col=2,
        end_row=51,
        end_col=35,
        extra_locations=[related_loc],
    )
    codeql_finding = _zizmor_rust_finding(
        ident="unpinned-uses",
        desc="unpinned action reference",
        severity="High",
        path=".github/workflows/codeql.yml",
        use_given_path=True,
        start_row=23,
        start_col=8,
        end_row=23,
        end_col=44,
        extra_locations=[hidden_loc],
    )
    raw_bytes = json.dumps([ignored_entry, ci_finding, codeql_finding, deepcopy(codeql_finding)]).encode("utf-8")

    zizmor = ADAPTERS["tool-zizmor"]
    parsed = zizmor.parse(raw_bytes)
    assert len(parsed) == 3
    assert parsed[0]["rule_id"] == "excessive-permissions"
    assert parsed[0]["message"] == "overly broad permissions"
    assert parsed[0]["severity"] == "MEDIUM"
    assert parsed[0]["category"] == "ci_security"
    assert parsed[0]["path"] == ".github/workflows/ci.yml"
    assert (parsed[0]["start_line"], parsed[0]["end_line"]) == (9, 52)
    assert (parsed[0]["start_column"], parsed[0]["end_column"]) == (3, 36)
    assert parsed[0]["_native_selector"] == {"kind": "json_pointer", "value": "/1"}

    assert parsed[1]["rule_id"] == "unpinned-uses"
    assert parsed[1]["severity"] == "HIGH"
    assert parsed[1]["path"] == ".github/workflows/codeql.yml"
    assert (parsed[1]["start_line"], parsed[1]["end_line"]) == (24, 24)
    assert (parsed[1]["start_column"], parsed[1]["end_column"]) == (9, 45)
    assert parsed[1]["_native_selector"] == {"kind": "json_pointer", "value": "/2"}

    catalog = _cat(".github/workflows/ci.yml", ".github/workflows/codeql.yml")
    run_root, envelope = _retain_and_build_envelope(
        tmp_path / "zizmor_ok",
        tool_id="tool-zizmor",
        raw_bytes=raw_bytes,
        parsed_records=parsed,
        catalog=catalog,
    )
    assert envelope["exclusions_and_gaps"] == []
    assert len(envelope["records"]) == 2
    by_rule = {rec["native_rule_id"]: rec for rec in envelope["records"]}
    assert set(by_rule) == {"excessive-permissions", "unpinned-uses"}
    assert by_rule["excessive-permissions"]["severity"] == "MEDIUM"
    assert by_rule["excessive-permissions"]["common"]["reported_severity"]["value"] == "medium"
    assert by_rule["excessive-permissions"]["common"]["observation_class"] == "configuration"
    assert by_rule["excessive-permissions"]["location"] == {
        "path": ".github/workflows/ci.yml",
        "source_sha256": hashlib.sha256(b".github/workflows/ci.yml").hexdigest(),
        "start_line": 9,
        "end_line": 52,
    }
    assert by_rule["unpinned-uses"]["severity"] == "HIGH"
    assert by_rule["unpinned-uses"]["common"]["reported_severity"]["value"] == "high"
    assert by_rule["unpinned-uses"]["location"] == {
        "path": ".github/workflows/codeql.yml",
        "source_sha256": hashlib.sha256(b".github/workflows/codeql.yml").hexdigest(),
        "start_line": 24,
        "end_line": 24,
    }
    assert len(by_rule["unpinned-uses"]["common"]["evidence_refs"]) == 2
    for rec in envelope["records"]:
        for nat_ref in rec["common"]["evidence_refs"]:
            resolved = verify_native_reference(run_root, nat_ref, resolve=True)
            assert resolved["ident"] == rec["native_rule_id"]

    # Foreign absolute path outside /target does not match catalog and records location_unresolved
    foreign_raw = json.dumps([_zizmor_rust_finding(path="/etc/.github/workflows/ci.yml")]).encode("utf-8")
    _, foreign_env = _retain_and_build_envelope(
        tmp_path / "zizmor_foreign",
        tool_id="tool-zizmor",
        raw_bytes=foreign_raw,
        parsed_records=zizmor.parse(foreign_raw),
        catalog=catalog,
    )
    assert foreign_env["records"][0]["location"] is None
    assert any("location_unresolved" in g for g in foreign_env["exclusions_and_gaps"])

    # Malformed native Zizmor payloads fail explicitly instead of collapsing to unknown/blank records
    bad_cases = [
        [{}],
        [{**_zizmor_rust_finding(), "ignored": "false"}],
        [{**_zizmor_rust_finding(), "ident": ""}],
        [{**_zizmor_rust_finding(), "desc": ""}],
        [{**_zizmor_rust_finding(), "determinations": {}}],
        [{**_zizmor_rust_finding(), "locations": []}],
        [{**_zizmor_rust_finding(), "locations": [related_loc]}],
        [{**_zizmor_rust_finding(), "locations": [
            deepcopy(ci_finding["locations"][1]),
            deepcopy(ci_finding["locations"][1]),
        ]}],
        [{**_zizmor_rust_finding(start_row=10, start_col=5, end_row=9, end_col=1)}],
        [{**_zizmor_rust_finding(start_row=-1)}],
    ]
    for bad in bad_cases:
        with pytest.raises(ValueError, match="tool-zizmor output parser failed"):
            zizmor.parse(json.dumps(bad).encode("utf-8"))


def test_checkov_framework_rooted_and_target_paths_resolve_without_host_path_aliasing(tmp_path: Path) -> None:
    from appsec_review.provenance import verify_native_reference

    checkov = ADAPTERS["tool-checkov"]
    catalog = _cat(
        ".github/workflows/ci.yml",
        ".github/workflows/codeql.yml",
        "etc/config.yml",
    )

    run4_shape = {
        "check_type": "github_actions",
        "results": {
            "passed_checks": [],
            "failed_checks": [
                {
                    "check_id": "CKV2_GHA_1",
                    "check_name": "Ensure top-level permissions are not set to write-all",
                    "file_path": "/.github/workflows/codeql.yml",
                    "file_abs_path": "/target/.github/workflows/codeql.yml",
                    "repo_file_path": "/.github/workflows/codeql.yml",
                    "file_line_range": [11, 12],
                    "severity": None,
                },
                {
                    "check_id": "CKV2_GHA_1",
                    "check_name": "Ensure top-level permissions are not set to write-all",
                    "file_path": "/.github/workflows/ci.yml",
                    "file_abs_path": "/target/.github/workflows/ci.yml",
                    "repo_file_path": "/.github/workflows/ci.yml",
                    "file_line_range": [0, 1],
                    "severity": None,
                },
            ],
            "skipped_checks": [],
            "parsing_errors": [],
        },
    }
    raw_bytes = json.dumps(run4_shape).encode("utf-8")
    parsed = checkov.parse(raw_bytes)
    assert len(parsed) == 2
    assert (parsed[0]["path"], parsed[0]["start_line"], parsed[0]["end_line"]) == (
        ".github/workflows/codeql.yml",
        11,
        12,
    )
    assert (parsed[1]["path"], parsed[1]["start_line"], parsed[1]["end_line"]) == (
        ".github/workflows/ci.yml",
        1,
        1,
    )

    run_root, envelope = _retain_and_build_envelope(
        tmp_path / "checkov_ok",
        tool_id="tool-checkov",
        raw_bytes=raw_bytes,
        parsed_records=parsed,
        catalog=catalog,
    )
    assert envelope["exclusions_and_gaps"] == []
    assert len(envelope["records"]) == 2
    by_path = {rec["location"]["path"]: rec for rec in envelope["records"]}
    assert set(by_path) == {".github/workflows/ci.yml", ".github/workflows/codeql.yml"}
    assert (by_path[".github/workflows/codeql.yml"]["location"]["start_line"],
            by_path[".github/workflows/codeql.yml"]["location"]["end_line"]) == (11, 12)
    assert (by_path[".github/workflows/ci.yml"]["location"]["start_line"],
            by_path[".github/workflows/ci.yml"]["location"]["end_line"]) == (1, 1)
    for rec in envelope["records"]:
        for nat_ref in rec["common"]["evidence_refs"]:
            assert verify_native_reference(run_root, nat_ref, resolve=True)["check_id"] == "CKV2_GHA_1"

    # Framework-rooted file_path without file_abs_path, plus Checkov /../target/... mount quirk
    fallback_raw = json.dumps({
        "check_type": "github_actions",
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_GHA_7",
                    "check_name": "workflow_dispatch inputs",
                    "file_path": "/.github/workflows/codeql.yml",
                    "file_line_range": [5, 7],
                },
                {
                    "check_id": "CKV_K8S_1",
                    "check_name": "mount quirk",
                    "file_path": "/ci.yml",
                    "file_abs_path": "/../target/.github/workflows/ci.yml",
                    "file_line_range": [2, 3],
                },
            ]
        },
    }).encode("utf-8")
    _, fallback_env = _retain_and_build_envelope(
        tmp_path / "checkov_fallback",
        tool_id="tool-checkov",
        raw_bytes=fallback_raw,
        parsed_records=checkov.parse(fallback_raw),
        catalog=catalog,
    )
    assert fallback_env["exclusions_and_gaps"] == []
    assert sorted(rec["location"]["path"] for rec in fallback_env["records"]) == [
        ".github/workflows/ci.yml",
        ".github/workflows/codeql.yml",
    ]

    # Genuine host absolute paths outside /target MUST NOT turn into false relative catalog matches
    host_leak_cases = [
        (
            "host_with_framework_rel",
            {
                "check_id": "CKV2_GHA_1",
                "check_name": "host path outside /target with matching framework-rooted file_path",
                "file_abs_path": "/outside/.github/workflows/ci.yml",
                "file_path": "/.github/workflows/ci.yml",
                "file_line_range": [1, 2],
            },
        ),
        (
            "host_etc_config",
            {
                "check_id": "CKV_HOST_2",
                "check_name": "host /etc/config.yml even when etc/config.yml exists in target catalog",
                "file_abs_path": "/etc/config.yml",
                "file_path": "/config.yml",
                "file_line_range": [1, 2],
            },
        ),
        (
            "traversal_escape",
            {
                "check_id": "CKV_TRAVERSAL_3",
                "check_name": "traversal out of /target",
                "file_abs_path": "/target/../.github/workflows/ci.yml",
                "file_path": "/.github/workflows/ci.yml",
                "file_line_range": [1, 2],
            },
        ),
    ]
    for idx, (label, case) in enumerate(host_leak_cases):
        host_raw = json.dumps({"check_type": "github_actions", "results": {"failed_checks": [case]}}).encode("utf-8")
        _, host_env = _retain_and_build_envelope(
            tmp_path / f"checkov_host_{idx}_{label}",
            tool_id="tool-checkov",
            raw_bytes=host_raw,
            parsed_records=checkov.parse(host_raw),
            catalog=catalog,
        )
        assert host_env["records"][0]["location"] is None
        assert any("location_unresolved" in g for g in host_env["exclusions_and_gaps"])
