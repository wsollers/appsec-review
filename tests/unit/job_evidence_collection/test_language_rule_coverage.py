"""A language that the pattern scanners read without a security rule is a gap, never silence."""

import functools
import json

from appsec_review.jobs.job_evidence_collection import job as ec_job
from appsec_review.jobs.job_evidence_collection.adapters import (
    ADAPTERS, SEMGREP_SUFFIX_LANGUAGES, ScanCatalog, semgrep_language_gaps,
)
from appsec_review.seeding.ledger import CPP_SEED_SUFFIXES
from appsec_review.storage import file_sha256
from appsec_review.tool_inputs import (
    C_FAMILY_UNSUPPORTED_SOURCE, CLANG_COMPILE_UNITS, SEI_CERT_SOURCE, SEMGREP_UNSUPPORTED_SOURCE, SOURCE_SUFFIXES,
)

from .support import FakeExecutor, ROOT, attempt_scope, make_unit_context, seed_accepted_catalog_and_plan


def _rules(tmp_path, *rules):
    path = tmp_path / "rules.yml"
    path.write_text(json.dumps({"rules": [
        {"id": f"r{index}", "languages": languages, "severity": severity}
        for index, (languages, severity) in enumerate(rules)]}), encoding="utf-8")
    return [path]


def test_counts_come_from_the_loaded_rules_and_the_files_read(tmp_path):
    given = {"a.cs": "C#", "b.cs": "C#", "c.rb": "Ruby", "d.py": "Python", "Dockerfile": None}
    rules = _rules(tmp_path, (["csharp", "java"], "INFO"), (["c#"], "INFO"), (["python"], "INFO"),
                   (["py"], "ERROR"), (["generic"], "ERROR"))
    csharp, ruby = semgrep_language_gaps("tool-semgrep", given, {"a.cs", "d.py"}, rules)
    assert csharp.startswith("C# was not assessed by tool-semgrep")
    assert "only 2 informational review-signal rule(s) and no security rule" in csharp
    assert "1 of 2 selected C# file(s) were read" in csharp
    assert "no rule for it; 0 of 1 selected Ruby file(s) were read" in ruby


def test_a_security_rule_removes_the_gap_and_an_unreadable_pack_is_named(tmp_path):
    given = {"a.cs": "C#"}
    assert semgrep_language_gaps("t", given, given, _rules(tmp_path, (["csharp"], "WARNING"))) == []
    gap, = semgrep_language_gaps("t", given, given, [tmp_path / "missing.yml"])
    assert "rule coverage per language is unknown" in gap


def test_csharp_gap_reaches_the_published_job_gaps(tmp_path):
    unit, catalog, _ = make_unit_context(
        tmp_path, unit_id="source_sast.semgrep_scan",
        target_files={"src/a.cs": "class A {}\n", "src/b.cs": "class B {}\n", "main.py": "x = 1\n"})
    seed_accepted_catalog_and_plan(unit.job.run_root, unit.job.target_root, files=list(catalog.files))
    unit.job.input_manifest_path = unit.job.run_root / "data/indices/manifests/catalog-attempt_0001.json"
    unit.job.input_manifest_sha256 = file_sha256(unit.job.input_manifest_path)

    class SkippingExecutor(FakeExecutor):
        def execute(self, request):
            result = super().execute(request)
            (request.scratch_root / "output.json").write_text(json.dumps({
                "results": [], "errors": [],
                "paths": {"scanned": ["/target/src/a.cs", "/target/main.py"]}}), encoding="utf-8")
            return result

    with attempt_scope(unit):
        scan = ec_job._execute_tool(
            unit, ADAPTERS["tool-semgrep"], catalog,
            lambda u: SkippingExecutor(ROOT, u.job.run_root, []), None)
        assert scan["terminal_status"] == "PARTIAL"
        unit.output = {"scan": scan}.__getitem__
        normalized = ec_job._normalize_tool(unit, "scan")
        unit.output = {"normalized": normalized}.__getitem__
        indexed = ec_job._build_producer_shard(unit, "normalized")
        unit.output = {"index": indexed}.__getitem__
        assembled = ec_job._assemble_manifest(unit, ("index",))
    gap, = [item for item in assembled["gaps"] if "was not assessed by" in item]
    assert "no security rule" in gap and "1 of 2 selected" in gap


def test_every_source_file_type_is_given_to_semgrep_with_a_language_or_counted_as_not_given():
    assert SOURCE_SUFFIXES | SEI_CERT_SOURCE <= set(SEMGREP_SUFFIX_LANGUAGES)
    assert not set(SEMGREP_UNSUPPORTED_SOURCE) & SOURCE_SUFFIXES


def _not_given(tool_id, *paths):
    catalog = ScanCatalog("f" * 64, "a" * 64, tuple({"path": path} for path in paths), ())
    return ADAPTERS[tool_id].applicability(catalog).gaps


def test_source_files_not_given_to_semgrep_are_counted_per_language():
    gaps = functools.partial(_not_given, "tool-semgrep")
    script, page = gaps("a.py", "web/x.mjs", "web/y.cjs", "Views/Index.cshtml", "README.md", "node_modules/z.mjs")
    assert page == "1 Razor file(s) (.cshtml) were not given to tool-semgrep and were not assessed by it"
    assert script.startswith("2 JavaScript file(s) (.cjs, .mjs) were not given")
    # They are named too when the target holds nothing that Semgrep is given.
    assert len(gaps("Pages/Index.razor")) == 1 and gaps("a.py") == ()
    assert gaps("a.pyw", "b.zsh", "c.ksh", "d.bash") == (
        "1 Python file(s) (.pyw) were not given to tool-semgrep and were not assessed by it",
        "3 Shell file(s) (.bash, .ksh, .zsh) were not given to tool-semgrep and were not assessed by it")


def test_c_family_files_not_given_to_opengrep_are_counted_once():
    """The files it is given are counted by the rule coverage, Kotlin by its own gap, the rest here."""
    paths = ("a.cpp", "e.ixx", "g.inl", "k.kt", "k.kts", "third_party/v.inl", "x.py")
    kotlin, native = _not_given("tool-opengrep", *paths)
    assert "2 Kotlin file(s)" in kotlin
    assert native == "2 C++ file(s) (.inl, .ixx) were not given to tool-opengrep and were not assessed by it"
    assert len(_not_given("tool-opengrep", "only.cppm")) == 1 and _not_given("tool-opengrep", "a.cpp", "B.java") == ()


def test_every_c_family_file_type_is_given_to_opengrep_or_counted_as_not_given():
    others = set(C_FAMILY_UNSUPPORTED_SOURCE)
    assert not others & SEI_CERT_SOURCE and CPP_SEED_SUFFIXES | CLANG_COMPILE_UNITS <= SEI_CERT_SOURCE | others


def test_the_file_type_gap_reaches_the_published_evidence(tmp_path):
    unit, catalog, _ = make_unit_context(
        tmp_path, unit_id="source_sast.semgrep_scan", target_files={"Pages/Index.razor": "<p>x</p>"})
    with attempt_scope(unit):
        scan = ec_job._execute_tool(unit, ADAPTERS["tool-semgrep"], catalog, lambda u: None, None)
    assert any("1 Razor file(s)" in gap and "not assessed" in gap for gap in scan["gaps"])
