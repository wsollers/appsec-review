"""A language that the pattern scanners read without a security rule is a gap, never silence."""

import json

from appsec_review.jobs.job_evidence_collection import job as ec_job
from appsec_review.jobs.job_evidence_collection.adapters import ADAPTERS, semgrep_language_gaps
from appsec_review.storage import file_sha256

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
