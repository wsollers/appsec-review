"""The suppression list in the published reports, and the operator's post-filter over a finished run.

A small finished run stands in for a real one: a real index set with scanner results about built files, a real
publication gate over two findings, and the report jobs' own code. No review is executed.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from types import SimpleNamespace

import pytest

from appsec_review.config.risk_exceptions import RiskExceptions, parse_risk_exceptions
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.artifacts import LEAN_CLAIM_INTAKE
from appsec_review.jobs.job_final_publication_gate.verify import load_accepted_gate
from appsec_review.jobs.job_final_report_publication.job import SCHEMA_ROOT, build_job
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.observability.findings.identity import fingerprint as finding_fingerprint
from appsec_review.observability.findings.run_adapter import bounded_locations
import appsec_review.reporting.risk_exceptions_filter as post_filter
from appsec_review.reporting.__main__ import main
from appsec_review.reporting.detailed_finding_report import _make_defect_slug
from appsec_review.reporting.executive_candidates import _short_id
from appsec_review.reporting.live_issue_trackers import render_issue_tracker_artifacts
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.risk_exceptions import ExceptionPolicy, build_record, gate_view, write_record
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
from appsec_review.storage import file_sha256, shard_receipts
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.risk_exceptions_fixture import BLINT, BUILD_RULES, BUNDLED, publish_binaries
from tests.reporting.test_live_issue_trackers import _build_club_fixture
import tests.unit.job_detailed_finding_report.test_detailed_finding_report as detailed_unit
import tests.unit.job_final_report_publication.test_job_units as report_unit
from tests.unit.review_decision_audit_wiring.helpers import package, put

REVIEW, REPORT, DETAILED = post_filter.REVIEW_JOB, post_filter.REPORT_JOB, post_filter.DETAILED_JOB
REVIEW_ATTEMPT = f"jobs/{REVIEW}/default/attempt_0001"
AS_OF = "2026-06-01"
# One file lacks only Control Flow Guard, the other also lacks NX.
CFG_ONLY, CFG_AND_NX = package(0, "confirmed"), package(1, "supported")
CFG_ENTRY = {"id": "EX-1", "rules": ["pe.guard_cf"], "paths": ["bin/cfg.exe"], "expires_on": "2099-12-31",
             "reason": "Accepted for speed.", "approved_by": "Example Owner", "reference": "TICKET-1"}
EXPIRED = {"id": "EX-2", "rules": [BUNDLED], "paths": ["bin/cfg-nx.exe"], "expires_on": "2020-12-31"}
UNUSED = {"id": "EX-3", "rules": ["pe.guard_cf"], "paths": ["bin/new.exe"]}


def write_list(path: Path, *entries: dict, **lists) -> Path:
    lines = ["[risk_exceptions]", *(f"{key} = {json.dumps(value)}" for key, value in lists.items())]
    for entry in entries:
        lines += ["", "[[risk_exceptions.entries]]", *(f"{key} = {json.dumps(value)}" for key, value in entry.items())]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def digests(root: Path) -> dict[str, str]:
    """Every file, link and directory of a tree."""
    found = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        found[name] = (os.readlink(path) if path.is_symlink() else "directory" if path.is_dir()
                       else hashlib.sha256(path.read_bytes()).hexdigest())
    return found


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def titles(report: dict) -> list[str]:
    return sorted(item["title"] for name in ("findings", "verification_backlog", "withheld") for item in report[name])


@pytest.fixture(scope="module")
def indexed(tmp_path_factory):
    """The run's index set, built once and copied by each test."""
    base = tmp_path_factory.mktemp("suppression")
    fixture = build_accepted_index_set(base, runs_dir=base)
    ids = publish_binaries(fixture)[1]
    core = RetrievalCore(fixture.run_root.parent, fixture.run_root.name)
    rows = ShardSet(fixture.run_root, core.manifest["indexes"]).entities(core.manifest["indexes"])
    # A symbol whose source lines the retrieval core returns: what a finding cites as direct evidence.
    located = next({**row, "code": found[0]["excerpt"]} for row in rows if row["location"]
                   and len(core.find(identity=row["identity"])["results"]) == 1
                   and (found := core.read_excerpt(identity=row["identity"], context_lines=0)["results"]))
    core.close()
    return fixture.run_root, ids, located


@pytest.fixture
def finished(indexed, tmp_path, monkeypatch):
    """A run whose gate accepted two findings, each backed by scanner results about one built file."""
    template, ids, located = indexed
    root = tmp_path / template.name
    shutil.copytree(template, root, symlinks=True)
    pointer = read(root / "data/indices/accepted.json")
    resolved = {"path": "data/configuration/resolved.json",
                "sha256": file_sha256(root / "data/configuration/resolved.json")}

    def alert(key: str, scanner: str, rule: str, finding: dict) -> dict:
        return {"observation_id": ids[key], "scanner": scanner, "rule_id": rule, "path": None,
                "claim_ids": [finding["claim_id"]], "package_id": f"package-{hashlib.sha256(key.encode()).hexdigest()}",
                "reported_severity": "high", "disposition": "claimed", "canonical_observation_id": ids[key],
                "lead_family": "post_build_hardening" if scanner == BUILD_RULES else "artifact_scanner"}

    accounting = {"alerts": [
        alert("pe.guard_cf:cfg", BUILD_RULES, "pe.guard_cf", CFG_ONLY),
        alert("blint:cfg", BLINT, BUNDLED, CFG_ONLY),
        alert("blint:cfg_nx", BLINT, BUNDLED, CFG_AND_NX)], "repeated_patterns": []}

    def put_input(base, path, value):
        if path == "data/configuration/resolved.json":
            return resolved
        if path == "data/configuration/manifest.json":
            return None
        if path == "data/review_handoff.json":
            return put(base, f"{REVIEW_ATTEMPT}/out/scores_and_findings/inference-review-handoff.json",
                       {"sast_alert_accounting": put(base, f"{REVIEW_ATTEMPT}/accounting.json", accounting)})
        if path == "data/projection.json":
            value = {"claims": [{"claim_id": item["claim_id"], "weakness_cwe": "CWE-693",
                                 "security_predicate": "memory_corruption"} for item in (CFG_ONLY, CFG_AND_NX)],
                     "relations": {CFG_AND_NX["claim_id"]: [{
                         "relation_id": CFG_AND_NX["direct_evidence"][0], "kind": "supports", "complete": True,
                         "entity_id": located["identity"], "shard_id": f"{located['index']}/{located['shard_id']}"}]}}
        return put(base, path, value)

    put(root, f"{REVIEW_ATTEMPT}/claim.json", {
        "resolved_config_sha256": resolved["sha256"], "input_manifest_path": pointer["manifest_path"],
        "input_manifest_sha256": pointer["manifest_sha256"]})
    monkeypatch.setattr(report_unit, "put", put_input)
    fx = report_unit._setup_run(tmp_path, monkeypatch, dossier=True, run_id=root.name)
    monkeypatch.setattr(post_filter, "_attempt_configuration",
                        lambda _root, job_id: resolved["sha256"] if job_id == REPORT else None)
    object.__setattr__(fx.job_ctx, "resolved_config_sha256", resolved["sha256"])

    def report_job(listed: RiskExceptions | None) -> Path:
        object.__setattr__(fx.job_ctx, "config", replace(fx.job_ctx.config, risk_exceptions=listed))
        report_unit.run_units(fx, build_job(executor_factory=report_unit.fake_executor([])))
        return root / report_unit.ATTEMPT

    def apply(name: str, *options: str) -> Path:
        assert main(["exceptions", "--run", str(root), *options, "--out", str(tmp_path / name)]) == 0
        return tmp_path / name

    # The post-filter renders with the image the run recorded, not the one configured today.
    recorded = read(root / resolved["path"])["jobs"][REPORT]["settings"]["image_id"]
    monkeypatch.setattr("appsec_review.container_runtime.executor.ContainerExecutor",
                        report_unit.fake_executor([], image_id=recorded))
    return SimpleNamespace(root=root, ids=ids, gate=fx.gate, accounting=accounting, report_job=report_job, apply=apply,
                           base=tmp_path, located=located)


def absent(output: Path, finding: dict) -> None:
    """Nothing but the suppressed list names the finding."""
    for path in sorted(output.rglob("*")):
        if path.is_file() and not path.name.startswith("risk-exceptions."):
            text = path.read_text(encoding="utf-8", errors="replace")
            assert finding["finding_package_id"] not in text and finding["claim_id"] not in text, path.name


def test_a_rule_on_the_command_line_needs_no_file_and_no_metadata(finished, monkeypatch, capsys) -> None:
    # Treat the small shards as a real run's large sealed ones, which earn a validation receipt.
    monkeypatch.setattr(shard_receipts, "RECEIPT_MIN_BYTES", 0)
    monkeypatch.setattr(shard_receipts, "_SETTLED_NS", 0)
    shards = sorted(finished.root.rglob("*.sqlite"))
    assert shards
    for path in shards:
        path.chmod(0o444)
    before = digests(finished.root)
    one = finished.apply("one", "--suppress-rule", "pe.guard_cf")
    result = json.loads(capsys.readouterr().out)
    two = finished.apply("two", "--suppress-rule", "pe.guard_cf")
    assert digests(finished.root) == before
    assert {name: value for name, value in digests(one).items() if not name.startswith("pdf")} \
        == {name: value for name, value in digests(two).items() if not name.startswith("pdf")}

    report, record = read(one / "final-report.json"), read(one / "risk-exceptions.json")
    assert titles(report) == [CFG_AND_NX["title"]] and result["findings_reported"] == 1
    assert report["summary"]["package_counts"]["total"] == report["summary"]["accounting"]["claims_total"] == 1
    assert not any(report["executive_posture"]["confirmed_by_severity"].values()) and result["as_of"] is None
    absent(one, CFG_ONLY)
    [entry] = record["entries"]
    [finding] = entry["matched"]["findings"]
    assert entry["id"] == "rule pe.guard_cf" and finding["title"] == CFG_ONLY["title"]
    assert finding["missing_protections"] == ["GUARD_CF"]
    [line] = [item["statement"] for item in report["limitations"] if item["limitation_id"] == "risk_exceptions_active"]
    assert line in (one / "final-report.md").read_text(encoding="utf-8")
    assert "see risk-exceptions.json" in line
    # The second finding also lacks NX, which nobody listed. The list says what it really lacks.
    text = (one / "risk-exceptions.md").read_text(encoding="utf-8")
    assert "also missing, and not covered by an active exception: NX_COMPAT (missing: GUARD_CF, NX_COMPAT)" in text
    assert not re.search(r"None|[Ee]xpire|Approved|Reference|Evaluated", text)


@pytest.mark.parametrize("rule", ["pe.guard_cf", "binary_hardening/control_flow"])
def test_a_control_flow_guard_entry_with_a_path_hides_the_finding_it_names(finished, rule) -> None:
    listing = write_list(finished.base / "list.toml", {**CFG_ENTRY, "rules": [rule]})
    out = finished.apply("out", "--exceptions", str(listing))
    record = read(out / "risk-exceptions.json")
    [finding] = record["entries"][0]["matched"]["findings"]
    assert finding["finding_package_id"] == CFG_ONLY["finding_package_id"]
    assert {row["observation_id"] for row in record["entries"][0]["matched"]["leads"]} \
        == {finished.ids["pe.guard_cf:cfg"], finished.ids["blint:cfg"]}
    assert titles(read(out / "final-report.json")) == [CFG_AND_NX["title"]]
    text = (out / "risk-exceptions.md").read_text(encoding="utf-8")
    assert "| EX-1 | active | 2099-12-31 | Example Owner | TICKET-1 |" in text and "Accepted for speed." in text


def test_the_post_filter_gives_the_same_reports_as_the_report_job(finished) -> None:
    table = {"evaluation_date": AS_OF, "entries": [CFG_ENTRY, EXPIRED, UNUSED]}
    listing = write_list(finished.base / "list.toml", *table["entries"], evaluation_date=AS_OF)
    out = finished.apply("out", "--exceptions", str(listing))
    attempt = finished.report_job(parse_risk_exceptions(table))
    marked = f"{CFG_AND_NX['title']} [exception EX-2 expired on 2020-12-31]"
    assert titles(read(out / "final-report.json")) == [marked]
    absent(out, CFG_ONLY)
    for name in ("final-report.json", "findings.sarif", "final-report.md", "final-report.html",
                 "critical-sast-tracker.html"):
        # A tracker cites the report document it was drawn beside, which is in another place here.
        [produced] = (attempt / "out").rglob(name)
        job, filtered = (re.sub(rf"<li><code>jobs/{REPORT}/[^<]*</code><br><code>[^<]*</code></li>\s*", "",
                                path.read_text(encoding="utf-8")) for path in (produced, out / name))
        assert filtered == job, name
    produced = next(attempt.rglob("risk-exceptions.json"))
    job, filtered = read(produced), read(out / "risk-exceptions.json")
    assert [(row["id"], row["status"], row["unused"]) for row in filtered["entries"]] \
        == [("EX-1", "active", False), ("EX-2", "expired", False), ("EX-3", "active", True)]
    # This review ran without the list, so only the post-filter can say which scanner results it covers.
    for name in ("findings", "returned_findings"):
        assert [row["matched"][name] for row in job["entries"]] == [row["matched"][name] for row in filtered["entries"]]
    assert job["summary"]["hidden_total"] == filtered["summary"]["hidden_total"] == 1


def test_a_finding_is_suppressed_by_every_id_a_reader_sees(finished) -> None:
    identity, claim = CFG_ONLY["finding_package_id"], CFG_ONLY["claim_id"]
    [dossier] = [row["dossier_id"] for row in finished.gate["attachments"]["dossiers"]]
    shown = [identity, claim, dossier, _short_id(identity), f"{claim[:28]}...",
             _make_defect_slug(identity, CFG_ONLY["title"], set())]
    for value in shown:
        view = gate_view(finished.root, finished.gate, ExceptionPolicy(parse_risk_exceptions({"findings": [value]})))
        assert view.hidden == {identity, claim}, value
        assert view.gate["package_counts"]["total"] == 1
        assert [row["id"] for row in view.record["entries"]] == [f"finding {value}"]
    # Every scanner result behind the finding named one by one also names the finding; one of two does not.
    alerts = [row for row in finished.accounting["alerts"] if row["claim_ids"] == [claim]]
    for key in ("observation_id", "package_id"):
        both = [row[key] for row in alerts]
        assert gate_view(finished.root, finished.gate, ExceptionPolicy(
            parse_risk_exceptions({"findings": both}))).hidden == {identity, claim}
        one = gate_view(finished.root, finished.gate, ExceptionPolicy(parse_risk_exceptions({"findings": both[:1]})))
        assert not one.hidden and one.record["summary"]["hidden_leads"] == 1


def test_the_stable_fingerprint_names_its_finding(finished) -> None:
    location, code = finished.located["location"], finished.located["code"]
    prints = finding_fingerprint({
        "locations": bounded_locations([{"path": location["path"], "start_line": location["start_line"],
                                         "end_line": location["end_line"], "function": None, "code": code}]),
        "weakness_cwe": "CWE-693", "security_predicate": "memory_corruption"})
    view = gate_view(finished.root, finished.gate,
                     ExceptionPolicy(parse_risk_exceptions({"findings": [prints["exact"]]})))
    assert view.hidden == {CFG_AND_NX["finding_package_id"], CFG_AND_NX["claim_id"]}


def test_tracker_ids_leave_the_trackers(finished) -> None:
    claim, listed_claim, kept = _build_club_fixture(finished.root)
    ids = ["prp_111111111111111111111111", listed_claim]
    view = gate_view(finished.root, finished.gate, ExceptionPolicy(parse_risk_exceptions({"findings": ids})))
    assert view.hidden == {claim, listed_claim} and view.gate["package_counts"]["total"] == 2
    assert [len(row["matched"]["other_items"]) for row in view.record["entries"]] == [1, 1]
    files = render_issue_tracker_artifacts(finished.root, include_inflight=False, observed_at="2026-12-17T10:00:00Z",
                                           risk_exceptions=view.trackers)["files"]
    tracker = json.loads(files["verifier-leads-tracker.json"])
    assert [row["claim_id"] for row in tracker["leads"]] == [kept] and tracker["summary"]["total_leads"] == 1
    for name, content in files.items():
        text = content if isinstance(content, str) else content.decode("utf-8")
        assert claim not in text and listed_claim not in text, name


def test_a_rule_taken_off_the_list_after_the_review_leaves_a_gap(finished) -> None:
    """The review never looked at what the old list covered, so a report without the list must say so."""
    used = ExceptionPolicy(parse_risk_exceptions({"rules": ["example-rule"]}))
    lead = {"observation_id": "asr:tool_observation:" + "1" * 64, "scanner": "semgrep", "rule_id": "example-rule",
            "files": [["src/a.c"]], "cwes": [], "severity": "high", "message": None, "entry_ids": ["rule example-rule"]}
    directory = finished.root / REVIEW_ATTEMPT / "out/scores_and_findings"
    write_record(directory, build_record(finished.gate["run_id"], used, leads=[lead]))
    view = gate_view(finished.root, finished.gate,
                     ExceptionPolicy(parse_risk_exceptions({"rules": ["another-rule"]})))
    [gap] = [row for row in view.gate["limitations"] if row["limitation_id"] == "risk_exceptions_not_reviewed"]
    assert gap["kind"] == "gap" and gap["count"] == 1
    assert view.record["returned_without_review"][0]["observation_id"] == lead["observation_id"]
    kept = gate_view(finished.root, finished.gate, used)
    assert not [row for row in kept.gate["limitations"] if row["limitation_id"] == "risk_exceptions_not_reviewed"]
    assert kept.record["summary"]["hidden_leads"] == 1


def test_listed_findings_leave_the_detailed_report(tmp_path) -> None:
    config, runner = detailed_unit._runner_environment(tmp_path, include_backlog=True)
    context = detailed_unit._publish_gate_and_cpg(runner, config)
    root = context["run_root"]
    image_id = config.jobs[DETAILED].settings["image_id"]
    outcome = runner.run(detailed_unit.build_job(
        executor_factory=detailed_unit._fake_pdf_executor([], image_id=image_id), repository_root=detailed_unit.ROOT),
        run_id=context["run_id"], upstream_handoffs=context["upstreams"])
    assert outcome["status"]["status"] in ("SUCCEEDED", "COMPLETED")
    produced = read(next((root / f"jobs/{DETAILED}/default/current/").resolve().rglob("detailed-finding-report.json")))
    [hidden], [kept] = produced["defects"], produced["backlog_defects"]
    before = digests(root)

    _, gate = load_accepted_gate(root, SchemaSet(SCHEMA_ROOT))
    view = gate_view(root, gate, ExceptionPolicy(parse_risk_exceptions({"findings": [hidden["defect_slug"]]})))
    config_sha256 = post_filter._attempt_configuration(root, DETAILED)
    report, files, render_pdfs = post_filter._detailed_report(root, detailed_unit.ROOT, view, config_sha256)
    assert report["defects"] == []
    assert [row["finding_package_id"] for row in report["backlog_defects"]] == [kept["finding_package_id"]]
    assert report["summary"]["total_defect_count"] == 1
    for name, content in files.items():
        assert not [key for key in ("finding_package_id", "defect_slug", "title") if hidden[key].encode() in content], name
    out = tmp_path / "filtered"
    for name, content in files.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(content)
    [pdf] = render_pdfs(out, detailed_unit._fake_pdf_executor([], image_id=image_id)).values()
    assert pdf["status"] == "rendered"
    assert digests(root) == before


def test_listed_findings_leave_the_reports_and_an_unknown_id_is_only_noted(finished, capsys) -> None:
    listing = write_list(finished.base / "list.toml", findings=[CFG_ONLY["finding_package_id"]])
    out = finished.apply("out", "--exceptions", str(listing), "--suppress-finding", "finding-unknown")
    result = json.loads(capsys.readouterr().out)
    assert result["matched_nothing"] == ["finding finding-unknown"] and result["findings_reported"] == 1
    assert titles(read(out / "final-report.json")) == [CFG_AND_NX["title"]]
    absent(out, CFG_ONLY)
    text = (out / "risk-exceptions.md").read_text(encoding="utf-8")
    assert "| finding finding-unknown | matched nothing | 0 |" in text and CFG_ONLY["title"] in text
    # The PDFs are drawn from the filtered report by the run's own renderer.
    assert {name: row["status"] for name, row in result["pdf"].items()} == {
        name: "rendered" for name in ("final-report.pdf", *(f"executive-report-candidate-{item}.pdf" for item in "abc"))}
    assert result["not_regenerated"] == ["detailed finding report: the run published none"]


def test_the_post_filter_says_that_it_shows_no_lean_decisions(finished, capsys) -> None:
    attempt = finished.root / "jobs" / LEAN_CLAIM_INTAKE.job / "default" / "attempt_0001"
    attempt.mkdir(parents=True)
    (attempt.parent / "current").symlink_to(attempt.name)
    (attempt / "status.json").write_text(json.dumps(
        {"schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED"}), encoding="utf-8")
    finished.apply("lean", "--suppress-finding", CFG_ONLY["finding_package_id"])
    result = json.loads(capsys.readouterr().out)
    assert "Lean decisions: only the run's own reports show them" in result["not_regenerated"]


def test_the_post_filter_refuses_a_used_or_run_directory_a_bad_date_and_an_empty_list(finished, capsys) -> None:
    command = ["exceptions", "--run", str(finished.root)]
    listed = [*command, "--suppress-rule", "pe.guard_cf", "--out"]
    used, new = finished.base / "used", finished.base / "new"
    used.mkdir()
    (used / "note").write_text("kept", encoding="utf-8")
    assert main([*listed, str(finished.root / "filtered")]) == 2
    assert main([*listed, str(used)]) == 2
    assert main([*listed, str(new), "--as-of", "soon"]) == 2
    assert main([*command, "--out", str(new)]) == 2
    assert not new.exists() and not (finished.root / "filtered").exists() and os.listdir(used) == ["note"]
    assert capsys.readouterr().err.count("error: ") == 4
