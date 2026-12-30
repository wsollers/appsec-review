"""What the reports say about issues that weren't examined further, and about OWASP controls without a result."""
from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import VettingSettings
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_final_report_publication.render import plain
from appsec_review.jobs.review_scope_view import SHOWN, certified_scope, review_scope
from appsec_review.reporting.model import Table
from appsec_review.reporting.review_scope import (
    issue_box, issue_markdown, owasp_box, owasp_markdown, rating_fields, rating_label, short_box, summary_line,
    with_review_scope,
)
from appsec_review.reporting.suite._run_extractor import _scope_notes
from appsec_review.reporting.tokens import BoxKind
from appsec_review.review.issue_stream import Rating
from appsec_review.review.models import IntegrityError
from appsec_review.storage import atomic_json
from tests.issue_stream_support import (
    FILE_NOT_BUILT, FILE_NOT_PARSED, KEPT, MISSING_FACT, NO_ROUTE_FOUND, NOT_REACHABLE, USUALLY_CRITICAL, AcceptedReview, claim_id,
    claim_ids, complete, every_case, gate_record, lead_id, lead_record,
)

RECORDS = "jobs/job_inference_security_review/default/attempt_0001/out/issue_gate/records.jsonl"
#: The core's answer "not reachable" counts as proof.
PROOF = VettingSettings(not_reachable_is_proof=True)
CVSS_LOW = Rating("low", "low", basis="cvss", reason="CVSS 3.1 base score 2.1")


def attached(source: Path) -> dict[str, Any]:
    return {"review_scope": json.loads(json.dumps(review_scope(source)))}


def controls(run_root: Path, *results: tuple[str, str, str]) -> None:
    """One check per (applicability, control status, execution completion)."""
    attempt = run_root / "jobs/job_owasp_control_assessment/default/attempt_0001"
    atomic_json(attempt / "out/owasp_documents/control-results.json", {"results": [
        {"control_identity": f"V1.{number}", "component_id": "component-1", "applicability": applicability,
         "control_status": status, "assessment_mode": "assessment", "execution_completion": completion}
        for number, (applicability, status, completion) in enumerate(results)]})
    complete(attempt)


def test_every_way_through_is_counted_per_source_and_each_issue_once_in_total(tmp_path: Path) -> None:
    review = every_case(tmp_path / "2026-11-02-0001")
    review.gate(lead_record("only_a_lead", rating=CVSS_LOW))
    issues = attached(review.publish())["review_scope"]["issues"]
    counts = {row["title"].removeprefix("– "): tuple(row["counts"].values()) for row in issues["totals"]}
    # leads, hunt, SAST together, club, all; "found_twice" is an issue of the leads and of the club.
    assert counts == {
        "Potential issues": (10, 0, 10, 3, 12),
        "severity taken from a CVSS score, not from a model": (1, 0, 1, 0, 1),
        "Not vetted: severity below the setting": (2, 0, 2, 0, 2),
        "No input path found (model-judged)": (1, 0, 1, 0, 1),
        "Held: no route found, not ruled out": (1, 0, 1, 0, 1), "no route found, critical or high": (1, 0, 1, 0, 1),
        "Held: no route found, not ruled out (missing fact)": (1, 0, 1, 0, 1), "missing fact, critical or high": (1, 0, 1, 0, 1),
        "Went on to vetting": (5, 0, 5, 3, 7),
        "severity not rated": (1, 0, 1, 0, 1),
        "reachable by model judgement": (1, 0, 1, 0, 1),
        "reachability unknown": (0, 0, 0, 0, 0),
        "Vetted": (5, 0, 5, 3, 7),
        "Severity after vetting below the setting": (1, 0, 1, 1, 2),
        "Handed to the later stages": (4, 0, 4, 2, 5)}
    assert issues["summary"] == (
        "12 potential issues: 7 went on to vetting, 2 not vetted, 1 no input path found (model-judged), "
        "1 no route found, not ruled out, 1 no route found, not ruled out (missing fact)")
    assert {group["group"]: [row["issue_id"] for row in group["rows"]] for group in issues["groups"]} == {
        "below_severity": sorted([claim_id("rated_low"), lead_id("only_a_lead")]),
        "set_aside_by_model": [claim_id("no_path_by_model")],
        "no_route_found": [claim_id("no_route")], "missing_fact": [claim_id("fact_missing")],
        "severity not rated": [claim_id("never_rated")],
        "reachable by model judgement": [claim_id("model_judged")],
        "final_severity_below": claim_ids(["medium_after_vetting"]) + claim_ids(["club_medium_after_vetting"])}


def test_a_usually_critical_type_is_named_whether_it_kept_the_issue_or_not(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    sql = Rating("low", "low", "cheap-model", "constant query", critical_type="CWE-89")
    review.gate(gate_record("kept", lane="hunt", rating=KEPT), gate_record("by_the_club", lane="club", rating=USUALLY_CRITICAL),
                lead_record("one", rating=sql), lead_record("two", rating=sql), lead_record("three", rating=USUALLY_CRITICAL))
    review.sast("kept")
    report = attached(review.publish())
    issues = report["review_scope"]["issues"]
    counts = {row["title"].removeprefix("– "): tuple(row["counts"].values()) for row in issues["totals"]}
    assert counts["Not vetted: severity below the setting"] == (3, 0, 3, 1, 4)
    assert counts["although their weakness type is usually critical"] == (3, 0, 3, 1, 4)
    assert counts["rated below the setting, kept for its weakness type"] == (0, 1, 1, 0, 1)
    groups = {group["group"]: {row["issue_id"]: row["why"] for row in group["rows"]} for group in issues["groups"]}
    assert groups["rated below the setting, kept for its weakness type"] == {claim_id("kept"): "CWE-787 is usually critical"}
    assert groups["below_severity"][lead_id("one")] == "severity below the setting, although CWE-89 is usually critical"
    text = "\n".join(issue_markdown(report, str))
    assert ("4 issues were not vetted although their weakness type is usually critical. "
            "SAST leads: CWE-89 2, CWE-787 1; Review club: CWE-787 1.") in text
    assert "Vetted although rated below the setting (1)" in text


def test_attack_chains_are_named_apart_from_issues_without_a_record(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("found"))
    review.sast("found")
    atomic_json(review.attempt / "out/attack_chains/manifest.json", {
        "schema": "appsec-review/attack-chain-manifest/1", "items": [{"chain_id": "chain-1"}, {"chain_id": "chain-2"}]})
    report = attached(review.publish())
    issues = report["review_scope"]["issues"]
    assert issues["attack_chains"] == 2
    assert not any("without a record" in row["title"] for row in issues["totals"])
    assert ("The review also combined vetted issues into attack chains (2). They are made after this filter, so they "
            "have no record of it and are not counted here.") in "\n".join(issue_markdown(report, str))


def test_a_long_list_shows_the_most_severe_issues_and_says_where_the_others_are(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(*(lead_record(f"low_{number}") for number in range(SHOWN + 5)),
                *(lead_record(f"medium_{number}", rating=Rating("low", "medium")) for number in range(3)))
    report = attached(review.publish())
    (group,) = report["review_scope"]["issues"]["groups"]
    assert [row["severity"] for row in group["rows"]] == ["low to medium"] * 3 + ["low"] * (SHOWN - 3)
    text = "\n".join(issue_markdown(report, str))
    assert f"({SHOWN + 8})" in text and f"8 more in {RECORDS}" in text


def test_a_held_issue_is_listed_with_its_reason_and_never_called_unreachable(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    critical = Rating("high", "critical", "cheap-model", "writes past the end")
    review.gate(gate_record("no_route", rating=critical, reachability=NO_ROUTE_FOUND),
                gate_record("fact_missing", lane="club", reachability=MISSING_FACT),
                gate_record("not_built", reachability=FILE_NOT_BUILT), gate_record("not_parsed", reachability=FILE_NOT_PARSED))
    report = attached(review.publish())
    issues = report["review_scope"]["issues"]
    text = "\n".join(issue_markdown(report, str))
    assert "### Held: no route found, not ruled out (1)" in text and "### Held: no route found, not ruled out (missing fact) (1)" in text
    row = next(line for line in text.splitlines() if claim_id("no_route") in line)
    assert "high to critical; rated by a model" in row
    row = next(line for line in text.splitlines() if claim_id("fact_missing") in line)
    assert "class of the object" in row
    assert ("No route found, not ruled out: 1, of them 1 critical and 0 high. No route found, not ruled out (missing fact): 1, "
            "of them 0 critical and 1 high.") in text
    assert "### Held: route not checked, file not parsed (1)" in text and claim_id("not_parsed") in text
    assert "Route not checked, tree-sitter has no usable output for the file: 1, of them 0 critical and 1 high." in text
    assert "### Held: route not checked, file in no build (1)" in text and claim_id("not_built") in text
    assert "Route not checked, the file is in no analysed build: 1, of them 0 critical and 1 high." in text
    said = (text + json.dumps(issues) + summary_line(report) + str(issue_box(report)) + str(short_box(report))).lower()
    for word in ("not reachable", "not_reachable", "unreachable", "excluded", "dismissed", "refuted", "false positive"):
        assert word not in said
    assert re.search(r"\bsafe\b", said) is None


def test_an_issue_that_nobody_could_score_is_listed_with_what_its_tool_reported(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(lead_record("a_small_one", rating=Rating(cause="refused", reported="low")),
                lead_record("the_worst", rating=Rating(cause="missing_item", reported="critical")),
                gate_record("claim", rating=Rating()))
    report = attached(review.publish())
    issues = report["review_scope"]["issues"]
    counts = {row["title"].removeprefix("\u2013 "): tuple(row["counts"].values()) for row in issues["totals"]}
    assert counts["Held: not scored"] == (3, 0, 3, 0, 3) and counts["Went on to vetting"] == (0, 0, 0, 0, 0)
    assert counts["not scored, critical or high by the tool"] == (1, 0, 1, 0, 1)
    group = next(group for group in issues["groups"] if group["group"] == "not_scored")
    assert [(row["issue_id"], row["why"]) for row in group["rows"]] == [
        (lead_id("the_worst"), "no valid severity: missing item; the tool reported critical"),
        (lead_id("a_small_one"), "no valid severity: refused; the tool reported low"),
        (claim_id("claim"), "no valid severity")]
    text = "\n".join(issue_markdown(report, str))
    assert "### Held: not scored (3)" in text and "src/the_worst.c:3" in text
    assert ("3 issues are held because they have no valid score after all tries. The scanners report 1 of them as critical "
            "and 0 as high.") in text
    assert "3 not scored (no valid rating after all tries)" in summary_line(report)


def test_every_report_shows_label_score_its_basis_the_lines_and_the_place(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001", PROOF)
    review.gate(
        lead_record("cvss", rating=CVSS_LOW),
        gate_record("a|b", lane="club", rating=Rating("low", "low", "cheap-model", "only a log line",
                                                      tuple(f"src/a.c:{line}" for line in range(1, 8)))),
        gate_record("dead", lane="hunt", reachability=NOT_REACHABLE, vetting=PROOF))
    report = attached(review.publish())
    lines = issue_markdown(report, plain, number="7. ")
    text = "\n".join(lines).replace("\\_", "_")
    assert lines[0] == "## 7. Issues that were not examined further"
    row = next(line for line in text.splitlines() if claim_id("a|b") in line)
    assert row.count(" | ") == 4 and "src/a\\|b.c:3 in a\\|b" in row
    assert "review club" in row and "low; rated by a model; lines src/a.c:1, src/a.c:2, " in row and "and 2 more" in row
    assert "CWE-787" in row and "severity below the setting" in row
    row = next(line for line in text.splitlines() if lead_id("cvss") in line)
    assert "weakness type not recorded" in row
    assert "SAST leads (codeql)" in row and "low; taken from a CVSS score" in row and "src/cvss.c:3" in row
    assert "weakness type not recorded" in row
    assert "### Not reachable (1)" in text and "src/dead.c:3 in dead" in text
    for word in ("false positive", "rejected", "safe"):
        assert word not in text.lower()

    (box,) = issue_box(report)
    totals, *lists = [item for item in box.items if isinstance(item, Table)]
    assert [cell.text for cell in totals.rows[0]] == ["Potential issues", "1", "1", "2", "1", "3"]
    assert "low; taken from a CVSS score" in [cell.text for table in lists for row in table.rows for cell in row]
    assert summary_line(report).startswith("3 potential issues: 0 went on to vetting, 2 not vetted, 1 not reachable")
    assert summary_line(report) in str(short_box(report)[0].items)


def test_a_row_has_the_facts_of_the_issue_and_no_text_that_a_model_wrote(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    guess = Rating("low", "low", "cheap-model", "the model saw only a small write")
    path = ({"name": "main", "path": "src/main.c"}, {"name": "copy_name", "path": "src/lost.c"})
    review.gate(gate_record("held", rating=Rating("high", "critical", "cheap-model", "the model saw a large write"),
                            reachability=MISSING_FACT),
                gate_record("low", lane="club", rating=guess),
                replace(gate_record("lost", lane="hunt", reachability=replace(NO_ROUTE_FOUND, path=path)),
                        locations=({"path": "src/lost.c", "start_line": 7},)))
    review.sast("after", final="medium")
    source = review.publish()
    report = attached(source)
    text = "\n".join(issue_markdown(report, str))
    rows = {name: next(line for line in text.splitlines() if claim_id(name) in line) for name in ("held", "low", "lost")}
    assert rows["held"].endswith("| high to critical; rated by a model | src/held.c:3 in held | CWE-787 (Out-of-bounds Write) \u2014 "
                                 "no route found, not ruled out (missing fact: class of the object) |")
    assert "| CWE-787 (Out-of-bounds Write) \u2014 severity below the setting |" in rows["low"]
    assert "| src/lost.c:7 in copy_name | " in rows["lost"]
    assert f"That is in {RECORDS}." in text and "held writes past its buffer" in (source / RECORDS).read_text()

    # The view of a run from before this rule still has both texts.
    old = json.loads(json.dumps(report))
    for group in old["review_scope"]["issues"]["groups"]:
        for row in group["rows"]:
            row.update(statement="it writes past its buffer", why="the model saw a write")
    for shown in (report, old):
        said = "\n".join(issue_markdown(shown, str)) + str(issue_box(shown)) + str(short_box(shown))
        assert "writes past its buffer" not in said and "the model saw" not in said and claim_id("held") in said
    assert "writes past its buffer" not in json.dumps(report) and "the model saw" not in json.dumps(report)


def test_a_finding_without_a_final_rating_gets_the_one_before_vetting_and_the_place_of_its_issue(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(
        gate_record("rated"), gate_record("model"), gate_record("range"),
        gate_record("cvss", rating=Rating("high", "critical", basis="cvss")),
        gate_record("nobody", rating=Rating(None, None)), gate_record("club_only", lane="club"))
    for name, final in {"rated": "medium", "model": None, "range": ("medium", "high"), "cvss": None, "nobody": None,
                        "no_record": None}.items():
        review.sast(name, final=final)
    review.club("club_only", default="critical")
    root = review.publish()
    ids = {row["finding_package_id"]: row["claim_id"] for row in (*review.findings, *review.promoted)}
    rows = attached(root)["review_scope"]["findings"]
    assert {row["finding_package_id"]: row["claim_id"] for row in rows} == ids
    assert rows == sorted(rows, key=lambda row: row["finding_package_id"])
    found = {row["claim_id"]: (row["severity"], row["range"], row["basis"]) for row in rows}
    assert found == {
        claim_id("rated"): (None, "", ""), claim_id("nobody"): (None, "", ""), claim_id("no_record"): (None, "", ""),
        claim_id("model"): ("high", "high", "model"), claim_id("range"): ("high", "medium to high", "review"),
        claim_id("cvss"): ("critical", "high to critical", "cvss"),
        # Not the critical that the club takes from the weakness type alone.
        claim_id("club_only"): ("high", "high", "model")}
    places = {row["claim_id"]: row["place"] for row in rows}
    assert places[claim_id("model")] == {"path": "src/model.c", "start_line": 3, "end_line": 9}
    assert places[claim_id("no_record")] is None

    findings = [{"finding_package_id": row["finding_package_id"], "ship_block": {"technical_severity": final}}
                for row in rows for final in ("medium" if row["claim_id"] == claim_id("rated") else None,)]
    report = with_review_scope({"findings": findings}, attached(root)["review_scope"])
    shown = {ids[row["finding_package_id"]]: (rating_fields(row), rating_label(row)) for row in report["findings"]}
    assert shown == {
        **{claim_id(name): ((), "") for name in ("rated", "nobody", "no_record")},
        **{claim_id(name): ((("Severity before vetting", "high, rated by a model; not a final rating"),),
                            "high (before vetting, not final)") for name in ("model", "club_only")},
        claim_id("cvss"): ((("Severity before vetting", "high to critical, taken from a CVSS score; not a final rating"),),
                           "high to critical (before vetting, not final)"),
        claim_id("range"): ((("Severity range after vetting", "medium to high; not a final rating"),),
                            "medium to high (after vetting, not final)")}
    final = [{"finding_package_id": row["finding_package_id"], "severity": "LOW"} for row in rows]
    assert not any(rating_label(row) for row in with_review_scope(
        {"defects": final}, attached(root)["review_scope"])["defects"])


def test_a_secret_in_a_statement_is_not_shown_and_leaves_no_marker_behind(tmp_path: Path) -> None:
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record(f"token {secret}", rating=Rating("low", "low")))
    text = "\n".join(issue_markdown(attached(review.publish()), str))
    assert secret not in text and "[REDACTED]" in text and "<redacted" not in text


@pytest.mark.parametrize(("results", "assessed", "said"), [
    ([("applicable", "cannot_verify", "complete"), ("conditional", "cannot_verify", "not_dispatched"),
      ("not_applicable", "cannot_verify", "not_dispatched")], False,
     "No OWASP control was assessed in this run. 2 checks apply to the target, and none of them has a result."),
    ([("applicable", "satisfied", "complete"), ("applicable", "cannot_verify", "not_dispatched")], True,
     "1 of 2 applicable OWASP checks have a result: 1 met, 0 not met."),
    ([("undetermined", "cannot_verify", "not_dispatched")], False, "No check was found to apply to the target."),
    (None, False, "No OWASP control was assessed: this run has no published control assessment."),
], ids=["none", "some", "undetermined", "no-job"])
def test_the_report_says_plainly_when_no_owasp_control_was_assessed(
        tmp_path: Path, results: Any, assessed: bool, said: str) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.sast("found")
    root = review.publish()
    if results is not None:
        controls(root, *results)
    report = attached(root)
    text = "\n".join(owasp_markdown(report, str))
    assert text.startswith("## OWASP controls") and said in text and "is unknown." in text
    assert ("**No OWASP" in text) is not assessed
    (box,) = owasp_box(report)
    assert box.kind is (BoxKind.RESULT if assessed else BoxKind.GAP)
    assert said in str(short_box(report)[0].items)


def test_the_report_counts_the_code_and_the_handlers_that_no_question_was_asked_about(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.sast("found")
    root = review.publish()
    controls(root, ("applicable", "satisfied", "complete"))
    result = root / "jobs/job_owasp_control_assessment/default/attempt_0001/out/owasp_documents/owasp-workbench-result.json"
    atomic_json(result, {"coverage": {"questions": 9, "source_not_read": {"files": 0, "blocks": 0, "lines": 0}}})
    assert "Not checked" not in str(short_box(attached(root))[0].items)
    atomic_json(result, {"telemetry": [{}], "coverage": {
        "source_not_read": {"files": 2, "blocks": 3, "lines": 1200}, "questions_beyond_limit": {"V1.2.5": 4, "V2.2.1": 1},
        "questions_in_batches_not_run": 6,
        "message_handlers": {"declared": 9, "with_a_question": 7, "messages_without_a_known_handler": 5,
                             "not_checked": [{"function": "A::Run"}, {"function": "B::Run"}]}}})
    said = ("Not checked: 3 code blocks (1,200 lines) that could not be read; 2 handlers of remote messages without a "
            "question; 5 messages whose handler is not known; 11 questions left out by the settings of the run.")
    report = attached(root)
    assert said in str(short_box(report)[0].items) and said in "\n".join(owasp_markdown(report, str))


def test_a_review_without_the_filter_lists_only_what_its_final_severity_held_back(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.sast("found")
    root = review.publish()
    report = attached(root)
    assert report["review_scope"]["issues"] is None
    placeholder = (root / RECORDS).with_name("degraded-issue-gate.json")
    placeholder.parent.mkdir(exist_ok=True)
    atomic_json(placeholder, {"degraded": True})
    assert attached(root) == report
    assert issue_markdown(report, str) == [] and issue_box(report) == [] and summary_line(report) == ""


def test_the_report_suite_names_the_totals_or_says_that_it_could_not_read_them(tmp_path: Path) -> None:
    assert _scope_notes(tmp_path) == []
    review = every_case(tmp_path / "2026-11-02-0001").publish()
    controls(review, ("applicable", "cannot_verify", "not_dispatched"))
    totals, owasp = _scope_notes(review)
    assert totals.startswith("11 potential issues: 7 went on to vetting") and owasp.startswith("No OWASP control was")
    records = review / RECORDS
    records.chmod(0o644)
    records.write_text("{broken\n")
    assert _scope_notes(review) == [
        "How many issues were not examined further could not be read (JSONDecodeError)."]


def test_a_report_reads_only_the_view_that_the_gate_certified(tmp_path: Path) -> None:
    root = every_case(tmp_path / "2026-11-02-0001").publish()
    path = root / "jobs/job_final_publication_gate/default/attempt_0001/out/review_scope/review-scope.json"
    atomic_json(path, review_scope(root))
    gate = {"bindings": [artifact_ref(root, path)]}
    assert certified_scope(root, gate) == review_scope(root)

    assert certified_scope(root, {"bindings": []}) is None
    old = with_review_scope({}, None)
    assert not any((issue_markdown(old, str), owasp_markdown(old, str), issue_box(old), owasp_box(old), short_box(old)))

    atomic_json(path, {**review_scope(root), "run_id": "2026-11-02-0002"})
    with pytest.raises(IntegrityError):
        certified_scope(root, gate)
    with pytest.raises(IntegrityError, match="another run"):
        certified_scope(root, {"bindings": [artifact_ref(root, path)]})
