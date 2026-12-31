"""Each report and tracker shows the judged or verified place of an issue, not merely the finder's first one."""
from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_dossier_publication import job as dossier_job
from appsec_review.jobs.job_final_report_publication.job import bind_gate_render_context
from appsec_review.jobs.accepted_review import VerifiedReview
from appsec_review.jobs.job_final_publication_gate import job as gate_job
from appsec_review.jobs.job_final_report_publication.sarif import NOT_LOCATED, gate_sarif
from appsec_review.jobs.review_scope_view import SCHEMA, certified_places, review_scope
from appsec_review.reporting.detailed_finding_report import build_detailed_finding_report, render_detailed_markdown
from appsec_review.reporting.live_issue_trackers import (
    HUNT_BLIND_HTML_NAME, HUNT_BLIND_JSON_NAME, VERIFIER_LEADS_HTML_NAME, VERIFIER_LEADS_JSON_NAME, refresh_run_issue_trackers,
)
from appsec_review.reporting.sarif_export import validate_sarif_log
from appsec_review.review.issue_gate import FINDER, RATING
from appsec_review.review.issue_stream import IssueGateWriter, IssueRecord, Reachability
from appsec_review.review.shown_places import NOTES, PlacesByClaim, ShownPlace, ShownPlaces, places_to_show
from appsec_review.storage import atomic_json
from tests.dossier_fixture import settings
from tests.issue_stream_support import FILE_NOT_BUILT, NOT_REACHABLE, AcceptedReview, claim_id, complete, gate_record
from tests.reporting.test_live_issue_trackers import _build_club_fixture, _rel_json, _seal_job
from tests.unit.job_detailed_finding_report.test_detailed_finding_report import _make_dossier
from tests.unit.job_dossier_publication.test_coverage_edges import ROOT, _ctx, _seed_env
from tests.unit.job_final_publication_gate.test_job_and_attachments import gate_fixture
from tests.unit.reporting.test_sarif_projection import _bound
from tests.unit.review_decision_audit_wiring.helpers import package

CERTIFIED = "jobs/job_final_publication_gate/default/attempt_0001/out/review_scope/review-scope.json"
RULED_OUT = NOTES["set_aside_by_model"]
FIRST_REPORTED = f"First reported at src/wrong.c:3. Set aside for this issue: {RULED_OUT}."


def place(path: str, line: int, function: str, origin: str, state: str = "reachable") -> dict[str, Any]:
    return {"path": path, "line": line, "function": function, "from": [origin], "state": state, "reasons": [], "judgments": []}


WRONG = place("src/wrong.c", 3, "wrong", FINDER, "set_aside_by_model")
RIGHT = place("src/right.c", 40, "right", RATING)


def judged(name: str = "wrong", *places: dict[str, Any], **options: Any) -> IssueRecord:
    """The finder named ``src/wrong.c`` 3-9, the rating ``src/right.c`` 40, where the issue was judged."""
    record = gate_record(name, **options)
    return replace(record, places=places or (WRONG, RIGHT), locations=(
        {"path": "src/wrong.c", "start_line": 3, "end_line": 9, "function": "wrong"},),
        rating=replace(record.rating, lines=("src/right.c:40",)))


def certified(run_root: Path, claim: str, record: IssueRecord) -> dict[str, str]:
    """What the publication gate certifies for one claim."""
    atomic_json(run_root / CERTIFIED, {"schema": SCHEMA, "run_id": run_root.name, "issues": None, "owasp": None, "places": [
        {"claim_id": claim, **places_to_show(record).view()}]})
    return artifact_ref(run_root, run_root / CERTIFIED)


def test_the_gate_certifies_the_places_and_the_final_report_starts_with_them(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    held = judged("held", {**WRONG, "state": "file_not_built"}, reachability=FILE_NOT_BUILT)
    against = judged("against", WRONG, reachability=NOT_REACHABLE)
    review.gate(judged(), held, against, gate_record("plain"))
    review.sast("wrong", final="medium"), review.sast("held"), review.sast("against"), review.sast("plain", final="medium")
    root = review.publish()
    view = review_scope(root, with_places=True)
    assert {key: value for key, value in view.items() if key != "places"} == review_scope(root)
    listed = {row["issue_id"]: (row["location"], row["function"])
              for group in view["issues"]["groups"] for row in group["rows"]}
    assert listed.pop(claim_id("against")) == ("src/wrong.c:3", "wrong")
    assert listed == {claim_id("wrong"): ("src/right.c:40", "right"), claim_id("held"): ("src/wrong.c:3", "wrong"),
                      claim_id("plain"): ("src/plain.c:3", "plain")}

    atomic_json(root / CERTIFIED, view)
    gate = {"bindings": [artifact_ref(root, root / CERTIFIED)]}
    report = {"findings": [{"finding_package_id": f"finding-{name}", "claim_id": claim_id(name)} for name in ("wrong", "held", "against")]}
    context, _club = bind_gate_render_context(root, gate, report)
    assert context[claim_id("wrong")]["primary_location"] == {"path": "src/right.c", "start_line": 40, "end_line": 40, "function": "right"}
    assert context["finding-wrong"] == context[claim_id("wrong")]
    # A place in a file that no build has is not ruled out. The one that a model ruled out is.
    assert context[claim_id("held")]["primary_location"] == {"path": "src/wrong.c", "start_line": 3, "end_line": 9, "function": "wrong"}
    assert "primary_location" not in context.get(claim_id("against"), {})
    assert bind_gate_render_context(root, {"bindings": []}, report)[0].get("finding-wrong", {}).get("primary_location") is None


def test_a_run_whose_gate_recorded_no_places_certifies_none(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("old"))
    review.sast("old", final="medium")
    root = review.publish()
    assert review_scope(root, with_places=True) == review_scope(root)
    atomic_json(root / CERTIFIED, review_scope(root, with_places=True))
    assert certified_places(root, {"bindings": [artifact_ref(root, root / CERTIFIED)]}) == {}


def test_sarif_puts_the_result_at_the_judged_place_and_the_finders_next_to_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env, gate, report, _model, _patch = _bound(tmp_path, monkeypatch)
    claim = env.source["finding"]["claim_id"]
    [before] = gate_sarif(env.root, gate, report).sarif_log["runs"][0]["results"]
    assert "relatedLocations" not in before and "message" not in before["locations"][0]

    gate["bindings"].append(certified(env.root, claim, judged()))
    bundle = gate_sarif(env.root, gate, report)
    validate_sarif_log(bundle.sarif_log)
    [result] = bundle.sarif_log["runs"][0]["results"]
    [location], [related] = result["locations"], result["relatedLocations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/right.c"
    assert location["physicalLocation"]["region"]["startLine"] == 40 and "message" not in location
    assert location["logicalLocations"] == [{"name": "right", "kind": "function"}]
    assert related["physicalLocation"]["artifactLocation"]["uri"] == "src/wrong.c"
    assert related["physicalLocation"]["region"]["startLine"] == 3
    assert related["message"]["text"] == f"First reported here. Set aside for this issue: {RULED_OUT}"
    assert result["partialFingerprints"] == before["partialFingerprints"]


def test_sarif_keeps_the_dossiers_place_when_every_place_was_ruled_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env, gate, report, _model, _patch = _bound(tmp_path, monkeypatch)
    before = gate_sarif(env.root, gate, report).sarif_log["runs"][0]["results"][0]["locations"]
    gate["bindings"].append(certified(env.root, env.source["finding"]["claim_id"], judged("wrong", WRONG, reachability=NOT_REACHABLE)))
    assert gate_sarif(env.root, gate, report).sarif_log["runs"][0]["results"][0]["locations"] == before


@pytest.mark.parametrize("path", ["src/odd:name.c", "../right.c", "/right.c", "C:/right.c"])
def test_sarif_keeps_a_finding_whose_judged_place_it_cannot_write(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    env, gate, report, _model, _patch = _bound(tmp_path, monkeypatch)
    [before] = gate_sarif(env.root, gate, report).sarif_log["runs"][0]["results"]
    shown = ShownPlaces((ShownPlace(path, 40, 40, "right"), ShownPlace("src/also.c", 7, 7, "also")), None)
    atomic_json(env.root / CERTIFIED, {"schema": SCHEMA, "run_id": env.root.name, "issues": None, "owasp": None, "places": [
        {"claim_id": env.source["finding"]["claim_id"], **shown.view()}]})
    gate["bindings"].append(artifact_ref(env.root, env.root / CERTIFIED))
    bundle = gate_sarif(env.root, gate, report)
    validate_sarif_log(bundle.sarif_log)
    [result] = bundle.sarif_log["runs"][0]["results"]
    [location], [related] = result["locations"], result["relatedLocations"]
    assert {**location, "message": None} == {**before["locations"][0], "message": None}
    assert location["message"]["text"] == NOT_LOCATED
    assert related["physicalLocation"]["artifactLocation"]["uri"] == "src/also.c"
    assert result["ruleId"] == before["ruleId"]


def _damaged(record: IssueRecord) -> IssueRecord:
    return replace(record, places=({**RIGHT, "state": "of_a_later_version"},))


def test_a_damaged_place_costs_neither_the_scope_nor_the_other_issues(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(judged(), _damaged(judged("bad")))
    review.sast("wrong", final="medium"), review.sast("bad", final="medium")
    view = review_scope(review.publish(), with_places=True)
    listed = {row["issue_id"]: row["location"] for group in view["issues"]["groups"] for row in group["rows"]}
    assert listed == {claim_id("wrong"): "src/right.c:40", claim_id("bad"): "src/wrong.c:3"}
    [gap] = view["place_gaps"]
    assert gap.startswith("places_in_reports: ") and claim_id("bad") in gap


def test_the_publication_gate_and_the_dossiers_record_what_could_not_be_read(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gap = "places_in_reports: a judged place is damaged"
    fx = gate_fixture(tmp_path / "gate")
    monkeypatch.setattr(gate_job, "load_accepted_review", lambda *_a, **_kw: VerifiedReview(deepcopy(fx.document), fx.audit))
    monkeypatch.setattr(gate_job, "reverify_snapshot", lambda *_a, **_kw: None)
    monkeypatch.setattr(gate_job, "review_scope", lambda root, **kw: {**review_scope(root, **kw), "place_gaps": [gap]})
    read = gate_job.build_job(repository_root=ROOT).units[0].handler(fx.unit("load.verify_review"))
    assert read["gaps"] == [gap] and read["terminal_status"] == "COMPLETED_WITH_GAPS"
    fx.job.close_gap_streams()
    assert gap in [row["reason"] for row in _recorded(fx.job.attempt_root)]

    env = _seed_env(tmp_path / "dossiers", monkeypatch)
    places = PlacesByClaim()
    places.gaps = (gap,)
    monkeypatch.setattr(dossier_job, "shown_places", lambda _root: places)
    context = _ctx(env.root)
    result = dossier_job.build_job(
        repository_root=ROOT, review_loader=lambda *_a, **_kw: SimpleNamespace(document=env.verified),
        core_factory=lambda *_a: SimpleNamespace(read_excerpt=lambda **_kw: {"results": env.source["excerpts"], "truncated": False}),
    ).execute(context)
    assert gap in result["outputs"]["acceptance.publish_handoff"]["gaps"]
    assert gap in [row["reason"] for row in _recorded(context.attempt_root)]


def _recorded(attempt: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (attempt / "gaps.jsonl").read_text("utf-8").splitlines()]


def test_the_detailed_report_names_the_judged_place_and_says_where_it_was_first_reported(tmp_path: Path) -> None:
    root = tmp_path / "2026-11-02-0001"
    finding = package(0, "confirmed")
    identity = finding["finding_package_id"]
    reference = {"path": "data/dossier.json", "sha256": "b" * 64}

    def built(*bindings: dict[str, str]) -> tuple[dict[str, Any], str]:
        report, _diagrams = build_detailed_finding_report(
            {"run_id": root.name, "status": "PASS", "review": {"status": "COMPLETE"}, "bindings": list(bindings),
             "packages": [{**finding, "bucket": "publishable"}], "attachments": {}, "limitations": [],
             "buckets": {"publishable": [identity], "verification_backlog": []}},
            {identity: (_make_dossier(finding, root.name), reference)}, gate_handoff=reference, gate_document=reference,
            configuration_profile={"name": "dev", "sha256": None}, run_root=root)
        return report["defects"][0], render_detailed_markdown(report)

    before, _text = built()
    assert before["primary_location"]["path"] == "src/parser.c"
    defect, text = built(certified(root, finding["claim_id"], judged()))
    assert (defect["primary_location"]["path"], defect["primary_location"]["start_line"]) == ("src/right.c", 40)
    assert defect["enclosing_symbol"] == "right"
    assert defect["diagram_provenance"]["notes"][0] == FIRST_REPORTED
    assert "First reported at" in text and "src/right.c:40" in text


def test_the_dossier_starts_with_the_source_of_the_judged_place() -> None:
    relations = [{"relation_id": f"r-{path}", "entity_id": f"asr:ast_node:{number}", "entity_kind": "ast_node", "locator": locator}
                 for number, (path, locator) in enumerate((
                     ("wrong", "src/wrong.c:3-9"), ("other", "src/other.c:5-6"), ("right", "src/right.c:38-44#b1-2@x")))]

    class Core:
        def read_excerpt(self, *, identity: str, context_lines: int) -> dict[str, Any]:
            return {"results": [{"identity": identity}], "truncated": False}

    def first_ones(**options: Any) -> list[str]:
        finding = {"direct_evidence": [row["relation_id"] for row in relations]}
        found, _gaps = dossier_job._excerpts(Core(), relations, finding, settings(), **options)
        return [row["identity"][-1] for row in found]

    assert first_ones() == ["0", "1", "2"]
    assert first_ones(shown=places_to_show(judged())) == ["2", "1", "0"]


def _pages(run_root: Path, out: Path) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    refresh_run_issue_trackers(run_root, out_dir=out)
    leads, hunt = (json.loads((out / name).read_text("utf-8")) for name in (VERIFIER_LEADS_JSON_NAME, HUNT_BLIND_JSON_NAME))
    return ({row["claim_id"]: row for row in leads["leads"]}, {row["claim_id"]: row for row in hunt["vulnerabilities"]},
            (out / VERIFIER_LEADS_HTML_NAME).read_text("utf-8"), (out / HUNT_BLIND_HTML_NAME).read_text("utf-8"))


def test_the_trackers_show_the_judged_place_and_then_the_verified_one(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    moved, held, untouched = _build_club_fixture(run_root)
    club = next((run_root / "jobs/job_independent_review_club/default").glob("attempt_*"))
    for path in (club / "out").rglob("*.json"):     # a statement can name the finder's line too
        path.write_text(path.read_text("utf-8").replace("strlen(supplied_hex).", "strlen(supplied_hex) in src/wrong.c:3."), "utf-8")
    before = _pages(run_root, tmp_path / "before")
    assert before[1][moved]["affected_locations"][0] == "src/wrong.c:3"
    writer = IssueGateWriter(club, "club")
    writer.add(replace(judged(lane="club"), issue_id=moved))
    writer.add(replace(judged("wrong", WRONG, lane="club", reachability=Reachability("set_aside_by_model")), issue_id=held))
    # The club's gate alone, before the review has started.
    leads, hunt, leads_page, hunt_page = _pages(run_root, tmp_path / "club")
    for rows in (leads, hunt):
        assert rows[moved]["affected_locations"][0] == "src/right.c:40" and "src/wrong.c:3" not in rows[moved]["affected_locations"]
        assert rows[moved]["location_remarks"] == [FIRST_REPORTED] and rows[moved]["other_locations"] == ["src/wrong.c:3"]
        assert rows[held]["location_remarks"] == [f"Set aside for this issue: src/wrong.c:3 ({RULED_OUT})."]
        assert "location_remarks" not in rows[untouched]
    for number, rows in enumerate((leads, hunt)):
        for claim in (held, untouched):     # nothing is left to show, or the gate has no row
            assert rows[claim]["affected_locations"] == before[number][claim]["affected_locations"]
    for page in (leads_page, hunt_page):
        assert "src/right.c:40" in page and "First reported at src/wrong.c:3." in page
    assert leads[moved]["affected_symbols"][0] == "right"

    # Then the review's verifier cites the exact place itself.
    review = run_root / "jobs/job_inference_security_review/default/attempt_0001"
    cited = {**_rel_json(moved, "asr:ast_node:" + "1" * 64, "affected_construct", "supports", 1),
             "entity_kind": "ast_node", "locator": f"src/deep.c:71-73#b10-90@{'a' * 64}"}
    out = review / "out/independent_club_verification"
    atomic_json(out / "promoted/relations/one.json", {"claim_id": moved, "relations": [cited]})
    receipt = out / "cells" / cited["producing_cell_id"] / "attempt-1.json"
    for number, (disposition, first) in enumerate((("supported", ["src/deep.c:71", "src/right.c:40"]),
                                                   ("contradicted", ["src/right.c:40"]))):
        atomic_json(receipt, {"status": "succeeded", "model": "model-1", "result": {"proposed_disposition": disposition}})
        complete(review)
        for rows in _pages(run_root, tmp_path / f"review-{number}")[:2]:
            assert rows[moved]["affected_locations"][:2] == first
            assert ("src/deep.c:71" in rows[moved]["affected_locations"]) == (disposition == "supported")
            assert rows[moved]["location_remarks"] == [FIRST_REPORTED]


@pytest.mark.parametrize("damage", ["unknown state", "no origin", "not json", "club file", "club file without a claim"])
def test_damaged_places_do_not_stop_the_trackers(tmp_path: Path, damage: str) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    moved, bad, _untouched = _build_club_fixture(run_root)
    club = next((run_root / "jobs/job_independent_review_club/default").glob("attempt_*"))
    before = _pages(run_root, tmp_path / "before")
    writer = IssueGateWriter(club, "club")
    writer.add(replace(judged(lane="club"), issue_id=moved))
    if damage.startswith("club"):
        review = run_root / "jobs/job_inference_security_review/default/attempt_0001"
        relation = review / "out/independent_club_verification/promoted/relations/one.json"
        atomic_json(relation, {"relations": []})
        if damage == "club file":
            relation.write_text("{", "utf-8")
        complete(review)
    else:
        broken = {"unknown state": {**RIGHT, "state": "of_a_later_version"},
                  "no origin": {key: value for key, value in RIGHT.items() if key != "from"}, "not json": RIGHT}[damage]
        writer.add(replace(judged(lane="club"), issue_id=bad, places=(broken,)))
        if damage == "not json":
            [path] = [each for each in club.rglob("*.jsonl") if bad in each.read_text("utf-8")]
            path.write_text("".join(line[:-9] + "\n" if bad in line else line + "\n"
                                    for line in path.read_text("utf-8").splitlines()), "utf-8")
    after = _pages(run_root, tmp_path / "after")
    for number, name in enumerate((VERIFIER_LEADS_JSON_NAME, HUNT_BLIND_JSON_NAME)):
        assert after[number][moved]["affected_locations"][0] == "src/right.c:40"
        assert after[number][bad]["affected_locations"] == before[number][bad]["affected_locations"]
        [gap] = json.loads((tmp_path / "after" / name).read_text("utf-8"))["place_gaps"]
        assert gap.startswith("places_in_reports: ")


def _hunt_row(run_root: Path, out: Path, claim: str) -> dict[str, Any]:
    refresh_run_issue_trackers(run_root, out_dir=out)
    rows = json.loads((out / HUNT_BLIND_JSON_NAME).read_text("utf-8"))["vulnerabilities"]
    return next(row for row in rows if row["claim_id"] == claim)


def test_the_hunt_tracker_starts_with_the_judged_place_although_the_statement_names_another(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    review, cid = _seal_job(run_root, "job_inference_security_review"), claim_id("wrong")
    ledger = review / "teams/hunt_review/ledger.jsonl"
    ledger.parent.mkdir(parents=True)
    ledger.write_text(json.dumps({"kind": "claim_proposed", "subject_id": cid, "body": {"claim": {
        "claim_id": cid, "lane": "hunt", "package_id": "hunt-pkg-9", "weakness_cwe": "CWE-416", "security_predicate": "temporal_memory",
        "statement": "A callback in src/wrong.c:3 uses the vote after its release.", "affected_entities": []}}}) + "\n", "utf-8")
    atomic_json(review / "out/review_packages/hunt-packages.json", {"packages": [{"package_id": "hunt-pkg-9"}]})
    writer = IssueGateWriter(review, "hunt")
    before = _hunt_row(run_root, tmp_path / "before", cid)
    assert before["affected_locations"] == ["src/wrong.c:3"] and "location_remarks" not in before
    writer.add(judged(lane="hunt"))
    row = _hunt_row(run_root, tmp_path / "after", cid)
    assert row["affected_locations"] == ["src/right.c:40"] and row["affected_symbols"][0] == "right"
    assert row["location_remarks"] == [FIRST_REPORTED] and row["other_locations"] == ["src/wrong.c:3"]


def test_the_trackers_of_a_run_without_places_stay_as_they_were(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    before = _pages(run_root, tmp_path / "before")[:2]
    club = next((run_root / "jobs/job_independent_review_club/default").glob("attempt_*"))
    IssueGateWriter(club, "club").add(replace(gate_record("old", lane="club"), issue_id=claims[0]))
    for old, new in zip(before, _pages(run_root, tmp_path / "after")[:2], strict=True):
        assert {claim: (row["affected_locations"], row["affected_symbols"]) for claim, row in new.items()} == {
            claim: (row["affected_locations"], row["affected_symbols"]) for claim, row in old.items()}
        assert not any("location_remarks" in row or "other_locations" in row for row in new.values())
