"""The check cards in the control assessment: places, readings, questions, claims."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.check_cards.__main__ import main as cards_main
from appsec_review.check_cards.library import load_library
from appsec_review.check_cards.mapping import load_mapping
from appsec_review.config.owasp import CheckCards
from appsec_review.inference import ModelResult, recording
from appsec_review.inference.errors import ModelOutputError
from appsec_review.jobs.artifacts import OWASP_CHECK_COVERAGE
from appsec_review.jobs.job_owasp_control_assessment import card_offline
from appsec_review.owasp_workbench import assessment, card_checks, card_claims, card_places, card_report
from appsec_review.review.scope import Component
from appsec_review.threat_model.reference import load_reference
from tests.unit.job_owasp_control_assessment.support import (
    NATIVE_IO_SOURCE,
    ScriptedAssessment,
    _base_app_config,
    accepted_fixture,
    context_for,
    execute,
)
from tests.unit.job_owasp_control_assessment.test_audit_assessment import unknown_turn

ROOT = Path(__file__).resolve().parents[3]
SHIP = """#include <string.h>
static int session_token_ok(const char *token) {
    return token[0] != 0;
}
void receive(char *out, const char *in, unsigned n) {
    memcpy(out, in, n);
}
int idle(int a) {
    return a + 1;
}
"""


@pytest.fixture(scope="module")
def library():
    return load_library()


@pytest.fixture(scope="module")
def catalog():
    return load_reference(ROOT)


def fact_row(kind, path, lines, *, source, **payload):
    """A record of the tag or the graph index."""
    index = "tags" if kind == "tag_assignment" else "analysis"
    return {"identity": f"{kind}:{path}:{lines}:{sorted(payload.items())}", "kind": kind, "index": index,
            "shard_id": "default", "name": payload.get("tag", ""),
            "payload": payload if kind == "tag_assignment" else {"result": payload},
            "location": {"path": path, "file_sha256": hashlib.sha256(source.encode()).hexdigest(),
                         "start_line": lines[0], "end_line": lines[1]}}


TAGS = ({"name": "tags", "shard_id": "default", "sha256": "4" * 64, "producer": {"job": "job_security_tagging"}},)


def test_a_place_is_a_function_with_the_facts_of_every_index(accepted, library, catalog):
    rows = [fact_row("tag_assignment", "a.cpp", (3, 3), source=SHIP, tag="func:authn:jwt"),
            fact_row("entry_point", "a.cpp", (5, 5), source=SHIP, source_class="remote"),
            fact_row("tag_assignment", "a.cpp", (3, 3), source="other content", tag="func:net:http-client")]
    item = accepted({"a.cpp": SHIP}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    found = card_places.card_places(item.resolver, library, catalog)
    facts = {place.function: place.location.facts for place in found.places.values()}
    assert set(facts) == {"session_token_ok", "receive"}  # nothing is recorded in idle()
    assert facts["session_token_ok"] == {"tag:func:authn:jwt"}
    assert {"source:remote", "recognizer:c_copy_sink/1", "interaction:network_receive"} <= facts["receive"]
    assert all(place.whole and place.location.language == "cpp" for place in found.places.values())
    assert any("other source" in gap for gap in found.gaps["*"])


def test_a_long_function_and_loose_lines_make_excerpts_that_hold_every_fact(accepted, library, catalog):
    body = "\n".join(f"    memcpy(a, b, {line});" if line in (10, 150, 290) else "    a++;" for line in range(300))
    source = f"void big(char *a, char *b) {{\n{body}\n}}\nint table[] = {{1}};\n"
    rows = [fact_row("tag_assignment", "a.cpp", (303, 303), source=source, tag="func:authn:jwt"),
            fact_row("tag_assignment", "a.cpp", (1, 303), source=source, tag="func:net:http-client")]
    item = accepted({"a.cpp": source}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    found = card_places.card_places(item.resolver, library, catalog)
    pieces = [place for place in found.places.values() if place.function == "big"]
    assert all(not place.whole and place.location.lines[1] - place.location.lines[0] < 120 for place in pieces)
    assert all(any(first <= line <= last for first, last in (place.location.lines for place in pieces))
               for line in (12, 152, 292))
    assert [place.location.facts for place in found.places.values() if not place.function] == [{"tag:func:authn:jwt"}]
    assert any("whole file" in gap for gap in found.gaps["*"])


def test_places_of_the_first_controls_in_the_order_come_first(accepted, library, catalog):
    rows = [fact_row("tag_assignment", "a.cpp", (3, 3), source=SHIP, tag="func:authn:jwt")]
    item = accepted({"a.cpp": SHIP}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    found = card_places.card_places(item.resolver, library, catalog)
    assert [place.function for place in sorted(found.places.values(), key=lambda place: place.location.rank)
            ] == ["session_token_ok", "receive"]


PROFILE = {"provider": "offline-test", "model": "inert", "reasoning": "low", "retries": 1,
           "timeout_seconds": 5, "max_input_tokens": 24000, "max_output_tokens": 6000}
CORRELATION = {"run_id": "unit-run", "job_id": "job_owasp_control_assessment", "attempt_id": "attempt_0001",
               "step_id": "verification", "task_id": "check_cards"}


class Reader:
    """Answers free readings and checklists. ``problems`` maps an item to the lines that show its problem."""

    def __init__(self, root, problems=None, checklist_error=None, unread=()):
        self.root, self.problems, self.error, self.unread = root, problems or {}, checklist_error, unread
        self.readings, self.checklists, self.sealed_before = [], [], []

    def sealed(self, kind):
        found = [json.loads(path.read_text()) for path in self.root.glob("data/indexes/owasp/receipts/*/*.json")]
        return [item for item in found if item.get("kind") == kind]

    def __call__(self, request, **_):
        task = request.task_input
        if task["mode"] == "free_reading":
            self.readings.append(request)
            return ModelResult({"schema": card_checks.READING_SCHEMA, "places": [
                {"place": item["place"], "findings": [{"summary": f"seen in {item['function']}", "lines": item["lines"]}]}
                for item in task["places"] if item["function"] not in self.unread]})
        self.checklists.append(request)
        self.sealed_before.append({place for item in self.sealed("free_reading") for place in item["places"]})
        if self.error:
            raise self.error
        listed = dict(re.findall(r"^(P[0-9]+): .* lines [0-9]+-[0-9]+: (.*)$", task["checklist"], re.M))
        places = {item["place"]: item for item in task["places"]}
        rows = []
        for place, items in listed.items():
            for item in items.split(", "):
                lines = self.problems.get(item)
                hit = lines and places[place]["lines"][0] <= lines[0] <= lines[1] <= places[place]["lines"][1]
                rows.append({"place": place, "item": item, "outcome": "problem_found", "reason": "shown here",
                             "citations": [{"path": places[place]["path"], "lines": list(lines)}]} if hit else
                            {"place": place, "item": item, "outcome": "could_not_tell", "reason": "not shown",
                             "missing_fact": "the caller"})
        return ModelResult({"schema": "appsec-review/check-answers/2", "items": rows,
                            "anything_else": [{"place": place, "concerns": []} for place in listed]})


@pytest.fixture
def cards(accepted, library, catalog, settings, tmp_path):
    """Plan and ask the cards for SHIP, with the control questions a test gives."""
    rows = [fact_row("tag_assignment", "a.cpp", (3, 3), source=SHIP, tag="func:authn:jwt")]
    item = accepted({"a.cpp": SHIP}, languages={"a.cpp": "C++"}, extra_rows=rows, extra_shards=TAGS)
    mapping = load_mapping(library)

    def plan(packages=None, batch_results=(), results=(), max_places=0, **given):
        return card_checks.plan(item.resolver, library, mapping, catalog,
                                settings=replace(settings, check_cards=CheckCards(True, max_places)),
                                packages=packages or {}, batch_results=batch_results, results=results, **given)

    def ask(todo, infer):
        return card_checks.ask_cards(todo, repository_root=ROOT, run_root=tmp_path, resolver=item.resolver,
                                     infer=infer, profile=PROFILE, correlation=CORRELATION)
    return SimpleNamespace(plan=plan, ask=ask, root=tmp_path, resolver=item.resolver)


def outcomes(answers, place):
    return {answer.item: (answer.outcome, answer.reason) for answer in answers if f":{place}" in answer.subject}


def test_a_place_without_a_control_question_is_read_freely_and_sealed_before_its_checklist(cards, library):
    infer = Reader(cards.root, problems={"tokens.signature": (3, 3)})
    done = cards.ask(cards.plan(), infer)
    assert len(infer.readings) == 1 and infer.checklists
    assert not any(item.id in json.dumps(infer.readings[0].task_input) + infer.readings[0].guidance_text
                   for item in library.items.values())
    asked = {f"a.cpp:{first}-{last}" for request in infer.checklists for entry in request.task_input["places"]
             for first, last in [entry["lines"]]}
    assert asked == {"a.cpp:2-4", "a.cpp:5-7"}
    assert all({"api:a.cpp:2-4", "api:a.cpp:5-7"} <= sealed for sealed in infer.sealed_before)
    at_token = outcomes(done.answers, "a.cpp:2-4")
    assert at_token["tokens.signature"][0] == "problem_found" and "V9.1.1" in library.items["tokens.signature"].controls
    assert at_token["tokens.fixed-method"][0] == "could_not_tell"
    assert {note["summary"] for note in done.notes} == {"seen in session_token_ok", "seen in receive"}
    assert not any(finding.verified for finding in done.findings)


def test_a_reading_that_was_changed_or_had_seen_a_checklist_is_refused(cards):
    done = cards.ask(cards.plan(), Reader(cards.root))
    reading = next(name for name in done.receipts
                   if json.loads((cards.root / name).read_text())["kind"] == "free_reading")
    path = cards.root / reading
    value = json.loads(path.read_text())
    next(iter(value["places"].values()))["findings"][0]["summary"] = "made up afterwards"
    path.chmod(0o644)
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="not the sealed one"):
        card_checks.check_read_first(cards.root, done.receipts)


@pytest.mark.parametrize(("error", "reason", "times"), [
    (ModelOutputError("declined", failure_class="refusal"), "refusal", 1),
    (ModelOutputError("cut off", failure_class="truncated_output"), "truncated", 1),
    (ModelOutputError("no JSON", failure_class="no_json_object"), "failure", 2)])
def test_a_checklist_without_an_answer_leaves_its_items_not_checked(cards, error, reason, times):
    todo = cards.plan()
    infer = Reader(cards.root, checklist_error=error)
    done = cards.ask(todo, infer)
    assert {answer.reason for answer in done.answers if answer.source == "inference"} == {reason}
    assert len(infer.checklists) == times * done.calls["checklists"]
    assert len(done.notes) == 2  # the sealed readings stay


def test_an_unread_place_gets_no_checklist(cards):
    infer = Reader(cards.root, unread=("receive",))
    done = cards.ask(cards.plan(), infer)
    assert set(outcomes(done.answers, "a.cpp:5-7").values()) == {("not_checked", "no_answer")}
    assert all(entry["lines"] == [2, 4] for request in infer.checklists for entry in request.task_input["places"])


def control_question(root, resolver, *, control="V1.4.1", recognizer="c_copy_sink/1", lines=(5, 7), outcome=None,
                     refused=False, set_aside=False):
    """One control question at ``lines`` as the job holds it: package, batch result with its receipt, verified row."""
    sha = hashlib.sha256(SHIP.encode()).hexdigest()
    obligation = {"obligation_id": "row:one", "supported": True, "not_asked": None,
                  "procedure": {"control": control, "recognizer": recognizer},
                  "subject": {"locator": {"path": "a.cpp", "lines": list(lines), "file_sha256": sha}}}
    said = {"obligation_id": "row:one", "outcome": outcome or "cannot_verify", "rationale": "the size is not checked"}
    receipt = "data/indexes/owasp/receipts/attempt_0001/first.json"
    (root / receipt).parent.mkdir(parents=True, exist_ok=True)
    (root / receipt).write_text(json.dumps({"schema": "appsec-review/owasp-model-receipt/1",
                                            "proposal": {"results": [{"row_id": "row", "obligations": [said]}]}}))
    cited = [{"locator": {"path": "a.cpp", "lines": [6, 6]}}]
    result = {"obligation": obligation, **said, "supporting": cited if outcome == "satisfied" else [],
              "contradictory": cited if outcome == "not_satisfied" else [], "final_outcome": outcome,
              "disposition": "independently_assessed" if outcome else "unresolved"}
    worker = {"receipts": [receipt], "answered_by": {} if set_aside else {"row": {"row:one": {
        "asked": ["m"], "served": ["m"], **({"refused": ["m"]} if refused else {})}}}}
    if set_aside:
        worker["first_pass"] = {"set_aside": {"row": {"row:one": {}}}}
    return {"packages": {"batch": [{"row_id": "row", "component": {"component_id": "api"},
                                    "proof_obligations": [obligation]}]},
            "batch_results": [{"batch_id": "batch", "worker": worker}],
            "results": [{"row_id": "row", "obligations": [result]}]}


def test_a_place_the_assessor_answered_is_not_read_again_and_its_answer_is_reused(cards):
    todo = cards.plan(**control_question(cards.root, cards.resolver, outcome="not_satisfied"))
    infer = Reader(cards.root)
    done = cards.ask(todo, infer)
    assert [item["function"] for item in infer.readings[0].task_input["places"]] == ["session_token_ok"]
    answer, = [item for item in done.answers if item.item == "received-sizes.destination-size" and ":5-7" in item.subject]
    assert (answer.outcome, answer.source) == ("problem_found", "reused")
    assert (answer.subject, answer.item) in todo.confirmed
    places = [(entry, request.task_input["checklist"]) for request in infer.checklists
              for entry in request.task_input["places"] if entry["lines"] == [5, 7]]
    assert places and all(entry["you_recorded"] == ["V1.4.1 not_satisfied: the size is not checked"]
                          for entry, _ in places)
    assert not any("[received-sizes.destination-size]" in text for _, text in places)
    assert done.calls["places_read_by_the_assessor"] == 1


@pytest.mark.parametrize(("how", "reason"), [({"refused": True}, "refusal"), ({"set_aside": True}, "set_aside")])
def test_what_was_refused_or_set_aside_is_not_sent_again(cards, how, reason):
    infer = Reader(cards.root)
    done = cards.ask(cards.plan(**control_question(cards.root, cards.resolver, **how)), infer)
    at_place = outcomes(done.answers, "a.cpp:5-7")
    assert at_place["received-sizes.destination-size"] == ("not_checked", reason)
    assert at_place["received-sizes.index-range"][0] == "could_not_tell" or reason == at_place[
        "received-sizes.index-range"][1]
    assert not any("[received-sizes.destination-size]" in request.task_input["checklist"] for request in infer.checklists)


def places_to_ask(todo):
    return {place.id for place in todo.selection.locations if todo.to_ask(place.id)}


def test_a_limit_serves_the_controls_without_an_answer_first(cards):
    """The copy has a verified failure of V1.4.1. A place that could only repeat that comes after one that could not."""
    failed = control_question(cards.root, cards.resolver, outcome="not_satisfied")
    both = {("api", "V1.4.1"), ("api", "V9.1.1")}
    for given, kept, other in (({"assessed": both}, "2-4", "5-7"), ({"assessed": both, **failed}, "2-4", "5-7"),
                               ({"assessed": {("api", "V1.4.1")}}, "5-7", "2-4")):
        todo = cards.plan(max_places=1, **given)
        assert places_to_ask(todo) == {f"api:a.cpp:{kept}"}
        assert {row.subject for row in todo.selection.due if row.left_out == "limit"} == {f"api:a.cpp:{other}"}
    todo = cards.plan(max_places=1, assessed=both, **failed)
    reused, = [answer for answer in cards.ask(todo, Reader(cards.root)).answers
               if answer.item == "received-sizes.destination-size" and ":5-7" in answer.subject]
    assert reused.source == "reused", "an answer that exists costs nothing, so the limit does not drop it"
    assert "received-sizes.destination-size" not in {row.item for row in todo.selection.due if row.left_out}


def test_source_of_several_components_is_read_once_and_answered_for_each(cards):
    resolver = cards.resolver
    resolver.scope.components += (Component("web", ".", "component"),)
    failed = control_question(cards.root, resolver, outcome="not_satisfied")  # of api alone
    todo, infer = cards.plan(**failed), Reader(cards.root, problems={
        "tokens.fixed-method": (3, 3), "received-sizes.destination-size": (6, 6)})
    assert places_to_ask(todo) == {f"{owner}:a.cpp:{lines}" for owner in ("api", "web") for lines in ("2-4", "5-7")}
    done = cards.ask(todo, infer)
    assert [item["function"] for request in infer.readings for item in request.task_input["places"]] == ["session_token_ok"]
    sent = [(place["lines"][0], item) for request in infer.checklists
            for name, items in re.findall(r"^(P[0-9]+): .* lines [0-9]+-[0-9]+: (.*)$", request.task_input["checklist"], re.M)
            for place in request.task_input["places"] if place["place"] == name for item in items.split(", ")]
    assert len(sent) == len(set(sent)), "no question is sent twice"
    found = {(answer.subject, answer.item): answer for answer in done.answers}
    assert len(found) == len(done.answers) and set(found) == {(row.subject, row.item) for row in todo.selection.due}
    for owner in ("api", "web"):
        assert found[f"{owner}:a.cpp:2-4", "tokens.fixed-method"].outcome == "problem_found"
    size = "received-sizes.destination-size"
    assert [found[f"{owner}:a.cpp:5-7", size].source for owner in ("api", "web")] == ["reused", "inference"]
    assert [note["components"] for note in done.notes] == [["api", "web"]]
    assert {finding.component for finding in done.findings} == {"api", "web"}
    record = card_report.coverage(todo, done, card_claims.ClaimResults({}))
    assert record["controls"]["V9.1.2"]["components"].keys() == {"api", "web"}

    limited = cards.plan(max_places=1)
    assert places_to_ask(limited) == {"api:a.cpp:2-4", "web:a.cpp:2-4"}, "shared source takes the limit once"
    done = cards.ask(limited, Reader(cards.root))
    record = card_report.coverage(limited, done, card_claims.ClaimResults({}))
    left = {(row["component"], row["card"]): row for row in record["left_out_by_a_limit"]}
    row = left["web", "received-sizes"]
    assert row["places"] == 1 and row["items"] > 1 and row["limit"] == "max_locations=1"
    assert all(answers["due"] == answers["outcomes"]["not_checked"] + answers["outcomes"]["could_not_tell"]
               for answers in record["components"].values()), "what was left out is never clean"
    gap, = [text for text in card_report.gaps(limited, done, card_claims.ClaimResults({}), {}) if "card received-sizes:" in text]
    assert gap == (f"check card received-sizes: {2 * row['items']} question(s) at 1 place(s) not checked: limit "
                   f"(max_locations=1) - api: {row['items']} question(s) at 1 place(s), web: {row['items']} question(s) "
                   "at 1 place(s)")


ASSIGNMENT = {"persona": "api_web"}


def normal_package(control, row_id):
    """The package of a control without a recogniser: no question of it can be asked."""
    return {"row_id": row_id, "package_id": row_id, "batch_id": "batch", "component": {"component_id": "api", "roles": [
        "general"], "target_id": "target-sha256:" + "1" * 64}, "control": {
            "identity": f"ASVS:5.0.0:{control}", "id": control, "family": "ASVS", "version": "5.0.0", "title": control,
            "text": f"Verify {control}."}, "proof_obligations": [], "evidence_references": [], "prohibited_claims": [],
            "allowed_retrieval_tools": [], "assessment_mode": "assessment", "limitations": []}


def review_claims(cards, settings, infer_cards, infer_review, packages):
    todo = cards.plan()
    done = cards.ask(todo, infer_cards)
    by_control = card_claims.packages_by_control({"batch": packages})
    claims, unplaced = card_claims.claims_of(todo, done.answers, by_control)

    def review(**given):
        return assessment.run_batch(
            repository_root=ROOT, run_root=cards.root, settings=settings, worker_profile=PROFILE,
            reviewer_profile={**PROFILE, "model": "other"}, infer=infer_review, **given)
    return claims, unplaced, card_claims.verify_claims(
        todo, claims, repository_root=ROOT, run_root=cards.root, resolver=lambda: cards.resolver, settings=settings,
        model=PROFILE["model"], by_control=by_control, assignment=ASSIGNMENT, review=review)


@pytest.mark.parametrize(("says", "verdict", "status"), [
    ("not_satisfied", "confirmed", "not_satisfied"), ("satisfied", "refuted", "cannot_verify"),
    ("cannot_verify", None, "cannot_verify")])
def test_a_problem_fails_its_control_only_when_the_reviewer_agrees(cards, settings, says, verdict, status):
    asked = []

    def reviewer(request, **_):
        asked.append(request)
        turn = unknown_turn(request)
        shown = list(request.task_input["evidence"].values())
        for row in turn["results"]:
            for item in row["obligations"]:
                item.update(outcome=says, rationale="read again")
                side = {"satisfied": "supporting", "not_satisfied": "contradictory"}.get(says)
                if side:
                    item.update({side: [shown[0]["reference"]], "assumptions": [], "evidence_requests": []})
        return ModelResult(turn)

    infer = Reader(cards.root, problems={"tokens.fixed-method": (3, 3), "uninitialised-data.every-path": (6, 6)})
    claims, unplaced, checked = review_claims(
        cards, settings, infer, reviewer, [normal_package("V9.1.2", "row-9.1.2")])
    assert [(claim.item, claim.control) for claim in claims] == [("tokens.fixed-method", "V9.1.2")]
    assert unplaced == {("api:a.cpp:5-7", "uninitialised-data.every-path"): card_claims.NO_CONTROL}
    assert {request.role for request in asked} == {"independent_reviewer"}
    assert "shown here" not in json.dumps(asked[0].task_input)  # the reviewer does not see the claim's reason
    assert checked.confirmations == ({("api:a.cpp:2-4", "tokens.fixed-method"): verdict} if verdict else {})
    assert bool(checked.unreviewed) == (verdict is None)
    before = {"row_id": "row-9.1.2", "status": "cannot_verify", "verification_status": "pending", "obligations": [],
              "gaps": [], "lead_eligible": False}
    row, = card_claims.merge_rows([before], checked.rows)
    assert row["status"] == status and len(row["obligations"]) == 1
    assert (row["verification_status"] == "independently_assessed") == (verdict == "confirmed")


def test_whatever_stays_open_is_a_named_gap_and_the_record_names_what_was_verified(cards):
    todo = cards.plan(max_places=1)
    place, = {row.subject for row in todo.selection.due if row.owner == "inference" and not row.left_out}
    assert place == "api:a.cpp:2-4"  # the login check comes first
    asked = cards.ask(todo, Reader(cards.root, problems={"tokens.fixed-method": (3, 3)}))
    key = place, "tokens.fixed-method"
    for checked, verdict in ((card_claims.ClaimResults({key: "confirmed"}), "confirmed"),
                             (card_claims.ClaimResults({}, unreviewed={key: "the reviewer failed"}), "raised_not_confirmed")):
        record = card_report.coverage(todo, asked, checked)
        assert record["schema"] == "appsec-review/check-coverage/3"
        assert record["controls"]["V9.1.2"]["problem_found"][verdict] == 1
        gaps = card_report.gaps(todo, asked, checked, {})
        assert any("received-sizes" in text and "limit (max_locations=1)" in text
                   and ("api", "V1.4.1") in scope for text, scope in gaps.items())
        assert any("raised and not verified: the reviewer failed" in text for text in gaps) == (verdict != "confirmed")
        assert card_report.summary(todo, asked, checked, record)["claims"]["confirmed"] == (verdict == "confirmed")


NATIVE = {"svc/native/io.c": ("C", NATIVE_IO_SOURCE)}


def test_the_job_asks_the_cards_verifies_their_claims_and_publishes_the_coverage(tmp_path, capsys):
    """Turned on for a restart, the cards change no question that was already paid for.

    V1.4.2 had a question at the place; V13.2.2 has none in the whole catalog and fails through a card alone.
    """
    fixture, only = accepted_fixture(tmp_path, extra_files=NATIVE), {"only_controls": ["V1.4.2"]}
    first = ScriptedAssessment("satisfied")
    off = execute(fixture, first, asvs_level=2, changes=only)
    assert "check_cards" not in off["verification.independent_review"]
    assert not any("check card" in gap["reason"] for gap in off["publication.publish_handoff"]["gaps"])
    assert not list(fixture.run_root.glob("jobs/job_owasp_control_assessment/**/owasp-check-coverage.*"))

    reader = Reader(fixture.run_root, problems={
        "integer-arithmetic.check-order": (8, 8), "query-injection.account-rights": (2, 2),
        "query-injection.result-size": (2, 2)})
    again, claims = ScriptedAssessment("satisfied"), ScriptedAssessment("not_satisfied")

    def both(request, **given):
        if request.task_input.get("mode") in {"free_reading", "checklist"}:
            return reader(request, **given)
        of_cards = "check_card:" in json.dumps(request.task_input["packages"])
        return (claims if of_cards else again)(request, **given)

    on = execute(fixture, both, asvs_level=2, attempt=2,
                 changes={**only, "check_cards": {"enabled": True, "max_places": 0}})
    assert first.calls and not again.calls, "every question and review was answered from the first attempt"
    assert {call.role for call in claims.calls} == {"independent_reviewer"}

    def failed(outputs):
        return {row["control_identity"].rpartition(":")[2]: row["lead_eligible"]
                for row in outputs["join.deterministic_join"]["joined"]["results"]
                if row["control_status"] == "not_satisfied"}

    assert not failed(off) and failed(on) == {"V1.4.2": True, "V13.2.2": True}
    published, = fixture.run_root.glob("jobs/job_owasp_control_assessment/**/out/owasp_check_coverage/*.json")
    record = json.loads(published.read_text())
    assert record["schema"] == OWASP_CHECK_COVERAGE.schema
    assert record["total"]["problem_found"] == {"confirmed": 2, "raised_not_confirmed": 1, "refuted": 0}
    assert published.with_suffix(".md").read_text().startswith("# What was checked")
    reasons = [gap["reason"] for gap in on["publication.publish_handoff"]["gaps"]]
    assert f"check card query-injection: 1 problem(s) raised and not verified: {card_claims.NO_CONTROL}" in reasons

    judged = tmp_path / "judged.json"
    judged.write_text(json.dumps({"component:0001 V1.4.2": "real"}))
    assert cards_main(["compare", str(fixture.run_root), str(fixture.run_root), "--attempt-without", "attempt_0001",
                       "--judged", str(judged), "--json"]) == 0
    compared = json.loads(capsys.readouterr().out)
    assert compared["only_with_cards"] == ["component:0001 V1.4.2", "component:0001 V13.2.2"]
    assert compared["with"]["judged"] == {"real": 1, "not_judged": 1} and compared["without"]["judged"] == {}
    assert compared["with"]["raised_by_cards"] == {"confirmed": 2, "raised_not_confirmed": 1, "refuted": 0}
    assert {name: part["calls"] for name, part in compared["with"]["cost"].items()} == {
        "control_questions": 0, "cards": 3, "claim_reviews": 2}, "the paid answers of the first attempt were used again"
    assert "2 controls reported as failed (1 not_judged, 1 real)" in card_offline.render_comparison(compared)
    with pytest.raises(ValueError, match="without the check cards"):
        card_offline.compare(fixture.run_root, fixture.run_root)


def test_the_estimate_names_the_calls_and_the_controls_without_writing_in_the_run(tmp_path, capsys):
    fixture, only = accepted_fixture(tmp_path, extra_files=NATIVE), {"only_controls": ["V1.4.2"]}
    execute(fixture, ScriptedAssessment("satisfied"), asvs_level=2, changes=only)
    document = json.loads(_base_app_config().resolved_json)
    document["jobs"]["job_owasp_control_assessment"]["settings"].update(
        json.loads(json.dumps(context_for(fixture, asvs_level=2, changes=only).config.settings, default=dict)))
    stored = fixture.run_root / "data/configuration"
    stored.mkdir(parents=True, exist_ok=True)
    (stored / "resolved.json").write_text(json.dumps(document))
    (stored / "manifest.json").write_text(json.dumps(
        {"resolved_sha256": hashlib.sha256((stored / "resolved.json").read_bytes()).hexdigest()}))

    def state():
        return {path: (path.stat().st_mtime_ns, path.stat().st_size) for path in fixture.run_root.rglob("*")}

    before = state()
    assert cards_main(["estimate", str(fixture.run_root), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert state() == before
    row = report["components"]["component:0001"]
    assert (row["free_reading_calls"], row["checklist_calls"], row["places"], row["places_already_read"]) == (1, 2, 2, 1)
    assert "V13.2.2" in row["controls_asked_by_cards"], "no question of the whole catalog asks for it"
    assert "V1.4.2" not in {name for key, names in row.items() if key.startswith("controls_") and isinstance(names, list)
                            for name in names}, "it was asked and answered"
    assert "V9.1.1" in row["controls_without_a_place"] and "V1.1.1" in row["controls_without_a_place"]
    limited = card_offline.estimate_run(fixture.run_root, repository_root=ROOT, max_places=1)
    row = limited["components"]["component:0001"]
    assert limited["total"]["places"] == 1 and row["items_left_out"]["limit"] == sum(
        card["items"] for card in row["left_out_by_the_limit"].values()) > 0
    cut = set(row["controls_left_out_by_the_limit"])
    assert cut and not cut & {*row["controls_without_a_place"], *row["controls_asked_by_cards"]}
    assert "Not asked, left out by the limit: V" in card_offline.render_estimate(limited)
