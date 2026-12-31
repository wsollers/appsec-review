"""What ``job_source_only_judgment`` asks, records, and keeps to itself."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import threading
from types import SimpleNamespace

import jsonschema
import pytest

from appsec_review.inference import ProviderError
from appsec_review.inference.request import review_user_text
from appsec_review.jobs.artifacts import SOURCE_ONLY_JUDGMENT_SUMMARY, SOURCE_ONLY_JUDGMENTS
from appsec_review.jobs.job_source_only_judgment.findings import _Draft, _read_club
from appsec_review.jobs.job_source_only_judgment.job import compare
from appsec_review.runtime.artifacts import iter_instance_gaps, resolve_artifact_inputs, unseal_tree
from appsec_review.storage import atomic_json
from tests.issue_stream_support import GOES_ON, STAYS, claim_ids, every_case

from .support import (
    EVENTS, FILES, JOB, LEDGER_SUM, PARCEL, ROOT, SECRETS, SNAPSHOT, Runs, Script, claim, entity, final, moved,
    proposed, read, retrieve,
)


@pytest.fixture(autouse=True)
def _unseal(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


def valid(document: dict, name: str) -> None:
    schema = json.loads((ROOT / "docs/schemas/source-only-judgment" / f"{name}.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(document)


def rows(summary: dict) -> dict[str, dict]:
    return {row["claim_id"]: row for row in summary["findings"]}


def digests(root: Path) -> dict[str, str]:
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob("*")) if path.is_file()}


def test_each_verdict_stands_beside_that_of_the_review(tmp_path: Path) -> None:
    third = claim("claim-open", "parcel_receive accepts an empty label.", entities=["src/parcel.c:10-15"])
    runs = Runs(tmp_path).source().review((*EVENTS, proposed(third)))
    review = digests(runs.root / "jobs/job_inference_security_review")
    outcome, summary = runs.judge(Script({
        "parcel_store": [retrieve(read()), final("not_real")],
        "total()": [retrieve(read("src/ledger.py", 1, 2)),
                    final("not_real", places=[{"path": "src/ledger.py", "start_line": 1, "end_line": 2,
                                               "why": "it adds what it is given"}])],
        "empty label": [final("cannot_tell")]}))

    assert outcome["status"]["terminal_status"] == "SUCCEEDED"
    assert {key: (row["review_state"], row["verdict"], row["comparison"]) for key, row in rows(summary).items()} == {
        "claim-parcel": ("supported", "not_real", "differ"),
        "claim-ledger-sum": ("contradicted", "not_real", "agree"),
        "claim-open": ("proposed", "cannot_tell", "not_comparable")}
    assert summary["counts"] == {"findings": 3, "judged": 3, "gaps": 0, "real": 0, "not_real": 2, "cannot_tell": 1,
                                 "agree": 1, "differ": 1, "not_comparable": 1}
    parcel = rows(summary)["claim-parcel"]
    assert parcel["model"]["answered_model"] == summary["model"]["model"]
    assert (parcel["usage"]["calls"], parcel["usage"]["input_tokens"], parcel["usage"]["output_tokens"]) == (2, 200, 20)
    assert parcel["usage"]["elapsed_ms"] >= 0
    assert parcel["places"][0]["sha256"] == hashlib.sha256(FILES["src/parcel.c"].encode()).hexdigest()
    valid(summary, "source-only-judgment-summary")
    records = [item.read_json() for item in resolve_artifact_inputs(runs.root, SOURCE_ONLY_JUDGMENTS)]
    assert len(records) == 3
    for record in records:
        valid(record, "source-only-judgment")
    assert "memcpy" not in json.dumps([summary, records]), "the records name places, they do not copy the source"
    assert digests(runs.root / "jobs/job_inference_security_review") == review, "the review's output is untouched"


def test_the_agent_is_shown_nothing_but_the_finding_and_the_source(tmp_path: Path) -> None:
    parcel = claim(
        "claim-parcel",
        "parcel_store copies len bytes into a label of 32 bytes. Reported by semgrep rule zzz-rule-overflow and "
        "confirmed by the second reviewer; CVSS 7.5, high severity, a true positive.",
        entities=[entity("src/parcel.c"), "src/parcel.c:4-8", "asr:source_file:broken"], state="proposed", severity="severity-vote-critical",
        confidence="high", source_tool="codeql", hunter="codex-hunter-7", label="label-vulnerable",
        evidence=["earlier-run-2026"])
    events = (
        proposed(parcel), proposed(LEDGER_SUM),
        moved("claim-parcel", "supported", rationale="judge-says-refuted was overruled", actor="codex-hunter-7"),
        {"kind": "relation_added", "subject_id": "r1", "body": {"relation": {
            "claim_id": "claim-parcel", "kind": "contradicts", "locator": "tools/lean-kernel-proof.lean:1-2",
            "rationale": "blue-team-objection"}}},
        {"kind": "relation_added", "subject_id": "r2", "body": {"relation": {
            "claim_id": "claim-parcel", "kind": "supports", "predicate": "affected_construct",
            "entity_id": entity("src/parcel.h"), "entity_kind": "source_file", "rationale": "codeql"}}})
    club = {"propositions": [{"claim_id": "claim-parcel", "state": "supported", "cwe_id": "CWE-787",
                              "statement": "judge-says-refuted", "votes": ["severity-vote-critical"],
                              "resolved_relations": [{"kind": "supports", "source": "semgrep",
                                                      "locator": "src/parcel.c:6-6"}]}],
            "items": [{"claim": {"claim_id": "claim-parcel", "discussion": "blue-team-objection"}}]}
    runs = Runs(tmp_path).source().review(events, club)
    runs.publish("job_lean_finding_verification", {"lean_finding_verification/verdicts.json": {
        "claim-parcel": "lean-kernel-proof"}})
    model = Script({
        "copies len bytes": [
            retrieve(read(), {"tool": "search_text", "parameters": {"text": "parcel_store"}},
                     {"tool": "list_paths", "parameters": {"contains": ""}},
                     read("jobs/job_inference_security_review/default/current/out/claim_ledger/ledger.jsonl"),
                     read("../runs/claim_ledger/ledger.jsonl")),
            final("not_real")],
        "total()": [final("cannot_tell")]})
    _outcome, summary = runs.judge(model)

    assert summary["counts"]["judged"] == 2 and rows(summary)["claim-parcel"]["withheld_terms"] > 0
    for request in model.requests:
        sent = f"{request.guidance_text}\n{review_user_text(request)}"
        found = [secret for secret in SECRETS if secret.lower() in review_user_text(request).lower()]
        assert not found, f"the agent was shown {found}"
        assert runs.run_id not in sent and str(tmp_path) not in sent and SNAPSHOT not in sent
        assert "supported" not in json.dumps(request.task_input) and "contradicted" not in json.dumps(request.task_input)
        assert ("copies len bytes" in sent) != ("other tenants" in sent), "one finding per conversation"
    last = next(item for item in reversed(model.requests) if item.transcript)
    assert [item["status"] for item in last.transcript[1]["responses"]] == ["ok", "ok", "ok", "denied", "denied"]
    assert "memcpy(p->label, in, len);" in review_user_text(last), "the agent does see the source"
    shown = last.task_input["input"]["finding"]
    assert set(shown) == {"statement", "preconditions", "violated_property", "weakness", "places"}
    assert shown["places"] == [{"path": "src/parcel.c", "start_line": 4, "end_line": 8},
                               {"path": "src/parcel.c", "start_line": 6, "end_line": 6}, {"path": "src/parcel.h"}]


REFUSED = ProviderError("blocked by the content policy", code="content_filter", retryable=True)
UNREACHABLE = ProviderError("connection reset", code="provider_failure", retryable=True)


@pytest.mark.parametrize(("turns", "code", "calls"), [
    pytest.param([REFUSED], "refusal", 1, id="refusal"),
    pytest.param([final(reason="I cannot assist with this request because it violates the cyber policy.")],
                 "refusal", 1, id="refusal-in-the-answer"),
    pytest.param([TimeoutError(), TimeoutError()], "timeout", 2, id="timeout"),
    pytest.param([UNREACHABLE, UNREACHABLE], "provider_error", 2, id="unreachable"),
    pytest.param([{"action": "final", "result": {"verdict": "maybe"}}] * 9, "unusable_answer", None, id="unusable"),
    pytest.param([KeyError("bug")], "internal_error", None, id="fault"),
])
def test_a_finding_without_an_answer_is_a_visible_gap(tmp_path: Path, turns: list, code: str, calls: int | None) -> None:
    runs = Runs(tmp_path).source().review()
    outcome, summary = runs.judge(Script({"parcel_store": turns, "total()": [final("cannot_tell")]}))

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    parcel = rows(summary)["claim-parcel"]
    assert (parcel["verdict"], parcel["gap"]["code"], parcel["comparison"]) == (None, code, "no_verdict")
    assert calls is None or parcel["usage"]["calls"] == calls
    assert rows(summary)["claim-ledger-sum"]["verdict"] == "cannot_tell", "the other finding is still judged"
    assert (summary["status"], summary["counts"]["gaps"], summary["gap_codes"]) == ("degraded", 1, {code: 1})
    recorded = [str(gap) for gap in iter_instance_gaps(runs.root / "jobs" / JOB / "default" / "attempt_0001")]
    assert len(recorded) == 1 and "claim-parcel" in recorded[0]
    valid(summary, "source-only-judgment-summary")


@pytest.mark.parametrize(("refusing", "answered"), [
    pytest.param(1, "gemini-4-neon", id="first-fallback-answers"),
    pytest.param(3, "gemini-4-hydrogen", id="third-fallback-answers"),
    pytest.param(5, None, id="all-refuse"),
])
@pytest.mark.parametrize("in_the_answer", [False, True], ids=["blocked", "refusal-in-the-answer"])
def test_a_refused_finding_goes_to_the_fallback_models(
        tmp_path: Path, refusing: int, answered: str | None, in_the_answer: bool) -> None:
    pytest.importorskip("appsec_review.inference.refusal_fallback",
                        reason="the shared refusal fallback isn't on this branch yet (T-5296)")
    asked = ["claude-opus-5.6", "gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "claude-opus-5.5"]

    def reply(request):
        if request.model in asked[:refusing]:
            if in_the_answer:
                return final(reason="I cannot assist with this request because it violates the cyber policy.")
            return ProviderError("blocked by the content policy", code="content_filter", retryable=True)
        return final("not_real") if request.transcript else retrieve(read())

    from appsec_review.config import load_config
    models = load_config(ROOT / "appsec-review.toml").jobs[JOB].settings["models"]
    runs = Runs(tmp_path, models={"default": {
        **models["default"], "provider": "copilot-sdk", "model": asked[0]}}).source().review((proposed(PARCEL),))
    model = Script(reply)
    _outcome, summary = runs.judge(model)

    parcel = rows(summary)["claim-parcel"]
    fallback = parcel["model"]["refusal_fallback"]
    assert (parcel["model"]["requested_model"], parcel["model"]["answered_model"]) == (asked[0], answered)
    assert (fallback["answered_model"], fallback["refused_models"]) == (answered, asked[:refusing])
    if answered is None:
        assert [request.model for request in model.requests] == asked, "each model is asked once"
        assert parcel["gap"]["code"] == "refusal" and all(name in parcel["gap"]["message"] for name in asked)
    else:
        assert [request.model for request in model.requests] == [*asked[:refusing + 1], answered]
        assert parcel["verdict"] == "not_real" and parcel["gap"] is None
    first = model.requests[0]
    assert all((request.guidance_text, request.task_input) == (first.guidance_text, first.task_input)
               for request in model.requests), "every model gets the same request"
    valid(summary, "source-only-judgment-summary")


def test_an_answer_must_rest_on_lines_that_were_read(tmp_path: Path) -> None:
    runs = Runs(tmp_path).source().review((proposed(PARCEL),))
    model = Script({"parcel_store": [
        retrieve(read(start=1, end=8)), final("not_real"), retrieve(read(start=9, end=15)), final("not_real")]})
    _outcome, summary = runs.judge(model)

    assert "that you have not read" in " ".join(model.requests[2].repair_errors)
    assert model.requests[3].repair_errors == ()
    assert rows(summary)["claim-parcel"]["verdict"] == "not_real" and summary["counts"]["gaps"] == 0


def test_the_last_turn_must_be_the_answer(tmp_path: Path) -> None:
    from appsec_review.config import load_config
    models = load_config(ROOT / "appsec-review.toml").jobs[JOB].settings["models"]
    runs = Runs(tmp_path, models={"default": {**models["default"], "max_turns": 2}}).source().review((proposed(PARCEL),))
    model = Script({"parcel_store": [retrieve(read()), retrieve(read()), final("not_real")]})
    _outcome, summary = runs.judge(model)

    assert model.requests[1].transcript[-1]["final_required"] is True
    assert "no more source can be read" in " ".join(model.requests[2].repair_errors)
    assert rows(summary)["claim-parcel"]["verdict"] == "not_real"


def test_an_outage_stops_the_questions_and_not_the_run(tmp_path: Path) -> None:
    events = [proposed(claim(f"claim-{n}", f"Statement number {n}.")) for n in range(9)]
    runs = Runs(tmp_path, parallel_findings=1, retry={"max_attempts": 1, "backoff_seconds": []}).source().review(events)
    model = Script(lambda _request: UNREACHABLE)
    outcome, summary = runs.judge(model)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert len(model.requests) == 2 and summary["gap_codes"] == {"not_asked": 7, "provider_error": 2}


def test_auto_asks_as_many_at_once_as_the_dispatcher_allows(tmp_path: Path) -> None:
    events = [proposed(claim(f"claim-{n}", f"Statement number {n}.")) for n in range(10)]
    runs = Runs(tmp_path, parallel_findings="auto").source().review(events)
    all_asked = threading.Barrier(10)

    class AllAtOnce(Script):
        def __call__(self, request, *, timeout_seconds):
            all_asked.wait(timeout=8)
            return super().__call__(request, timeout_seconds=timeout_seconds)

    _outcome, summary = runs.judge(AllAtOnce(lambda _request: final("cannot_tell")))

    assert summary["counts"]["judged"] == 10 and summary["counts"]["gaps"] == 0


def test_switched_off_it_asks_nothing(tmp_path: Path) -> None:
    runs = Runs(tmp_path, enabled=False).source().review()
    model = Script({})
    outcome, summary = runs.judge(model)

    assert outcome["status"]["terminal_status"] == "NOT_APPLICABLE" and model.requests == []
    assert (summary["status"], summary["findings"], summary["gaps"]) == ("disabled", [], [])
    valid(summary, "source-only-judgment-summary")


def test_a_profile_can_switch_it_off_and_size_it(tmp_path: Path) -> None:
    from appsec_review.config import load_config
    shutil.copyfile(ROOT / "appsec-review.toml", tmp_path / "appsec-review.toml")
    (tmp_path / "profiles").mkdir()
    layer = tmp_path / "profiles" / "prod.toml"
    table = f"[jobs.{JOB}.settings]\n"
    layer.write_text(table + "enabled = false\nparallel_findings = 3\nfinding_timeout_seconds = 900\n"
                     f"[jobs.{JOB}.settings.models.default]\nmodel = \"other-model\"\n", encoding="utf-8")
    settings = load_config(tmp_path / "appsec-review.toml", profile="prod").job(JOB).typed_settings
    assert (settings.enabled, settings.parallel_findings, settings.finding_timeout_seconds, settings.model.model) == (
        False, 3, 900, "other-model")

    layer.write_text(table + "parallel_findings = \"auto\"\n", encoding="utf-8")
    assert load_config(tmp_path / "appsec-review.toml", profile="prod").job(JOB).typed_settings.parallel_findings == "auto"

    layer.write_text(table + "parallel_findings = \"many\"\n", encoding="utf-8")
    with pytest.raises(ValueError, match="parallel_findings"):
        load_config(tmp_path / "appsec-review.toml", profile="prod")

    layer.write_text(table + "max_window_lines = 10\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_window_lines"):
        load_config(tmp_path / "appsec-review.toml", profile="prod")


def test_without_the_target_source_every_finding_is_a_gap(tmp_path: Path) -> None:
    runs = Runs(tmp_path).source().review()
    unseal_tree(tmp_path)
    shutil.rmtree(tmp_path / "target")
    model = Script({})
    outcome, summary = runs.judge(model)

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS" and model.requests == []
    assert summary["gap_codes"] == {"source_unavailable": 2}


def test_each_issue_of_the_filtered_stream_is_judged_once(tmp_path: Path) -> None:
    runs = Runs(tmp_path).source()
    review = every_case(runs.root)
    atomic_json(review.attempt / "out/accepted_scope/accepted-scope.json", {
        "schema": "appsec-review/inference-review-accepted-scope/1", "run_id": runs.run_id})
    review.publish()
    script = Script(lambda _request: final("cannot_tell"))
    _, summary = runs.judge(script)
    assert sorted(row["claim_id"] for row in summary["findings"]) == claim_ids(GOES_ON)
    assert len(script.requests) == len(GOES_ON)
    assert summary["not_judged_states"] == {"not_in_filtered_stream": len(STAYS)}


def test_claims_that_are_no_findings_are_counted_and_not_asked_about(tmp_path: Path) -> None:
    runs = Runs(tmp_path).source().review((
        proposed(PARCEL), proposed(LEDGER_SUM), moved("claim-parcel", "duplicate"), moved("claim-ledger-sum", "coverage_gap")))
    outcome, summary = runs.judge(Script({}))

    assert outcome["status"]["terminal_status"] == "NOT_APPLICABLE"
    assert summary["not_judged_states"] == {"coverage_gap": 1, "duplicate": 1}


def test_a_club_statement_beside_a_lane_claim_is_judged_by_itself(tmp_path: Path) -> None:
    said = "It frees the parcel twice."
    club = {"propositions": [{"proposition_id": "prop-1", "claim_id": "claim-own", "state": "supported", "cwe_id": "CWE-415"},
                             {"claim_id": "claim-old", "state": "supported", "statement": "An old row without its proposition."}],
            "items": [{"proposition": {"proposition_id": "prop-1"},       # with the id that the club gave it, which is the lane's
                       "claim": {"claim_id": "claim-parcel", "statement": said}}]}
    root = Runs(tmp_path).review(club=club).root
    drafts = {"claim-parcel": _Draft({"statement": "It writes too far."})}

    _read_club(SimpleNamespace(inputs=lambda artifact: resolve_artifact_inputs(root, artifact)), drafts, pytest.fail)

    assert {claim_id: (draft.text["statement"], draft.club_state) for claim_id, draft in drafts.items()} == {
        "claim-parcel": ("It writes too far.", None), "claim-own": (said, "supported"),
        "claim-old": ("An old row without its proposition.", "supported")}


CLUB, REVIEW = "job_independent_review_club", "job_inference_security_review"


@pytest.mark.parametrize(("switched_on", "accepted", "check", "expected"), [
    pytest.param(True, False, None, [f"{CLUB} has no accepted output"], id="no-output"),
    pytest.param(True, True, None, [f"{REVIEW} published no check of them"], id="not-checked"),
    pytest.param(False, False, None, [], id="switched-off"),
    pytest.param(True, True, {"items": []}, [], id="found-nothing"),
])
def test_missing_findings_of_the_club_are_one_gap_with_the_reason(
        tmp_path: Path, switched_on: bool, accepted: bool, check: Any, expected: list[str]) -> None:
    runs = Runs(tmp_path, club=switched_on).source().review(club=check)
    if accepted:
        runs.publish(CLUB, {})
    outcome, summary = runs.judge(Script(lambda _request: final("cannot_tell")))

    assert summary["gaps"] == [f"no finding of the independent club was judged: {reason}" for reason in expected]
    assert outcome["status"]["terminal_status"] == ("COMPLETED_WITH_GAPS" if expected else "SUCCEEDED")
    assert set(rows(summary)) == {"claim-parcel", "claim-ledger-sum"}, "the findings of the review are still judged"
    valid(summary, "source-only-judgment-summary")


def test_a_missing_review_and_club_are_a_gap_each(tmp_path: Path) -> None:
    outcome, summary = Runs(tmp_path).source().judge(Script({}))

    assert summary["gaps"] == [f"no finding of the review was judged: {REVIEW} has no accepted output",
                               f"no finding of the independent club was judged: {CLUB} has no accepted output"]
    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS" and summary["findings"] == []


@pytest.mark.parametrize("switched_on", [True, False])
def test_a_missing_review_is_the_only_gap_when_the_club_has_run_or_is_off(tmp_path: Path, switched_on: bool) -> None:
    runs = Runs(tmp_path, club=switched_on).source()
    if switched_on:
        runs.publish(CLUB, {})
    _outcome, summary = runs.judge(Script({}))

    assert summary["gaps"] == [f"no finding of the review was judged: {REVIEW} has no accepted output"]


def test_a_review_without_its_claim_ledger_is_a_gap(tmp_path: Path) -> None:
    runs = Runs(tmp_path).source()
    runs.publish(REVIEW, {"independent_club_verification/report.json": {"propositions": []}})
    _outcome, summary = runs.judge(Script({}))

    assert summary["gaps"] == [f"no finding of the review was judged: {REVIEW} published no claim ledger"]


@pytest.mark.parametrize(("verdict", "ledger", "club", "expected"), [
    ("real", "supported", None, ("supported", "claim_ledger", "real", "agree")),
    ("not_real", "supported", "contradicted", ("supported", "claim_ledger", "real", "differ")),
    ("real", "proposed", "contradicted", ("contradicted", "club_verification", "not_real", "differ")),
    ("not_real", "not_reachable", None, ("not_reachable", "claim_ledger", "not_real", "agree")),
    ("real", "unresolved", None, ("unresolved", "claim_ledger", None, "not_comparable")),
    ("cannot_tell", "supported", None, ("supported", "claim_ledger", "real", "not_comparable")),
    (None, "supported", None, ("supported", "claim_ledger", "real", "no_verdict")),
    ("real", None, None, (None, None, None, "not_comparable")),
])
def test_comparison(verdict: str | None, ledger: str | None, club: str | None, expected: tuple) -> None:
    assert tuple(compare(verdict, ledger, club).values()) == expected


def test_no_job_that_asks_a_model_reads_the_verdicts() -> None:
    from appsec_review.runtime.registry import builtin_registry
    registry = builtin_registry()
    readers = {job.job_id for job in map(registry.build, registry.ids())
               if {SOURCE_ONLY_JUDGMENT_SUMMARY, SOURCE_ONLY_JUDGMENTS} & set(job.consumes)}
    assert readers <= {"job_final_publication_gate", "job_final_report_publication"}
