"""The third look at leads that stay undecided after the second one (``review.lead_third_look``)."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.config.vetting import VettingSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.review.lead_first_check import run_first_check
from appsec_review.review.lead_first_check_sources import AcceptedLookSources, SourceBlock
from appsec_review.review.lead_gate import lead_rating
from appsec_review.review.lead_third_look import RESULT_SCHEMA
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from tests.unit.review.test_lead_first_check import GUIDANCE, PROFILE, SCHEMAS, _lead, _Model, _Sources
from tests.unit.review.test_verifier_source import Core

THIRD = replace(PROFILE, model="gemini-4-neon")
HIGH_ONLY = VettingSettings(severities=("critical", "high"))


class _Reads(_Sources):
    """Lookups give the lines of ``limit``, or only a note for ``nothing``."""

    def __init__(self) -> None:
        super().__init__()
        self.served: list[str] = []

    def read(self, asked, *, max_bytes):
        self.served.extend(row["name"] for row in asked)
        blocks = tuple(SourceBlock("read", "src/limit.c", 5, ("5| int limit = 4;",), row["name"]) for row in asked
                       if row["name"] != "nothing")
        return blocks, tuple(f"name {row['name']}: looked up" for row in asked)


class _Third:
    """The first two looks can't decide; ``reply(lead_id, rounds_left, finding)`` is the item of the third."""

    def __init__(self, reply) -> None:
        self.reply, self.requests = reply, []
        self.early = _Model(lambda lead_id, _stage: "looks_real" if lead_id == "lead-clear" else "needs_more_context")

    def __call__(self, request, *, timeout_seconds):
        if request.task_input["task"] != "lead_third_look":
            return self.early(request, timeout_seconds=timeout_seconds)
        self.requests.append(request)
        items = []
        for finding in request.task_input["findings"]:
            given = self.reply(finding["lead_id"], request.task_input["rounds_left"], finding)
            items.append({"lead_id": finding["lead_id"], "answer": "needs_more_context", "evidence": ["O1"], "lines": [],
                          "reason": "The limit is not shown.", "severity": None, "ceiling": None, "missing": "the limit",
                          "reads": [], **given})
        return ModelResult({"schema": RESULT_SCHEMA, "items": items}, input_tokens=100, output_tokens=10)

    @property
    def stages(self) -> list[tuple[str, str]]:
        return [(request.task_input["stage"], request.task_input["findings"][0]["lead_id"]) for request in self.requests]


def _rated(finding, severity="high"):
    return {"answer": "looks_real", "severity": severity, "lines": [f"{finding['sources'][0]}:2"], "missing": None}


def _run(leads, model, *, sources=None, shared=None, vetting=HIGH_ONLY, **switches):
    return run_first_check(
        leads, {}, settings=FirstCheckSettings(True, 4, third_look=True, **switches), profile=PROFILE, infer=model,
        sources=sources or _Reads(), reference=None, guidance=GUIDANCE, schemas=SCHEMAS, shared=shared,
        slots=lambda _live, _waiting: 1, vetting=vetting, third_profile=THIRD, third_guidance=GUIDANCE)


def _rows(outcome):
    return {row["lead_id"]: row for row in outcome.document["leads"]}


def test_only_leads_still_open_are_asked_and_what_they_ask_for_is_shown_in_the_next_round() -> None:
    def reply(lead_id, _left, finding):
        if "lookups" not in finding:
            return {"reads": [{"name": "limit"}]}
        return _rated(finding, "high" if lead_id == "lead-1" else "low")

    model, sources = _Third(reply), _Reads()
    outcome = _run([_lead("lead-clear"), _lead("lead-1"), _lead("lead-2")], model, sources=sources)

    assert sorted(model.stages) == [(f"third_look_{number}_of_4", lead) for number in (1, 2) for lead in ("lead-1", "lead-2")]
    assert {request.model for request in model.requests} == {"gemini-4-neon"}
    late = model.requests[-1].task_input
    shown = [late["sources"][label] for label in late["findings"][0]["sources"]]
    assert shown[-1]["lines"] == ["5| int limit = 4;"]
    assert late["findings"][0]["open_question"] == "the limit" and late["findings"][0]["lookups"] == ["name limit: looked up"]
    assert sources.served == ["limit", "limit"]
    rows = _rows(outcome)
    assert [rows[lead]["looks"] for lead in ("lead-clear", "lead-1", "lead-2")] == [1, 3, 3]
    assert [rows[lead]["state"] for lead in ("lead-1", "lead-2")] == ["looks_real", "rated_below_vetting"]
    counts = outcome.document["counts"]
    assert (counts["third_looks"], counts["third_looks_settled"], counts["undecided_to_review"]) == (2, 2, 0)
    assert counts["model_calls"] == outcome.model_calls == len(outcome.document["batches"])


@pytest.mark.parametrize("choice, reported, goes_on", [
    ("review", "high", True), ("review", "low", False), ("hold", "high", False)])
def test_a_lead_undecided_to_the_end_goes_where_the_setting_says_with_its_missing_fact(choice, reported, goes_on) -> None:
    model = _Third(lambda _lead_id, left, _finding: {"reads": [{"name": f"limit_{left}"}] if left else []})

    outcome = _run([_lead("lead-1", reported)], model, third_look_undecided=choice, third_look_rounds=3)

    assert [stage for stage, _lead_id in model.stages] == ["third_look_1_of_3", "third_look_2_of_3", "third_look_3_of_3"]
    row = _rows(outcome)["lead-1"]
    assert row["missing"] == "the limit" and row["undecided_review"] is goes_on
    assert row["state"] == "undecided" and bool(lead_rating(row).goes_on) is goes_on
    told = "go to the full review at their scanner's severity" if goes_on else "are held"
    assert any("1 leads stay undecided after the third look" in gap and told in gap for gap in outcome.gaps)


@pytest.mark.parametrize("error, cause", [(ModelTimeout("no reply"), "timeout"),
                                          (ProviderError("refused", retryable=False), None)])
def test_a_failed_call_is_a_failure_and_never_an_undecided_lead(error, cause) -> None:
    def reply(*_args):
        raise error

    row = _rows(_run([_lead("lead-1", "high")], _Third(reply)))["lead-1"]

    assert "undecided_review" not in row and "missing" not in row
    assert row["gap"]["code"].startswith("first_check_failed:") and (cause is None or row["gap"]["code"].endswith(cause))


@pytest.mark.parametrize("recovers", [True, False])
def test_an_answer_that_only_declines_is_refused_and_asked_again_but_never_undecided(recovers) -> None:
    def reply(_lead_id, _left, finding):
        if recovers and len(model.requests) > 1:
            return _rated(finding)
        return {"reason": "Targeted vulnerability assessment declined. Not assessed.", "missing": "Not assessed."}

    model = _Third(reply)
    outcome = _run([_lead("lead-1")], model)

    row, counts = _rows(outcome)["lead-1"], outcome.document["counts"]
    assert len(model.requests) > 1 and {stage for stage, _lead_id in model.stages} == {"third_look_1_of_4"}
    assert row["state"] == ("looks_real" if recovers else "unchecked")
    assert counts["undecided_to_review"] == 0 and counts["third_looks_failed"] == (0 if recovers else 1)
    if not recovers:
        assert row["gap"]["code"] == "first_check_failed:refused"


@pytest.mark.parametrize("answer", ["looks_real", "true_but_harmless", "does_not_look_real"])
def test_a_low_rating_is_looked_at_again_when_the_second_opinion_lacks_a_fact(answer) -> None:
    model = _Third(lambda _lead_id, _left, finding: _rated(finding, "high"))
    model.early = _Model(lambda *_: answer, lambda *_: "low", again=lambda *_: "needs_more_context")

    outcome = _run([_lead("lead-1", "high")], model)

    assert model.stages == [("third_look_1_of_4", "lead-1")]
    row = _rows(outcome)["lead-1"]
    assert (row["looks"], row["state"], row["score"]["severity_ceiling"]) == (3, "looks_real", "high")
    assert "not_real" not in row and "undecided_review" not in row


@pytest.mark.parametrize("choice, goes_on", [("review", True), ("hold", False)])
def test_a_low_rating_of_the_third_look_is_open_when_its_second_opinion_lacks_a_fact(choice, goes_on) -> None:
    model = _Third(lambda _lead_id, left, finding: _rated(finding, "low") if left else {"missing": "the caller"})

    outcome = _run([_lead("lead-1", "high")], model, third_look_undecided=choice)

    assert [stage for stage, _lead_id in model.stages] == ["third_look_1_of_4", "third_look_4_of_4"]
    row = _rows(outcome)["lead-1"]
    assert row["missing"] == "the caller" and row["undecided_review"] is goes_on
    assert row["score"]["status"] == "unscored" and bool(lead_rating(row).goes_on) is goes_on
    counts = outcome.document["counts"]
    assert (counts["undecided_to_review"], counts["undecided_held"]) == ((1, 0) if goes_on else (0, 1))


def test_a_failed_second_opinion_is_a_gap_and_not_an_open_question() -> None:
    def reply(_lead_id, left, finding):
        if not left:
            raise ModelTimeout("no answer")
        return _rated(finding, "low")

    row = _rows(_run([_lead("lead-1", "high")], _Third(reply)))["lead-1"]

    assert row["score"]["status"] == "unscored" and "undecided_review" not in row
    assert not lead_rating(row).goes_on


def test_a_failed_third_look_does_not_take_away_what_two_answers_said() -> None:
    def reply(*_args):
        raise ModelTimeout("no answer")

    model = _Third(reply)
    model.early = _Model(lambda *_: "does_not_look_real", lambda *_: "critical", again=lambda *_: "needs_more_context")

    row = _rows(_run([_lead("lead-1", "high")], model))["lead-1"]

    assert model.stages and row["score"]["severity_ceiling"] == "critical" and lead_rating(row).goes_on


def test_an_open_answer_without_the_missing_fact_is_asked_again() -> None:
    asked = []

    def reply(_lead_id, _left, _finding):
        asked.append(1)
        return {"missing": None} if len(asked) == 1 else {"missing": "who calls it"}

    assert _rows(_run([_lead("lead-1", "high")], _Third(reply)))["lead-1"]["missing"] == "who calls it"


def test_without_the_third_look_the_requests_and_the_document_stay_as_they_were() -> None:
    def run(**more):
        model = _Third(None)
        outcome = run_first_check([_lead("lead-1"), _lead("lead-clear")], {}, settings=FirstCheckSettings(True, 4),
                                  profile=PROFILE, infer=model, sources=_Reads(), reference=None, guidance=GUIDANCE,
                                  schemas=SCHEMAS, slots=lambda _live, _waiting: 1, vetting=HIGH_ONLY, **more)
        return outcome.document, [request.task_input for request in model.early.requests]

    document, requests = run()
    assert (document, requests) == run(third_profile=THIRD, third_guidance=GUIDANCE)
    assert "third_look" not in document and not any(name.startswith("third") or name.endswith(("_to_review", "undecided_held")) for name in document["counts"])
    assert not lead_rating(document["leads"][0]).goes_on


def test_lookups_read_the_accepted_source_by_place_and_by_name_without_its_secrets() -> None:
    class Accepted(Core):
        def warm_shard_digests(self) -> None: ...

        def prepare_graph_lookup(self) -> None: ...

    token = "AKIAIOSFODNN7EXAMPLE"
    core = Accepted({**Core().files, "src/conf.cpp": f'void key()\n{{\n    use("{token}");\n}}\n'},
                    [*Core().symbols, ("key", "src/conf.cpp", 1)])
    sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test",
                                  secret_paths=frozenset({"src/conf.cpp"}))

    (place,), (note,) = sources.read([{"path": "src/net.cpp", "line": 3, "name": None}], max_bytes=8_000)
    assert (place.kind, place.name, place.first_line) == ("read", "on_packet", 1) and len(place.lines) == 5
    assert "src/net.cpp:1-5 shown" in note
    named, (used,) = sources.read([{"name": "Read"}], max_bytes=8_000)
    assert [block.path for block in named] == ["src/parser.cpp"] and "used in src/net.cpp" in used
    (secret,), _notes = sources.read([{"path": "src/conf.cpp", "line": 3}], max_bytes=8_000)
    assert token not in str(secret)
    none, notes = sources.read([{"path": "src/absent.c", "line": 1}, {}], max_bytes=8_000)
    assert none == () and len(notes) == 2

    asked = {"path": "src/net.cpp", "line": 3, "end_line": 4}
    stored = {key: asked[key] for key in sorted(asked)}     # as an answer comes back from the recordings
    assert sources.read([asked], max_bytes=8_000) == sources.read([stored], max_bytes=8_000)
