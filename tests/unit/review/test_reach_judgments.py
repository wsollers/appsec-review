"""The model's answers about unknown reachability: what they change, and above all what they must not change."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import weakref

import pytest

from appsec_review.config.inference_review import BudgetSettings, ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.response_contract import compile_request_response_contract
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.reachability import Builder, Edge, Function, Gap, Root
from appsec_review.review import lead_first_check, reach_judgment_estimate
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_first_check_sources import SourceBlock
from appsec_review.review.lead_triage import TriageGuidance
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.reach_judgments import judge_reachability, load_reach_judgment_guidance
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner

ROOT = Path(__file__).parents[3]
PROFILE = ModelProfileSettings("copilot-sdk", "claude-haiku-5.5", "low", 64_000, 4_000, 0, 2, 60)
GUIDANCE = TriageGuidance({"sha256": "a" * 64}, "Answer each question.")
SCHEMAS = SchemaSet(ROOT / "docs/schemas/inference-security-review")
MAIN = Root("main", "main")
READER = Root("reader", "untrusted_input", source="network", detail="recv")
# main calls serve; serve calls the reader and then the parsers with what it may have got back
CALLS = [("main", "serve", "direct_call"), ("serve", "reader", "direct_call"),
         *(("serve", f"parse{number}", "direct_call") for number in range(3))]


def build(path, edges=CALLS, *, roots=(MAIN, READER), gaps=(), name="server", complete=True):
    """Every function has a file of its own with nine lines."""
    names = sorted({end for edge in edges for end in edge[:2]})
    with Builder(path, build=name, producer="test") as builder:
        builder.add_functions([Function(key, key, f"{key}.cpp", 1, 9, True, False) for key in names])
        builder.add_edges([Edge(*edge, path=f"{edge[0]}.cpp", line=5) for edge in edges])
        builder.add_roots(roots)
        builder.add_gaps(gaps)
        builder.finish(complete=complete)
    return path


class Sources:
    def __init__(self, missing=(), length=9, padding=""):
        self.missing, self.length, self.padding, self.read = missing, length, padding, 0

    def block(self, path, first, last, *, name, limit, around=None):
        self.read += 1
        if path in self.missing:
            return None
        lines = tuple(f"{line}| code of {name} {line}{self.padding}" if line != 9 else "9| }" for line in range(first, last + 1))[:limit]
        return SourceBlock("code", path, first, lines, name, "shortened" if self.length > limit else None)

    def lines(self, path, line, context):
        return SourceBlock("code", path, line, (f"{line}| place {line}",))


class Model:
    """Answers by rule: ``rule(question, look)`` with the look counted per question."""

    def __init__(self, rule, line=5):
        self.rule, self.line = rule, line
        self.asked: list[tuple[str, str]] = []
        self.requests = []

    def __call__(self, request, *, timeout_seconds):
        self.requests.append(request)
        items = []
        for finding in request.task_input["findings"]:
            function = (finding.get("function") or finding.get("target"))["name"]
            question = finding["question"], function
            answer = self.rule(question, self.asked.count(question) + 1)
            self.asked.append(question)
            items.append({"lead_id": finding["lead_id"], "answer": answer, "through": None, "reason": "The line shows it.",
                          "evidence": [{"source": finding["sources"][0], "line": self.line}]})
        return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": items}, input_tokens=100, output_tokens=10)


def judge(stores, model, *items, folder=None, sources=None, **options):
    stores = stores if isinstance(stores, list) else [stores]
    output = (folder or stores[0].parent) / "decisions.jsonl"
    settings = options.pop("settings", ReachJudgmentSettings(enabled=True))
    summary = judge_reachability(
        stores, ({"item": item, "function": item} for item in items), output, settings=settings, profile=PROFILE,
        infer=model, guidance=GUIDANCE, schemas=SCHEMAS, sources=sources or Sources(),
        **{"slots": lambda _live, _waiting: 1, **options})
    return {line["item"]: line for line in map(json.loads, output.read_text().splitlines())}, summary


def states(decisions):
    return {item: (line["decision"], line["state"], line["basis"]) for item, line in decisions.items()}


KEPT = ("goes_on", "unknown", None)
JUDGED = ("goes_on", "model_judged", "model_judged")
ASIDE = ("set_aside", "set_aside_by_model", None)
PARSERS = ("parse0", "parse1", "parse2")


def test_one_yes_about_the_shared_cause_settles_every_item_behind_it(tmp_path):
    model = Model(lambda *_: "yes")
    decisions, summary = judge(build(tmp_path / "a.sqlite"), model, *PARSERS, "reader")

    assert states(decisions) == {**dict.fromkeys(PARSERS, JUDGED), "reader": ("goes_on", "reachable", "call_path")}
    assert model.asked == [("hand_back", "reader")]
    assert decisions["parse0"]["judgments"] == decisions["parse2"]["judgments"] != []
    assert summary["calls"] == 1 and summary["items_settled_per_call"] == 3 and summary["questions"]["hand_back"] == {"1": 1}
    assert summary["tokens"] == {"input_tokens": 100, "output_tokens": 10}


def test_a_yes_makes_the_direct_callers_the_next_level(tmp_path):
    chain = [("main", "loop", "direct_call"), ("loop", "fetch", "direct_call"), ("fetch", "reader", "direct_call"),
             ("loop", "parse0", "direct_call")]
    model = Model(lambda *_: "yes")
    decisions, summary = judge(build(tmp_path / "a.sqlite", chain), model, "parse0")

    assert model.asked == [("hand_back", "reader"), ("hand_back", "fetch")]
    assert summary["questions"]["hand_back"] == {"1": 1, "2": 1} and states(decisions)["parse0"] == JUDGED


def test_two_cited_noes_on_every_route_set_an_item_aside_and_nothing_less_does(tmp_path):
    store = build(tmp_path / "a.sqlite")
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, "parse0")
    # The hand-back is closed, but the code still runs, so the item gets a question of its own.
    assert model.asked == [("hand_back", "reader")] * 2 + [("item", "parse0")] * 2
    assert states(decisions)["parse0"] == ASIDE and len(decisions["parse0"]["judgments"]) == 2
    assert decisions["parse0"]["answer"]["result"] == "unknown" and summary["states"]["set_aside_by_model"] == 1

    for second in ("yes", "cannot_tell"):
        decisions, summary = judge(store, Model(lambda _question, look, second=second: "no" if look == 1 else second), "parse0")
        assert states(decisions)["parse0"] == KEPT and summary["second_look_disagreements"] == 2
        assert {row["status"] for row in decisions["parse0"]["open"]} == {"disagreement"}

    decisions, _ = judge(store, Model(lambda question, _look: "no" if question[0] == "hand_back" else "cannot_tell"), "parse0")
    assert states(decisions)["parse0"] == KEPT

    decisions, _ = judge(store, Model(lambda question, _look: "no" if question[0] == "hand_back" else "yes"), "parse0")
    assert states(decisions)["parse0"] == JUDGED


def test_the_second_request_does_not_tell_that_there_was_a_first_answer(tmp_path):
    model = Model(lambda *_: "no")
    judge(build(tmp_path / "a.sqlite"), model, "parse0")
    first, second = model.requests[:2]
    assert first.task_input == second.task_input and not second.transcript and first.cell_id != second.cell_id


@pytest.mark.parametrize("line", [9, 10, 4000])     # a bare brace, and lines that are not shown
def test_an_answer_whose_citation_does_not_resolve_has_no_effect(tmp_path, line):
    for given in ("no", "yes"):
        decisions, summary = judge(build(tmp_path / f"{given}.sqlite"), Model(lambda *_, given=given: given, line), "parse0")
        assert states(decisions)["parse0"] == KEPT and summary["answers"]["cannot_tell"] == summary["citations_not_found"] == 2


@pytest.mark.parametrize("gaps, complete, item", [
    ([Gap("caller_files_missing")], True, "parse0"),
    ([Gap("caller_files_missing", function="serve")], True, "parse0"),
    ([], False, "parse0"),
    ([], True, "not_there"),
])
def test_nothing_is_asked_about_an_item_that_a_gap_keeps_in(tmp_path, gaps, complete, item):
    store = build(tmp_path / "a.sqlite", gaps=gaps, complete=complete)
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, item)
    assert states(decisions) == {item: KEPT} and model.asked == []
    assert summary["steps_only_for_items_with_gaps"] == (item == "parse0") == summary["estimate"]["steps_only_for_items_with_gaps"]
    assert summary["estimate"]["items_kept_in_by_gaps"] == 1 and summary["estimate"]["level_1_calls"] == 0


def test_a_step_is_asked_about_for_the_items_without_a_gap(tmp_path):
    edges = [*CALLS, ("odd", "parse2", "direct_call"), ("parse2", "deeper", "pointer_call")]
    store = build(tmp_path / "a.sqlite", edges, gaps=[Gap("callers_not_recorded", function="odd")])
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, "parse0", "parse2", "deeper")
    assert states(decisions) == {"parse0": ASIDE, "parse2": KEPT, "deeper": KEPT}
    assert model.asked == [("hand_back", "reader")] * 2 + [("item", "parse0")] * 2
    assert set(decisions["parse2"]["judgments"]) < set(decisions["parse0"]["judgments"]) and decisions["parse2"]["judgments"]
    rows = [json.loads(line) for line in (tmp_path / "decisions.judgments.jsonl").read_text().splitlines()]
    assert [(row["kind"], row["items"]) for row in rows] == [("hand_back", 1), ("item", 1)]


def test_a_no_about_source_that_was_not_shown_whole_does_not_count(tmp_path):
    store = build(tmp_path / "a.sqlite")
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "parse0", sources=Sources(length=900))
    assert states(decisions)["parse0"] == KEPT and model.asked == [("hand_back", "reader")]
    assert {row["status"] for row in decisions["parse0"]["open"]} == {"evidence_shortened"}

    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "parse0", sources=Sources(missing=("reader.cpp", "serve.cpp")))
    assert states(decisions)["parse0"] == KEPT and model.asked == []


@pytest.mark.parametrize(("callers", "padding", "fits"), [(40, "", True), (40, " " * 1_000, False), (4_000, "", False)])
def test_every_caller_is_shown_or_a_no_does_not_count(tmp_path, callers, padding, fits):
    users = [f"user{number}" for number in range(callers)]
    edges = [*CALLS, *(("main", user, "direct_call") for user in users), *((user, "parse0", "direct_call") for user in users)]
    model, sources = Model(lambda *_: "no"), Sources(padding=padding)
    decisions, summary = judge(build(tmp_path / "a.sqlite", edges), model, "parse0", sources=sources)
    if fits:
        assert states(decisions)["parse0"] == ASIDE and model.asked[-1] == ("item", "parse0")
        assert {caller["name"] for caller in model.requests[-1].task_input["findings"][0]["callers"]} == {"serve", *users}
        assert len(model.requests[-1].task_input["sources"]) >= callers
    else:
        assert states(decisions)["parse0"] == KEPT and ("item", "parse0") not in model.asked
        assert {row["status"] for row in decisions["parse0"]["open"]} == {"evidence_shortened"}
        assert summary["effects"]["evidence_shortened"] == 1 and sources.read < 50


def test_a_possible_call_is_asked_about_with_its_target(tmp_path):
    edges = [("main", "reader", "direct_call"), ("reader", "handler", "pointer_call")]
    roots = (MAIN, READER, Root("handler", "address_in_global_data", path="table.cpp", line=7))
    model = Model(lambda *_: "yes")
    decisions, _ = judge(build(tmp_path / "a.sqlite", edges, roots=roots), model, "handler")
    assert model.asked == [("call", "handler")] and states(decisions)["handler"] == JUDGED
    finding = model.requests[0].task_input["findings"][0]
    assert finding["address_taken_at"] == [{"path": "table.cpp", "line": 7}] and finding["line"] == 5


def test_the_registered_guidance_loads_and_its_answer_format_is_the_schema(tmp_path):
    model = Model(lambda *_: "yes")
    judge(build(tmp_path / "a.sqlite"), model, "parse0")
    text = load_reach_judgment_guidance(ROOT).text
    assert "cannot_tell" in text and "hand_back" in text
    contract = compile_request_response_contract(model.requests[0])
    assert SCHEMAS.errors("reach-judgment-result", contract["expected_format"]["skeleton"]) == []


def test_a_spent_budget_keeps_every_item(tmp_path):
    budget = JobBudget(tmp_path / "budget", BudgetSettings("all", 1, 500_000, 100_000, 1_000, 600))
    decisions, summary = judge(build(tmp_path / "a.sqlite"), Model(lambda *_: "no"), *PARSERS, budget=budget)
    assert states(decisions) == dict.fromkeys(PARSERS, KEPT)
    assert summary["calls"] <= 1 and summary["unanswered"]


def test_builds_share_a_question_and_an_item_must_be_ruled_out_in_each(tmp_path):
    server, client = build(tmp_path / "s.sqlite"), build(tmp_path / "c.sqlite", name="client")
    model = Model(lambda *_: "yes")
    decisions, _ = judge([server, client], model, "parse0")
    assert model.asked == [("hand_back", "reader")]
    assert decisions["parse0"]["answer"]["reachable_in"] == ["server", "client"]

    decisions, _ = judge([server, client], Model(lambda *_: "no"), "parse0")
    assert states(decisions)["parse0"] == ASIDE

    gap = build(tmp_path / "g.sqlite", name="client", gaps=[Gap("caller_files_missing")])
    decisions, _ = judge([server, gap], Model(lambda *_: "no"), "parse0")
    assert states(decisions)["parse0"] == KEPT


def shared_artifacts(tmp_path):
    attempt = tmp_path / "jobs/job_inference_security_review/default/attempt_0001"
    attempt.mkdir(parents=True)
    return SharedArtifacts(run_root=tmp_path, attempt_root=attempt, actor={
        "run_id": "2026-12-15-0001", "job_id": "job_inference_security_review", "attempt_id": "attempt_0001"})


def test_a_restart_pays_only_for_what_was_not_answered(tmp_path, monkeypatch):
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_: None)
    store, shared = build(tmp_path / "a.sqlite"), shared_artifacts(tmp_path)
    model = Model(lambda *_: "no")

    def leaves(request, *, timeout_seconds):
        if len(model.asked) == 2:
            raise ProviderError("connection failed", retryable=True, code="network")
        return model(request, timeout_seconds=timeout_seconds)

    with publication_scope_for_owner(shared):
        decisions, summary = judge(store, leaves, *PARSERS, shared=shared)
        assert states(decisions) == dict.fromkeys(PARSERS, KEPT)        # an outage drops nothing
        assert summary["unanswered"] == {"provider_error": 3}
        again = Model(lambda *_: "no")
        decisions, summary = judge(store, again, *PARSERS, shared=shared)
        assert states(decisions) == dict.fromkeys(PARSERS, ASIDE)
        assert {kind for kind, _ in again.asked} == {"item"} and summary["reused_answers"] == 2
        third = Model(lambda *_: "no")
        repeated, summary = judge(store, third, *PARSERS, shared=shared)
    assert not third.asked and summary["calls"] == 0 and repeated == decisions


class Tracked(SourceBlock):
    """A block that can tell when it is gone."""


class Counted(Sources):
    def __init__(self):
        super().__init__()
        self.alive, self.most = set(), 0

    def block(self, path, first, last, **shown):
        plain = super().block(path, first, last, **shown)
        block = Tracked(plain.kind, plain.path, plain.first_line, plain.lines, plain.name, plain.partial)
        number = self.read
        self.alive.add(number)
        weakref.finalize(block, self.alive.discard, number)
        self.most = max(self.most, len(self.alive))
        return block


@pytest.mark.parametrize("slots, batch", [(1, 1), (3, 1), (2, 4)])
def test_the_source_in_memory_depends_on_the_slots_and_not_on_the_items(tmp_path, slots, batch):
    users = [f"user{number}" for number in range(150)]
    edges = [("main", "serve", "direct_call"), ("serve", "reader", "direct_call"),
             *(("serve", user, "direct_call") for user in users), *((user, f"parse_{user}", "direct_call") for user in users)]
    items = [f"parse_{user}" for user in users]
    sources, model = Counted(), Model(lambda *_: "no")
    decisions, summary = judge(build(tmp_path / "a.sqlite", edges), model, *items, sources=sources,
                               settings=ReachJudgmentSettings(enabled=True, batch_size=batch), slots=lambda _live, _waiting: slots)
    assert states(decisions) == dict.fromkeys(items, ASIDE) and summary["questions"]["item"] == {"all": 150}
    shown = max(len(finding["sources"]) for request in model.requests for finding in request.task_input["findings"])
    assert sources.most <= (slots * batch + 2) * (shown + 1) < 150
    assert not sources.alive


def test_a_question_whose_source_changed_since_it_was_planned_is_not_asked(tmp_path):
    class Changing(Sources):
        def block(self, path, first, last, **shown):
            block = super().block(path, first, last, **shown)
            return SourceBlock("code", path, first, (*block.lines[:-1], f"9| read {self.read}"), block.name)

    model = Model(lambda *_: "no")
    decisions, summary = judge(build(tmp_path / "a.sqlite"), model, "parse0", sources=Changing())
    assert states(decisions)["parse0"] == KEPT and model.asked == []
    assert summary["unanswered"] == {"source_unreadable": 2}


def test_invalid_answers_and_an_outage_from_the_start_keep_every_item(tmp_path, monkeypatch):
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_: None)
    store = build(tmp_path / "a.sqlite")

    def gone(_request, *, timeout_seconds):
        raise ProviderError("connection failed", retryable=True, code="network")

    def nonsense(_request, *, timeout_seconds):
        return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": []}, input_tokens=1, output_tokens=1)

    for model in (gone, nonsense):
        decisions, summary = judge(store, model, *PARSERS)
        assert states(decisions) == dict.fromkeys(PARSERS, KEPT) and sum(summary["unanswered"].values()) > 0


def test_the_estimate_is_written_and_logged_before_the_first_call(tmp_path):
    lines = []

    def rule(*_):
        estimate = json.loads((tmp_path / "decisions.estimate.json").read_text())
        assert estimate["items_not_reached"] == 3 and estimate["level_1_questions"] == {"hand_back": 1, "call": 0}
        assert estimate["level_1_calls"] == 1 and lines
        return "yes"

    decisions, _ = judge(build(tmp_path / "a.sqlite"), Model(rule), *PARSERS, "reader", log=lines.append)
    assert states(decisions)["parse0"] == JUDGED
    rows = [json.loads(line) for line in (tmp_path / "decisions.judgments.jsonl").read_text().splitlines()]
    assert [(row["effect"], row["items"], row["looks"][0]["evidence"]) for row in rows] == [
        ("yes", 3, [{"path": "reader.cpp", "line": 5}])]
    assert json.loads((tmp_path / "decisions.summary.json").read_text())["states"]["model_judged"] == 3


def test_only_the_estimate_is_made_without_a_model(tmp_path):
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "unused", "direct_call")])
    for settings in (ReachJudgmentSettings(), ReachJudgmentSettings(enabled=True)):
        decisions, summary = judge(store, None, *PARSERS, "reader", "unused", "not_there", settings=settings, estimate_only=True)
        assert states(decisions) == {**dict.fromkeys((*PARSERS, "not_there"), KEPT), "unused": ("set_aside", "not_reachable", None),
                                     "reader": ("goes_on", "reachable", "call_path")}
        estimate = json.loads((tmp_path / "decisions.estimate.json").read_text())
        assert summary["estimate"] == estimate and summary["calls"] == 0
        assert estimate["states"] == {"reachable": 1, "not_reachable": 1, "unknown": 4}
        assert estimate["items_kept_in_by_gaps"] == 1 and estimate["item_questions_at_most"] == 3
        assert estimate["level_1_questions"] == {"hand_back": 1, "call": 0} and estimate["level_1_calls"] == 1
        assert decisions["parse0"]["open"][0]["status"] == "not_asked"

    judge(store, None, "reader", estimate_only=True)            # also when there is nothing to ask
    assert json.loads((tmp_path / "decisions.estimate.json").read_text())["level_1_calls"] == 0
    with pytest.raises(ValueError, match="infer"):
        judge(store, None, "parse0")


def test_the_estimate_command_reads_the_source_from_a_folder(tmp_path, capsys, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "Reader.cpp").write_text("int reader() {\n" + "  read();\n" * 7 + "}\n")
    (tmp_path / "items.jsonl").write_text('{"item": "a", "path": "parse0.cpp", "line": 3}\n')
    monkeypatch.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
    arguments = ["--config", str(ROOT / "appsec-review.toml"), "--profile", "dev", "--store", str(build(tmp_path / "a.sqlite")),
                 "--items", str(tmp_path / "items.jsonl"), "--source-root", str(source), "--output", str(tmp_path / "out.jsonl")]
    assert reach_judgment_estimate.main(arguments) == 0
    estimate = json.loads(capsys.readouterr().out)
    assert estimate["level_1_calls"] == 1 and estimate["level_1_without_source"] == 0 and estimate["states"]["unknown"] == 1

    sources = reach_judgment_estimate.FolderSources(source)
    assert sources.block("READER.CPP", 1, 9, name="reader", limit=100).lines[-1] == "9| }"
    (tmp_path / "outside.cpp").write_text("secret\n")
    assert sources.lines("../outside.cpp", 1, 0) is None
    (source / "reader.CPP").write_text("other\n")
    assert reach_judgment_estimate.FolderSources(source).lines("reader.cpp", 1, 0) is None      # two files fit


def test_switched_off_it_writes_the_core_answers_and_asks_nothing(tmp_path):
    model = Model(lambda *_: "no")
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "unused", "direct_call")])
    decisions, summary = judge(store, model, "parse0", "reader", "unused", settings=ReachJudgmentSettings())
    assert states(decisions) == {"parse0": KEPT, "reader": ("goes_on", "reachable", "call_path"),
                                 "unused": ("set_aside", "not_reachable", None)}
    assert not model.asked and summary["calls"] == 0 and not (tmp_path / "decisions.estimate.json").exists()


class Core:
    """``find`` and ``read_source_lines`` as the retrieval core has them, over two files."""

    limits = SimpleNamespace(max_results=100)

    def __init__(self, files):
        self.files = files

    def find(self, *, path=None, name=None, limit, cursor, **_):
        rows = [{"identity": f"symbol:{at}", "name": "run", "payload": {"kind": "function"},
                 "location": {"path": at, "start_line": 1}} for at in self.files if path in (None, at)]
        return {"status": "ok", "results": rows, "pagination": {"next_cursor": None}}

    def read_source_lines(self, *, identity):
        path = identity.removeprefix("symbol:")
        return {"location": {"path": path, "start_line": 1, "file_sha256": "b" * 64}, "lines": self.files[path]}, None


def test_source_is_found_by_a_windows_path_only_when_one_file_fits():
    body = ["int run() {", "  return 1;", "}", "int other;"]
    sources = AcceptedFunctionSources(Core({"src/Net/run.cpp": body}), job_id="job")
    for path in ("src/Net/run.cpp", "SRC\\net\\run.cpp"):
        block = sources.block(path, 1, 3, name="run(int)", limit=100)
        assert block.path == "src/Net/run.cpp" and block.lines[1] == "2|   return 1;" and block.partial is None
    assert sources.block("src/Net/run.cpp", 1, 0, name="run", limit=100).last_line == 3
    assert sources.block("src/Net/run.cpp", 1, 3, name="run", limit=2, around=2).partial
    assert sources.block("src/Net/run.cpp", 1, 40, name="run", limit=100) is None       # another version of the file
    assert sources.block("src/net/gone.cpp", 1, 3, name="run", limit=100) is None

    both = AcceptedFunctionSources(Core({"src/Net/run.cpp": body, "src/net/Run.cpp": body}), job_id="job")
    assert both.block("SRC/net/run.cpp", 1, 3, name="run", limit=100) is None
