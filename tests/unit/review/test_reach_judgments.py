"""The model's answers about unknown reachability: what they change, and above all what they must not change."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
import weakref

import pytest

from appsec_review.config.inference_review import BudgetSettings, ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.recording import request_key
from appsec_review.inference.response_contract import compile_request_response_contract
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.reachability import Builder, Edge, Function, Gap, Program, Root, StoreError, Unresolved
from appsec_review.reachability.cuts import Cuts
from appsec_review.reachability.store import Meter
from appsec_review.reachability.sweep import VerifiedGraphs
from appsec_review.review import lead_first_check, reach_judgment_estimate, reach_judgment_text, reach_judgments
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_first_check_sources import SourceBlock
from appsec_review.review.lead_triage import TriageGuidance
from appsec_review.review.line_owners import Node, ParsedFile
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.reach_judgments import UNPROVED, _Step, judge_reachability, load_reach_judgment_guidance, proved
from appsec_review.review.without_input import MISSING_FACT_KEPT, WHO_CAN_RUN_IT, WRONG_ANYWAY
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


def build(path, edges=CALLS, *, roots=(MAIN, READER), gaps=(), name="server", complete=True, virtual=(), bodyless=(), unresolved=(), files=None, build_files=()):
    """Every function has a file of its own with nine lines, unless ``files`` names one."""
    names = sorted({end for edge in edges for end in edge[:2]})
    with Builder(path, build=name, producer="test") as builder:
        builder.add_functions([Function(key, key, (files or {}).get(key, f"{key}.cpp"), 1, 9, key not in bodyless, key in virtual) for key in names])
        builder.add_unresolved(unresolved)
        builder.add_edges([Edge(*edge, path=f"{edge[0]}.cpp", line=5) for edge in edges])
        builder.add_roots(roots)
        builder.add_gaps(gaps)
        builder.add_build_files(build_files)
        builder.finish(complete=complete)
    return path


def node(kind, first, last):
    """A node that starts at the first line's first byte and ends with its last line."""
    return Node(kind, first, last, first * 100, last * 100 + 99)


WHOLE = ParsedFile({node("function_definition", 1, 9)})         # tree-sitter sees the same functions as the store


class Sources:
    def __init__(self, missing=(), cut=False, padding="", files=None):
        self.missing, self.cut, self.padding, self.files, self.read = missing, cut, padding, files or {}, 0

    def block(self, path, first, last, *, name, limit, around=None):
        self.read += 1
        if path in self.missing:
            return None
        lines = tuple(f"{line}| code of {name} {line}{self.padding}" if line != 9 else "9| }" for line in range(first, last + 1))[:limit]
        return SourceBlock("code", path, first, lines, name, "shortened" if self.cut else None)

    def lines(self, path, line, context):
        if path in self.missing:
            return None
        first = max(1, line - context)
        return SourceBlock("code", path, first, tuple(f"{at}| place {at}" for at in range(first, line + context + 1)))

    def parsed(self, path, *, name):
        return self.files.get(path, WHOLE)

    def text(self, path):
        """The same nine lines, as code that uses nothing."""
        return None if path in self.missing else (f"void {Path(path).stem}()", "{", *[""] * 6, "}")

    def function_at(self, path, line):
        return None

    def naming(self, word):
        return (), True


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
            function = (finding.get("function") or finding.get("target") or finding["functions"][0])["name"]
            question, self.finding = (finding["question"], function), finding
            answer = self.rule(question, self.asked.count(question) + 1)
            self.asked.append(question)
            items.append({"lead_id": finding["lead_id"], "answer": answer, "through": None, "reason": "The line shows it.",
                          "evidence": [{"source": finding["sources"][0], "line": self.line}]})
        return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": items}, input_tokens=100, output_tokens=10)


def judge(stores, model, *items, folder=None, sources=None, **options):
    """``items`` are functions, or whole items. Without another setting, the core's ``not_reachable`` counts as proof."""
    stores = stores if isinstance(stores, list) else [stores]
    output = (folder or stores[0].parent) / "decisions.jsonl"
    settings = options.pop("settings", ReachJudgmentSettings(enabled=True))
    summary = judge_reachability(
        stores, (item if isinstance(item, dict) else {"item": item, "function": item} for item in items), output, settings=settings, profile=PROFILE,
        infer=model, guidance=GUIDANCE, schemas=SCHEMAS, sources=sources or Sources(),
        **{"slots": lambda _live, _waiting: 1, "not_reachable_is_proof": True, **options})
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


def questions(folder):
    """Every question by its id."""
    return {row["id"]: row for row in map(json.loads, (folder / "decisions.judgments.jsonl").read_text().splitlines())}


def decided_by(folder, row):
    """The kind and the functions of the questions that a row names."""
    asked = questions(folder)
    return {(asked[name]["kind"], *asked[name]["functions"][0]["keys"]) for name in row["judgments"]}


def test_a_yes_that_was_asked_for_another_item_is_named(tmp_path):
    """The second item is kept in by its type of weakness, so nothing is asked for it."""
    model = Model(lambda question, _look: "no" if question[0] == "hand_back" else "yes")
    decisions, _ = judge(build(tmp_path / "a.sqlite"), model, *(
        {"item": name, "function": "parse0", "weaknesses": [name]} for name in ("CWE-20", "CWE-295")))
    assert states(decisions) == {"CWE-20": JUDGED, "CWE-295": JUDGED}
    for row in decisions.values():
        assert decided_by(tmp_path, row) == {("hand_back", "reader"), ("item", "parse0")}


def test_a_yes_about_one_of_two_functions_at_a_place_is_named(tmp_path):
    store = build(tmp_path / "a.sqlite", [*CALLS, ("reader", "sure", "direct_call")], files={"sure": "both.cpp", "parse0": "both.cpp"})
    model = Model(lambda question, _look: "no" if question[0] == "hand_back" else "yes")
    decisions, _ = judge(store, model, "parse0", {"item": "both", "path": "both.cpp", "line": 5})
    assert decisions["both"]["answer"]["reasons"] == ["several_functions_match"] and states(decisions)["both"] == JUDGED
    assert decided_by(tmp_path, decisions["both"]) == {("item", "parse0")}


@pytest.mark.parametrize("kind, edges", [
    ("hand_back", [("main", "read1", "direct_call"), ("main", "read2", "direct_call"),
                   ("one", "read1", "direct_call"), ("two", "read2", "direct_call")]),
    ("call", [("main", "read1", "direct_call"), ("main", "read2", "direct_call"),
              ("read1", "one", "pointer_call"), ("read2", "two", "pointer_call")])])
def test_every_no_that_closed_a_way_is_named_with_both_answers(tmp_path, kind, edges):
    """Only the first way to ``shared`` is asked about for it. The other one is closed by a no for another item."""
    edges += [("one", "only1", "direct_call"), ("one", "shared", "direct_call"),
              ("two", "only2", "direct_call"), ("two", "shared", "direct_call")]
    roots = [MAIN, *(Root(reader, "untrusted_input", source="network", detail="recv") for reader in ("read1", "read2"))]
    if kind == "hand_back":     # a caller that nothing starts gets no input back; one that runs leaves a question about the item
        roots += [Root("one", "main"), Root("two", "main")]
    model = Model(lambda *_: "no")
    decisions, _ = judge(build(tmp_path / "a.sqlite", edges, roots=roots), model, "only1", "only2", "shared")
    first, second = (("hand_back", "read1"), ("hand_back", "read2")) if kind == "hand_back" else (
        ("call", "read1", "one"), ("call", "read2", "two"))
    ways = {"only1": {first}, "only2": {second}, "shared": {first, second}}
    if kind == "hand_back":
        ways = {item: {*nos, ("item", item)} for item, nos in ways.items()}
    assert states(decisions) == dict.fromkeys(("only1", "only2", "shared"), ASIDE)
    assert len(model.asked) == 2 * len(set().union(*ways.values()))
    assert {item: decided_by(tmp_path, row) for item, row in decisions.items()} == ways

    asked = questions(tmp_path)
    assert decisions["shared"]["ruled_out_by"] == [
        {"question": name, "kind": asked[name]["kind"], "answers": [
            {"answer": "no", "evidence": [{"path": f"{asked[name]['functions'][0]['keys'][0]}.cpp", "line": 5}],
             "model": PROFILE.model}] * 2} for name in decisions["shared"]["judgments"]]


def test_the_no_about_a_missing_caller_is_named_when_the_item_is_asked_about(tmp_path):
    """The question about the item doesn't show the gap any more, so its no holds only with the one about the gap."""
    edges = [*HIDDEN, ("main", "Window::hidden", "direct_call")]
    store = build(tmp_path / "a.sqlite", edges, gaps=[Gap("callers_not_recorded", name="hidden", path="macro.cpp", line=5)])
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "Window::hidden", *LATE)
    assert states(decisions) == dict.fromkeys(("Window::hidden", *LATE), ASIDE)
    finding = model.requests[-1].task_input["findings"][0]
    assert finding["function"]["name"] == "Window::hidden" and "callers_may_be_missing_at" not in finding
    gap = "gap", "Window::hidden", "hidden"
    assert decided_by(tmp_path, decisions["late0"]) == {gap}
    assert decided_by(tmp_path, decisions["Window::hidden"]) == {gap, ("hand_back", "reader"), ("item", "Window::hidden")}


def test_the_no_that_took_the_input_from_a_pointer_call_is_named(tmp_path):
    """``serve`` may call the item through a pointer. Without input it isn't shown with the question about the item.

    The item's address is taken in a program that gets no input, so no other question on the way to it leads to ``reader``.
    """
    store = build(tmp_path / "a.sqlite", [*CALLS, ("start", "handler", "address_taken")], roots=(MAIN, READER, Root("start", "main")),
                  unresolved=[Unresolved("serve", "(*p)", "serve.cpp", 4, "pointer", 1)])
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "handler", "parse0")
    assert states(decisions) == {"handler": ASIDE, "parse0": ASIDE}
    finding, = (finding for finding in model.requests[-1].task_input["findings"] if finding["function"]["name"] == "handler")
    assert not finding.get("pointer_calls")
    assert decided_by(tmp_path, decisions["handler"]) == {("hand_back", "reader"), ("item", "handler")}


def test_a_row_is_set_aside_only_with_its_two_noes():
    aside = {"item": "a", "decision": "set_aside", "state": "set_aside_by_model", "reasons": ["ruled_out_by_model"]}
    goes_on = {"item": "a", "decision": "goes_on", "state": "unknown", "reasons": [UNPROVED]}
    no, yes, uncited = ({"answer": answer, "evidence": evidence} for answer, evidence in (
        ("no", [{"path": "a.cpp", "line": 1}]), ("yes", [{"path": "a.cpp", "line": 1}]), ("no", [])))
    for row in ({**aside, "ruled_out_by": [{"answers": [no, no]}]}, goes_on, {**aside, "state": "not_reachable"}):
        assert proved(row) is row
    for given in ([], [[]], [[no]], [[no, yes]], [[no, uncited]], [[no, no], [no]]):
        assert proved({**aside, "ruled_out_by": [{"answers": answers} for answers in given]}) == goes_on
    assert proved(aside) == goes_on


@pytest.mark.parametrize("owner, method, lost", [
    (_Step, "_proof", {}), (Cuts, "of", (set(), set())), (Cuts, "of", ({(0,), (0, 1)}, set()))])
def test_an_item_goes_on_when_the_noes_that_rule_it_out_are_not_known(tmp_path, monkeypatch, owner, method, lost):
    """It is a fault, but one that must not stop the review: the stored answers would repeat it after every restart."""
    store = build(tmp_path / "a.sqlite", HIDDEN, gaps=[Gap("callers_not_recorded", "hidden", "macro.cpp", line=5)])
    items = ("late0", "reader", "late1")
    good, summary = judge(store, Model(lambda *_: "no"), *items)
    assert states(good) == {"late0": ASIDE, "reader": ("goes_on", "reachable", "call_path"), "late1": ASIDE}
    assert UNPROVED not in summary["kept_in_by_reason"]

    monkeypatch.setattr(owner, method, lambda *_: lost)
    decisions, summary = judge(store, Model(lambda *_: "no"), *items)
    assert list(decisions) == list(items) and decisions["reader"] == good["reader"]
    for item in ("late0", "late1"):
        assert states(decisions)[item] == KEPT and decisions[item]["reasons"] == [UNPROVED]
        assert "ruled_out_by" not in decisions[item] and decisions[item]["judgments"]
    assert summary["states"] == {"reachable": 1, "model_judged": 0, "unknown": 2, "set_aside_by_model": 0, "not_reachable": 0,
                                 "file_not_parsed": 0, "file_not_built": 0}
    assert summary["kept_in_by_reason"][UNPROVED] == 2 and summary["items_settled"] == 0


def test_the_second_request_does_not_tell_that_there_was_a_first_answer(tmp_path):
    model = Model(lambda *_: "no")
    judge(build(tmp_path / "a.sqlite"), model, "parse0")
    first, second = model.requests[:2]
    assert first.task_input == second.task_input and not second.transcript and first.cell_id != second.cell_id


def test_the_same_question_makes_the_same_request_in_any_batch(tmp_path):
    """Which issues wait together, and so the number of a batch, depends on the timing."""
    store, one_each = build(tmp_path / "a.sqlite"), ReachJudgmentSettings(enabled=True, batch_size=1)
    together, alone = Model(lambda *_: "no"), Model(lambda *_: "no")
    judge(store, together, *PARSERS, settings=one_each)
    for item in PARSERS:
        judge(store, alone, item, settings=one_each)

    keys = [request_key(request)[0] for request in together.requests]
    assert len(set(keys)) == len(keys) == 8 and {request_key(request)[0] for request in alone.requests} == set(keys)


@pytest.mark.parametrize("line", [9, 10, 4000])     # a bare brace, and lines that are not shown
def test_an_answer_whose_citation_does_not_resolve_has_no_effect(tmp_path, line):
    for given in ("no", "yes"):
        decisions, summary = judge(build(tmp_path / f"{given}.sqlite"), Model(lambda *_, given=given: given, line), "parse0")
        assert states(decisions)["parse0"] == KEPT and summary["answers"]["cannot_tell"] == summary["citations_not_found"] == 2


@pytest.mark.parametrize("gaps, complete, item", [
    ([Gap("caller_files_missing")], True, "parse0"),
    ([Gap("open_calls_not_listed", detail="bin/app")], True, "parse0"),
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


def test_an_open_call_outside_the_store_does_not_keep_an_item_in(tmp_path):
    """It's like an open call of a function that runs: it only counts for what nothing leads to."""
    store = build(tmp_path / "a.sqlite", gaps=[Gap("open_calls_without_caller", detail="bin/app: 3 calls")])
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, "parse0")
    assert states(decisions) == {"parse0": ASIDE} and model.asked and summary["estimate"]["items_kept_in_by_gaps"] == 0


def test_a_step_is_asked_about_for_the_items_that_an_answer_can_settle(tmp_path):
    # A file with a compile error: what calls the functions in it isn't known, and there is nothing to show.
    store = build(tmp_path / "a.sqlite", gaps=[Gap("callers_not_recorded", path="parse2.cpp", line=3)])
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, "parse0", "parse2")
    assert states(decisions) == {"parse0": ASIDE, "parse2": KEPT}
    assert model.asked == [("hand_back", "reader")] * 2 + [("item", "parse0")] * 2
    assert set(decisions["parse2"]["judgments"]) < set(decisions["parse0"]["judgments"]) and decisions["parse2"]["judgments"]
    assert summary["kept_in_by_reason"] == {"callers_not_recorded": 1}
    rows = [json.loads(line) for line in (tmp_path / "decisions.judgments.jsonl").read_text().splitlines()]
    assert [(row["kind"], row["items"]) for row in rows] == [("hand_back", 1), ("item", 1)]


def test_no_answer_sets_aside_a_weakness_that_needs_no_input(tmp_path):
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "deader", "direct_call")])
    plain = {"item": "plain", "function": "parse0", "weaknesses": ["CWE-20"]}
    alone = Model(lambda *_: "no")
    assert states(judge(store, alone, plain)[0]) == {"plain": ASIDE}

    named = {"cert": ("parse0", ["CWE-20", "CWE-295"]), "login": ("parse1", ["CWE-306"]), "both": ("parse2", ["CWE-862", "cwe-327"]),
             "unused": ("deader", ["CWE-295"])}
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, plain, *(
        {"item": item, "function": function, "weaknesses": types} for item, (function, types) in named.items()))
    assert states(decisions) == {"plain": ASIDE, "cert": KEPT, "login": KEPT, "both": KEPT, "unused": ("set_aside", "not_reachable", None)}
    assert {item: decisions[item]["reasons"][0] for item in ("cert", "login", "both")} == {
        "cert": WRONG_ANYWAY, "login": WHO_CAN_RUN_IT, "both": WRONG_ANYWAY}
    assert summary["kept_in_by_reason"] == {WRONG_ANYWAY: 2, WHO_CAN_RUN_IT: 1}
    assert summary["estimate"]["items_kept_in_by_type_or_line"] == 3 and summary["estimate"]["items_kept_in_by_gaps"] == 0
    # The issue next to them is asked about as if it were alone.
    assert [request.task_input for request in model.requests] == [request.task_input for request in alone.requests]

    decisions, _ = judge(store, Model(lambda *_: "yes"), plain, {"item": "cert", "function": "parse0", "weaknesses": ["CWE-295"]})
    assert states(decisions) == {"plain": JUDGED, "cert": JUDGED}


def test_a_no_counts_only_for_a_line_that_the_parser_puts_in_the_same_function(tmp_path):
    """The store has no row for the lambda in lines 3 to 6, so it takes them for lines of the function around it."""
    store, shared = build(tmp_path / "a.sqlite"), shared_artifacts(tmp_path)
    items = [{"item": f"line {line}", "path": "parse0.cpp", "line": line} for line in (2, 3, 4)]
    callback = {"parse0.cpp": ParsedFile({*WHOLE.nodes, node("lambda_expression", 3, 6)})}
    with publication_scope_for_owner(shared):
        model = Model(lambda *_: "no")
        assert set(states(judge(store, model, *items, shared=shared)[0]).values()) == {ASIDE} and len(model.asked) == 4

        # The answers are stored now, and still they set aside only what they were about.
        decisions, summary = judge(store, model, *items, shared=shared, sources=Sources(files=callback))
        assert states(decisions) == {"line 2": ASIDE, "line 3": KEPT, "line 4": KEPT} and summary["reused_answers"] == 4
        assert decisions["line 3"]["reasons"][0] == "line_check_other_function"
        assert summary["kept_in_by_reason"] == {"line_check_other_function": 2}

        decisions, _ = judge(store, model, "parse0", items[0], shared=shared, sources=Sources(files={"parse0.cpp": None}))
        assert set(states(decisions).values()) == {("held", "file_not_parsed", None)} and len(model.asked) == 4
        assert decisions["parse0"]["reasons"][0] == decisions["line 2"]["reasons"][0] == "line_check_file_not_parsed"

    decisions, summary = judge(store, model, *items[1:], sources=Sources(files=callback))
    assert set(states(decisions).values()) == {KEPT} and len(model.asked) == 4 and summary["steps_only_for_items_with_gaps"]


@pytest.mark.parametrize("enabled", [True, False])
def test_the_cores_own_no_counts_only_for_a_confirmed_line(tmp_path, enabled):
    """Nothing calls ``deader``'s caller, but line 4 is a lambda's, and the store doesn't know who calls that."""
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "deader", "direct_call")])
    items = [{"item": f"line {line}", "path": "deader.cpp", "line": line, "weaknesses": ["CWE-295"]} for line in (2, 4)]
    sources = Sources(files={"deader.cpp": ParsedFile({*WHOLE.nodes, node("lambda_expression", 3, 6)})})
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, *items, sources=sources, settings=ReachJudgmentSettings(enabled=enabled))
    assert states(decisions) == {"line 2": ("set_aside", "not_reachable", None), "line 4": KEPT} and not model.asked
    assert decisions["line 4"]["reasons"] == ["line_check_other_function"] and decisions["line 4"]["answer"]["result"] == "not_reachable"
    assert summary["kept_in_by_reason"] == {"line_check_other_function": 1}
    assert (summary["states"]["not_reachable"], summary["states"]["unknown"]) == (1, 1)
    if enabled:
        judge(store, None, *items, sources=sources, estimate_only=True)
        estimate = json.loads((tmp_path / "decisions.estimate.json").read_text())
        assert estimate["items_kept_in_by_type_or_line"] == 1 and estimate["items_kept_in_by_gaps"] == 0


def test_code_that_the_build_left_out_is_not_ruled_out(tmp_path):
    """The store has the function's calls on line 5."""
    store = build(tmp_path / "a.sqlite")
    for calls, state in ((5, ASIDE), (7, KEPT)):
        file = ParsedFile({*WHOLE.nodes, node("preproc_ifdef", calls, calls + 1)})
        decisions, _ = judge(store, Model(lambda *_: "no"), {"item": "a", "path": "serve.cpp", "line": calls},
                             sources=Sources(files={"serve.cpp": file}))
        assert states(decisions) == {"a": state}, calls


HIDDEN = [("hidden", "helper", "direct_call"), *(("helper", f"late{number}", "direct_call") for number in range(3)),
          ("main", "reader", "direct_call")]
LATE = ("late0", "late1", "late2")


def test_one_place_where_a_caller_may_be_missing_settles_every_item_behind_it(tmp_path):
    gaps = [Gap("callers_not_recorded", name="Door::hidden", path="macro.cpp", line=40, detail="in a file that doesn't compile")]
    store = build(tmp_path / "a.sqlite", HIDDEN, gaps=gaps)
    model = Model(lambda *_: "no", line=40)
    decisions, summary = judge(store, model, *LATE)
    assert states(decisions) == dict.fromkeys(LATE, ASIDE) and model.asked == [("gap", "hidden")] * 2
    assert summary["questions"]["gap"] == {"all": 1} and summary["items_settled"] == 3
    assert summary["estimate"]["gap_questions_at_most"] == 1 and summary["estimate"]["item_questions_at_most"] == 3
    assert all(len(line["judgments"]) == 1 for line in decisions.values())
    finding = model.requests[0].task_input["findings"][0]
    assert finding["places"] == [{"path": "macro.cpp", "line": 40, "reason": "callers_not_recorded",
                                  "detail": "in a file that doesn't compile"}]
    assert "40| place 40" in str(model.requests[0].task_input["sources"])


DEAD = [*CALLS, ("dead", "deader", "direct_call")]


@pytest.mark.parametrize("enabled", [True, False])
def test_an_item_that_no_route_leads_to_is_held_and_never_called_unreachable(tmp_path, enabled):
    settings = ReachJudgmentSettings(enabled=enabled)
    for proof, state in ((True, ("set_aside", "not_reachable", None)), (False, ("held", "no_route_found", None))):
        folder = tmp_path / str(proof)
        folder.mkdir()
        store = build(folder / "a.sqlite", DEAD)
        decisions, summary = judge(store, Model(lambda *_: "no"), "deader", "parse0", settings=settings, not_reachable_is_proof=proof)
        assert states(decisions) == {"deader": state, "parse0": ASIDE if enabled else KEPT}
        assert summary["states"][state[1]] == 1
        judge(store, None, "deader", estimate_only=True, not_reachable_is_proof=proof)
        written = "".join(path.read_text() for path in folder.glob("*.json*")) + json.dumps(summary)
        assert ("not_reachable" in written, "no_route_found" in written) == (proof, not proof)
        assert ("doesn't rule one out" in decisions["deader"]["answer"]["meaning"]) is not proof


def test_an_item_that_lacks_a_named_fact_is_held_with_the_fact_and_no_question_is_asked(tmp_path):
    gaps = [Gap("callers_not_recorded", function="hidden", path="macro.cpp", line=40,
                detail="the database also has a declaration of hidden")]
    store = build(tmp_path / "a.sqlite", [*HIDDEN, ("main", "parse0", "direct_call")], gaps=gaps)
    # "cert" does harm with any input, so a missing fact doesn't hold it. "parse0" has a complete path.
    items = [*LATE, {"item": "cert", "function": "late0", "weaknesses": ["CWE-295"]}, "parse0", "absent"]
    model = Model(lambda *_: "no", line=40)
    decisions, summary = judge(store, model, *items, not_reachable_is_proof=False)
    held = ("held", "missing_fact", None)
    assert states(decisions) == {**dict.fromkeys(LATE, held), "cert": KEPT, "parse0": KEPT, "absent": KEPT}
    assert decisions["late0"]["reasons"] == ["declaration_not_joined"] and decisions["late0"]["judgments"] == []
    assert decisions["cert"]["reasons"][:2] == [MISSING_FACT_KEPT, WRONG_ANYWAY]
    assert summary["missing_facts"] == {"declaration_not_joined": 3} and summary["states"]["missing_fact"] == 3
    assert summary["kept_in_by_reason"].keys() >= {"function_not_in_program", MISSING_FACT_KEPT, WRONG_ANYWAY}
    assert {name for _, name in model.asked} == {"reader", "parse0"}       # nothing about the others

    model = Model(lambda *_: "no", line=40)
    decisions, summary = judge(store, model, *items)
    assert {item: decisions[item]["state"] for item in LATE} == dict.fromkeys(LATE, "set_aside_by_model")
    assert states(decisions)["cert"] == KEPT and ("gap", "hidden") in model.asked and summary["missing_facts"] == {}
    assert MISSING_FACT_KEPT not in decisions["cert"]["reasons"]            # there was no missing fact to pass over


@pytest.mark.parametrize("enabled", [True, False])
def test_a_missing_fact_holds_only_an_item_whose_weakness_needs_input(tmp_path, enabled):
    """No type gets past the core's own no: nothing calls ``dead`` and ``deader``."""
    gaps = [Gap("callers_not_recorded", function="hidden", detail="the database also has a declaration of hidden")]
    store = build(tmp_path / "a.sqlite", [*HIDDEN, ("dead", "deader", "direct_call")], gaps=gaps)
    items = [{"item": f"{kind} {function}", "function": function, "weaknesses": [weakness]}
             for kind, weakness in (("input", "CWE-787"), ("login", "CWE-306"), ("cert", "CWE-295"))
             for function in ("late0", "deader")]
    model = Model(lambda *_: "no")
    decisions, summary = judge(store, model, *items, settings=ReachJudgmentSettings(enabled=enabled), not_reachable_is_proof=False)
    assert states(decisions) == {
        "input late0": ("held", "missing_fact", None), "login late0": KEPT, "cert late0": KEPT,
        **{f"{kind} deader": ("held", "no_route_found", None) for kind in ("input", "login", "cert")}}
    assert [decisions[name]["reasons"][:2] for name in ("login late0", "cert late0")] == [
        [WHO_CAN_RUN_IT, MISSING_FACT_KEPT], [MISSING_FACT_KEPT, WRONG_ANYWAY]]
    assert summary["kept_in_by_reason"][MISSING_FACT_KEPT] == 2 and not model.asked


def test_an_item_that_lacks_a_named_fact_goes_on_if_its_line_is_not_confirmed(tmp_path):
    gaps = [Gap("callers_not_recorded", function="hidden", detail="the database also has a declaration of hidden")]
    store = build(tmp_path / "a.sqlite", HIDDEN, gaps=gaps)
    item = {"item": "late", "path": "late0.cpp", "line": 4, "weaknesses": ["CWE-295"]}
    sources = Sources(files={"late0.cpp": ParsedFile({*WHOLE.nodes, node("lambda_expression", 3, 6)})})
    decisions, summary = judge(store, Model(lambda *_: "no"), item, sources=sources, not_reachable_is_proof=False)
    assert states(decisions) == {"late": KEPT} and summary["states"]["missing_fact"] == 0
    assert set(decisions["late"]["reasons"]) >= {"line_check_other_function", WRONG_ANYWAY}
    assert MISSING_FACT_KEPT not in decisions["late"]["reasons"]            # its line lets it go on, not its type


def test_an_item_with_a_way_that_lacks_no_fact_in_one_of_two_builds_goes_on(tmp_path):
    gaps = [Gap("callers_not_recorded", function="hidden", detail="the database also has a declaration of hidden")]
    lacking = build(tmp_path / "a.sqlite", HIDDEN, gaps=gaps, name="client")
    started = build(tmp_path / "b.sqlite", [("main", "late0", "direct_call"), ("reader", "late1", "direct_call")])
    items = [{"item": name, "path": f"{name}.cpp", "line": 3} for name in LATE]
    decisions, _ = judge([lacking, started], Model(lambda *_: "cannot_tell"), *items, not_reachable_is_proof=False)
    assert states(decisions) == {
        "late0": KEPT, "late1": ("goes_on", "reachable", "call_path"), "late2": ("held", "missing_fact", None)}


@pytest.mark.parametrize("answers", [("yes",), ("cannot_tell",), ("no", "yes"), ("no", "cannot_tell")])
def test_only_two_noes_close_a_gap_and_the_item_is_asked_about_otherwise(tmp_path, answers):
    store = build(tmp_path / "a.sqlite", HIDDEN, gaps=[Gap("callers_not_recorded", "hidden", "macro.cpp", line=5)])

    def rule(question, look):
        return answers[look - 1] if question[0] == "gap" else "cannot_tell"

    model = Model(rule)
    decisions, _ = judge(store, model, *LATE)
    assert states(decisions) == dict.fromkeys(LATE, KEPT)
    assert model.asked[:len(answers)] == [("gap", "hidden")] * len(answers)
    assert sorted(model.asked[len(answers):]) == [("item", item) for item in LATE]


def test_a_gap_whose_place_cannot_be_shown_is_not_asked_about(tmp_path):
    for name, gap, missing in (("line", Gap("callers_not_recorded", "hidden", "macro.cpp"), ()),
                               ("binary", Gap("caller_not_named_in_binary", "hidden", detail="references without a named caller"), ()),
                               ("file", Gap("callers_not_recorded", "hidden", "macro.cpp", line=5), ("macro.cpp",))):
        model = Model(lambda *_: "no")
        decisions, _ = judge(build(tmp_path / f"{name}.sqlite", HIDDEN, gaps=[gap]), model, "hidden", *LATE, sources=Sources(missing))
        # Input may get to the items behind it from a caller that isn't shown, so a no about them doesn't count and is asked for once.
        assert states(decisions) == dict.fromkeys(("hidden", *LATE), KEPT)
        assert sorted(model.asked) == [("item", item) for item in LATE]


def test_more_gaps_than_items_go_into_the_question_about_the_item(tmp_path):
    edges = [("main", "reader", "direct_call"), ("one", "late", "direct_call"), ("two", "late", "direct_call")]
    gaps = [Gap("callers_not_recorded", key, "macro.cpp", line=line) for key, line in (("one", 5), ("two", 9), ("late", 7))]
    model = Model(lambda *_: "no")
    decisions, summary = judge(build(tmp_path / "a.sqlite", edges, gaps=gaps), model, "late")
    assert states(decisions)["late"] == ASIDE and model.asked == [("item", "late")] * 2
    finding = model.requests[0].task_input["findings"][0]
    assert [place["line"] for place in finding["callers_may_be_missing_at"]] == [7]
    assert {caller["name"] for caller in finding["callers"]} == {"one", "two"}
    assert summary["estimate"]["gap_questions_at_most"] == 1


def test_an_override_that_a_library_may_call_is_asked_about_and_told_so(tmp_path):
    edges = [("main", "reader", "direct_call"), ("override", "below", "direct_call")]
    store = build(tmp_path / "a.sqlite", edges, virtual=("override",), unresolved=[Unresolved("reader", "(*p)", "reader.cpp", 4)])
    model = Model(lambda *_: "yes")
    decisions, _ = judge(store, model, "override", "below")
    assert states(decisions) == {"override": JUDGED, "below": JUDGED} and {kind for kind, _ in model.asked} == {"item"}
    told = {finding["function"]["name"]: finding for request in model.requests for finding in request.task_input["findings"]}
    assert told["override"]["library_may_call_it"] and "library_may_call_it" not in told["below"]
    decisions, _ = judge(store, Model(lambda *_: "no"), "override", "below")
    assert states(decisions) == {"override": ASIDE, "below": ASIDE}


def test_calls_through_unknown_pointers_are_shown_with_the_item(tmp_path):
    edges = [("main", "reader", "direct_call"), ("main", "handler", "address_taken")]
    store = build(tmp_path / "a.sqlite", edges, unresolved=[Unresolved("reader", "(*p)", "reader.cpp", 4, "pointer", 1)])
    model = Model(lambda *_: "no")
    judge(store, model, "handler")
    finding = model.requests[-1].task_input["findings"][0]
    assert model.asked[-1] == ("item", "handler")
    assert [(call["name"], call["call_line"]) for call in finding["pointer_calls"]] == [("reader", 4)]


def shown_together(model, kind, group):
    """The names that all questions of a kind list, and in how many different texts."""
    asked = [finding for request in model.requests for finding in request.task_input["findings"] if finding["question"] == kind]
    return {one["name"] for finding in asked for one in finding.get(group, ())}, len({finding["lead_id"] for finding in asked})


@pytest.mark.parametrize(("count", "most", "result"), [(20, 8, "whole"), (1_000, 8, "in_parts"), (1_000, 1, "unasked")])
def test_every_call_through_an_unknown_pointer_is_shown_or_a_no_does_not_count(tmp_path, monkeypatch, count, most, result):
    for module in (reach_judgment_text, reach_judgments):
        monkeypatch.setattr(module, "MOST_REQUESTS", most)
    callers = [f"parse{number}" for number in range(count)]
    edges = [("main", "reader", "direct_call"), ("main", "handler", "address_taken"), *(("reader", caller, "direct_call") for caller in callers)]
    store = build(tmp_path / "a.sqlite", edges, unresolved=[Unresolved(caller, "(*p)", f"{caller}.cpp", 4, "pointer", 1) for caller in callers])
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "handler")
    if result == "in_parts":
        names, texts = shown_together(model, "item", "pointer_calls")
        assert states(decisions)["handler"] == ASIDE and names == set(callers) and texts > 1
    elif result == "whole":
        assert states(decisions)["handler"] == ASIDE
        finding = model.requests[-1].task_input["findings"][0]
        assert {(call["name"], call["call_line"]) for call in finding["pointer_calls"]} == {(caller, 4) for caller in callers}
        assert len(model.requests[-1].task_input["sources"]) >= count
    else:
        assert states(decisions)["handler"] == KEPT and ("item", "handler") not in model.asked
        assert {row["status"] for row in decisions["handler"]["open"]} == {"evidence_shortened"}
        record = next(row for row in map(json.loads, (tmp_path / "decisions.judgments.jsonl").read_text().splitlines()) if row["kind"] == "item")
        assert 0 < record["left_out"] < count and not record["looks"]


def test_a_no_about_one_call_by_name_does_not_close_it_for_another_caller(tmp_path):
    edges = [("main", "reader", "direct_call"), ("reader", "first", "direct_call"), ("reader", "second", "direct_call"),
             ("other", "draw", "direct_call")]
    store = build(tmp_path / "a.sqlite", edges, virtual=("draw",), unresolved=[
        Unresolved(caller, "shape->draw", f"{caller}.cpp", 4, "virtual") for caller in ("first", "second")])

    def rule(question, _look):
        assert question == ("call", "draw")
        return "no" if model.finding["caller"]["name"] == "first" else "yes"

    model = Model(rule)
    decisions, _ = judge(store, model, "draw")
    assert states(decisions)["draw"] == JUDGED
    assert [step["name"] for step in decisions["draw"]["answer"]["builds"][0]["path"]] == ["reader", "second", "draw"]


def test_a_line_outside_a_function_stays_in_and_is_not_asked_about(tmp_path):
    model = Model(lambda *_: "no")
    output = tmp_path / "out.jsonl"
    summary = judge_reachability([build(tmp_path / "a.sqlite")], [{"item": "macro", "path": "serve.cpp", "line": 70}], output,
                                 settings=ReachJudgmentSettings(enabled=True), profile=PROFILE, infer=model, guidance=GUIDANCE,
                                 schemas=SCHEMAS, sources=Sources(), slots=lambda *_: 1, not_reachable_is_proof=True)
    decision = json.loads(output.read_text())
    assert states({"macro": decision})["macro"] == KEPT and not decision["in_no_build"] and model.asked == []
    assert summary["items_in_no_build"] == 0 and summary["estimate"]["kept_in_by_reason"] == {"line_not_in_a_function": 1}


def test_the_calling_file_of_a_missing_caller_can_be_whole(tmp_path):
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "dead2", "direct_call")],
                  gaps=[Gap("callers_not_recorded", "dead2", path="parse0.cpp", line=3)])
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "parse0")
    assert states(decisions)["parse0"] == ASIDE


def test_an_unresolved_call_by_name_is_a_step_that_can_be_judged(tmp_path):
    edges = [("main", "reader", "direct_call"), ("other", "draw", "direct_call")]
    store = build(tmp_path / "a.sqlite", edges, virtual=("draw",), unresolved=[
        Unresolved("reader", "shape->draw", "reader.cpp", 4, "virtual")])
    model = Model(lambda *_: "yes")
    decisions, _ = judge(store, model, "draw")
    assert model.asked == [("call", "draw")] and states(decisions)["draw"] == JUDGED
    assert model.requests[0].task_input["findings"][0]["line"] == 4


@pytest.mark.parametrize("allowed", [False, True])
def test_items_in_no_build_are_counted_apart_and_never_called_safe(tmp_path, allowed):
    """"library" is only declared in what was built. The build knows the file, so only "file" waits, and only until a build
    doesn't say that it isn't compiled."""
    waits = KEPT if allowed else ("held", "file_not_built", None)
    edges = [*CALLS, ("main", "outside", "direct_call"), ("dead", "library", "direct_call")]
    store = build(tmp_path / "a.sqlite", edges, bodyless=("library",), gaps=[Gap("source_file_not_compiled", path="other.cpp")])
    other = build(tmp_path / "b.sqlite", edges, name="client")
    items = [{"item": "file", "path": "other.cpp", "line": 4}, {"item": "library", "function": "library"}, {"item": "parse0", "function": "parse0"}]

    def run(stores):
        model = Model(lambda *_: "no")
        summary = judge_reachability(stores, items, tmp_path / "out.jsonl", settings=ReachJudgmentSettings(enabled=True), profile=PROFILE,
                                     infer=model, guidance=GUIDANCE, schemas=SCHEMAS, sources=Sources(), slots=lambda *_: 1,
                                     not_reachable_is_proof=True, allow_files_not_built=allowed)
        return {line["item"]: line for line in map(json.loads, (tmp_path / "out.jsonl").read_text().splitlines())}, summary, model

    decisions, summary, model = run([store])
    assert states(decisions) == {"file": waits, "library": KEPT, "parse0": ASIDE}
    assert [decisions[item]["in_no_build"] for item in ("file", "library", "parse0")] == [True, True, False]
    assert decisions["file"]["reasons"] == ["source_file_not_compiled"] and "safe" in decisions["file"]["answer"]["meaning"]
    assert summary["items_in_no_build"] == summary["estimate"]["items_in_no_build"] == 2
    assert summary["in_no_build_by_reason"] == {"function_without_body": 1, "source_file_not_compiled": 1}
    assert summary["estimate"]["items_kept_in_by_gaps"] == 0 and {name for _, name in model.asked} == {"reader", "parse0"}

    decisions, summary, _ = run([store, other])     # the other build has the library, and nothing leads to it there
    assert states(decisions)["library"] == ("set_aside", "not_reachable", None) and states(decisions)["file"] == KEPT
    assert summary["items_in_no_build"] == summary["estimate"]["items_in_no_build"] == 0 and not decisions["file"]["in_no_build"]


HEADER = "src/limits.h"
SAYS = {"not compiled": {"gaps": [Gap("source_file_not_compiled", path=HEADER)]}, "nothing": {},      # what a build says about it
        "has a call there": {"unresolved": [Unresolved("reader", "CHECK()", HEADER, 4, "pointer")]}}


@pytest.mark.parametrize(("said", "place"), [
    (["not compiled"], "file_not_built"), (["not compiled", "not compiled"], "file_not_built"),
    (["nothing"], "path_without_function_or_gap"), (["not compiled", "nothing"], "path_without_function_or_gap"),
    (["has a call there"], "no_function_at_the_place"), (["not compiled", "has a call there"], "no_function_at_the_place"),
    (["nothing", "has a call there"], "no_function_at_the_place"),
])
def test_only_a_file_that_every_build_records_as_not_compiled_is_held(tmp_path, said, place):
    """A store says nothing about a compiled header without a function, nor about a path that it has never seen."""
    stores = [build(tmp_path / f"{number}.sqlite", name=f"build-{number}", **SAYS[words]) for number, words in enumerate(said)]
    output = tmp_path / "out.jsonl"
    summary = judge_reachability(stores, [{"item": "a", "path": HEADER, "line": 1}, {"item": "b", "path": "serve.cpp", "line": 5}], output,
                                 settings=ReachJudgmentSettings(enabled=True), profile=PROFILE, infer=Model(lambda *_: "no"),
                                 guidance=GUIDANCE, schemas=SCHEMAS, sources=Sources(), slots=lambda *_: 1)
    decision, other = map(json.loads, output.read_text().splitlines())
    held = place == "file_not_built"
    assert states({"a": decision})["a"] == (("held", "file_not_built", None) if held else KEPT)
    assert (decision["place"], decision["in_no_build"]) == (place, held) and "place" not in other
    assert summary["places_without_a_function"] == summary["estimate"]["places_without_a_function"] == {place: 1}
    assert summary["items_in_no_build"] == summary["estimate"]["items_in_no_build"] == held


@pytest.mark.parametrize(("item", "state"), [
    ({"path": "src/gone.CPP", "line": 4}, "file_not_built"), ({"path": "src/gone.h", "line": 1}, "file_not_built"),
    ({"path": "src/gone.cpp", "line": 4, "weaknesses": ["CWE-295"]}, "file_not_built"),
    ({"path": "src/new.cpp", "line": 4}, "unknown"),                    # the build says nothing about it
    ({"path": "src/gone.h"}, "unknown"),                                # without a line the core doesn't look the file up
    ({"path": "src/gone.py", "line": 4}, "unknown"),                    # these builds have C and C++ only
    ({"path": "serve.cpp", "line": 70}, "unknown"),                     # outside the functions of a built file
    ({"path": "macro.cpp", "line": 4}, "unknown"),                      # built, but its functions couldn't be read
    ({}, "unknown"),
])
def test_only_a_cpp_file_that_is_not_compiled_makes_an_issue_wait_for_a_build(tmp_path, item, state):
    store = build(tmp_path / "a.sqlite", gaps=[Gap("callers_not_recorded", path="macro.cpp", line=4), *(
        Gap("source_file_not_compiled", path=f"src/gone.{suffix}") for suffix in ("CPP", "h", "cpp", "py"))])
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, {"item": "a", **item}, not_reachable_is_proof=False)
    assert decisions["a"]["state"] == state and model.asked == []


@pytest.mark.parametrize(("lists", "path", "place"), [
    ((("macros.h",),), "macros.h", "no_function_at_the_place"), ((("macros.h",),), "gone.h", "path_without_function_or_gap"),
    (((), ("macros.h",)), "macros.h", "no_function_at_the_place"), (((), ("macros.h",)), "gone.h", "path_without_function_or_gap"),
    (((),), "macros.h", "path_without_function_or_gap"),                # an older store has no list
])
def test_the_list_of_a_builds_files_tells_a_built_file_from_an_unknown_path(tmp_path, lists, path, place):
    stores = [build(tmp_path / f"{at}.sqlite", name=str(at), build_files=files) for at, files in enumerate(lists)]
    decisions, _ = judge(stores, Model(lambda *_: "no"), {"item": "a", "path": path, "line": 1}, not_reachable_is_proof=False)
    assert states(decisions)["a"] == KEPT and decisions["a"]["place"] == place
    # Another build that has the function decides alone, as before.
    judged = build(tmp_path / "has.sqlite", name="has", files={"parse0": path})
    decisions, _ = judge([*stores, judged], Model(lambda *_: "no"), {"item": "a", "path": path, "line": 1}, not_reachable_is_proof=False)
    alone, _ = judge(judged, Model(lambda *_: "no"), {"item": "a", "path": path, "line": 1}, not_reachable_is_proof=False)
    assert (decisions["a"]["state"], decisions["a"]["reasons"]) == (alone["a"]["state"], alone["a"]["reasons"])


def test_without_a_program_root_nothing_is_ruled_out_unasked(tmp_path):
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "unused", "direct_call")], roots=(READER,))
    model = Model(lambda *_: "cannot_tell")
    decisions, _ = judge(store, model, "unused")
    assert states(decisions)["unused"] == KEPT and model.asked == [("item", "unused")]


def test_a_no_about_source_that_was_not_shown_whole_does_not_count(tmp_path):
    store = build(tmp_path / "a.sqlite")
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "parse0", sources=Sources(cut=True))
    assert states(decisions)["parse0"] == KEPT and model.asked == [("hand_back", "reader")]
    assert {row["status"] for row in decisions["parse0"]["open"]} == {"evidence_shortened"}

    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "parse0", sources=Sources(missing=("reader.cpp", "serve.cpp")))
    assert states(decisions)["parse0"] == KEPT and model.asked == []


@pytest.mark.parametrize(("callers", "padding", "most", "result"), [
    (40, "", 8, "whole"), (40, " " * 1_000, 8, "in_parts"), (1_000, "", 8, "in_parts"), (1_000, "", 1, "unasked")])
def test_every_caller_is_shown_or_a_no_does_not_count(tmp_path, monkeypatch, callers, padding, most, result):
    for module in (reach_judgment_text, reach_judgments):
        monkeypatch.setattr(module, "MOST_REQUESTS", most)
    users = [f"user{number}" for number in range(callers)]
    edges = [*CALLS, *(("main", user, "direct_call") for user in users), *((user, "parse0", "direct_call") for user in users)]
    model, sources = Model(lambda *_: "no"), Sources(padding=padding)
    decisions, summary = judge(build(tmp_path / "a.sqlite", edges), model, "parse0", sources=sources)
    if result == "in_parts":
        names, texts = shown_together(model, "item", "callers")
        assert states(decisions)["parse0"] == ASIDE and names == {"serve", *users} and texts > 1
    elif result == "whole":
        assert states(decisions)["parse0"] == ASIDE and model.asked[-1] == ("item", "parse0")
        assert {caller["name"] for caller in model.requests[-1].task_input["findings"][0]["callers"]} == {"serve", *users}
        assert len(model.requests[-1].task_input["sources"]) >= callers
    else:
        assert states(decisions)["parse0"] == KEPT and ("item", "parse0") not in model.asked
        assert {row["status"] for row in decisions["parse0"]["open"]} == {"evidence_shortened"}
        assert summary["effects"]["evidence_shortened"] >= 1


def test_a_possible_call_is_asked_about_with_its_target(tmp_path):
    edges = [("main", "reader", "direct_call"), ("reader", "handler", "pointer_call")]
    roots = (MAIN, READER, Root("handler", "address_in_global_data", path="table.cpp", line=7))
    model = Model(lambda *_: "yes")
    decisions, _ = judge(build(tmp_path / "a.sqlite", edges, roots=roots), model, "handler")
    assert model.asked == [("call", "handler")] and states(decisions)["handler"] == JUDGED
    finding = model.requests[0].task_input["findings"][0]
    assert finding["address_taken_at"] == [{"path": "table.cpp", "line": 7}] and finding["line"] == 5


@pytest.mark.parametrize(("path", "line"), [("reader.cpp", 7), ("", 0), ("other.h", 7)])
def test_a_question_names_the_call_that_only_the_compiled_program_shows(tmp_path, path, line):
    """The reader takes the handler's address on line 5. A no must also be about the call that the binary has, and doesn't
    count if the reader's source can't show it: neither for this step nor for the handler as a whole."""
    store = tmp_path / "a.sqlite"
    with Builder(store, build="server", producer="test") as builder:
        builder.add_functions([Function(key, key, f"{key}.cpp", 1, 9, True, False) for key in ("main", "reader", "handler")])
        builder.add_edges([Edge("main", "reader", "direct_call", "main.cpp", 5), Edge("reader", "handler", "address_taken", "reader.cpp", 5),
                           Edge("reader", "handler", "binary_call", path, line)])
        builder.add_roots((MAIN, READER))
        builder.finish(complete=True)
    model = Model(lambda *_: "no")
    decisions, _ = judge(store, model, "handler")
    finding = model.requests[0].task_input["findings"][0]
    place = "line 7" if path == "reader.cpp" else "an unknown place"
    assert (finding["line"], finding["step"]) == (5, "the target's address is taken here; the compiled program also has a call or "
                                                     f"a reference that may run the target, at {place}")
    assert states(decisions)["handler"] == (ASIDE if path == "reader.cpp" else KEPT)
    assert set(model.asked) == {("call", "handler")}


@pytest.mark.parametrize("line", [7, 0])
def test_a_no_about_a_function_counts_only_if_the_source_shows_the_call_of_the_binary(tmp_path, line):
    """The first question stays open, so the function as a whole is asked about."""
    edges = [("main", "reader", "direct_call"), ("reader", "handler", "binary_call")]
    with Builder(tmp_path / "a.sqlite", build="server", producer="test") as builder:
        builder.add_functions([Function(key, key, f"{key}.cpp", 1, 9, True, False) for key in ("main", "reader", "handler")])
        builder.add_edges([Edge(*edge, f"{edge[0]}.cpp" if line else "", line) for edge in edges])
        builder.add_roots((MAIN, READER))
        builder.finish(complete=True)
    model = Model(lambda question, _look: "cannot_tell" if question[0] == "call" else "no")
    decisions, _ = judge(tmp_path / "a.sqlite", model, "handler")
    assert states(decisions)["handler"] == (ASIDE if line else KEPT)
    assert (("item", "handler") in model.asked) == bool(line)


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


@pytest.mark.parametrize("sent", [0, 1, 2])
def test_a_question_that_has_to_be_repeated_is_not_after_the_end(tmp_path, sent):
    requests = []

    def nonsense(request, *, timeout_seconds):
        requests.append(request)
        return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": []}, input_tokens=1, output_tokens=1)

    decisions, summary = judge(build(tmp_path / "a.sqlite"), nonsense, *PARSERS, stop=lambda: len(requests) >= sent)
    assert len(requests) == sent and states(decisions) == dict.fromkeys(PARSERS, KEPT)
    assert (summary["stopped"], set(summary["unanswered"])) == ("stopped", {"stopped"})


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


def stores_are_older(monkeypatch):
    """What is known about a file that was just written is never kept."""
    now = time.time_ns
    monkeypatch.setattr(time, "time_ns", lambda: now() + 60_000_000_000)


def count_verified(monkeypatch, wait=lambda: None):
    verified, verify = [], Program.verify
    stores_are_older(monkeypatch)

    def counted(program):
        verified.append(program.path)
        wait()
        verify(program)

    monkeypatch.setattr(Program, "verify", counted)
    return verified


def test_passes_that_share_their_graphs_verify_once_and_find_the_same(tmp_path, monkeypatch):
    store = build(tmp_path / "a.sqlite", [*CALLS, ("dead", "unused", "direct_call")], unresolved=[Unresolved("reader", "unused")])
    verified, shared = count_verified(monkeypatch), VerifiedGraphs()

    def passes(graphs):
        written = []
        for number, answer in enumerate(("no", "yes", "cannot_tell", "no")):
            folder = tmp_path / f"{'own' if graphs is None else 'shared'}-{number}"
            folder.mkdir()
            model = Model(lambda *_, answer=answer: answer)
            _, summary = judge(store, model, *PARSERS, "unused", folder=folder, cache=folder, graphs=graphs)
            assert summary.pop("seconds") >= 0
            written.append((summary, model.requests, (folder / "decisions.jsonl").read_bytes()))
        return written

    assert passes(shared) == passes(None)
    assert len(verified) == 1 + 4


def test_a_store_that_was_replaced_is_verified_again_and_a_damaged_one_is_never_used(tmp_path, monkeypatch):
    stores_are_older(monkeypatch)
    store, graphs = build(tmp_path / "a.sqlite"), VerifiedGraphs()
    given = {"cache": tmp_path / "sweeps", "graphs": graphs}
    decisions, _ = judge(store, Model(lambda *_: "no"), "parse0", **given)
    assert states(decisions)["parse0"] == ASIDE

    os.replace(build(tmp_path / "b.sqlite", [*CALLS, ("reader", "parse0", "direct_call")]), store)
    decisions, _ = judge(store, Model(lambda *_: "no"), "parse0", **given)
    assert states(decisions)["parse0"] == ("goes_on", "reachable", "call_path")

    with sqlite3.connect(store) as damaged:
        damaged.execute("UPDATE functions SET end_line=end_line+1")
    damaged.close()
    os.utime(store, ns=(0, os.stat(store).st_mtime_ns + 1))    # a clock tick may cover the check and this write
    model = Model(lambda *_: "no")
    for _ in range(2):              # a finished sweep of the sound store is still there, and a failure isn't kept
        with pytest.raises(StoreError):
            judge(store, model, "parse1", **given)
    assert not model.asked

    os.replace(build(tmp_path / "c.sqlite"), store)
    decisions, _ = judge(store, model, "parse0", **given)
    assert states(decisions)["parse0"] == ASIDE


def test_the_first_use_from_several_threads_loads_a_store_once(tmp_path, monkeypatch):
    store, graphs, inside = build(tmp_path / "a.sqlite"), VerifiedGraphs(), threading.Event()
    verified = count_verified(monkeypatch, lambda: inside.wait(0.2))
    with Program(store) as first, Program(store) as second, ThreadPoolExecutor(2) as threads:
        found = list(threads.map(lambda program: graphs.graph(program, Meter()), (first, second)))
        assert [graph.program for graph in found] == [first, second]        # each reads through its own connection
        assert found[0].targets is found[1].targets and len(verified) == 1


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
        assert estimate["states"] == {"reachable": 1, "not_reachable": 1, "unknown": 4, "file_not_parsed": 0, "file_not_built": 0}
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

    def find(self, *, path=None, name=None, limit, cursor, kind, **_):
        if (kind == "source_file") != (path == "src/macro.cpp"):
            return {"status": "ok", "results": [], "pagination": {"next_cursor": None}}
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
    assert sources.lines("src/macro.cpp", 2, 1) is None

    outside = AcceptedFunctionSources(Core({"src/macro.cpp": body}), job_id="job")      # the code graph doesn't have it
    assert outside.lines("src/macro.cpp", 2, 1).first_line == 1

    both = AcceptedFunctionSources(Core({"src/Net/run.cpp": body, "src/net/Run.cpp": body}), job_id="job")
    assert both.block("SRC/net/run.cpp", 1, 3, name="run", limit=100) is None


def test_a_function_is_found_whole_however_long_it_is():
    long = ["int run() {", *("  step();" for _ in range(900)), "}", "int other;"]
    sources = AcceptedFunctionSources(Core({"src/run.cpp": long}), job_id="job")
    assert sources.function_range("src/run.cpp", 1) == sources.function_range("src\\run.cpp", 850) == (1, 902)
    assert sources.function_at("src/run.cpp", 850) is None                      # too long for one question
    for path, line in (("src/run.cpp", 903), ("src/run.cpp", 904), ("src/gone.cpp", 1)):
        assert sources.function_range(path, line) is None
