"""A proof is made of small modules: what goes into one, in which order they are made, and which are kept."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
import re
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.jobs.job_lean_determination import proving
from appsec_review.jobs.job_lean_determination.pieces import Draft, Lemma, Piece, assemble
from appsec_review.lean.determination.checker import PROOF_MODULE, ProofModule
from appsec_review.lean.determination.component import Precondition
from appsec_review.lean.map_lemmas import MAP_LEMMAS, map_lemma_statements, map_lemmas
from appsec_review.lean.map_lemmas.shapes import FunctionLemmas, MapFunctions, MapLemma, Unknown
from tests.unit.job_lean_determination.run import (
    Calling,
    Given,
    Ran,
    Writer,
    error_in,
    finding,
    gives_up,
    lemma,
    lemmas,
    needs,
    proves,
    run,
    target,
    usable,
)
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target
from tests.unit.lean_determination.examples import freeze

ROOT = Path(__file__).parents[3]
REFUTED, UNPROVED = ("refuted", None), ("undecided", "no_proof_or_counterexample")


def given(*about: str, **changes: Any) -> Given:
    """One claim about each of these functions, with a statement of its own."""
    place = Calling.of(replace(target(), scope=("serve", "parse", "read_u16"), **changes))
    functions = {f"V-{number}": name for number, name in enumerate(about, 1)}
    return Given.of(place, *(finding(place, number) for number in range(1, len(about) + 1)),
                    freezes=lambda where, row: freeze(where, row, function_id=functions[row.claim_id]))


def decide(root: Path, writer: Writer, *about: str, settings: Mapping[str, Any] | None = None, **answers: Any) -> Ran:
    return run(root, given(*about), writer, settings={"workers": 1, **(settings or {})}, **answers)


def step_by_step(task: Mapping[str, Any]) -> ModelResult:
    """Ask for a lemma about each called function until there is one, then prove what is wanted with it."""
    known = {row["about"]: row["namespace"].removeprefix("Lemmas.") for row in task["lemmas"]}
    missing = [row["module"].removeprefix("Model.t.") for row in task["called"] if row["module"] not in known]
    if missing:
        return needs(*missing)
    proof = "by\n  " + "\n  ".join(["skip", *(f"have := {known[row['module']]}.returns" for row in task["called"])])
    return proves(proof) if "theorem" in task else lemmas(lemma("returns", proof))


def questions(done: Ran) -> list[tuple[str, str]]:
    """The function each question was about, and whether it asked for the statement or for lemmas."""
    return [(next(iter(task["model"])).removeprefix("Model.t."), "statement" if "theorem" in task else "lemmas")
            for task in (row.summary for row in done.writer.requests)]


def proof_modules(done: Ran, claim_id: str = "V-1") -> list[str]:
    return [row.module.removeprefix(f"{PROOF_MODULE}.") for row in done.results[claim_id].proof.modules]


# -- the order, and what is kept

def test_the_lemmas_about_called_functions_are_proved_first(tmp_path: Path) -> None:
    done = decide(tmp_path, Writer(step_by_step), "serve")
    assert done.decided == {"V-1": REFUTED}
    assert questions(done) == [("serve", "statement"), ("parse", "lemmas"), ("read_u16", "lemmas"),
                               ("parse", "lemmas"), ("serve", "statement")]
    assert [name.rsplit(".", 1)[1] for name in done.used("compile")] == ["read_u16_1", "parse_1"]
    assert done.used("check") == ["serve"], "the kernels run once, for the whole proof"
    assert proof_modules(done) == ["read_u16_1", "parse_1", "serve_1"]
    assert len(done.sources) == 3 and done.row().cost.model_calls == 5
    assert [row.function for row in done.row().steps[-1].tries][-1] == "Model.t.serve"


def test_the_writer_sees_one_function_and_what_it_can_use(tmp_path: Path) -> None:
    done = decide(tmp_path, Writer(step_by_step), "serve")
    first, _, inner, _, last = (row.summary for row in done.writer.requests)
    assert (inner["wanted"], inner["called"]) == (["It returns."], []) and "statement" not in inner
    assert [list(task["model"]) for task in (inner, last)] == [["Model.t.read_u16"], ["Model.t.serve"]]
    assert first["lemmas"] == [] and "were proved" in last["answers"][0]["answer"]
    assert last["lemmas"] == [{"namespace": "Lemmas.parse_1", "about": "Model.t.parse",
                               "lemmas": ["theorem returns : 1 < 2"]}], "not those about functions further down"


def test_the_writer_sees_the_functions_behind_the_called_ones(tmp_path: Path) -> None:
    """``serve`` calls only ``parse``. A lemma about ``parse`` hides what it calls, unless the lemma speaks about that."""
    names = iter(("Model.t.read_u16.run = Model.t.read_u16.run", "1 < 2"))

    def write(task: Mapping[str, Any]) -> ModelResult:
        if "wanted" in task:
            return lemmas(lemma("returns", statement=f": {next(names)}"))
        return needs("parse") if len(task["lemmas"]) < 1 else proves()

    done = decide(tmp_path, Writer(write), "serve")
    first, inner, last = ({row["module"]: "lean" in row for row in request.summary["called"]} for request in done.writer.requests)
    assert first == last == {"Model.t.parse": True, "Model.t.read_u16": True} and inner == {"Model.t.read_u16": True}


def callees(calls: Mapping[str, str], sizes: Mapping[str, int] | None = None, **about: str) -> list[str]:
    """What the proof of ``f`` is shown, if each function calls the ones named and each lemma ``about`` one says this."""
    sizes = {"f": 0, **dict.fromkeys(calls, 100), **(sizes or {})}
    model = {f"Model.{name}": "".join(f"import Model.{row}\n" for row in calls[name].split()).ljust(sizes[name], "-")
             for name in calls}
    kept = [SimpleNamespace(function=f"Model.{name}", offers=True, shown=lambda _, text=text: {"lemmas": [text]})
            for name, text in about.items()]
    return [name.removeprefix("Model.") for name in proving._callees(SimpleNamespace(model=model, kept=kept), ["Model.f"])]


CHAIN = {"f": "a b", "a": "c", "b": "d", "c": "e", "d": "", "e": ""}


@pytest.mark.parametrize("calls, sizes, about, expected", [
    (CHAIN, {}, {}, "a b c d e"),
    (CHAIN, {"a": 200}, {}, "a b c d"),
    (CHAIN, {"c": 301}, {}, "a b d"),
    (CHAIN, {"a": 400, "b": 400}, {}, "a b"),
    ({**CHAIN, "c": "a f", "e": "c"}, {}, {}, "a b c d"),
    (CHAIN, {}, {"a": "theorem x : 1 < 2"}, "a b d"),
    (CHAIN, {}, {"a": "theorem x : Returns Model.e.run"}, "a b e d"),
], ids=["nearest-first", "no-room-for-the-last", "too-long", "no-room-for-the-called", "recursion", "lemma", "lemma-names-one"])
def test_functions_further_down_only_get_the_room_that_the_called_ones_leave(
        monkeypatch: pytest.MonkeyPatch, calls: dict[str, str], sizes: dict[str, int], about: dict[str, str],
        expected: str) -> None:
    monkeypatch.setattr(proving, "_CALLED_CHARACTERS", 500)
    assert callees(calls, sizes, **about) == expected.split()


def test_a_lemma_is_proved_once_for_all_claims_and_callers(tmp_path: Path) -> None:
    done = decide(tmp_path, Writer(step_by_step), "serve", "parse", "parse")
    assert set(done.decided.values()) == {REFUTED}
    assert len(done.used("compile")) == 2
    assert questions(done)[5:] == [("parse", "statement")]
    assert proof_modules(done, "V-2") == ["read_u16_1", "parse_2"], "the lemma about parse was not needed"


def test_lemmas_about_a_statement_serve_no_other_one(tmp_path: Path) -> None:
    own = given("parse").statements[0].statement.constant.rsplit(".", 1)[0]

    def write(task: Mapping[str, Any]) -> ModelResult:
        if "Model.t.serve" in task["model"]:
            return proves()
        return proves("by\n  exact parse_1.allowed") if task["lemmas"] else lemmas(
            lemma("allowed", statement=f": {own}.Allowed"), more=True)

    done = decide(tmp_path, Writer(write), "parse", "serve")
    assert set(done.decided.values()) == {REFUTED} and proof_modules(done) == ["parse_1", "parse_2"]
    assert questions(done) == [("parse", "statement"), ("parse", "statement"), ("serve", "statement")]
    assert done.writer.requests[-1].summary["lemmas"] == []


def test_only_a_statement_about_a_map_gets_the_lemmas_about_maps(tmp_path: Path) -> None:
    """``serve`` gets a map and ``parse`` does not. A lemma about ``parse`` that needs a map helps only ``serve``."""
    def write(task: Mapping[str, Any]) -> ModelResult:
        if "wanted" in task:
            return lemmas(lemma("finds", "by\n  exact wp_first h", "(h : CxxMaps.nodes m 16 p = some ns) : 1 < 2"))
        if "Model.t.serve" in task["model"]:
            return proves("by\n  exact parse_1.finds") if task["lemmas"] else needs("parse")
        return proves()

    done = run(tmp_path, given("serve", "parse", "serve", on_entry=(TABLE,)), Writer(write), settings={"workers": 1})
    assert set(done.decided.values()) == {REFUTED} and [len(done.used(tool)) for tool in ("compile", "check")] == [1, 3]
    about_map, about_called, _, without = (row.summary for row in done.writer.requests)
    assert [row["map_lemmas"] for row in (about_map, about_called)] == [map_lemma_statements()] * 2
    assert "CxxMaps" in about_called["library"], "it says what a valid map is"
    assert "map_lemmas" not in without and not without["lemmas"] and "CxxMaps" not in without["library"]
    assert proof_modules(done) == [*(row.name.removeprefix(f"{PROOF_MODULE}.") for row in map_lemmas()), "parse_1", "serve_1"]
    assert proof_modules(done, "V-2") == ["parse_2"]


def by_code(monkeypatch: pytest.MonkeyPatch, *names: str, unknown: tuple[Unknown, ...] = ()) -> None:
    """Let code find a lemma about each of these functions."""
    made = MapFunctions(tuple(FunctionLemmas(f"Model.t.{name}", (MapLemma("found", ": 1 < 2", "  by omega", True),))
                              for name in names), unknown)
    monkeypatch.setattr(proving, "map_functions", lambda _texts, _start: made)


TABLE = Precondition("table", "a valid map at p", "map(p, 16)", ("caller-length",))


def test_lemmas_written_by_code_are_checked_once_and_used_like_others(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unknown = Unknown("Model.t.read_u16", "_ZNSt3mapIiiE4findERKi", "M_begin has another text")
    by_code(monkeypatch, "parse", unknown=(unknown,))
    done = run(tmp_path, given("serve", "serve", on_entry=(TABLE,)), Writer(
        lambda _: proves("by\n  exact parse_1.found")), settings={"workers": 1})
    assert done.decided == {"V-1": REFUTED, "V-2": REFUTED}
    assert [name.rsplit(".", 1)[1] for name in done.used("compile")] == ["parse_1"]
    assert [row.summary["lemmas"] for row in done.writer.requests] == [
        [{"namespace": "Lemmas.parse_1", "about": "Model.t.parse", "definitions": "open CxxProof CxxMaps",
          "lemmas": ["theorem found : 1 < 2"]}]] * len(done.writer.requests)
    assert "parse_1" in proof_modules(done)
    detail = done.row().steps[-1].detail
    assert "Functions of std::map with lemmas written by code: 1." in detail
    assert "about Model.t.read_u16 (_ZNSt3mapIiiE4findERKi): M_begin has another text" in detail


def test_a_lemma_written_by_code_that_lean_refuses_is_not_passed_on(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It is not tried again for the next statement. The writer can still prove one about the same function."""
    by_code(monkeypatch, "parse")
    answers = Writer.in_turn(needs("parse"), lemmas(lemma("own")), proves("by\n  exact parse_2.own"), gives_up("Nothing."))
    done = run(tmp_path, given("serve", "serve", on_entry=(TABLE,)), answers,
               settings={"workers": 1}, refuses=lambda text: error_in(text, "found") if "theorem found" in text else None)
    assert done.decided["V-1"] == REFUTED
    assert [name.rsplit(".", 1)[1] for name in done.used("compile")] == ["parse_1", "parse_2"]
    assert done.writer.requests[0].summary["lemmas"] == []
    assert "No lemmas written by code about Model.t.parse: " in done.row().steps[-1].detail
    assert "with lemmas written by code" not in done.row().steps[-1].detail


def test_only_a_statement_about_a_map_asks_for_lemmas_written_by_code(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    by_code(monkeypatch, "parse")
    assert decide(tmp_path, Writer(lambda _: proves()), "serve").used("compile") == []


def test_a_fact_and_a_claim_use_the_same_lemmas(tmp_path: Path) -> None:
    where = Calling.of(usable(buffer_target(called=("parse",), scope=("buffer_drop",), proved=False,
                                            keepers={"kept_by": ("buffer_add", "buffer_drop", "parse")})))
    done = run(tmp_path, Given.of(where, finding(where)), Writer(step_by_step), source=BUFFER_SOURCE)
    assert done.decided == {"V-1": REFUTED}
    assert [name.rsplit(".", 1)[1] for name in done.used("compile")] == ["read_u16_1"]
    (fact,) = [row for row in done.fact_proofs if row.function_id == "parse"]
    for proof in (fact.proof, done.results["V-1"].proof):
        assert proof.modules[0].module == f"{PROOF_MODULE}.read_u16_1" and len(proof.modules) == 2


def test_the_first_question_is_answered_before_others_are_asked(tmp_path: Path) -> None:
    """It puts the fixed text into the cache of the provider. After it the questions run side by side."""
    together, asked, overlapped = threading.Barrier(2, timeout=5), [], []

    def write(request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        asked.append(request)
        if request is asked[0]:
            time.sleep(0.3)
            overlapped.extend(asked[1:])
            return proves("by first_try")
        together.wait()
        return proves()

    done = decide(tmp_path, write, "parse", "serve", settings={"workers": 2},
                  refuses=lambda source: "unknown tactic" if "first_try" in source else None)
    assert set(done.decided.values()) == {REFUTED} and len(asked) == 3 and not overlapped


# -- what does not work out

def test_a_wrong_lemma_is_replaced_by_a_weaker_one(tmp_path: Path) -> None:
    """Each function has its own tries: three answers are refused here, but only two for ``parse``."""
    answers = Writer.in_turn(
        needs("read_u16"), lemmas(lemma("strong")), lemmas(lemma("weak")), proves("by\n  exact read_u16_2.weak"),
        needs("read_u16", what="It returns less than 9."), lemmas(lemma("better")), proves("by\n  exact read_u16_3.better"))
    done = decide(tmp_path, answers, "parse", settings={"tries_per_function": 3},
                  refuses=lambda text: "unsolved goals" if "strong" in text or "read_u16_2.weak" in text else None)
    assert done.decided == {"V-1": REFUTED} and proof_modules(done) == ["read_u16_3", "parse_2"]
    assert [row.result.value for row in done.row().steps[-1].tries] == [
        "asked_for_lemmas", "refused", "kept", "refused", "asked_for_lemmas", "kept", "accepted"]


def test_a_function_that_used_up_its_tries_is_not_tried_again(tmp_path: Path) -> None:
    def write(task: Mapping[str, Any]) -> ModelResult:
        if "wanted" in task:
            return lemmas(lemma("wrong"))
        return gives_up("What read_u16 returns.") if task["answers"] else needs("read_u16")

    done = decide(tmp_path, Writer(write), "parse", "parse", settings={"tries_per_function": 2},
                  refuses=lambda _: "unsolved goals: x < 2")
    assert done.decided == {"V-1": UNPROVED, "V-2": UNPROVED}
    assert [done.row(name).cost.model_calls for name in ("V-1", "V-2")] == [4, 2]
    for result in done.results.values():
        assert re.search(r"about Model\.t\.read_u16: The 2 tries .* unsolved goals: x < 2", result.explanation, re.S)


def test_the_good_lemmas_of_a_refused_piece_are_kept(tmp_path: Path) -> None:
    answers = Writer.in_turn(
        proves("by\n  exact wrong", lemma("good"), lemma("wrong"), lemma("uses", "by\n  exact wrong")),
        proves("by\n  exact parse_2.good"))
    done = decide(tmp_path, answers, "parse",
                  refuses=lambda text: error_in(text, "wrong") if "theorem wrong" in text else None)
    assert done.decided == {"V-1": REFUTED} and proof_modules(done) == ["parse_2", "parse_3"]
    again = done.writer.requests[1].summary
    (attempt,) = again["attempts"]
    assert attempt["kept"] == ["good"] and [row["name"] for row in attempt["lemmas"]] == ["wrong", "uses", "statement_holds"]
    assert attempt["message"] == "In wrong, at `omega`: error: unsolved goals"
    assert [row["lemmas"] for row in again["lemmas"]] == [["theorem good : 1 < 2"]]
    assert [row.compiled_lemmas for row in done.row().steps[-1].tries] == [1, 1]


def test_a_claim_ends_when_its_time_is_over(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]
    monkeypatch.setattr(proving, "time", SimpleNamespace(monotonic=lambda: now[0]))

    def write(task: Mapping[str, Any]) -> ModelResult:
        now[0] += 40
        return lemmas(lemma("part"), more=True) if "Model.t.parse" in task["model"] else proves()

    done = decide(tmp_path, Writer(write), "parse", "serve", settings={"proof_seconds": 60})
    assert done.decided == {"V-1": ("undecided", "resource_limit"), "V-2": REFUTED}
    assert "The time for this statement ended after 2 answers" in done.results["V-1"].explanation


# -- one module

STATEMENT = given("parse").statements[0].statement
SPACE = STATEMENT.constant.rsplit(".", 1)[0]


def piece(*rows: Lemma, definitions: str | None = None, kept: tuple[Piece, ...] = ()) -> Piece:
    return assemble(Draft(definitions, rows), "parse_1", ["Model.t.parse"], kept, STATEMENT)


def simple(name: str, proof: str = "by\n  omega", statement: str | None = ": 1 < 2") -> Lemma:
    return Lemma(name, statement, proof, True)


def imports(made: Piece) -> list[str]:
    return re.findall(r"^import (\S+)$", made.module.text, re.M)


OTHER = Piece(ProofModule(f"{PROOF_MODULE}.read_u16_1", ""), ("Model.t.read_u16",), Draft(None, ()), False, ())


@pytest.mark.parametrize("definitions, proof, expected, about_statement", [
    (None, "by omega", ["Model.t.parse"], False),
    ("open CxxProof", "by omega", ["Model.t.parse", "CxxProof"], False),
    (None, "read_u16_1.returns", ["Model.t.parse", f"{PROOF_MODULE}.read_u16_1"], False),
    (None, "read_u16_10.returns", ["Model.t.parse"], False),
    (f"open {SPACE}", "by omega", [STATEMENT.module], True),
    (None, "CxxObjects.apart_of", ["Model.t.parse", "CxxObjects"], False),
    ("open CxxMaps", "by omega", ["Model.t.parse", "CxxMaps", MAP_LEMMAS], False),
    (f"open CxxMaps {SPACE}", "by omega", [STATEMENT.module, MAP_LEMMAS], True),
], ids=["alone", "general", "earlier", "similar-name", "statement", "objects", "maps", "statement-and-maps"])
def test_a_module_imports_only_what_it_uses(definitions: str | None, proof: str, expected: list[str],
                                            about_statement: bool) -> None:
    made = piece(simple("a", proof), definitions=definitions, kept=(OTHER,))
    assert (imports(made), made.about_statement) == (expected, about_statement)


@pytest.mark.parametrize("broken, rest", [
    (["b"], ["a", "d"]), (["a", "b", "d"], None), ([], None), (["a"], ["b", "c", "d"]),
], ids=["one", "all", "none-named", "first"])
def test_lemmas_with_errors_and_those_that_use_them_are_left_out(broken: list[str], rest: list[str] | None) -> None:
    made = piece(simple("a"), simple("b"), simple("c", "by\n  exact b"), simple("d", "by\n  exact b'"),
                 simple("statement_holds", statement=None))
    message = "\n".join(error_in(made.module.text, name) for name in broken) or "the time limit was reached"
    left = made.without_errors(message)
    assert (left and [row.name for row in left.lemmas]) == rest


def test_a_lemma_with_a_hole_is_left_out_although_lean_only_warns() -> None:
    left = piece(simple("a", "by\n  sorry"), simple("b")).without_errors("axiom_not_allowed: sorryAx")
    assert [row.name for row in left.lemmas] == ["b"]


def test_the_example_proofs_for_the_writer_are_ones_that_lean_checked() -> None:
    skill = (ROOT / "pipeline" / "skills" / "lean-proof-search" / "SKILL.md").read_text("utf-8")
    checked = (ROOT / "tests" / "integration" / "lean_proof_library" / "test_proof_library.py").read_text("utf-8")
    examples = re.findall(r"```lean\n(.*?)\n```", skill, re.S)
    parts = [part.strip("\n") for example in examples for part in re.split(r"\n\n|^ *--.*$", example, flags=re.M)]
    assert len(examples) == 2 and [part for part in parts if part not in checked] == []
