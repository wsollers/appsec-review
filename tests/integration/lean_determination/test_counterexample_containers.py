"""One real function through the counterexample library: clang, the Lean container and the native build.

The unit tests replace the containers. This checks the parts they cannot: the generated driver compiles
next to a rendered statement, and the native build reports what the search looks for. ``LeanBuild`` takes
the lock that limits the Lean containers of the machine.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from pathlib import Path
import random
import shutil
import subprocess

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare.run import Comparer
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination import stated
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.counterexample import (
    Assumptions,
    Budget,
    Entry,
    Question,
    Typed,
    allowed_input,
    evaluate,
    planned,
    search,
    sensitivity,
    version_evidence,
)
from appsec_review.lean.determination.facts import FactStatement
from appsec_review.lean.determination.layout import Types
from appsec_review.lean.determination.map_keys import ascending
from appsec_review.lean.determination.model import ModelVariable, RegisterLayout, RegisterMember
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.repair import Attempt
from appsec_review.lean.determination.statement_check import map_problem, state_problem
from appsec_review.lean.determination.vocabulary import FactPart, ModelErrorKind, ReproductionLevel, RunEnding
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.debuginfo import parameters
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_determination.examples import ROOT
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_counterexample import IR, SECOND, SOURCE, UNIT, about_an_object, question
from tests.unit.lean_determination.test_repair import CHAINED, CONDITIONS, OBJECTS, PARAMETERS

ROW = (("row", "const char *", "Ptr"), ("n", "unsigned int", "BitVec 32"))
FUEL = ("fuel", "", "Nat")
NATIVE_IMAGE = "appsec-review/tool-native-cpp"
FEW = Budget(rounds=1, cases=120, edits=4)
FRAME = """#include <cstddef>
#include <string>
#include <vector>
enum mode : unsigned { idle = 3, packed = 9 };
struct frame { char name[64]; char tag[8]; size_t used; mode kind; bool on; frame *next; };
extern "C" unsigned item(frame *f, const char *text, size_t n, const std::string &s, const std::vector<int> &v, unsigned pick) {
  return pick + sizeof(frame);
}
// The debug information describes a class in full only where a constructor of it is compiled.
std::vector<int> three() { return std::vector<int>(3); }
"""


def compile_and_model(tmp_path: Path, files: dict[str, str], *units: tuple[str, tuple[str, ...]]) -> Comparer:
    """The comparer for some source files, compiled with the given arguments."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, NATIVE_IMAGE):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    source = tmp_path / "target"
    (source / "src").mkdir(parents=True)
    for name, text in files.items():
        (source / name).write_text(text)
    executor = ContainerExecutor(load_catalog(ROOT), tmp_path)
    captured = capture(executor, source, [CompileUnit(name, str(source), ("clang-18", *flags, "-c", name))
                                          for name, flags in units], tmp_path / "capture")
    project = Project()
    for name, _ in units:
        project.add_unit(name, captured.units[name].text())
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    return Comparer(Library(project), captured, executor, build, tmp_path / "native")


@pytest.fixture
def item(tmp_path: Path) -> Question:
    """``item(row, n)``, which reads ``row[n]``, with an out-of-bounds read claimed on that line."""
    comparer = compile_and_model(tmp_path, {UNIT: SOURCE}, (UNIT, ()))
    return replace(question(tmp_path / "records"), comparer=comparer)


@pytest.fixture
def items(tmp_path: Path) -> Question:
    """The same function compiled into two files, in the second of which it reads one byte further on."""
    text = SOURCE.replace("row[n]", "row[n + STEP]")
    assert text != SOURCE
    comparer = compile_and_model(tmp_path, {UNIT: text, SECOND: '#include "row.c"\n'},
                                 (UNIT, ("-DSTEP=0",)), (SECOND, ("-DSTEP=1",)))
    return replace(question(tmp_path / "records", other=IR), comparer=comparer)


def about(asked: Question, need: str, limit: str = "", said: Property = NO_UB, *,
          parameters: tuple[tuple[str, str, str], ...] = ROW, result: str = "BitVec 8",
          registers: tuple[RegisterLayout, ...] = (), outside: dict[str, tuple[str, str]] | None = None,
          named: tuple[ModelVariable, ...] = ()) -> Question:
    """The question with a rendered statement: ``said`` is true when ``need`` holds.

    ``limit`` is what else the contract says about an input that confirms a finding, and ``outside`` has the
    compiled type and the description of each function outside the model. ``named`` are variables that only the
    contract uses.
    """
    library = asked.comparer.library
    model = library.entry(asked.key)
    held = tuple(ModelVariable(row.name, row.symbol, "unsigned int", row.size, row.constant)
                 for row in library.state(asked.key).values())
    scene = Scene.of(need, *([limit] if limit else []), parameters=(*((FUEL,) if model.needs_fuel else ()), *parameters),
                     result=result, model=model.name, variables=held, registers=registers, outside=outside)
    if named:
        scene = replace(scene, manifest=replace(scene.manifest, named_variables=named))
    parse = scene.contract.function("parse")
    assert parse is not None
    needs = tuple(replace(row, confirms_only=row.lean_expr == limit) for row in parse.preconditions)

    def given(contract: ComponentContract, name: str) -> ComponentContract:
        return replace(contract, functions=tuple(replace(row, preconditions=needs) if row.function_id == name else row
                                                 for row in contract.functions))

    contract = given(scene.contract, "parse")
    statement = replace(scene, contract=contract, manifest=replace(scene.manifest, contract=contract.ref)).statement(said)
    return replace(asked, proposition=replace(asked.proposition, statement=statement), contract=given(asked.contract, "item"))


CALLS = {
    "recorded": ("atol(row) ? 0 : n + 1", "long atol(const char *);", "i64 (ptr)", "terminated(row) /\\ plain(row, n.toNat + 1)"),
    "chosen": ("system(row) == 1 ? 0 : n + 1", "int system(const char *);", "i32 (ptr)",
               "terminated(row) /\\ plain(row, n.toNat + 1)"),
    "not covered": ('strcspn(row, "x") == 99', "unsigned long strcspn(const char *, const char *);", "i64 (ptr, ptr)",
                    "plain(row, n.toNat + 1)"),
}


def with_call(tmp_path: Path, index: str, declared: str, compiled: str, need: str, *, more: str = "",
              kind: ModelErrorKind = ModelErrorKind.OUT_OF_BOUNDS_READ, cwe: str | None = None) -> Question:
    """``item`` reads ``row[index]`` after a call of the declared function, which gets a text first.

    ``more`` is added to what the contract says about that function. If ``compiled`` is empty, it has a model.
    """
    symbol = declared.partition("(")[0].split()[-1]
    text = SOURCE.replace("char item", f"{declared} char item").replace("return row[n]", f"char out[64]; return row[{index}]")
    assert text.count(declared) == text.count(index) == 1
    asked = question(tmp_path / "records", kind=kind)
    comparer = compile_and_model(tmp_path, {UNIT: text}, (UNIT, ()))
    asked = replace(asked, comparer=comparer, claim=replace(asked.claim, cwe=cwe))
    if not compiled:
        return about(asked, need)
    said = f"returns; requires terminated(arg1){more}"
    comparer.descriptions = (Outside.read(f"external:{symbol}", Signature.of(symbol, compiled), (), said).with_errno(),)
    return about(asked, need, outside={symbol: (compiled, said)})


def about_both(asked: Question, need: str) -> Question:
    """The same for a statement that covers every compiled version."""
    first, second = (one.comparer.library.module(one.key).name for one in asked.versions)
    scene = Scene.of(need, parameters=ROW, result="BitVec 8", model=first).compiled_twice(model_symbol=f"{second}.run")
    modules = tuple(replace(row, module=second) if row.module == "Model.t.parse_b" else row for row in scene.manifest.modules)
    statement = replace(scene, manifest=replace(scene.manifest, modules=modules)).statement(NO_UB)
    assert {first, second} <= set(statement.imports)
    return replace(asked, proposition=replace(asked.proposition, statement=statement))


def test_a_missing_bound_is_confirmed(item: Question) -> None:
    asked = about(item, "readable(row, n.toNat)", limit="2 < n.toNat")
    result = search(asked, FEW)
    example = result.counterexample
    assert not result.reason and result.as_claimed and example is not None and example.native is not None
    assert (example.model_error, example.native.level, example.satisfies_preconditions, example.satisfies_limits) == (
        ModelErrorKind.OUT_OF_BOUNDS_READ, ReproductionLevel.FUNCTION_HARNESS, True, True)
    assert int(next(value.value for value in example.inputs if value.name == "n"), 16) > 2

    # The statement of a fact has the same form. Here it is false on an allowed input. Which failure
    # comes first is open: the statement also allows bytes that were never written.
    fact = FactStatement("fact:sized:item", "sized", FactPart.ESTABLISHED, "item", ("item",), (),
                         asked.proposition.statement, ("item makes the size right.",), ())
    given = allowed_input(asked.comparer, asked.key, fact, FEW)
    assert given.reason is None and given.satisfiability is not None and given.satisfiability.satisfiable
    assert given.failing is not None and "Read) at src/row.c:2 on an allowed input" in given.failing


def test_a_failure_that_needs_another_open_result_is_confirmed(tmp_path: Path) -> None:
    """The code takes ``memcmp`` to give -1, 0 or 1. The model gives that first, the C library does not."""
    text = SOURCE.replace("row[n]", "row[__builtin_memcmp(row, row + n, 2) + 1]")
    assert text != SOURCE
    comparer = compile_and_model(tmp_path, {UNIT: text}, (UNIT, ()))
    result = search(about(replace(question(tmp_path / "records"), comparer=comparer), "plain(row, n.toNat + 3)"), FEW)
    example = result.counterexample
    assert not result.reason and not result.disagreements and result.as_claimed and example is not None
    assert any(value.name == "open results" for value in example.inputs)


def test_lean_and_the_search_read_a_condition_alike(tmp_path: Path) -> None:
    """``pick`` says which of the conditions of the unit tests an input has to meet."""
    comparer = compile_and_model(tmp_path, {"src/row.cpp": FRAME}, ("src/row.cpp", ("-std=c++17",)))
    key = ("src/row.cpp", "item")
    asked_for = [*(need for need, _ in (*CONDITIONS, *CHAINED)), *OBJECTS]
    needs = [f"pick.toNat = {k} -> ({need})" for k, need in enumerate(asked_for)]
    statement = Scene.of(*needs, parameters=(*PARAMETERS, ("pick", "unsigned int", "BitVec 32")), result="BitVec 32",
                         model=comparer.library.module(key).name).statement(NO_UB)
    start = Entry("item", key, statement)
    plan = planned(comparer, start, 600, 1)
    cases = {f"{n}": case for n, case in enumerate(plan.cases)}
    answers = evaluate(comparer, start, cases)
    assert answers.keys() == cases.keys()

    said, unit = stated.read(statement, start.space), comparer.library.project.units[key[0]]
    rows, types = parameters(unit.module, unit.layout, plan.translated.function), Types(unit.module)
    assert len(said.allowed) == len(needs) and said.unread == ()

    def met(cid: str) -> bool:
        state = Attempt(types, rows, said, cases[cid], (), random.Random(1))
        return all(map(state.value, said.allowed))

    assert [cid for cid in cases if met(cid) != answers[cid].allowed] == []
    asked = {cid: k for cid, case in cases.items() if (k := case.args[5][1]) < len(needs)}
    assert set(asked.values()) == set(range(len(needs)))
    changed, others = ([answers[cid].allowed for cid in asked if int(cid) % 2 == odd] for odd in (1, 0))
    assert sum(changed) > 0.6 * len(changed) and sum(others) < 0.5 * len(others)


def test_inputs_are_searched_for_a_valid_string(tmp_path: Path) -> None:
    """``f``, which starts with characters, is a string in no input. ``s`` is one in every input that was repaired.

    In the others the generator leaves a few bytes of some objects unset.
    """
    comparer = compile_and_model(tmp_path, {"src/row.cpp": FRAME}, ("src/row.cpp", ("-std=c++17",)))
    key, half = ("src/row.cpp", "item"), 1 << 31
    statement = Scene.of(
        f"pick.toNat < {half} → string(s) ∧ apart(string(s), f, 96) ∧ has_text(s)",
        f"{half} ≤ pick.toNat → string(f)", parameters=(*PARAMETERS, ("pick", "unsigned int", "BitVec 32")),
        result="BitVec 32", model=comparer.library.module(key).name).statement(NO_UB)
    start = Entry("item", key, statement)
    cases = {f"{n}": case for n, case in enumerate(planned(comparer, start, 200, 0).cases)}
    allowed = {cid for cid, answer in evaluate(comparer, start, cases).items() if answer.allowed}
    low = {cid for cid, case in cases.items() if case.args[5][1] < half}
    assert {cid for cid in low if int(cid) % 2} <= allowed <= low
    assert low < cases.keys() and len(allowed) > 0.9 * len(low)


def test_a_fact_about_an_object_that_no_function_receives(item: Question) -> None:
    """``item`` writes nothing, so what is said about any object stays true."""
    comparer, key = item.comparer, item.start.key
    fact = about_an_object("u32(object + 8) = 4242", "separate(object, 12, row, 8)", "plain(row, n.toNat + 1)",
                           model=comparer.library.module(key).name)
    result = allowed_input(comparer, key, fact, FEW)
    assert result.satisfiability is not None and result.satisfiability.satisfiable
    assert (result.failing, result.reason) == (None, None)
    assert "object" in {row.name for row in result.satisfiability.inputs}


def test_padding_that_nobody_writes_is_no_failure(tmp_path: Path) -> None:
    """No value can be read from the padding before or after the call, so the statement is false there."""
    text = SOURCE.replace("char item", "struct pair { char one; int two; }; char item").replace("row[n]", "row[n].one").replace(
        "const char *row", "const struct pair *row")
    assert text.count("struct pair") == 3
    asked = replace(question(tmp_path / "records"), comparer=compile_and_model(tmp_path, {UNIT: text}, (UNIT, ())))
    result = search(about(asked, "plain(row, 1) /\\ n.toNat = 0", said=ensures("u8(row + 1) = old(u8(row + 1))")), FEW)
    assert not result.reason and result.allowed and not result.disagreements
    assert not result.failing and "leaves unset" in result.unset


@pytest.mark.parametrize("given", ("made.at = 0;", ""), ids=("set", "never set"))
def test_a_returned_member_that_was_never_set_is_confirmed(given: str, tmp_path: Path) -> None:
    """Both structures are in a register. Only a search that aims at ``mark.at`` finds an allowed input."""
    text = f"""struct mark {{ char on; int at; }};
struct mark item(struct mark mark, unsigned int n) {{
  struct mark made;
  {given}
  made.on = mark.on;
  if (mark.at >> 4 != 4820) made.at = n;
  return made;
}}
"""
    asked = replace(question(tmp_path / "records", kind=ModelErrorKind.UNINITIALIZED_READ),
                    comparer=compile_and_model(tmp_path, {UNIT: text}, (UNIT, ())))
    members = RegisterMember("on", "char", 0, 1, False), RegisterMember("at", "int", 4, 4, False)
    said = ensures("is_set(result)")
    asked = replace(asked, proposition=replace(asked.proposition, property=said))
    result = search(about(
        asked, "is_set(mark) /\\ mark.at.toInt = 77123", said=said, result="Held 8",
        parameters=(("mark", "struct mark", "Held 8"), ("n", "unsigned int", "BitVec 32")),
        registers=(RegisterLayout("mark", 8, members), RegisterLayout(None, 8, members))), FEW)
    assert not result.reason and not result.disagreements and result.allowed
    assert result.as_claimed is bool(result.failing) is not bool(given)
    if not given:
        example = result.counterexample
        assert example is not None and example.native is not None and example.model_error is None
        assert "The memory build shows that the bytes 4, 5, 6, 7 of the result were never set" in example.native.observation


def with_map(tmp_path: Path, kind: str, when: str) -> Question:
    """``item(m, n)``, which reads ``row[n]`` out of bounds for some ``n`` if ``when`` is true of the map."""
    return in_cpp(tmp_path, f"""#include <map>
#include <string>
std::map<{kind}> whole_type() {{ return {{}}; }}
extern "C" const char row[4] = "abc";
extern "C" char item(const std::map<{kind}> &m, unsigned n) {{
  if ({when}) return row[n];
  return 0;
}}
""", 6)


def in_cpp(tmp_path: Path, text: str, line: int) -> Question:
    """``item`` in a C++ file, with an out-of-bounds read claimed on that line."""
    unit = "src/row.cpp"
    asked = replace(question(tmp_path / "records", line=line), comparer=compile_and_model(tmp_path, {unit: text}, (unit, ())),
                    key=(unit, "item"))
    return replace(asked, functions=tuple(replace(row, unit=unit, source_path=unit) for row in asked.functions),
                   claim=replace(asked.claim, locations=tuple(replace(row, path=unit) for row in asked.claim.locations)))


MAP = (("m", "const std::map<int, int> &", "Ptr"), ("n", "unsigned int", "BitVec 32"))
#: What an input with a ``std::map`` from ``std::string`` to ``std::string`` has to meet when ``n`` is the row.
OF_TEXTS = (
    "map(m, 64)", "map(m, 64) /\\ 5 <= u64(m + 40)", "map(m, 64) /\\ u64(m + 40) = 40", "map(m, 64) /\\ u64(m + 40) = 0",
    "map(m, 64) /\\ 2 <= u64(m + 40) /\\ each(i, u64(m + 40), 1 <= u64(entry(m, 64, i) + 8) /\\ u64(entry(m, 64, i) + 40) < 4)",
    "map(m, 64) /\\ 2 <= u64(m + 40) /\\ each(i, u64(m + 40), text(entry(m, 64, i) + 32) = text(entry(m, 64, i)))",
    "map(m, 64) /\\ 2 <= u64(m + 40) /\\ each(i, u64(m + 40), each(j, u64(m + 40), i != j -> "
    "u64(entry(m, 64, i) + 40) = u64(entry(m, 64, j) + 40)))",
    "map(m, 56) \\/ u64(m + 40) = 1")


@pytest.mark.parametrize("less, found, ascending", (("std::less<int>", "== 0", False), ("std::less<int>", "== 1", True),
                                                    ("std::greater<int>", "== 0", None)),
                         ids=("swapped", "in order", "unknown order"))
def test_a_failure_confirms_only_with_a_map_that_a_program_can_build(less: str, found: str, ascending: bool | None,
                                                                     tmp_path: Path) -> None:
    """A lookup of a key that is in the map fails only when the keys are out of order, which no program can do.

    Where the order is known, the search has no such input that the contract allows. Where it is not, it finds one
    that confirms nothing.
    """
    asked = about(with_map(tmp_path, f"int, int, {less}", f"m.count(m.begin()->first) {found}"),
                  "map(m, 8) /\\ 1 < u64(m + 40)", parameters=MAP)
    result = search(asked, Budget(rounds=3, cases=300, edits=4))
    example = result.counterexample
    assert result.allowed and not result.disagreements
    if ascending is False:
        assert not result.failing and not result.as_claimed
        assert example is None or not example.satisfies_preconditions
        return
    assert not result.reason and result.as_claimed
    assert example is not None and example.native is not None and example.native.reproduced
    assert example.native.map_keys_ascending is ascending
    assert (map_problem(example.native, asked.contract) is None) is bool(ascending)


@pytest.mark.parametrize("kind, known", (("std::list<int>", False), ("std::string", True)), ids=("list", "string"))
def test_a_failure_confirms_only_with_a_library_object_that_a_program_can_have(kind: str, known: bool, tmp_path: Path) -> None:
    """The bound is enough while ``held`` is empty. The search can build a string with text in it, but no list.

    What it has for the list is the state before the constructor ran, in which the list doesn't look empty.
    """
    asked = about(in_cpp(tmp_path, f"""#include <list>
#include <string>
static {kind} held;
extern "C" char item(const char *row, unsigned n) {{
  return row[n + (held.begin() == held.end() ? 0 : 1)];
}}
""", 5), "plain(row, n.toNat + 1)")
    result = search(asked, FEW)
    example = result.counterexample
    assert not result.reason and not result.disagreements and result.as_claimed, result
    assert example is not None and example.native is not None and example.native.reproduced
    assert example.native.unproven_state is not None and len(example.native.unproven_state) == (not known)
    assert (state_problem(example.native) is None) is known


def test_lean_and_the_search_read_a_map_with_string_keys_alike(tmp_path: Path) -> None:
    """``n`` says which condition an input has to meet. The keys are in order whether it does or not."""
    needs = [f"n.toNat = {k} -> ({need})" for k, need in enumerate(OF_TEXTS)]
    asked = about(with_map(tmp_path, "std::string, std::string", "n > 99"), " /\\ ".join(f"({need})" for need in needs),
                  parameters=MAP)
    start = asked.start
    plan = planned(asked.comparer, start, 400, 1)
    typed, said = Typed.of(asked.comparer, start, plan.translated), stated.read(start.statement, start.space)
    cases = {f"{n}": case for n, case in enumerate(plan.cases)}
    answers = evaluate(asked.comparer, start, cases)
    assert said.unread == () and answers.keys() == cases.keys()

    def read_by(what: stated.Stated) -> dict[str, Attempt]:
        return {cid: Attempt(typed.types, typed.rows, what, case, (), random.Random(0), typed.held) for cid, case in cases.items()}

    states = read_by(said)
    assert [cid for cid, state in states.items() if all(map(state.value, said.allowed)) != answers[cid].allowed] == []
    # Of a few maps the generator leaves some bytes unset. The last condition names a size that the type does not have.
    right = replace(said, maps=tuple(one for one in said.maps if one.size == 64))
    known = Counter(map(ascending, read_by(right).values()))
    assert known[False] == 0 and known[True] > 0.95 * len(cases)
    rows = {cid: k for cid, case in cases.items() if (k := case.args[1][1]) < len(OF_TEXTS)}
    assert set(rows.values()) == set(range(len(OF_TEXTS)))
    changed, others = ([answers[cid].allowed for cid in rows if int(cid) % 2 == odd] for odd in (1, 0))
    assert sum(changed) > 0.6 * len(changed) and sum(others) < 0.6 * len(others)


@pytest.mark.parametrize("call", sorted(CALLS))
def test_a_failure_in_code_that_calls_outside_is_confirmed(call: str, tmp_path: Path) -> None:
    result = search(with_call(tmp_path, *CALLS[call]), FEW)
    example = result.counterexample
    assert not result.reason and not result.disagreements and result.as_claimed, result
    assert example is not None and example.native is not None
    assert (example.model_error, example.native.reproduced) == (ModelErrorKind.OUT_OF_BOUNDS_READ, True)
    assert [row.symbol for row in example.native.scripted] == ["system"] * (call == "chosen")
    assert ("The call is outside what its description covers." in example.native.observation) == (call == "not covered")


PRINTERS = {
    "described": ("printf(", "int printf(const char *, ...);", "i32 (ptr, i32)"),
    "modelled": ("snprintf(out, sizeof out, ", "int snprintf(char *, unsigned long, const char *, ...);", ""),
}


@pytest.mark.parametrize("printer", sorted(PRINTERS))
@pytest.mark.parametrize("wrong", (True, False), ids=("wrong", "right"))
def test_a_format_that_does_not_fit_its_arguments(wrong: bool, printer: str, tmp_path: Path) -> None:
    """No sanitizer names this failure. The right format has to fail on a variant."""
    call, *function = PRINTERS[printer]
    index = f"""{call}{'n > 5 ? "%s" : ' if wrong else ''}"%u", n) < 0"""
    asked = with_call(tmp_path, index, *function, "plain(row, 2)", more="; format arg1", cwe="CWE-134",
                      kind=ModelErrorKind.CALLEE_PRECONDITION)
    result = search(asked, FEW)
    assert not result.reason and not result.disagreements and result.as_claimed == wrong, result
    if wrong:
        example = result.counterexample
        assert example is not None and example.native is not None and example.native.scripted == ()
        assert example.native.reproduced and "Its format does not fit its arguments." in example.native.observation
        return
    assert not result.failing and result.assumptions is Assumptions.SATISFIED
    seeded = sensitivity(asked, FEW)
    assert seeded.check is not None, [(a.edit.what, a.result, a.detail) for a in seeded.attempts]
    assert seeded.check.model_error is ModelErrorKind.CALLEE_PRECONDITION and "wrong" in seeded.check.description


def test_a_failure_that_needs_a_variable_is_confirmed(tmp_path: Path) -> None:
    """The bound is enough while ``skip`` is 0, so the failure needs other contents on both sides."""
    text = SOURCE.replace("char item", "static unsigned skip; char item").replace("row[n]", "row[n + skip]").replace(
        "return 0;", "return skip = 0;")
    assert text.count("skip") == 3
    asked = replace(question(tmp_path / "records"), comparer=compile_and_model(tmp_path, {UNIT: text}, (UNIT, ())))
    result = search(about(asked, "plain(row, n.toNat + 1)"), FEW)
    example = result.counterexample
    assert not result.reason and not result.disagreements and result.as_claimed and example is not None
    assert next(v.value for v in example.inputs if v.name == "variables").startswith("skip")


@pytest.mark.parametrize("own", (True, False), ids=("of its file", "of another file"))
def test_a_function_that_really_runs_reads_the_variable_that_only_the_contract_names(tmp_path: Path, own: bool) -> None:
    """``peer`` is outside the model. With ``count`` = 0, as the program starts, the bound would be enough."""
    peer = f"{'static ' if own else ''}unsigned count; unsigned peer(unsigned n) {{ return n + count; }}\n"
    text = SOURCE.replace("char item", f"{peer.strip() if own else 'unsigned peer(unsigned);'} char item").replace(
        "row[n]", "row[peer(n)]")
    assert text.count("peer(n)") == 1
    files = {UNIT: text} if own else {UNIT: text, "src/count.c": peer}
    comparer = compile_and_model(tmp_path, files, *((name, ()) for name in files))
    comparer.library.project.boundary = frozenset({"peer"})
    count = ModelVariable(f"count@{UNIT}" if own else "count", "count", "unsigned int", 4, False)
    holds = f"u32(variable({count.name})) = 1"
    said = f"returns; requires {holds}; ensures arg1.toNat < 99 → result.toNat = arg1.toNat + 1"
    comparer.descriptions = (Outside.read("external:peer", Signature.of("peer", "i32 (i32)"), (), said, (count,)),)
    asked = about(replace(question(tmp_path / "records"), comparer=comparer), f"{holds} /\\ plain(row, n.toNat + 1)",
                  outside={"peer": ("i32 (i32)", said)}, named=(count,))
    result = search(asked, FEW)
    example = result.counterexample
    assert not result.reason and not result.disagreements and not result.unmatched and not result.not_compared, result
    assert result.as_claimed and example is not None and example.native is not None and example.native.reproduced
    assert next(v.value for v in example.inputs if v.name == "variables").endswith("= bytes 01 00 00 00")


def test_a_pointer_into_a_variable_that_only_the_contract_names_reads_past_its_end(tmp_path: Path) -> None:
    comparer = compile_and_model(tmp_path, {UNIT: SOURCE, "src/text.c": "char text[8];\n"}, (UNIT, ()), ("src/text.c", ()))
    asked = about(replace(question(tmp_path / "records"), comparer=comparer),
                  "in_variable(row, variable(text)) /\\ readable(row, n.toNat)", named=(ModelVariable("text", "text", "char[8]", 8, False),))
    result = search(asked, FEW)
    assert not result.reason and not result.disagreements and not result.not_compared and result.as_claimed, result


def test_a_statement_about_code_with_a_variable_fails_on_a_variant(tmp_path: Path) -> None:
    """The variable is only written. Reading it can fail, because the statement allows unset bytes in it."""
    text = SOURCE.replace("char item", "static unsigned last; char item").replace("row[n]", "last = n, row[n]")
    assert text.count("last = n") == text.count("unsigned last;") == 1
    asked = about(replace(question(tmp_path / "records"), comparer=compile_and_model(tmp_path, {UNIT: text}, (UNIT, ()))),
                  "plain(row, n.toNat + 1)")
    result, seeded = search(asked, FEW), sensitivity(asked, FEW)
    assert not result.reason and not result.failing and not result.disagreements
    assert result.assumptions is Assumptions.SATISFIED
    assert seeded.check is not None, [(a.edit.what, a.result) for a in seeded.attempts]


def test_a_sufficient_bound_holds_and_fails_on_a_variant(item: Question) -> None:
    asked = about(item, "plain(row, n.toNat + 1)")
    result = search(asked, FEW)
    assert not result.reason and not result.failing and not result.unanswered and not result.disagreements
    assert result.assumptions is Assumptions.SATISFIED
    # An input that the bound rules out still fails. It is recorded, and it confirms nothing.
    example = result.counterexample
    assert example is not None and not example.satisfies_preconditions and not result.as_claimed

    seeded = sensitivity(asked, FEW)
    assert seeded.check is not None, [(a.edit.what, a.result) for a in seeded.attempts]


def test_a_missing_bound_after_a_call_through_a_pointer_is_confirmed(tmp_path: Path) -> None:
    """The call needs the form of the model that knows where ``call`` leads. ``mark`` has bytes that no member uses."""
    text = SOURCE.replace("char item(const char *row, unsigned n)", "struct mark { _Bool on; int at; }; void hook(void) {} "
                          "struct mark item(const char *row, unsigned n, void (*call)(void), struct mark mark)", 1).replace(
        "  return row[n];", "  (call ? call : hook)(); if (mark.on) mark.at = row[n]; return mark;", 1).replace(
        "return item(row, n);", "return item(row, n, hook, (struct mark){1, 0}).at;", 1)
    assert text.count("mark.at = row[n]") == text.count("hook, (struct") == text.count("struct mark item(") == 1
    comparer = compile_and_model(tmp_path, {UNIT: text}, (UNIT, ()))
    asked = replace(question(tmp_path / "records"), comparer=comparer)
    parameters = (*ROW, ("call", "void (*)(void)", "Ptr"), ("mark", "struct mark", "BitVec 64"))
    assert comparer.library.entry(asked.key).name != comparer.library.module(asked.key).name
    asked = about(asked, "plain(row, n.toNat)", parameters=parameters, result="BitVec 64")
    # A contract cannot name the type of such a structure yet.
    statement = asked.proposition.statement
    statement = replace(statement, source=statement.source.replace("BitVec 64", "CxxModel.Held 8"))
    result = search(replace(asked, proposition=replace(asked.proposition, statement=statement)), FEW)
    example = result.counterexample
    assert not result.reason and not result.disagreements and result.as_claimed and example is not None, result
    given = {row.name: row.value for row in example.inputs}
    assert given["call"] in ("function hook", "null") and given["mark"].startswith("bytes 01 ")


def test_a_loop_that_ends_goes_on_in_a_variant(tmp_path: Path) -> None:
    """The loop only reads, so without its step an optimizer may delete it. The native build is one that would."""
    text = SOURCE.replace("  return row[n];", "  while (n > 3 && row[n] != 7) n--; return row[n];")
    assert text != SOURCE
    asked = about(replace(question(tmp_path / "records", kind=RunEnding.NEVER_ENDS),
                          comparer=compile_and_model(tmp_path, {UNIT: text}, (UNIT, ("-O2",)))), "plain(row, n.toNat + 1)")
    result, seeded = search(asked, FEW), sensitivity(asked, FEW)
    assert not result.reason and not result.failing and not result.unanswered and not result.disagreements
    assert result.assumptions is Assumptions.SATISFIED
    assert seeded.check is not None and seeded.check.native is not None, [(a.edit.what, a.result) for a in seeded.attempts]
    assert seeded.check.ending is RunEnding.NEVER_ENDS and seeded.check.description.endswith("`--` removed")
    assert seeded.check.native.observation.startswith("The model was still running after 500 rounds")


STOPPING = """#include <assert.h>
#include <stdlib.h>
_Noreturn static void die(void) {
  abort();
}
char item(const char *row, unsigned n) {
  char *copy = malloc(n + 1);
  if (!copy) die();
  copy[0] = row[0];
  if (n > 40) die();
  assert(copy[0] != 7 || n < 20);
  free(copy);
  return row[0];
}
"""


def stopping(tmp_path: Path, line: int) -> Question:
    """A claim that ``item`` stops the program at a line of ``STOPPING``."""
    asked = question(tmp_path / "records", kind=RunEnding.ABORTS, line=line)
    functions = tuple(replace(row, start_line=6, end_line=STOPPING.count("\n")) for row in asked.functions)
    return replace(asked, functions=functions, comparer=compile_and_model(tmp_path, {UNIT: STOPPING}, (UNIT, ())))


def test_a_claimed_abort_is_confirmed_where_it_was_decided(tmp_path: Path) -> None:
    result = search(about(stopping(tmp_path, 10), "plain(row, 1) /\\ n.toNat < 100"), FEW)
    example = result.counterexample
    assert not result.reason and result.as_claimed and example is not None and example.native is not None, result
    assert example.site is not None and not result.disagreements
    assert (example.ending, example.model_error, example.site.start_line, example.native.reproduced) == (
        RunEnding.ABORTS, None, 10, True)


def test_an_assertion_that_holds_fails_on_a_variant(tmp_path: Path) -> None:
    asked = about(stopping(tmp_path, 11), "plain(row, 1) /\\ n.toNat < 20")
    result, seeded = search(asked, FEW), sensitivity(asked, FEW)
    assert not result.reason and not result.failing and not result.disagreements
    assert seeded.check is not None, [(a.edit.what, a.result, a.detail) for a in seeded.attempts]
    assert (seeded.check.ending, seeded.check.model_error) == (RunEnding.ABORTS, None)


def test_a_failure_in_the_second_compiled_version_is_confirmed(items: Question) -> None:
    result = search(about_both(items, "plain(row, n.toNat + 1)"), FEW)
    example = result.counterexample
    assert result.as_claimed and not result.disagreements and example is not None and example.native is not None
    assert (example.version, example.native.started_at, example.satisfies_preconditions) == ("other_item", "other_item", True)
    assert result.satisfiability is not None and result.satisfiability.exercised


def test_two_compiled_versions_hold_and_each_fails_on_a_variant(items: Question) -> None:
    asked = about_both(items, "plain(row, n.toNat + 2)")
    found, seeded = search(asked, FEW), sensitivity(asked, FEW)
    assert not found.reason and not found.failing and not found.disagreements
    assert seeded.check is not None, [(a.version, a.edit.what, a.result) for a in seeded.attempts]
    (row,) = version_evidence(found, seeded)
    assert row.satisfiability is not None and row.satisfiability.exercised and row.sensitivity is not None
    assert row.sensitivity.variant_model_sha256 != seeded.check.variant_model_sha256
