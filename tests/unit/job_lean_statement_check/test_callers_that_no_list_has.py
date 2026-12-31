"""Callers that the call graph does not have: a library that is given the function, and duties about the whole program."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace
from functools import cached_property
from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_statement_check.sources import Code, SourceFiles
from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.vocabulary import DependencyKind
from tests.unit.job_lean_determination.run import usable
from tests.unit.job_lean_statement_check.scene import SOURCE, functions_in, target
from tests.unit.job_lean_statement_check.test_direct_callers import (
    GENERATED, LIBRARY, NO_SOURCE, REFUTED, UNDECIDED, Asked, decide, scene, through,
)
from tests.unit.lean_determination.examples import PATH, Target, function, sha

DIRECT, EVERY, PROGRAM = DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM
LONG = "    size += 1;\n" * 30_000


@dataclass(frozen=True)
class Recorded(Target):
    """The duty records exactly this about ``of``, or about the program."""

    kinds: tuple[DependencyKind, ...] = ()
    of: str = "parse"

    @cached_property
    def assumption(self) -> ExternalAssumption:
        return replace(super().assumption, describes=tuple(
            self.graph.dependency(kind, "program" if kind is PROGRAM else self.of) for kind in self.kinds))


def recorded(place: Target, *kinds: DependencyKind, of: str = "parse") -> Recorded:
    return Recorded(**{row.name: getattr(place, row.name) for row in fields(Target)}, kinds=kinds, of=of)


def handed_over(kind: DependencyKind, padding: str = "", *, dispatcher: bool = False) -> tuple[Target, str]:
    """``serve_all`` gives ``parse`` to a library that calls it. With ``dispatcher`` other code makes a call through a pointer."""
    source = (SOURCE.replace("return parse(packet, size);", "return 0;")
              + f"int serve_all(uint8_t *packet, size_t size) {{\n{padding}    return visit(packet, size, parse);\n}}\n")
    changed = {"parse": {"address_taken": True}, "serve": {"callees": ()}, "unrelated": {"has_indirect_calls": dispatcher}}
    place = usable(target(("parse",)))
    return recorded(replace(place, functions=(
        *(replace(row, **changed.get(row.linkage_name, {})) for row in place.functions),
        *(replace(row, external_callees=("visit",)) for row in functions_in(source, {"serve_all": ()})))), kind), source


def told(asks: Asked) -> tuple[str, str]:
    """What the question about the duty showed, and what it named."""
    checks = [row.summary["check"] for row in asks.requests if row.summary["check"]["subject"] == "assumption"]
    return ("\n".join(row["text"] for check in checks for row in check["excerpts"]),
            "\n".join(row for check in checks for row in check["omitted"]))


@pytest.mark.parametrize("dispatcher", [False, True], ids=["nobody-calls", "another-calls-through-a-pointer"])
@pytest.mark.parametrize("kind", [DIRECT, EVERY, PROGRAM])
def test_a_function_that_gives_it_to_a_library_is_shown_and_named(
        tmp_path: Path, kind: DependencyKind, dispatcher: bool) -> None:
    asks = Asked("no")
    done = decide(tmp_path, *handed_over(kind, dispatcher=dispatcher), asks)
    shown, named = told(asks)
    assert "return visit(packet, size, parse);" in shown
    assert "serve_all" in named
    assert done.decided["V-1"] == REFUTED


@pytest.mark.parametrize("kind", [DIRECT, EVERY, PROGRAM])
def test_a_yes_does_not_count_when_the_function_that_gives_it_to_a_library_does_not_fit(
        tmp_path: Path, kind: DependencyKind) -> None:
    asks = Asked("no")
    assert decide(tmp_path, *handed_over(kind, LONG), asks).decided["V-1"] == UNDECIDED


@pytest.mark.parametrize("missing", ["too-large", "not-in-the-source"])
@pytest.mark.parametrize("kind", [EVERY, PROGRAM])
def test_a_yes_does_not_count_for_a_duty_of_the_program_when_a_caller_is_missing(
        tmp_path: Path, kind: DependencyKind, missing: str) -> None:
    place, source = scene()
    if missing == "too-large":
        source += f"int bulk(uint8_t *packet, size_t size) {{\n{LONG}    return parse(packet, size);\n}}\n"
        more = functions_in(source, {"bulk": ("parse",)})
    else:
        more = (function("made", 900, "made", ("parse",), source_path="build/made.cpp"),)
    place = recorded(replace(place, functions=(*place.functions, *more)), kind)
    assert decide(tmp_path, place, source, Asked("no")).decided["V-1"] == UNDECIDED


@pytest.mark.parametrize("where", [GENERATED, LIBRARY], ids=["generated", "library"])
@pytest.mark.parametrize("kind", [EVERY, PROGRAM])
def test_a_caller_without_source_is_named_for_a_duty_of_the_program(
        tmp_path: Path, kind: DependencyKind, where: dict[str, object]) -> None:
    place, source = scene()
    asks = Asked("no")
    decide(tmp_path, recorded(replace(place, functions=(
        *place.functions, function("invoke", 900, "invoke", ("parse",), **where))), kind), source, asks)
    assert "NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY: invoke" in told(asks)[1]


@pytest.mark.parametrize("where", [GENERATED, LIBRARY], ids=["generated", "library"])
@pytest.mark.parametrize("kind", [EVERY, PROGRAM])
def test_a_yes_does_not_count_when_nobody_knows_what_runs_a_caller_without_source(
        tmp_path: Path, kind: DependencyKind, where: dict[str, object]) -> None:
    place, source = scene()
    alone = replace(place, functions=(*place.functions, function("invoke", 900, "invoke", ("parse",), **where)))
    asks = Asked("no")
    assert decide(tmp_path / "alone", recorded(alone, kind), source, asks).decided["V-1"] == NO_SOURCE
    assert "invoke, which nothing in the source calls" in told(asks)[1]
    asks = Asked("no")
    behind = recorded(through(place, "serve", "parse", where), kind)
    assert decide(tmp_path / "behind", behind, source, asks).decided["V-1"] == REFUTED
    assert "called by serve" in told(asks)[1]


@pytest.mark.parametrize(("name", "where", "ends"), [
    ("__cxx_global_var_init.3", GENERATED, REFUTED), ("_GLOBAL__sub_I_packet.cpp", GENERATED, REFUTED),
    ("__cxx_global_array_dtor", GENERATED, REFUTED), ("__cxx_global_var_init", LIBRARY, NO_SOURCE),
    ("_ZTW6thread", GENERATED, NO_SOURCE)])
@pytest.mark.parametrize("kind", [EVERY, PROGRAM])
def test_only_what_the_compiler_makes_to_start_the_program_needs_no_caller(
        tmp_path: Path, kind: DependencyKind, name: str, where: dict[str, object], ends: tuple[str, str | None]) -> None:
    place, source = scene()
    source += "static int first = parse(nullptr, 1000);\n"
    line = source.count("\n")
    places = (CodeLines(PATH, line, line),) if name.startswith("__cxx_global_var_init") else ()
    place = replace(place, functions=(
        *place.functions, function(name, 900, name, ("parse",), unit=PATH, code_elsewhere=places, **where)))
    asks = Asked("no")
    assert decide(tmp_path, recorded(place, kind), source, asks).decided["V-1"] == ends
    named = told(asks)[1]
    assert name in named and (", which makes or destroys global objects" in named) == (ends == REFUTED)


def test_start_up_code_that_calls_directly_still_counts_for_a_duty_of_the_direct_callers(tmp_path: Path) -> None:
    place, source = scene()
    place = replace(place, functions=(
        *place.functions, function("__cxx_global_var_init", 900, "init", ("parse",), **GENERATED)))
    assert decide(tmp_path, recorded(place, DIRECT), source, Asked("no")).decided["V-1"] == NO_SOURCE


def test_a_duty_of_the_program_and_of_one_function_needs_the_callers_of_everything_that_relies_on_it(
        tmp_path: Path) -> None:
    """It records who calls ``read_u16``, but ``parse`` relies on it too, and a caller of that is too large."""
    place, source = scene()
    source += f"int bulk(uint8_t *packet, size_t size) {{\n{LONG}    return parse(packet, size);\n}}\n"
    more = replace(place, functions=(*place.functions, *functions_in(source, {"bulk": ("parse",)})))
    asks = Asked("no")
    assert decide(tmp_path, recorded(more, PROGRAM, EVERY, of="read_u16"), source, asks).decided["V-1"] == UNDECIDED
    assert "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION: bulk" in told(asks)[1]


@pytest.mark.parametrize("kind", [DIRECT, EVERY, PROGRAM])
def test_a_table_that_names_the_function_is_shown_and_named(tmp_path: Path, kind: DependencyKind) -> None:
    place, source = scene()
    place = recorded(replace(place, functions=tuple(
        replace(row, address_taken=row.linkage_name == "parse") for row in place.functions)), kind)
    asks = Asked("no")
    decide(tmp_path / "table", place, source + "Handler *const kHandlers[] = {parse};  // for visit\n", asks)
    shown, named = told(asks)
    assert "kHandlers[] = {parse};" in shown
    assert "NAMED OUTSIDE EVERY FUNCTION" in named and "(parse): src/packet.cpp:18" in named
    asks = Asked("no")
    decide(tmp_path / "nowhere", place, source + "int parse(const uint8_t *, size_t);  // parse\n", asks)
    assert "No place was found that names parse without calling it." in told(asks)[1]


@pytest.mark.parametrize(("path", "text", "found"), [
    ("src/use.cpp", "visit(pick<int>)", True), ("src/use.cpp", "visit(pick<std::pair<int, int>>, 1)", True),
    ("src/use.cpp", "visit(&net::pick<int>)", True), ("src/use.cpp", "pick<int>(1)", False),
    ("src/use.cpp", "picked(1)", False), ("src/use.c", "visit(pick)", False)])
def test_which_code_hands_a_function_on(tmp_path: Path, path: str, text: str, found: bool) -> None:
    """The same rule finds functions and tables. C code can't name a C++ function."""
    (tmp_path / "src").mkdir()
    (tmp_path / path).write_text(f"int table = {text};\nint use() {{ return {text}; }}\n")
    (tmp_path / "src/pick.cpp").write_text("template <class T> int pick() { return 0; }\n")
    place = replace(target(), functions=(
        *target().functions, function("use", 2, "use", source_path=path, end_line=2, source_text_sha256=sha("use")),
        function("_ZN3net4pickIiEEiv", 1, "pick", qualified_name="net::pick<int>", source_path="src/pick.cpp",
                 end_line=1, address_taken=True)))
    code = Code(place.contract, place.manifest, place.graph, SourceFiles(tmp_path), 60_000)
    assert code.handing_on("_ZN3net4pickIiEEiv") == ({"use"} if found else set())
    assert code.in_tables("_ZN3net4pickIiEEiv") == ([(path, 1)] if found else [])
