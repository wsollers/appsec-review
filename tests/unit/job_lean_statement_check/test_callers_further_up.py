"""Callers without source further up, and start-up code that nobody could read."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination.inventory import CodeLines
from tests.unit.job_lean_determination.run import usable
from tests.unit.job_lean_statement_check.scene import SOURCE, target
from tests.unit.job_lean_statement_check.test_callers_that_no_list_has import EVERY, PROGRAM, recorded, told
from tests.unit.job_lean_statement_check.test_direct_callers import (
    GENERATED, LIBRARY, REFUTED, Asked, decide, scene, through,
)
from tests.unit.lean_determination.examples import PATH, function

KINDS = pytest.mark.parametrize("kind", [EVERY, PROGRAM], ids=["every", "program"])
WHERE = pytest.mark.parametrize("where", [GENERATED, LIBRARY], ids=["generated", "library"])
START_UP = "__cxx_global_var_init"
CALL = "static int first = parse(nullptr, 1000);\n"


def outcome(tmp_path, place, source, kind):
    """The state of the claim after a yes, and what the agent was told without being shown it."""
    asks = Asked("no")
    done = decide(tmp_path, recorded(place, kind), source, asks)
    shown, named = told(asks)
    return done.decided["V-1"], shown, named


@WHERE
@KINDS
@pytest.mark.parametrize("alone", [True, False], ids=["alone", "beside others"])
def test_a_library_that_calls_a_caller_which_hands_on_its_size(tmp_path, kind, where, alone):
    """parse <- serve <- invoke, and nothing in the source calls invoke. Nobody knows which size it gives serve."""
    place, source = (usable(target(("parse",))), SOURCE) if alone else scene()
    place = replace(place, functions=(*place.functions, function("invoke", 900, "invoke", ("serve",), **where)))
    decided, _, named = outcome(tmp_path, place, source, kind)
    assert "invoke" in named and decided != REFUTED


@WHERE
@KINDS
def test_a_second_library_function_calls_the_same_direct_caller(tmp_path, kind, where):
    """serve and pump both call invoke. That serve is known says nothing about what pump passes on."""
    place, source = scene()
    place = through(place, "serve", "parse", where)
    place = replace(place, functions=(*place.functions, function("pump", 950, "pump", ("invoke",), **LIBRARY)))
    decided, _, named = outcome(tmp_path, place, source, kind)
    assert "pump" in named and decided != REFUTED


@WHERE
@KINDS
@pytest.mark.parametrize("pointers", [True, False], ids=["some call through a pointer", "none"])
def test_a_direct_caller_that_only_a_pointer_can_reach(tmp_path, kind, where, pointers):
    """Whether an unrelated function makes some call through a pointer must not decide this."""
    place, source = scene()
    rows = [replace(row, has_indirect_calls=pointers) if row.linkage_name == "unrelated" else row
            for row in place.functions]
    place = replace(place, functions=(
        *rows, function("invoke", 900, "invoke", ("parse",), address_taken=True, **where)))
    decided, _, named = outcome(tmp_path, place, source, kind)
    assert "invoke" in named and "invoke, called by unrelated" not in named and decided != REFUTED


@KINDS
@pytest.mark.parametrize("called", ["parse", "serve"])
@pytest.mark.parametrize("case", ["same file", "too large", "another file", "unknown file"])
def test_start_up_code_counts_only_if_its_file_is_shown(tmp_path, kind, called, case):
    """The inventory of a real build has the unit of such code, and the place of the object as code elsewhere."""
    place, source = scene()
    more = CALL.replace("parse", called)
    if case == "too large":
        more = more.replace(");", "\n" + "    + 1\n" * 40_000 + ");")
    unit = {"same file": PATH, "too large": PATH, "another file": "src/tables.cpp", "unknown file": None}[case]
    if case in ("same file", "too large"):
        source += more
    line = source.count("\n")
    place = replace(place, functions=(*place.functions, function(
        START_UP, 990, START_UP, (called,), code_elsewhere=(CodeLines(unit or PATH, line, line),),
        **{**GENERATED, "unit": unit})))
    decided, shown, named = outcome(tmp_path, place, source, kind)
    if case == "same file":
        assert CALL.replace("parse", called).strip() in shown and decided == REFUTED
    else:
        assert START_UP in named and decided != REFUTED


HEADER = "src/first.h"


@pytest.mark.parametrize(("text", "called", "qualified", "ends"), [
    (CALL, "parse", None, REFUTED),
    (CALL + "// " + "x" * 70_000 + "\n", "parse", None, None),
    ("struct Unrelated;\n", "make", "make", None),
    ("inline Table table(1000);\n", "make", "Table::Table", REFUTED),
    ("inline Table table = Table() + 1000;\n", "make", "operator+", None),
], ids=["shown", "too large", "name nowhere", "constructor", "operator"])
def test_an_object_in_a_header_is_part_of_the_start_up_code(tmp_path, text, called, qualified, ends):
    """`inline int first = parse(...)` in a header runs in the start-up code of each file that includes it."""
    place, source = scene()
    rows = place.functions
    if qualified is not None:
        rows = (*rows, function("make", 950, "make", ("parse",), qualified_name=qualified, **GENERATED))
    place = replace(place, functions=(
        *rows, function(START_UP, 990, START_UP, (called,), code_elsewhere=(CodeLines(HEADER, 1, 1),),
                        **{**GENERATED, "unit": PATH})))
    header = tmp_path / "run-1" / "check" / "source" / HEADER
    header.parent.mkdir(parents=True)
    header.write_text(text)
    source += '#include "first.h"\n'
    decided, shown, named = outcome(tmp_path, place, source, EVERY)
    assert decided == REFUTED if ends else decided != REFUTED
    assert (", and not all of the text it was made from is shown" in named) == (ends is None)
    assert (", called by the code that makes global objects" in named) == (called == "make")
