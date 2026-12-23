"""A condition names functions by their symbols. The request says which functions of the source those are."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from appsec_review.jobs.job_lean_statement_check.sources import Code, SourceFiles, for_assumption, for_statement
from appsec_review.lean.determination.component import FactWording
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.model import NamedFunction
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target, finding, functions_in, write_source
from tests.unit.lean_determination.examples import FACT, HOLDS, freeze, function, sha

INVOKES = "_ZNSt17_Function_handlerIFviEE9_M_invokeE"
SOURCE = BUFFER_SOURCE + """\
void log_it(int code) { }
void inner(int code) { }
"""
NAMES = (NamedFunction("log_it", ("log_it",)), NamedFunction("free", ()), NamedFunction(INVOKES, (INVOKES,)))
LOG_IT = 'The function "log_it" is log_it (src/packet.cpp:22).'
FREE = 'The function "free" is defined outside the compiled program.'
COMPLETE = "is_function(p, ...) is false as soon as p is null or the address of a function that it does not name."


def code_with(root: Path, text: str, *names: NamedFunction, also: str | None = None, units: tuple[str, ...] = ()) -> Code:
    """A buffer whose fact says ``text``, and ``also`` for one of its functions. ``units`` each compile their own ``log_it``."""
    wordings = (FactWording("buffer_add", also, None, None),) if also else ()
    log_it, inner = functions_in(SOURCE, {"log_it": (), "inner": ()})
    invokes = function(INVOKES, 1, "invoke", ("inner",), qualified_name="std::_Function_handler<void(int)>::_M_invoke",
                       outside=OutsideSource("image", sha("image")))
    scene = buffer_target(fact=replace(FACT, lean_expr=text), keepers={"wordings": wordings},
                          on_entry=(replace(HOLDS, lean_expr=text),))
    scene = replace(scene, functions=(*scene.functions, inner, invokes,
                                      *([replace(log_it, unit=unit) for unit in units] or [log_it])))
    return Code(scene.contract, replace(scene.manifest, named_functions=names), scene.graph,
                SourceFiles(write_source(root, SOURCE)), 60_000)


def notes(code: Code) -> tuple[str, ...]:
    fact = code.contract.assumption(FACT.assumption_id)
    assert fact is not None
    return for_assumption(code, fact)[1]


def test_each_name_is_explained_and_the_list_has_to_be_complete(tmp_path: Path) -> None:
    said = notes(code_with(tmp_path, f'is_function(ptr(p + 8), "log_it", "{INVOKES}")', *NAMES,
                           also='is_function(ptr(p + 8), "free")'))
    invokes = f'The function "{INVOKES}" is std::_Function_handler<void(int)>::_M_invoke, which runs inner (src/packet.cpp:23).'
    assert {LOG_IT, FREE, invokes, COMPLETE} <= set(said)


def test_every_version_of_a_named_function_is_given(tmp_path: Path) -> None:
    units = ("src/a.cpp", "src/b.cpp")
    versions = NamedFunction("log_it", tuple(f"log_it@{unit}" for unit in units))
    said = notes(code_with(tmp_path, 'is_function(ptr(p + 8), "log_it")', versions, units=units))
    assert ('The function "log_it" is log_it (compiled in src/a.cpp) (src/packet.cpp:22); '
            'or log_it (compiled in src/b.cpp) (src/packet.cpp:22).') in said


def test_only_the_names_in_question_are_explained(tmp_path: Path) -> None:
    said = notes(code_with(tmp_path, 'is_function(ptr(p + 8), "free")', *NAMES))
    assert FREE in said and LOG_IT not in said
    assert not {FREE, LOG_IT, COMPLETE} & set(notes(code_with(tmp_path, "u32(p) = 4", *NAMES)))


def test_a_statement_that_names_a_function_explains_it(tmp_path: Path) -> None:
    code = code_with(tmp_path, "u32(p) = 4", *NAMES)
    frozen = freeze(buffer_target(), finding())
    named = replace(frozen, statement=replace(frozen.statement, source=frozen.statement.source + '\n-- "log_it"'))
    assert LOG_IT in for_statement(code, finding(), named)[1]
    assert LOG_IT not in for_statement(code, finding(), frozen)[1]
