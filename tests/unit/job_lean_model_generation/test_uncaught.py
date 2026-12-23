"""Whether an exception that leaves a function ends a program at once, read from the compiled code."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.model import ProgramExceptions, UncaughtException, check_manifest
from appsec_review.lean.extract.inventory import Origins
from appsec_review.lean.extract.uncaught import Exceptions, caught
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_boundary import Code
from tests.unit.lean_determination.examples import closed

PAD = "bad: ; %p = landingpad { ptr, i32 } "
CLEANS = f"{PAD}cleanup ; resume {{ ptr, i32 }} %p"
CATCHES = f"{PAD}catch ptr null ; ret i32 1"
FILTERS = f"{PAD}filter [0 x ptr] zeroinitializer ; ret i32 1"
RETHROWS = f"{PAD}catch ptr null ; call void @__cxa_rethrow() ; unreachable"
NOEXCEPT = f"{PAD}catch ptr null ; call void @__clang_call_terminate(ptr null) ; unreachable"
STARTS = "%r = call i32 @pthread_create(ptr null, ptr null, ptr @run, ptr null) ; ret i32 0"
ONCE = "global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @init, ptr null }]"
THREAD = "_ZNSt6thread11_State_implINS_8_InvokerISt5tupleIJZ4mainE3$_0EEEEE6_M_runEv"


def tries(callee: str, pad: str) -> str:
    """Code that calls ``callee`` and gets its exceptions at ``pad``."""
    return f"ir %r = invoke i32 @{callee}(i32 %x) to label %on unwind label %bad ; on: ; ret i32 %r ; {pad}"


def programs(*units: str, checked: bool = True) -> list[dict[str, Any]]:
    return [{"program_id": unit, "main_path": f"{unit}.cpp", "callers_checked": checked, "function_ids": None} for unit in units]


def ask(folder: Path, *lines: str, listed: Sequence[dict[str, Any]] | None = None, **more: str) -> list[dict[str, UncaughtException]]:
    """For each program the answers by function or assumption. Each line is one function of ``a.cpp``."""
    files = {"a.cpp": "\n".join(lines) + "\n", **{f"{name}.cpp": text for name, text in more.items()}}
    program, graph = fakes.compiled(folder, files)
    draft = fakes.draft(graph, {str(row.linkage_name) for row in graph.rows.values() if row.linkage_name != "main"})
    contract = ComponentContract.from_mapping({**draft, "programs": programs("a") if listed is None else listed})
    code = Exceptions(program, graph, Origins(program.capture.source_root, {"/": fakes.IMAGE}))
    found = code.programs(contract, {key: key for key in graph.rows},
                          lambda unit, name: () if program.resolve(unit, name) else (f"external:{name}",))
    return [{row.function_id or row.assumption_ids[0]: row for row in item.functions} for item in found]


def kinds(row: UncaughtException) -> list[str]:
    assert row.ends_at_once is not bool(row.reasons)
    return [reason.kind.value for reason in row.reasons]


def test_without_a_handler_an_exception_ends_the_program(tmp_path: Path) -> None:
    found, = ask(tmp_path, "main call serve", f"serve {tries('parse', CLEANS)}", "parse call recv")
    assert {name: kinds(row) for name, row in found.items()} == {"main": [], "serve": [], "parse": [], "external:recv": []}


@pytest.mark.parametrize("pad", [CATCHES, FILTERS])
def test_a_handler_two_callers_up_counts(tmp_path: Path, pad: str) -> None:
    found, = ask(tmp_path, f"main {tries('serve', pad)}", "serve call parse", "parse call recv")

    assert found["main"].ends_at_once, "its own handler is not above it"
    for name in ("serve", "parse", "external:recv"):
        reason, = found[name].reasons
        assert (reason.kind.value, reason.source_path, reason.line) == ("handler", "a.cpp", 1)
        assert reason.detail == "main has a handler for exceptions from its call of serve."


def test_each_program_has_its_own_answer(tmp_path: Path) -> None:
    first, second = ask(tmp_path, "main call serve", b=f"main {tries('serve', CATCHES)}\n",
                        c="serve call parse\nparse call recv\n", listed=programs("a", "b"))
    assert kinds(first["parse"]) == [] and kinds(second["parse"]) == ["handler"]


def test_library_code_that_throws_again_lets_our_constructor_be_undone_first(tmp_path: Path) -> None:
    found, = ask(tmp_path, "main call serve", f"serve {tries('insert', CLEANS)}", f"image insert {tries('Session', RETHROWS)}",
                 "Session call recv")

    for name in ("Session", "external:recv"):
        reason, = found[name].reasons
        assert reason.detail == "insert has a handler for exceptions from its call of Session."
        assert (reason.kind.value, reason.source_path) == ("handler", "usr/include/lib.h")
    assert found["insert"].ends_at_once and found["serve"].ends_at_once


def test_only_the_handler_around_the_call_counts(tmp_path: Path) -> None:
    code = tries("parse", CATCHES).replace("ret i32 %r", "%s = call i32 @send(i32 %r) ; ret i32 %s", 1)
    found, = ask(tmp_path, f"main {code}", "parse and 1", "send and 1")
    assert kinds(found["parse"]) == ["handler"] and kinds(found["send"]) == []


@pytest.mark.parametrize("lines, kind, detail", [
    (("main ir %r = call i32 @each(ptr @parse) ; ret i32 0",), "unknown_caller",
     "main uses the address of parse, so nothing shows who calls it."),
    (("main ir %h = load ptr, ptr @table, align 8 ; %r = call i32 %h(i32 %x) ; ret i32 0", "table top constant [1 x ptr] [ptr @parse]"),
     "unknown_caller", "main uses the address of parse, so nothing shows who calls it."),
    (("main and 1", f"llvm.global_dtors top appending {ONCE.replace('init', 'parse')}"), "unknown_caller",
     "parse runs at the end of the program, wherever that is."),
    ((f"main {tries('parse', NOEXCEPT)}",), "ends_late",
     "main lets no exception out of its call of parse, so the program ends there, but destructors run first."),
    ((f"main {tries('send', CLEANS).replace('ret i32 %r', '%s = call i32 @parse(i32 %r) nounwind ; ret i32 %s', 1)}",), "ends_late",
     "main calls parse, which is marked as throwing nothing, so the program ends there, but destructors run first."),
    (("main and 1",), "not_called", "Nothing in this program calls it."),
    (('main ir call void asm "\\09call\\09parse\\0A", ""() ; ret i32 0',), "unknown_caller",
     "main uses the address of parse, so nothing shows who calls it."),
    (('main ir %r = call i32 @parse(i32 %x) ; callbr void asm "", ""() to label %a [] ; a: ; ret i32 0',), "unread",
     "The code of main has a part that cannot be read here."),
], ids=["address", "table", "at-the-end", "noexcept", "marked", "not-called", "inline-assembly", "unread"])
def test_what_else_makes_the_answer_a_no(tmp_path: Path, lines: Sequence[str], kind: str, detail: str) -> None:
    found, = ask(tmp_path, *lines, "parse and 1")
    reason, = found["parse"].reasons
    assert (reason.kind.value, reason.detail) == (kind, detail)


def test_a_table_of_another_file_is_followed(tmp_path: Path) -> None:
    found, = ask(tmp_path, "main ir %h = load ptr, ptr @table, align 8 ; %r = call i32 %h(i32 %x) ; ret i32 0",
                 "table top external global ptr", b="local parse call recv\ntable top constant [1 x ptr] [ptr @parse]\n")
    assert kinds(found["parse@b.cpp"]) == ["unknown_caller"] == kinds(found["external:recv"])


def test_a_function_that_the_library_calls_by_its_name_has_unknown_callers(tmp_path: Path) -> None:
    found, = ask(tmp_path, "main call _Znwm", "_Znwm call recv")
    assert kinds(found["_Znwm"]) == ["unknown_caller"] == kinds(found["external:recv"])


def test_nothing_is_above_the_start_of_a_thread_or_of_the_program(tmp_path: Path) -> None:
    found, = ask(tmp_path / "1", f"main {tries('start', CATCHES)}", f"start ir {STARTS}", "run call parse", "parse and 1",
                 "init call parse", f"llvm.global_ctors top appending {ONCE}")
    assert [kinds(found[name]) for name in ("start", "run", "parse", "init")] == [["handler"], [], [], []]

    found, = ask(tmp_path / "2", f"main ir %r = call i32 @start(ptr @{THREAD}) ; ret i32 0", f"{THREAD} call parse", "parse and 1")
    assert kinds(found["parse"]) == []

    found, = ask(tmp_path / "3", f"main {tries('run', CATCHES)}", f"start ir {STARTS}", "run call parse", "parse and 1",
                 "init call start", f"llvm.global_ctors top appending {ONCE}")
    assert kinds(found["parse"]) == ["handler"], "it is called as well"


def test_a_call_that_throws_nothing_needs_no_answer_from_above(tmp_path: Path) -> None:
    found, = ask(tmp_path, f"main {tries('parse', CATCHES)}", "parse ir %r = call i32 @send(i32 %x) nounwind ; ret i32 %r")
    assert kinds(found["external:send"]) == [] and kinds(found["parse"]) == ["handler"]


@pytest.mark.parametrize("lines, more, listed, kind", [
    ((), {}, programs("a", checked=False), "callers_not_checked"),
    ((), {"b": "low and 1\n"}, programs("b"), "callers_not_checked"),
    (("init ir call void @_ZSt13set_terminatePFvvE(ptr null) ; ret i32 0", f"llvm.global_ctors top appending {ONCE}"), {}, None,
     "terminate_handler"),
    (("text assembly call parse",), {}, None, "unread"),
    ((), {"b": "error: no such header\n"}, None, "unread"),
], ids=["not-checked", "no-main", "own-ending", "assembly", "not-compiled"])
def test_what_is_wrong_with_a_program_holds_for_all_its_functions(
        tmp_path: Path, lines: Sequence[str], more: dict[str, str], listed: Any, kind: str) -> None:
    found, = ask(tmp_path, "main call parse", "parse call recv", *lines, listed=listed, **more)
    assert {tuple(kinds(found[name])) for name in ("main", "parse", "external:recv")} == {(kind,)}


def test_assembly_that_only_names_a_symbol_is_harmless(tmp_path: Path) -> None:
    found, = ask(tmp_path, "main call parse", "parse and 1", "text assembly .globl _ZSt21ios_base_library_initv")
    assert found["parse"].ends_at_once


def test_the_manifest_has_the_answers_for_its_functions_and_its_assumptions(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.cpp": f"main {tries('serve', CATCHES)}\nserve call low recv\nlow and 1\nother call low\n"},
                ("serve", "other"))
    raw = fakes.describing(code.draft, "low", "recv")
    raw["assumptions"][-1]["lean_expr"] = "returns or ends; ensures result.toInt = 1"
    contract = ComponentContract.from_mapping({**raw, "programs": programs("a")})
    manifest = code.manifest(contract)
    item, = manifest.uncaught_exceptions

    assert (item.program_id, item.main_path) == ("a", "a.cpp") and check_manifest(manifest, contract) == ()
    assert {name.split(":")[0] if name else ids: kinds(row) for row in item.functions
            for name, ids in ((row.function_id, row.assumption_ids),)} == {
        "serve": ["handler"], "other": ["not_called"], ("external:low",): ["handler"], ("external:recv",): ["handler"]}
    assert item.of("external:low") is not None and item.of("external:send") is None
    assert closed(manifest) == manifest

    text, = caught(contract, manifest)
    assert text == ("external:recv says that a call returns or ends the program. In a an exception from it may not end the "
                    "program at once: main has a handler for exceptions from its call of serve. (a.cpp:1)")
    wrong = replace(manifest, uncaught_exceptions=(ProgramExceptions("b", "b.cpp", (
        replace(item.functions[0], function_id="lost"),)),))
    assert check_manifest(wrong, contract) == (
        "uncaught exceptions are listed for b, which is not a program of the contract",
        "uncaught exceptions in b name unknown lost")
    for change in ({"ends_at_once": True}, {"function_id": None}, {"assumption_ids": ["external:low"]}):
        with pytest.raises(ValueError):
            UncaughtException.from_mapping({**manifest.to_dict()["uncaught_exceptions"][0]["functions"][0], **change}, "row")


def test_a_contract_without_programs_gets_no_answers(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.cpp": "main call low\nlow and 1\n"}, ("low",))
    assert "uncaught_exceptions" not in code.manifest(code.contract()).to_dict()
