"""Whether the compiled code of a function that a contract describes can return."""
from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction
from appsec_review.lean.determination.vocabulary import ReturnKind
from appsec_review.lean.extract.inventory import Origins
from appsec_review.lean.extract.returning import Returning, doubt
from tests.unit.job_lean_model_generation import fakes

TRAP = "call void @llvm.trap() ; ret i32 0"  # what clang writes for a trap at -O0
ABORT = "call void @abort() ; unreachable"
END = "never end ir call void @_exit(i32 3) ; unreachable"
BRANCH = "%c = icmp eq i32 %x, 0 ; br i1 %c, label %yes, label %no ; yes: ; "
PAD = "bad: ; %p = landingpad { ptr, i32 } cleanup ; "
CATCH = "bad: ; %p = landingpad { ptr, i32 } catch ptr null ; "
RESUME = "resume { ptr, i32 } %p"
HANDLER = "call void %h(i32 %x) ; "
ASSUMED = "It gets to a point that the compiler only assumes is never reached."
LOAD = "%h = load ptr, ptr @table, align 8 ; "


def read(tmp_path: Path, *lines: str, **more: str) -> dict[str, BoundaryBody]:
    """The answer for every function, by its key. Each line is one function of the first file."""
    files = {"a.cpp": "\n".join(lines) + "\n", **{f"{name}.cpp": text for name, text in more.items()}}
    program, graph = fakes.compiled(tmp_path, files)
    code = Returning(program, graph, Origins(program.capture.source_root, {"/": fakes.IMAGE}))
    return {row.key: row for row in code.bodies(program.bodies)}


def kinds(body: BoundaryBody) -> list[str]:
    assert body.never_returns is not bool(body.reasons)
    return [row.kind.value for row in body.reasons]


def test_a_failed_assertion_ends_the_program_unless_its_handler_throws(tmp_path: Path) -> None:
    found = read(tmp_path, f"dbg_break ir {TRAP}",
                 f"never dbg_assert_imp ir {LOAD}{BRANCH}{HANDLER}br label %no ; no: ; %r = call i32 @dbg_break(i32 %x) ; ret i32 0")

    assert kinds(found["dbg_break"]) == [] and found["dbg_break"].exceptions == ()
    assert kinds(found["dbg_assert_imp"]) == []
    handler, = found["dbg_assert_imp"].exceptions
    assert (handler.callee, handler.source_path, handler.line) == ("a function pointer", "a.cpp", 2)


@pytest.mark.parametrize("code, kind, detail", [
    ("call i32 @puts(ptr null) ; unreachable", "runs_off_end", ASSUMED),
    ("unreachable", "runs_off_end", ASSUMED),
    ("call void @llvm.ubsantrap(i8 11) ; unreachable", "runs_off_end", "It runs off its end."),
    ("%r = call i32 @once(i32 %x) ; unreachable", "runs_off_end",
     "It goes on after the call of once, which can return."),
    (f"{BRANCH}{ABORT} ; no: ; ret i32 0", "returns", "It returns to its caller."),
    ("br label %again ; again: ; call i32 @puts(ptr null) ; br label %again", "endless_loop",
     "It has a loop with no way out."),
    ("%r = call i32 @spin(i32 %x) ; unreachable", "endless_loop",
     "It calls spin, which never returns but does not end the program."),
    ("%r = call i32 @stop(i32 %x) ; unreachable", "endless_loop", "It calls itself, and nothing shows that this ends."),
    ("call void @exit(i32 1) ; unreachable", "unknown", "It calls exit, and nothing shows that this ends the program."),
    ("call void @longjmp(ptr null, i32 1) ; unreachable", "jumps",
     "The program goes on elsewhere after the call of longjmp."),
    ("call void @__cxa_throw(ptr null, ptr null, ptr null) ; unreachable", "throws", "It throws an exception."),
    ('call void asm "int3", ""() ; unreachable', "unknown", "Nothing shows what its inline assembly does."),
    (f"indirectbr ptr null, [label %a] ; a: ; {ABORT}", "unknown", "Its compiled code has a part that cannot be read here."),
], ids=["no-ret", "empty", "trap-of-clang", "after-noreturn", "returns", "loop", "loop-in-callee", "recursion", "exit",
        "longjmp", "throw", "asm", "unread"])
def test_only_a_call_that_ends_the_program_counts(tmp_path: Path, code: str, kind: str, detail: str) -> None:
    found = read(tmp_path, f"never stop ir {code}", "never once ir ret i32 0",
                 "never spin ir br label %again ; again: ; br label %again")["stop"]

    reason, = found.reasons
    assert not found.never_returns and (reason.kind.value, reason.detail) == (kind, detail)
    assert (reason.source_path, reason.line) == ("a.cpp", 1)
    assert found.can_return is (kind in ("returns", "runs_off_end"))


@pytest.mark.parametrize("code", [
    ABORT, f"switch i32 %x, label %no [ i32 1, label %yes ] ; yes: ; {ABORT} ; no: ; {TRAP}",
    "%r = call i32 @end(i32 %x) ; ret i32 0",
    f"{BRANCH}call void @llvm.ubsantrap(i8 20) ; unreachable ; no: ; {ABORT}",
    f"br label %again ; again: ; %c = icmp eq i32 %x, 0 ; br i1 %c, label %again, label %out ; out: ; {ABORT}",
], ids=["abort", "every-case", "ret-after-the-end", "check-of-the-capture", "loop-with-a-way-out"])
def test_every_way_ends_the_program(tmp_path: Path, code: str) -> None:
    found = read(tmp_path, f"never stop ir {code}", END)["stop"]
    assert found.never_returns and found.reasons == () and found.exceptions == ()


@pytest.mark.parametrize("first, second, between, last, proven", [
    (0, 1, "", "", True),
    (0, 2, "", "", False),  # the number of a way that this switch does not list
    (0, 1, "call i32 @puts(ptr %way) ; ", "", False),  # something else can write the slot
    (0, 1, "", "store i32 1, ptr %way, align 4 ; ", False),  # the slot no longer has the number that was read
])
def test_the_impossible_way_out_of_a_scope_does_not_count(
        tmp_path: Path, first: int, second: int, between: str, last: str, proven: bool) -> None:
    """clang numbers the ways out of a scope and writes ``unreachable`` for any other number."""
    scope = (f"%way = alloca i32, align 4 ; {between}{BRANCH}store i32 {first}, ptr %way, align 4 ; br label %out ; "
             f"no: ; store i32 {second}, ptr %way, align 4 ; br label %out ; "
             f"out: ; %n = load i32, ptr %way, align 4 ; {last}"
             "switch i32 %n, label %never [ i32 0, label %one i32 1, label %two ] ; "
             f"one: ; {TRAP} ; two: ; {TRAP} ; never: ; unreachable")
    found = read(tmp_path, f"never f ir {scope}")["f"]

    assert (found.never_returns, [row.detail for row in found.reasons]) == (proven, [] if proven else [ASSUMED])


def test_one_slot_can_number_the_ways_out_of_several_scopes(tmp_path: Path) -> None:
    code = ("%way = alloca i32, align 4 ; store i32 5, ptr %way, align 4 ; %a = load i32, ptr %way, align 4 ; "
            "switch i32 %a, label %never [ i32 5, label %next i32 6, label %outer ] ; "
            f"next: ; {BRANCH}store i32 0, ptr %way, align 4 ; br label %outer ; no: ; {TRAP} ; "
            "outer: ; %b = load i32, ptr %way, align 4 ; switch i32 %b, label %never [ i32 0, label %end ] ; "
            f"end: ; {TRAP} ; never: ; unreachable")

    assert read(tmp_path, f"never f ir {code}")["f"].never_returns


def test_an_ending_name_that_the_target_defines_itself_is_read(tmp_path: Path) -> None:
    found = read(tmp_path, f"never stop ir {ABORT.replace('void', 'i32').replace('()', '(i32 %x)')}", "abort ir ret i32 0")
    assert kinds(found["stop"]) == ["runs_off_end"]


@pytest.mark.parametrize("pad, exceptions, reasons", [
    (f"{PAD}{RESUME}", ["may_throw"], []),
    (f"{CATCH}ret i32 1", [], ["returns"]),
    (f"{PAD}call void @_ZSt9terminatev() ; unreachable", [], []),
    (f"{CATCH}call void @__cxa_rethrow() ; unreachable", ["__cxa_rethrow"], ["throws"]),
    (f"{PAD}br label %again ; again: ; br label %again", [], ["endless_loop"]),
], ids=["cleanup", "caught", "noexcept", "rethrown", "loop"])
def test_an_exception_is_followed_to_where_it_lands(
        tmp_path: Path, pad: str, exceptions: list[str], reasons: list[str]) -> None:
    found = read(tmp_path, f"never stop ir %r = invoke i32 @may_throw(i32 %x) to label %on unwind label %bad ; on: ; {ABORT} ; {pad}",
                 f"calls_it ir %r = call i32 @stop(i32 %x) ; {ABORT}")

    assert [row.callee for row in found["stop"].exceptions] == exceptions and kinds(found["stop"]) == reasons
    assert [row.callee for row in found["calls_it"].exceptions] == ["stop"] * bool(exceptions)


def test_every_compiled_version_has_to_end_the_program(tmp_path: Path) -> None:
    found = read(tmp_path, f"never stop ir {ABORT}", b="never stop ir unreachable\n")
    row = BoundaryFunction.of("stop", "contract", ("external:stop",), tuple(found.values()), ("external:stop",))  # type: ignore[arg-type]

    assert [body.never_returns for body in row.bodies] == [True, False]
    assert not row.never_returns and row.contradicted
    assert doubt(row) == ("Contradiction: external:stop says that stop never returns, but its compiled code can return. "
                          f"{ASSUMED} (b.cpp:1)")


def test_a_loop_is_doubt_and_no_contradiction(tmp_path: Path) -> None:
    body = read(tmp_path, "never stop ir br label %again ; again: ; br label %again")["stop"]
    row = BoundaryFunction.of("stop", "contract", ("external:stop", "external:stop/0123456789"), (body,), ("external:stop",))  # type: ignore[arg-type]

    assert body.reasons[0].kind is ReturnKind.ENDLESS_LOOP and not row.contradicted
    assert doubt(row) == ("Nothing confirms that stop ends the program, as external:stop says. "
                          "It has a loop with no way out. (a.cpp:1)")
    assert doubt(BoundaryFunction.of("stop", row.source, row.assumption_ids, (body,))) is None, "nobody says it"
