"""Which memory of a function another thread or a signal handler can write, for each way to share it."""

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path

import pytest

from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.extract.objects import Objects
from appsec_review.lean.extract.threads import Found, Start, Threads

from .programs import TARGET
from .test_objects import of_the_target

COMPILED = Path(__file__).resolve().parents[2] / "fixtures/lean_extract/objects/threads.ll"


def followed(folder: Path, text: str, path: str = "0.cpp") -> Threads:
    ir = folder / "0.ll"
    ir.write_text(text, "utf-8")
    unit = CapturedUnit(path, ("clang++", "-c", path), "/target", None, ir)
    program = Program(Capture(folder, {"clang++": "clang 18"}, {path: unit}))
    return Threads(Objects(program, (), reads=True).solve())


@pytest.fixture(scope="module")
def threads(tmp_path_factory: pytest.TempPathFactory) -> Threads:
    return followed(tmp_path_factory.mktemp("ir"), COMPILED.read_text("utf-8"), "src/threads.cpp")


def reads(threads: Threads, case: int) -> Found:
    """What meets ``read<case>``, which takes a ``Cell<case>``."""
    found = threads.about(f"_Z4readILi{case}EEiPK4CellIXT_EE")
    assert found.nodes and not (found.unfollowed or found.anywhere or found.outside)
    return found


def writers(found: Found) -> set[str]:
    return {owner for row in found.used for users in row.writes.values() for (owner, _), _ in users}


def names(starts: Collection[Start]) -> set[tuple[str, ...]]:
    return {start.first for start in starts}


@pytest.mark.parametrize(("case", "writer"), [
    (0, "_Z5givenPv"), (1, "_ZZ4mainENK3$_0clEv@src/threads.cpp"), (2, "_ZN6Worker3runEv"), (3, "_Z4workPv"), (4, "_Z9on_signali"),
    (5, "_Z7at_exitv"), (6, "_ZN5Write4stepEv"), (7, "_Z4workPv"), (8, "_Z4bothPv"), (9, "_Z12start_passedPv"),
    (10, "_Z4workPv"), (11, "_Z4workPv"),
], ids=["argument", "lambda", "member", "variable", "signal", "exit", "virtual", "container", "same-thread", "passed-on", "memset",
        "atomic"])
def test_every_way_to_write_what_another_thread_reads_is_found(threads: Threads, case: int, writer: str) -> None:
    assert writers(reads(threads, case)) == {writer}


@pytest.mark.parametrize(("case", "why"), [
    (20, "own"), (21, "own"), (22, "thread"), (24, "quiet"), (25, "quiet"), (26, "quiet"),
], ids=["stack", "heap", "thread-local", "other-part", "nobody", "never-runs"])
def test_what_no_other_thread_can_write_says_why(threads: Threads, case: int, why: str) -> None:
    found = reads(threads, case)
    assert not writers(found)
    assert why in {row.why for row in found.used} <= {why, "own"}


def test_a_constant_is_no_object_that_a_thread_could_write(threads: Threads) -> None:
    assert not reads(threads, 23).used


def test_every_start_is_named_by_the_functions_of_the_target_that_it_runs(threads: Threads) -> None:
    assert not threads.unfound
    starts = {start.first: start for start in threads.starts}
    assert {(start.kind, *start.first) for start in threads.starts} == {
        ("main",), ("signal", "_Z9on_signali"), ("thread", "_Z5givenPv"), ("thread", "_Z4workPv"), ("thread", "_Z4bothPv"),
        ("thread", "_Z12start_passedPv"), ("thread", "_ZN6Worker3runEv"), ("thread", "_ZZ4mainENK3$_0clEv@src/threads.cpp")}
    assert starts["_Z4bothPv",].starters == {"_Z6launchPFPvS_E"} and starts["_Z4workPv",].starters == {"main"}


def test_a_function_meets_other_threads_only_where_it_can_run_itself(threads: Threads) -> None:
    first, second, everywhere = reads(threads, 3), reads(threads, 8), reads(threads, 20)
    assert names(first.on) == {()} and () not in names(first.others)
    assert names(second.on) == {("_Z4bothPv",)} and second.on[0] in second.others, "a second copy could run"
    assert names(everywhere.on) == {(), ("_Z4workPv",)}
    assert threads.through(everywhere.on[0], everywhere.nodes) == ["main", "_Z3ownv", "_Z8on_stackv"]


STARTS = """
@shared = global i32 0
declare i32 @pthread_create(ptr, ptr, ptr, ptr)
declare ptr @__errno_location()
declare ptr @unknown_library()
declare i32 @snprintf(ptr, i64, ptr, ...)
@format = constant [3 x i8] c"%s\\00"
%"struct.std::__cxx11::basic_string<char>::_Alloc_hider" = type { ptr }
@named = global { i32, { %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", i64, { [16 x i8] } } } { i32 0, { %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", i64, { [16 x i8] } } { %"struct.std::__cxx11::basic_string<char>::_Alloc_hider" { ptr getelementptr (i8, ptr @named, i64 24) }, i64 0, { [16 x i8] } zeroinitializer } }
declare ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4dataEv(ptr)
declare i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEcm(ptr, i8, i64)
"""
FIND = "call i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEcm(ptr getelementptr (i8, ptr @named, i64 8), i8 1, i64 0)"


@pytest.mark.parametrize("handler", ["null", "inttoptr (i64 1 to ptr)"], ids=["default", "ignore"])
def test_a_signal_that_is_ignored_or_ends_the_program_starts_no_code(tmp_path: Path, handler: str) -> None:
    threads = followed(tmp_path, of_the_target(TARGET + f"""
declare ptr @signal(i32, ptr)
define i32 @main() {{
  %1 = call ptr @signal(i32 2, ptr {handler})
  ret i32 0
}}
"""))
    assert [start.kind for start in threads.starts] == ["main"] and not (threads.unfound or threads.blind)


def one(folder: Path, body: str, thread: str) -> Found:
    """What meets ``look`` when this thread runs next to ``main``."""
    threads = followed(folder, of_the_target(TARGET + STARTS + f"""
define i32 @look(ptr %p) {{
{body}
}}
define ptr @other(ptr %p) {{
{thread}
}}
define i32 @main() {{
  %id = alloca i64
  %1 = call i32 @pthread_create(ptr %id, ptr null, ptr @other, ptr null)
  %2 = call i32 @look(ptr @shared)
  ret i32 %2
}}
"""))
    return threads.about("look")


def test_library_memory_that_each_thread_has_for_itself_is_not_shared(tmp_path: Path) -> None:
    found = one(tmp_path, "  %1 = call ptr @__errno_location()\n  %2 = load i32, ptr %1\n  ret i32 %2",
                "  %1 = call ptr @__errno_location()\n  store i32 5, ptr %1\n  ret ptr null")
    assert [row.why for row in found.used] == ["thread"] and not writers(found)


@pytest.mark.parametrize("body, thread, where", [
    ("  %1 = load i32, ptr %p\n  %2 = call ptr @unknown_library()\n  %3 = load i32, ptr %2\n  ret i32 %3",
     "  ret ptr null", "unfollowed"),
    ("  %1 = load i32, ptr %p\n  ret i32 %1",
     "  %1 = load i32, ptr @shared\n  %2 = zext i32 %1 to i64\n  %3 = inttoptr i64 %2 to ptr\n  store i32 1, ptr %3\n  ret ptr null",
     "anywhere"),
], ids=["itself", "the-other"])
def test_what_could_not_be_followed_is_said_for_the_side_it_is_on(tmp_path: Path, body: str, thread: str, where: str) -> None:
    found = one(tmp_path, body, thread)
    assert {name for name in ("unfollowed", "anywhere", "outside") if getattr(found, name)} == {where}


@pytest.mark.parametrize("start", [
    "call i32 @pthread_create(ptr %id, ptr null, ptr %given, ptr null)", "call ptr @signal(i32 2, ptr %given)",
], ids=["thread", "signal"])
def test_a_function_that_outside_code_hands_back_can_be_started(tmp_path: Path, start: str) -> None:
    threads = followed(tmp_path, of_the_target(TARGET + STARTS + f"""
declare void @take(ptr)
declare ptr @signal(i32, ptr)
define i32 @look(ptr %p) {{
  %1 = load i32, ptr %p
  ret i32 %1
}}
define void @other(ptr %p) {{
  store i32 1, ptr @shared
  ret void
}}
define i32 @main() {{
  %id = alloca i64
  call void @take(ptr @other)
  %given = call ptr @unknown_library()
  %1 = {start}
  %2 = call i32 @look(ptr @shared)
  ret i32 %2
}}
"""))
    assert ("other",) in names(threads.starts) and threads.unfound
    assert "other" in writers(threads.about("look"))


@pytest.mark.parametrize("last, known", [("i64 %n", True), ("ptr %far", False)], ids=["number", "address"])
def test_a_library_function_reads_through_an_address_and_not_through_a_number(tmp_path: Path, last: str, known: bool) -> None:
    found = one(tmp_path, f"""  %text = alloca [8 x i8]
  %1 = load i32, ptr %p
  %n = sext i32 %1 to i64
  %far = inttoptr i64 %n to ptr
  %2 = call i32 (ptr, i64, ptr, ...) @snprintf(ptr %text, i64 8, ptr @format, {last})
  ret i32 %2""", "  ret ptr null")
    assert bool(found.unfollowed) is not known


@pytest.mark.parametrize("read, place, written", [
    (f"  %1 = {FIND}\n  ret i32 0", "40", True),
    (f"  %1 = {FIND}\n  ret i32 0", "%n", True),
    ("  %1 = load i32, ptr @named\n  ret i32 %1", "%n", False),
], ids=["behind-the-inline-part", "anywhere", "next-to-the-string"])
def test_a_write_to_the_text_of_a_string_meets_the_string_and_nothing_next_to_it(
        tmp_path: Path, read: str, place: str, written: bool) -> None:
    found = one(tmp_path, read, f"""  %1 = load i32, ptr @shared
  %n = sext i32 %1 to i64
  %2 = call ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4dataEv(ptr getelementptr (i8, ptr @named, i64 8))
  %3 = getelementptr i8, ptr %2, i64 {place}
  store i8 1, ptr %3
  ret ptr null""")
    assert writers(found) == ({"other"} if written else set())
