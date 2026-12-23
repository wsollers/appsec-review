"""Which variables the compiled code of a described function can write."""
from __future__ import annotations

from collections.abc import Collection
from pathlib import Path

import pytest

from appsec_review.lean.extract.library_writes import Rule, rule
from appsec_review.lean.extract.writing import Changed, Writing
from tests.unit.job_lean_model_generation import fakes

VARIABLES = "count top global i32 0", "total top global i32 0", "last top global ptr null", "log top external global ptr"
STRING = "St7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
ANY = "%p = inttoptr i32 %x to ptr ; "  # a pointer that the function did not make itself
#: A local that holds the address of a variable.
INSIDE = "%s = alloca ptr ; store ptr @count, ptr %s ; "


def changed(tmp_path: Path, name: str, *lines: str, files: Collection[str] = (), names: str = "count total last") -> Changed:
    """The answer for one function of the first file. ``log`` is a variable of a library."""
    program, _ = fakes.compiled(tmp_path, {
        "a.cpp": "\n".join([*VARIABLES, *lines, ""]), **{f"{n}.cpp": f"{text}\n" for n, text in enumerate(files)}})
    return Writing(program, [*names.split(), "log"], ["log"], lambda key: key[1]).changed([("a.cpp", name)])


def ir(code: str, name: str = "work") -> str:
    return f"{name} ir {code} ; ret i32 0"


@pytest.mark.parametrize("code, names", [
    ("%r = load i32, ptr @count", ""),
    ("store i32 1, ptr @count", "count"),
    ("%r = atomicrmw add ptr @count, i32 1 seq_cst", "count"),
    ("%p = getelementptr i8, ptr @count, i32 %x ; store i8 1, ptr %p", "count"),
    ("%c = icmp eq i32 %x, 0 ; %p = select i1 %c, ptr @count, ptr @total ; store i32 1, ptr %p", "count total"),
    ("%s = alloca ptr ; store ptr @count, ptr %s ; %p = load ptr, ptr %s ; store i32 1, ptr %p", "count"),
    ("%s = alloca i32 ; store i32 1, ptr %s", ""),
    ("call void @llvm.memset.p0.i64(ptr @count, i8 0, i64 4, i1 false)", "count"),
    ("%s = alloca ptr ; %t = alloca ptr ; store ptr @count, ptr %s ; "
     "call void @llvm.memcpy.p0.p0.i64(ptr %t, ptr %s, i64 8, i1 false) ; %p = load ptr, ptr %t ; store i32 1, ptr %p", "count"),
], ids=["read", "store", "atomic", "offset", "either", "through-local", "own-local", "memset", "copied-pointer"])
def test_a_function_writes_the_variables_it_names(tmp_path: Path, code: str, names: str) -> None:
    assert changed(tmp_path, "work", ir(code)) == Changed(tuple(names.split()))


def test_callees_count_and_other_functions_do_not(tmp_path: Path) -> None:
    lines = "work call step", "step call deep", ir("store i32 1, ptr @total", "other")

    assert changed(tmp_path, "work", *lines, files=["deep ir store i32 1, ptr @count ; ret i32 0"]).names == ()
    lines = *lines, ir("store i32 1, ptr @count", "deep")
    assert changed(tmp_path / "2", "work", *lines).names == ("count",)


@pytest.mark.parametrize("other, names", [
    ("%r = load i32, ptr @count ; store i32 2, ptr @count", ""),
    ("%r = call i32 @take(ptr @count)", "count"),
    ("store ptr @count, ptr @last", "count"),
    ("%s = alloca ptr ; store ptr @count, ptr %s ; %r = call i32 @take(ptr %s)", "count"),
    ("%n = ptrtoint ptr @count to i64 ; %r = call i32 @take(i64 %n)", "count"),
    ("%s = alloca ptr ; store ptr @count, ptr %s ; %q = load ptr, ptr @last ; "
     "call void @llvm.memcpy.p0.p0.i64(ptr %q, ptr %s, i64 8, i1 false)", "count"),
], ids=["no-address", "passed", "stored", "inside-a-local", "as-a-number", "copied-out"])
def test_a_foreign_pointer_writes_the_variables_whose_address_gets_out(tmp_path: Path, other: str, names: str) -> None:
    lines = ir(f"{ANY}store i32 1, ptr %p"), ir(other, "other"), "take and 1"

    assert changed(tmp_path, "work", *lines).names == (*names.split(), "log")


def test_a_table_and_a_returned_address_also_let_a_variable_out(tmp_path: Path) -> None:
    write = ir(f"{ANY}store i32 1, ptr %p")

    assert changed(tmp_path, "work", write, "table top constant ptr @total").names == ("log", "total")
    give = "give ir %n = ptrtoint ptr @count to i32 ; ret i32 %n"
    assert changed(tmp_path / "2", "work", write, give).names == ("count", "log")


@pytest.mark.parametrize("code, names", [
    ("%r = call i64 @strlen(ptr @count)", "log"),
    ("%r = call i64 @read(i32 0, ptr @count, i64 4)", "count log"),
    ("%r = call i32 (ptr, ptr, ...) @sscanf(ptr null, ptr null, ptr @count)", "count log"),
    ('%r = call i32 (ptr, ...) @printf(ptr @plain, ptr @count)', "log"),
    ('%r = call i32 (ptr, ...) @printf(ptr @counts, ptr @count)', "count log"),
    ('%r = call i32 (ptr, ...) @printf(ptr @last, ptr @count)', "count log"),
    ("%p = call ptr @strchr(ptr @count, i32 1) ; store i8 0, ptr %p", "count log"),
    ("%p = call ptr @malloc(i64 4) ; store i32 0, ptr %p", "log"),
    ("%p = call ptr @__errno_location() ; store i32 0, ptr %p", "log"),
    ("%s = alloca ptr ; %r = call i64 @strtol(ptr @count, ptr %s, i32 0) ; %p = load ptr, ptr %s ; store i8 0, ptr %p", "count log"),
    (f"{INSIDE}%r = call i32 (i32, i64, ...) @ioctl(i32 0, i64 1, ptr %s)", "count log"),
    (f"{INSIDE}%r = call i32 @getsockopt(i32 0, i32 1, i32 2, ptr %s, ptr null)", "count log"),
    (f"{INSIDE}%r = call ptr @strsep(ptr %s, ptr null)", "count log"),
    (f"{INSIDE}%r = call i32 (i32, i32, ...) @fcntl(i32 0, i32 1, ptr %s)", "log"),
    ("%r = call i32 @sendmmsg(i32 0, ptr @count, i32 1, i32 0)", "count log"),
], ids=["reads", "fills", "scans", "prints", "counts", "unknown-format", "finds", "fresh", "errno", "end-pointer",
        "device-request", "socket-option", "splits", "file-request", "sends-many"])
def test_library_functions_write_only_where_the_table_says(tmp_path: Path, code: str, names: str) -> None:
    texts = r'plain top constant [6 x i8] c"%s %%n"', r'counts top constant [6 x i8] c"%d%hn\00"'
    header = "iostream assembly .globl _ZSt21ios_base_library_initv"

    assert changed(tmp_path, "work", ir(code), *texts, header).names == tuple(names.split())


@pytest.mark.parametrize("lines, reason", [
    ([ir(f"{ANY}%r = call i32 %p(i32 %x)")], "work calls through a pointer"),
    (["work call step", "step call mystery"], "step calls mystery, and nothing here says what that writes"),
    (["work asm"], "work has inline assembly"),
    ([ir("%v = freeze i32 %x")], "work has a part that cannot be read here"),
    ([ir("call void @llvm.masked.store.v2i32.p0(<2 x i32> zeroinitializer, ptr @count, i32 4, <2 x i1> zeroinitializer)")],
     "work uses llvm.masked.store.v2i32.p0, and nothing here says what that writes"),
    (["work and 1", "text assembly low: jmp high"], "a.cpp has assembly code outside of any function"),
    (["work and 1", "second top alias i32, ptr @count"], "a.cpp gives a variable the second name second"),
    (["work and 1", "malloc and 1"], "the program has its own malloc, which library functions call too"),
    (["work and 1", "other call _ZSt15set_new_handlerPFvvE"],
     "the program calls _ZSt15set_new_handlerPFvvE, so library functions can use its code or memory later"),
], ids=["pointer", "library", "assembly", "instruction", "intrinsic", "file-assembly", "alias", "replaced", "handler"])
def test_what_the_code_does_not_show_is_not_guessed(tmp_path: Path, lines: list[str], reason: str) -> None:
    assert changed(tmp_path, "work", *lines) == Changed(None, reason)


def test_a_missing_file_can_do_anything(tmp_path: Path) -> None:
    assert changed(tmp_path, "work", "work and 1", files=["error: no such header"]).names is None


def test_a_function_that_cannot_be_read_lets_its_variables_out(tmp_path: Path) -> None:
    lines = ir(f"{ANY}store i32 1, ptr %p"), ir("%v = freeze i32 %x ; store i32 1, ptr @count", "other")

    assert changed(tmp_path, "work", *lines).names == ("count", "log")


def test_the_destructor_of_a_thrown_exception_runs_during_the_call(tmp_path: Path) -> None:
    throw = "work ir call void @__cxa_throw(ptr null, ptr null, ptr @clean) ; unreachable"

    assert changed(tmp_path, "work", throw, ir("store i32 1, ptr @count", "clean")).names == ("count", "log")


def test_a_static_variable_belongs_to_its_file(tmp_path: Path) -> None:
    lines = "hits top internal global i32 0", ir("store i32 1, ptr @hits")
    other = "hits top internal global i32 0\n" + ir("store i32 1, ptr @hits", "other")

    assert changed(tmp_path, "work", *lines, files=[other], names="hits@a.cpp hits@0.cpp").names == ("hits@a.cpp",)


@pytest.mark.parametrize("name, writes", [
    (f"_ZN{STRING}6appendEPKcm", (0,)), (f"_ZN{STRING}C1EOS4_", (0, 1)), (f"_ZN{STRING}4swapERS4_", (0, 1)),
    (f"_ZN{STRING}9_M_createERmm", (0, 1)), (f"_ZNK{STRING}4sizeEv", ()), (f"_ZNK{STRING}6substrEmm", (0,)),
    (f"_ZNK{STRING}4copyEPcmm", (1,)), ("_ZSt20__throw_length_errorPKc", ()),
    ("_ZNSt6chrono3_V212steady_clock3nowEv", ()), ("_ZSt20__throw_system_errori", ()),
    ("_ZSt21__glibcxx_assert_failPKciS0_S0_", ()),
])
def test_library_functions_write_only_what_they_may_change(name: str, writes: tuple[int, ...]) -> None:
    found = rule(name)
    assert isinstance(found, Rule) and found.writes == writes


@pytest.mark.parametrize("name", ["qsort", "strtok", "setvbuf", "atexit", "signal", "fork", "pthread_create", "_ZNSolsEi"])
def test_functions_that_call_back_or_write_later_have_no_rule(name: str) -> None:
    assert rule(name) is None
