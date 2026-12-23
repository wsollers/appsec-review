"""Calls through pointers: which functions the model lists behind them, and what it refuses."""

from __future__ import annotations

from collections.abc import Callable, Iterable

import pytest

from appsec_review.lean.extract.indirect import Table
from appsec_review.lean.extract.leanprint import LIST_PART
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.manifest import model_digest

from .programs import project, refusals

PROGRAM = """
@table = dso_local constant { ptr, ptr, ptr } { ptr @twice, ptr @halt, ptr @outer }, align 8
@pure = dso_local constant { ptr, ptr } { ptr @__cxa_pure_virtual, ptr @nothing }, align 8
declare void @free(ptr noundef)
declare void @outer(i32 noundef)
declare void @halt() #0
declare void @__cxa_pure_virtual()
define dso_local i32 @twice(i32 noundef %n) {
  %r = shl i32 %n, 1
  ret i32 %r
}
define dso_local i32 @wide(i64 noundef %n) {
  ret i32 0
}
define dso_local i32 @odd(i32 noundef %n) {
  %f = fadd double 1.0, 2.0
  %x = call i32 asm "nop", "=r"()
  ret i32 %x
}
define dso_local void @nothing() {
  ret void
}
define dso_local i32 @pick(i32 noundef %k, i32 noundef %n) {
  %a = icmp eq i32 %k, 0
  %b = icmp eq i32 %k, 1
  %f = select i1 %a, ptr @twice, ptr @odd
  %g = select i1 %b, ptr @wide, ptr %f
  %r = call i32 %g(i32 noundef %n)
  ret i32 %r
}
define dso_local void @given(ptr noundef %f) {
  call void %f()
  ret void
}
define dso_local void @drop(ptr noundef %x, i1 zeroext %b) {
  %f = select i1 %b, ptr @free, ptr null
  call void %f(ptr noundef %x)
  ret void
}
define dso_local void @leaves(i1 zeroext %b) {
  %f = select i1 %b, ptr @outer, ptr null
  call void %f(i32 noundef 3)
  ret void
}
define dso_local void @above(i1 zeroext %b) {
  call void @leaves(i1 zeroext %b)
  ret void
}
define dso_local void @ends(i1 zeroext %b) {
  %f = select i1 %b, ptr @halt, ptr null
  call void %f()
  ret void
}
attributes #0 = { noreturn }
"""


REAL = """
define dso_local double @half(double noundef %x) {
  %r = fmul double %x, 5.0e-1
  ret double %r
}
define dso_local double @scale(double noundef %x, i1 zeroext %b) {
  %f = select i1 %b, ptr @half, ptr null
  %r = call double %f(double noundef %x)
  ret double %r
}
"""


def library(*units: str, given: Iterable[str] = (), boundary: tuple[str, ...] = ()) -> Library:
    names = sorted(given)
    return Library(project(*(units or (PROGRAM,)), boundary=boundary), given=lambda _: names)


def table(lib: Library, symbol: str) -> Table:
    found = lib.table(("0.cpp", symbol))
    assert found is not None
    return found


def listed(lib: Library, symbol: str) -> dict[str, str]:
    return {e.name: "model" if e.key else "rule" if e.contract else e.why for e in table(lib, symbol).entries}


def test_only_functions_whose_address_is_taken_and_whose_type_fits_are_listed() -> None:
    lib = library()
    found = listed(lib, "pick")
    assert list(found) == ["odd", "twice"]  # ``wide`` takes 64 bits; ``nothing`` is nowhere in this code.
    assert found["twice"] == "model"
    assert found["odd"].startswith("which is not modeled (")
    text = lib.entry(("0.cpp", "pick")).text
    assert '("twice", Callable.apply Model.' in text
    assert '("odd", fun _ => M.stuck "call through a pointer to odd, which is not modeled' in text


def test_a_function_that_the_code_does_not_name_is_listed_only_if_it_is_given() -> None:
    assert listed(library(), "given") == {}
    assert listed(library(given=["nothing", "twice"]), "given") == {"nothing": "model"}


def test_a_given_constant_brings_the_functions_it_holds() -> None:
    lib = library(given=["pure"])
    found = listed(lib, "given")
    assert list(found) == ["__cxa_pure_virtual", "nothing"]
    assert found["nothing"] == "model"
    assert found["__cxa_pure_virtual"] == "which stands for a virtual function without a body"
    assert list(table(lib, "given").constants) == ["pure"]
    assert '("pure", ' in lib.entry(("0.cpp", "given")).text


def test_a_library_function_behind_a_pointer_keeps_its_rule() -> None:
    lib = library()
    assert listed(lib, "drop") == {"free": "rule"}
    assert "Libc.free" in lib.entry(("0.cpp", "drop")).text
    assert "free" in lib.contracts(("0.cpp", "drop"))


@pytest.mark.parametrize("symbol", ["leaves", "above"])
def test_a_function_outside_the_model_becomes_a_named_assumption(symbol: str) -> None:
    lib = library()
    key = ("0.cpp", symbol)
    assert listed(lib, symbol) == {}
    assert lib.externals(key) == {"outer": ("void (i32)",)}
    assert lib.direct_externals(key) == {}
    module = lib.entry(key)
    assert module.needs_ext and "(Ext.table (functions' fuel) ext fuel)" in module.text


def test_a_boundary_function_behind_a_pointer_is_outside_too() -> None:
    lib = library(boundary=("nothing",), given=["nothing"])
    assert listed(lib, "given") == {}
    assert lib.externals(("0.cpp", "given")) == {"nothing": ("void ()",)}


def test_a_function_that_never_returns_is_not_an_assumption() -> None:
    lib = library()
    assert listed(lib, "ends") == {"halt": "which does not return and is not modeled"}
    assert lib.externals(("0.cpp", "ends")) == {}


def test_numbers_with_a_fraction_pass_through_a_pointer() -> None:
    lib = library(REAL)
    text = "\n".join(lib.texts(("0.cpp", "scale")).values())
    assert "Ext.through ext (Fp 64)" in text
    assert ".fp 64 x" in text
    assert listed(lib, "scale") == {"half": "model"}


def test_calling_an_empty_std_function_throws() -> None:
    body = """
declare void @_ZSt25__throw_bad_function_callv() #0
attributes #0 = { noreturn }
define void @f() {
  call void @_ZSt25__throw_bad_function_callv()
  unreachable
}
"""
    lib = library(body)
    text = lib.module(("0.cpp", "f")).text
    assert 'Libc.throwStd "std::bad_function_call"' in text and "noreturn" not in text


def test_a_caller_lists_what_its_callee_can_reach() -> None:
    lib = library(PROGRAM + """
define dso_local i32 @start(i32 noundef %n) {
  %r = call i32 @pick(i32 0, i32 noundef %n)
  ret i32 %r
}
""")
    assert table(lib, "start").entries == table(lib, "pick").entries
    assert lib.entry(("0.cpp", "start")).name.endswith(".Closed")


CHAIN = """
define dso_local ptr @first() {
  ret ptr @second
}
define dso_local ptr @second() {
  ret ptr @third
}
define dso_local ptr @third() {
  ret ptr null
}
define dso_local ptr @start() {
  %f = call ptr @first()
  %g = call ptr %f()
  %h = call ptr %g()
  ret ptr %h
}
"""


def test_functions_behind_a_pointer_can_hand_out_more_functions() -> None:
    assert list(listed(library(CHAIN), "start")) == ["second", "third"]


def test_a_circle_through_a_pointer_counts_down() -> None:
    lib = library("""
define dso_local void @again(ptr noundef %f) {
  call void %f(ptr noundef @again)
  ret void
}
""")
    assert listed(lib, "again") == {"again": "model"}
    text = lib.entry(("0.cpp", "again")).text
    assert "functions' (fuel : Nat) (ext : Ext)" in text
    assert "def run (fuel : Nat) (f : Ptr) : M Unit" in text


REFUSED: list[tuple[str, str, str]] = [
    ("varargs", "%r = call i32 (i32, ...) %f(i32 1, i32 2)", "with a variable number of arguments"),
    ("byval", "call void %f(ptr noundef byval(i64) align 8 %f)", "that passes a struct on the stack"),
    ("struct-result", "%r = call { i64, i64 } %f()", "that returns a struct in registers"),
]


@pytest.mark.parametrize(("line", "detail"), [r[1:] for r in REFUSED], ids=[r[0] for r in REFUSED])
def test_calls_that_the_model_cannot_pass_on_are_refused(line: str, detail: str) -> None:
    p = project(f"define dso_local void @f(ptr noundef %f) {{\n  {line}\n  ret void\n}}\n")
    assert refusals(p, "f") == [("indirect call", detail)]


def test_a_type_that_two_files_declare_differently_is_never_listed() -> None:
    user = """
declare void @outer({0})
define dso_local void @{1}(ptr %p) {{
  store ptr @outer, ptr %p, align 8
  %f = load ptr, ptr %p, align 8
  call void %f({0} 0)
  ret void
}}
"""
    lib = library(user.format("i32", "a"), user.format("i64", "b"))
    assert listed(lib, "a") == {} and lib.externals(("0.cpp", "a")) == {}


def test_the_digest_covers_the_functions_behind_the_pointers() -> None:
    key = ("0.cpp", "pick")

    def of(text: str) -> str:
        return model_digest(library(text), key, "support")

    same: Callable[[str], bool] = lambda text: of(text) == of(PROGRAM)
    assert same(PROGRAM)
    assert not same(PROGRAM.replace("shl i32 %n, 1", "shl i32 %n, 2"))
    assert same(PROGRAM.replace("ret i32 0", "ret i32 7"))  # ``wide`` is not listed.


def test_a_model_without_such_a_call_stays_as_it_is() -> None:
    lib = library(given=["nothing", "pure"])
    key = ("0.cpp", "twice")
    assert lib.table(key) is None and lib.entry(key) is lib.module(key)
    assert list(lib.texts(key)) == [lib.module(key).name]


ROUND = """
define dso_local i32 @walk(i32 noundef %n, ptr noundef %f) {
  %z = icmp eq i32 %n, 0
  br i1 %z, label %stop, label %more
stop:
  %s = call i32 %f(i32 noundef %n)
  ret i32 %s
more:
  %m = add i32 %n, -1
  %r = call i32 @walk(i32 noundef %m, ptr noundef %f)
  ret i32 %r
}
define dso_local i32 @leaf(i32 noundef %n) {
  ret i32 %n
}
define dso_local i32 @back(i32 noundef %n) {
  %r = call i32 @start(i32 noundef %n)
  ret i32 %r
}
define dso_local i32 @start(i32 noundef %n) {
  %b = icmp eq i32 %n, 0
  %f = select i1 %b, ptr @leaf, ptr @back
  %r = call i32 %f(i32 noundef %n)
  ret i32 %r
}
"""


def test_a_function_that_calls_itself_can_also_call_through_a_pointer() -> None:
    lib = library(ROUND, given=["leaf"])
    key = ("0.cpp", "walk")
    assert listed(lib, "walk") == {"leaf": "model"}
    assert "within (ext : Ext) (fuel : Nat) : Nat" in lib.module(key).text
    assert "Model.x0_cpp.walk.run (Ext.table (functions' fuel) Ext.none fuel) fuel n f" in lib.entry(key).text
    assert [k[1] for k in lib.recursive(key)] == ["walk"]


def test_a_circle_that_only_a_pointer_closes_counts_as_recursion() -> None:
    lib = library(ROUND)
    assert sorted(k[1] for k in lib.recursive(("0.cpp", "start"))) == ["back", "start"]
    assert library().recursive(("0.cpp", "pick")) == []


def test_a_boundary_function_of_one_file_keeps_its_name_behind_a_pointer() -> None:
    mine = "define internal void @mine() {\n  ret void\n}\n"
    caller = "define dso_local void @f(i1 zeroext %b) {\n  %p = select i1 %b, ptr @mine, ptr null\n  call void %p()\n  ret void\n}\n"
    p = project(mine + caller, mine + caller.replace("@f", "@g"), boundary=("mine@0.cpp",))
    p.know(lambda unit, symbol: False, {("0.cpp", "mine"): "mine@0.cpp", ("1.cpp", "mine"): "mine@0.cpp"}, {})
    lib = Library(p)
    assert listed(lib, "f") == {} and lib.externals(("0.cpp", "f")) == {"mine@0.cpp": ("void ()",)}
    # The second copy has another address, so a description under the first name would not be found.
    other = lib.table(("1.cpp", "g"))
    assert other is not None and [e.why for e in other.entries] == ["which is described as mine@0.cpp"]
    assert lib.externals(("1.cpp", "g")) == {}


VARIABLES = """
@hook = dso_local global ptr @count, align 8
@total = dso_local global i32 0, align 4
@pending = dso_local global i32 0, align 4
define dso_local void @count() {
  %n = load i32, ptr @total, align 4
  store i32 %n, ptr @pending, align 4
  ret void
}
define dso_local void @fire() {
  %f = load ptr, ptr @hook, align 8
  call void %f()
  ret void
}
define dso_local void @pass(ptr noundef %f) {
  call void %f()
  ret void
}
"""


def test_a_function_that_a_variable_starts_with_is_listed_and_brings_its_own_variables() -> None:
    lib, key = library(VARIABLES), ("0.cpp", "fire")
    assert listed(lib, "fire") == {"count": "model"}
    assert list(table(lib, "fire").state) == ["pending", "total"]
    assert list(lib.state(key)) == ["hook", "pending", "total"]
    module = lib.entry(key)
    rows = module.text.split(f"def state : List Storage := {lib.module(key).name}.state ++ [", 1)[1].split("]", 1)[0]
    assert '"pending"' in rows and '"total"' in rows and '"hook"' not in rows


def test_a_given_variable_is_part_of_the_state() -> None:
    lib, key = library(VARIABLES, given=["hook"]), ("0.cpp", "pass")
    assert listed(lib, "pass") == {"count": "model"}
    assert list(lib.state(key)) == ["hook", "pending", "total"]
    assert "def state : List Storage := [\n" in lib.entry(key).text
    assert "def state" not in library(VARIABLES).entry(key).text


def many(n: int) -> Library:
    """A call that can lead to functions which read ``n`` texts and ``n`` variables in total, 20 of each per function."""
    data = "".join(
        f"""@text{i} = dso_local constant [80 x i8] c"{i:03d}{'x' * 76}\\00", align 16
@seen{i} = dso_local global i32 0, align 4
""" for i in range(n))
    code, names = "", []
    for at in range(0, n, 20):
        names.append(f"say{at}")
        code += f"define dso_local void @say{at}(ptr noundef %to) {{\n"
        for i in range(at, min(at + 20, n)):
            code += f"""  %v{i} = load i32, ptr @seen{i}, align 4
  %c{i} = load i8, ptr @text{i}, align 16
  store i32 %v{i}, ptr %to, align 4
  store i8 %c{i}, ptr %to, align 4
"""
        code += "  ret void\n}\n"
    code += "define dso_local void @one(ptr noundef %f, ptr noundef %to) {\n  call void %f(ptr noundef %to)\n  ret void\n}\n"
    return library(data + code, given=names)


def test_a_long_list_is_joined_from_parts() -> None:
    """Lean rejects a list literal with hundreds of constants. A short list stays one literal."""
    short, long = (many(n).entry(("0.cpp", "one")).text for n in (LIST_PART, LIST_PART + 1))
    assert "def globals : List (String × Block) := Model.x0_cpp.one.globals ++ [\n" in short
    assert "def state : List Storage := [\n" in short and "'0" not in short
    assert "def globals : List (String × Block) := Model.x0_cpp.one.globals ++ globals'0 ++ globals'1\n" in long
    assert "def state : List Storage := state'0 ++ state'1\n" in long
    for i in range(LIST_PART + 1):
        assert long.count(f'("text{i}", ') == long.count(f'{{ name := "seen{i}", ') == 1
