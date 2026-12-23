"""Functions that call themselves, directly or through each other."""

from __future__ import annotations

from appsec_review.lean.extract.leanprint import PURE, Printer
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project, Refused, Translated

from .programs import project

COUNT = """
define dso_local i32 @count(i32 noundef %n) {
entry:
  %z = icmp eq i32 %n, 0
  br i1 %z, label %stop, label %more
stop:
  ret i32 0
more:
  %m = add i32 %n, -1
  %r = call i32 @count(i32 noundef %m)
  %s = add i32 %r, 1
  ret i32 %s
}
"""
ASM = """
define dso_local i32 @machine(i32 noundef %n) {
  %r = call i32 asm "nop", "=r,r"(i32 %n)
  ret i32 %r
}
"""


def call(caller: str, *callees: str) -> str:
    steps = "\n".join(f"  %r{i} = call i32 @{c}(i32 noundef %n)" for i, c in enumerate(callees))
    return f"\ndefine dso_local i32 @{caller}(i32 noundef %n) {{\n{steps}\n  ret i32 %r0\n}}\n"


def declare(*names: str) -> str:
    return "".join(f"declare i32 @{n}(i32 noundef)\n" for n in names)


def why(p: Project, symbol: str, unit: str = "0.cpp") -> list[tuple[str, str]]:
    result = p.translate(unit, symbol)
    assert isinstance(result, Refused), result
    return [(r.construct, r.callee[1] if r.callee else "") for r in result.reasons]


def test_a_self_call_goes_one_level_deeper_and_the_last_level_has_no_result() -> None:
    text = Library(project(COUNT)).module(("0.cpp", "count")).text
    assert text.endswith("""
def Model.x0_cpp.count.within (fuel : Nat) : Nat → (BitVec 32) → M (BitVec 32)
  | 0 => fun _ => M.outOfFuel
  | depth + 1 => Model.x0_cpp.count.body (Model.x0_cpp.count.within fuel depth)
termination_by structural depth => depth

end

def Model.x0_cpp.count.run (fuel : Nat) (n : BitVec 32) : M (BitVec 32) :=
  Model.x0_cpp.count.within fuel fuel n
""")


def test_a_caller_of_a_recursive_function_passes_its_limit_on() -> None:
    lib = Library(project(COUNT + call("f", "count")))
    module = lib.module(("0.cpp", "f"))
    assert module.needs_fuel
    assert "Model.x0_cpp.count.run fuel n" in module.text
    assert [k[1] for k in lib.recursive(("0.cpp", "f"))] == ["count"]


def test_functions_of_two_files_that_call_each_other_share_one_module() -> None:
    units = call("a", "b") + declare("b"), call("b", "a") + declare("a")
    a, b = ("0.cpp", "a"), ("1.cpp", "b")
    lib, other = Library(project(*units)), Library(project(*units))
    texts = [lib.module(k).text for k in (a, b)]
    assert texts == [other.module(k).text for k in (b, a)][::-1]
    assert [t.count("mutual") for t in texts] == [1, 0]
    assert "import Model.x0_cpp.a" in texts[1] and "def " not in texts[1]
    assert set(lib.closure(a)) == set(lib.closure(b)) == {a, b}


def test_one_refused_member_refuses_every_function_of_the_circle() -> None:
    p = project(call("a", "b") + call("b", "c") + call("c", "a", "machine") + ASM + call("f", "a"))
    unmodeled = "call to a function that is not modeled"
    assert why(p, "f") == [(unmodeled, "a")]
    assert why(p, "a") == [(unmodeled, "b")]
    assert why(p, "b") == [(unmodeled, "c")]
    assert why(p, "c") == [(unmodeled, "machine")]


def test_a_refused_caller_does_not_refuse_the_circle_it_calls() -> None:
    p = project(call("f", "a", "machine") + call("a", "b") + call("b", "a") + ASM)
    assert why(p, "f") == [("call to a function that is not modeled", "machine")]
    assert isinstance(p.translate("0.cpp", "a"), Translated)


def test_a_wrong_model_changes_only_the_chosen_function_of_the_circle() -> None:
    step = """
define dso_local i32 @NAME(i32 noundef %n) {
  %m = add i32 %n, STEP
  %r = call i32 @NEXT(i32 noundef %m)
  ret i32 %r
}
"""
    first, second = (step.replace("NAME", a).replace("NEXT", b).replace("STEP", n) for a, b, n in ("ab3", "ba5"))
    lib = Library(project(first + second))
    wrong = lib.variant(("0.cpp", "b"), "_wrong", Printer(pure={**PURE, "add": PURE["sub"]}))
    assert wrong.name == "Model.x0_cpp.b_wrong"
    assert "(n + 3#32)" in wrong.text and "(n - 5#32)" in wrong.text
    assert "(n + 5#32)" in lib.module(("0.cpp", "a")).text
