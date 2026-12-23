"""The accesses past a part of an object that the model does not report are listed."""

from __future__ import annotations

from functools import cache
from math import inf
from pathlib import Path

import pytest

from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.limits import OUTSIDE, UNKNOWN, Limits, Place, Reach, whole
from appsec_review.lean.extract.translate import Project, Translated

from .programs import project
from .test_exceptions import CLASSES, RUNTIME, SWALLOW, catching, thrower

FOLDER = Path(__file__).resolve().parents[3] / "tests/fixtures/lean_extract/limits"
SOURCE = (FOLDER / "limits.cpp").read_text("utf-8").splitlines()
UNIT = "limits.cpp"
OBJECTS = "objects.cpp"


@cache
def compiled(unit: str = UNIT) -> tuple[Limits, dict[str, str]]:
    """The analysis of a compiled fixture, and the linker name of each function in it."""
    p = Project()
    p.add_unit(unit, (FOLDER / unit).with_suffix(".ll").read_text("utf-8"))
    m = p.units[unit].module
    names = {}
    for symbol in m.defines:
        fn = m.function(symbol)
        assert fn is not None and fn.dbg is not None
        info = m.di(fn.dbg)
        assert info is not None
        names[info["name"]] = symbol
    return Limits(Library(p)), names


def places(name: str) -> list[Place]:
    limits, names = compiled()
    assert isinstance(limits.library.project.translate(UNIT, names[name]), Translated)
    return limits.places((UNIT, names[name]))


def line(ref: int | None) -> int:
    assert ref is not None
    found = compiled()[0].library.project.units[UNIT].module.location(ref)
    assert found is not None
    return found[1]


def functions(prefix: str) -> list[str]:
    return [text.split("(")[0].split()[-1] for text in SOURCE if text.startswith(f"void {prefix}")]


def body(name: str) -> range:
    start = next(n for n, text in enumerate(SOURCE, 1) if text.startswith(f"void {name}("))
    if SOURCE[start - 1].endswith("}"):
        return range(start, start + 1)
    return range(start, SOURCE.index("}", start) + 2)


MARKED = [n for n, text in enumerate(SOURCE, 1) if text.endswith("// unchecked")]


@pytest.mark.parametrize("name", functions("wrong_"))
def test_an_access_past_a_part_is_listed(name: str) -> None:
    own, found = body(name), places(name)
    assert found
    assert {line(p.dbg) for p in found} <= set(MARKED)
    assert [n for n in MARKED if n in own] == sorted({line(p.dbg) for p in found if not p.called_from})
    for p in found:
        assert all(line(call) in own for call in p.called_from)


@pytest.mark.parametrize("name", functions("right_"))
def test_nothing_is_listed_where_the_model_checks_every_access(name: str) -> None:
    assert places(name) == []


@pytest.mark.parametrize("name", functions("fine_"))
def test_an_access_that_fits_can_be_listed(name: str) -> None:
    # Listing too much only leaves a finding undecided. This records where that happens.
    assert len(places(name)) == 1


@pytest.mark.parametrize(
    ("loop", "short"),
    [("arrayctor.end = getelementptr inbounds %struct.Cell, ptr %array.begin, i64 ", "right_loop_in_a_constructor"),
     ("0 = getelementptr inbounds %struct.Cell, ptr %array.begin, i64 ", "right_loop_in_a_constructor")],
    ids=["constructor", "destructor"],
)  # fmt: skip
def test_a_loop_of_the_compiler_that_runs_too_far_is_listed(loop: str, short: str) -> None:
    text = (FOLDER / "limits.ll").read_text("utf-8")
    assert f"%{loop}4" in text
    p = Project()
    p.add_unit(UNIT, text.replace(f"%{loop}4", f"%{loop}5"))
    found = Limits(Library(p)).places((UNIT, compiled()[1][short]))
    assert {place.access for place in found} == {"write"}


def test_the_list_names_the_access_and_the_call_that_leads_there() -> None:
    (found,) = places("wrong_struct_two_calls")
    assert compiled()[1]["clear_any"] == found.function[1]
    assert (SOURCE[line(found.dbg) - 1].strip(), found.access) == ("memset(p, 0, n); // unchecked", "library_call")
    assert [line(call) for call in found.called_from] == list(body("wrong_struct_two_calls"))
    assert [p.access for p in places("wrong_outside_result")] == ["outside_call", "write"]


#: The parameters that have to point to one whole object so that nothing stays unchecked, with the size.
OWN = {
    "own_last": {0: 12}, "own_reference": {0: 12}, "own_two_calls": {0: 12}, "own_both_ends": {0: 8},
    "own_before_the_first": {0: 12}, "own_largest_of_a_union": {0: 8}, "own_later_element": {0: 12}, "own_again": {0: 12},
    "own_either": {0: 12, 1: 12}, "own_second": {1: 12},
}  # fmt: skip
NOT_OWN = [name for name in compiled(OBJECTS)[1] if name.startswith("not_")]


def objects(name: str) -> tuple[list[str], list[str], dict[int, int]]:
    """Where accesses are unchecked in general, where they still are for whole objects, and which parameters count."""
    limits, names = compiled(OBJECTS)
    key = (OBJECTS, names[name])
    assert isinstance(limits.library.project.translate(*key), Translated)
    known = {symbol: called for called, symbol in names.items()}
    found, own = limits.checked(key)
    return [known[p.function[1]] for p in limits.places(key)], [known[p.function[1]] for p in found], own


@pytest.mark.parametrize("name", [name for name in compiled(OBJECTS)[1] if name.startswith("own_")])
def test_the_model_checks_the_last_part_of_an_object_that_ends_the_memory(name: str) -> None:
    before, after, own = objects(name)
    assert before and (after, own) == ([], OWN[name])


@pytest.mark.parametrize("name", NOT_OWN)
def test_a_part_with_more_behind_it_or_a_pointer_of_unknown_origin_stays_listed(name: str) -> None:
    before, after, own = objects(name)
    assert before and (after, own) == (before, {})


def test_only_the_parameter_that_shortens_the_list_is_named() -> None:
    assert objects("part_one_of_two") == (["part_one_of_two", "put"], ["put"], {1: 12})


DECLARED = """
%struct.Packet = type { [8 x i8], [8 x i8] }
@packets = external global [0 x %struct.Packet], align 1
define dso_local void @first(i64 noundef %n) {
  %data = getelementptr inbounds [0 x %struct.Packet], ptr @packets, i64 0, i64 0, i32 0
  call void @clear(ptr noundef %data, i64 noundef %n)
  ret void
}
define dso_local void @clear(ptr noundef %p, i64 noundef %n) {
  %last = getelementptr inbounds i8, ptr %p, i64 %n
  store i8 0, ptr %last, align 1
  ret void
}
"""
DEFINED = """
%struct.Packet = type { [8 x i8], [8 x i8] }
@packets = dso_local global [2 x %struct.Packet] zeroinitializer, align 16
"""


def test_an_array_declared_without_a_length_may_be_longer_than_its_first_part() -> None:
    limits = Limits(Library(project(DECLARED, DEFINED)))
    assert [(p.function[1], p.access) for p in limits.places(("0.cpp", "first"))] == [("clear", "write")]


FROZEN = """
define dso_local ptr @frozen(ptr noundef %p) {
  %r = freeze ptr %p
  ret ptr %r
}
"""


def test_an_instruction_the_analysis_does_not_know_counts_as_an_access_of_any_length() -> None:
    limits = Limits(Library(project(FROZEN)))
    steps = limits.body(("0.cpp", "frozen"))
    assert [(s.op, s.src, s.size, s.dst) for s in steps] == [
        ("touch", (UNKNOWN,), inf, None),
        ("put", (UNKNOWN,), 0, None),
        ("give", (UNKNOWN,), 0, "r"),
        ("join", ("r",), 0, "ret "),
    ]


ATOMIC = """
%struct.Counters = type {{ [4 x i32], [4 x i32] }}
define dso_local void @f(double %x) {{
  %c = alloca %struct.Counters, align 4
  fence seq_cst
  %small = fcmp olt double %x, 1.0
  %s = getelementptr inbounds %struct.Counters, ptr %c, i64 0, i32 0, i64 3
  %p = getelementptr inbounds i8, ptr %s, i64 {offset}
  {access}
  ret void
}}
"""


@pytest.mark.parametrize("access", ["atomicrmw add ptr %p, i32 1 seq_cst, align 4", "cmpxchg ptr %p, i32 1, i32 2 seq_cst seq_cst, align 4"])
@pytest.mark.parametrize(("offset", "listed"), [(0, []), (4, ["write"])], ids=["inside", "next-member"])
def test_an_atomic_update_is_an_access_of_its_own_size(access: str, offset: int, listed: list[str]) -> None:
    limits = Limits(Library(project(ATOMIC.format(access=f"%old = {access}", offset=offset))))
    assert [p.access for p in limits.places(("0.cpp", "f"))] == listed


def test_a_part_only_shortens_what_lies_outside_it() -> None:
    assert whole(16).part(8) == Reach(inf, 8, 0, 16)
    assert whole(8).part(8) == whole(8)
    assert whole(16).part(8).moved(4, 4) == Reach(inf, 4, 4, 12)
    assert OUTSIDE.part(8).moved(2, 5).covers(3) and not OUTSIDE.part(8).moved(2, 5).covers(4)
    assert not UNKNOWN.covers(1) and UNKNOWN.covers(0)


ROW = """
%struct.Row = type { i32, [8 x i8], i32 }
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
"""
CLEAR = "call void @llvm.memset.p0.i64(ptr align 1 {}, i8 0, i64 {}, i1 false)"


def accesses(text: str, name: str) -> list[tuple[str, str]]:
    p = project(text)
    assert isinstance(p.translate("0.cpp", name), Translated)
    return [(place.function[1], place.access) for place in Limits(Library(p)).places(("0.cpp", name))]


BEHIND = ROW + f"""
define dso_local ptr @name(ptr noundef %r) {{
  %p = getelementptr inbounds %struct.Row, ptr %r, i32 0, i32 1
  ret ptr %p
}}
define dso_local void @clear(ptr noundef %p) {{
  {CLEAR.format("%p", 16)}
  ret void
}}
define dso_local void @returned(ptr noundef %r, i1 zeroext %b, i64 noundef %n) {{
  %f = select i1 %b, ptr @name, ptr null
  %p = call ptr %f(ptr noundef %r)
  {CLEAR.format("%p", "%n")}
  ret void
}}
define dso_local void @passed(ptr noundef %r, i1 zeroext %b) {{
  %f = select i1 %b, ptr @clear, ptr null
  call void %f(ptr noundef %r)
  ret void
}}
define dso_local void @above(ptr noundef %r, i1 zeroext %b) {{
  call void @passed(ptr noundef %r, i1 zeroext %b)
  ret void
}}
"""


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("returned", [("returned", "library_call")]),
        ("passed", [("clear", "library_call")]),
        ("above", [("clear", "library_call")]),
    ],
)
def test_a_function_behind_a_pointer_counts_like_one_called_by_name(name: str, found: list[tuple[str, str]]) -> None:
    assert accesses(BEHIND, name) == found


GIVEN = ROW + """
declare void @report(ptr noundef)
declare void @count(i32 noundef)
define dso_local ptr @use() {
  ret ptr @report
}
define dso_local void @tell(ptr noundef %r, ptr noundef %f) {
  %p = getelementptr inbounds %struct.Row, ptr %r, i32 0, i32 1
  call void %f(ptr noundef %p)
  ret void
}
"""


@pytest.mark.parametrize(
    ("named", "found"),
    [((), []), (("count",), []), (("report",), ["outside_call"])],
    ids=["none", "of-another-type", "of-this-type"],
)
def test_an_outside_function_that_a_condition_names_counts(named: tuple[str, ...], found: list[str]) -> None:
    limits = Limits(Library(project(GIVEN), given=lambda key: named))
    assert [place.access for place in limits.places(("0.cpp", "tell"))] == found


DESTROY = """
define dso_local void @_ZN4BaseD1Ev(ptr noundef %this) !dbg !90 {{
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !100, metadata !DIExpression()), !dbg !101
  {}
  ret void
}}
!90 = distinct !DISubprogram(name: "~Base", scope: !91, file: !91, line: 1, type: !92, unit: !99)
!91 = !DIFile(filename: "base.cpp", directory: "/target")
!92 = !DISubroutineType(types: !93)
!93 = !{{null, !94}}
!94 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !95, size: 64)
!95 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Base", file: !91, line: 1, size: 128, elements: !96)
!96 = !{{!97}}
!97 = !DIDerivedType(tag: DW_TAG_member, name: "id", scope: !95, file: !91, line: 1, baseType: !98, size: 32)
!98 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!99 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !91, emissionKind: FullDebug)
!100 = !DILocalVariable(name: "this", arg: 1, scope: !90, type: !94, flags: DIFlagArtificial)
!101 = !DILocation(line: 1, scope: !90)
"""
WHOLE = DESTROY.format("store i64 0, ptr %this")
PART = DESTROY.format(
    "%p = getelementptr inbounds %struct.Row, ptr %this, i32 0, i32 1\n  " + CLEAR.format("%p", 9)
)
READING = """%c = call ptr @__cxa_begin_catch(ptr %p)
  %v = load i64, ptr %c
  call void @__cxa_end_catch()
  ret i32 %which"""


@pytest.mark.parametrize(
    ("destructor", "found"),
    [(WHOLE, []), (PART, [("_ZN4BaseD1Ev", "library_call")])],
    ids=["whole", "part"],
)
def test_a_handler_gets_the_whole_exception_and_runs_its_destructor(destructor: str, found: list[tuple[str, str]]) -> None:
    thrown = thrower("_ZTI4Base", "@_ZN4BaseD1Ev")
    text = RUNTIME + CLASSES + ROW + destructor + thrown + catching("catch ptr @_ZTI4Base", body=READING)
    assert accesses(text, "guarded") == found


def test_the_rules_for_a_library_exception_stay_within_its_16_bytes() -> None:
    text = RUNTIME + """
%struct.Error = type { [16 x i8], i32 }
@words = constant [4 x i8] c"bad\\00"
define dso_local void @make(ptr noundef %e) {
  %base = getelementptr inbounds %struct.Error, ptr %e, i32 0, i32 0
  call void @_ZNSt13runtime_errorC1EPKc(ptr %base, ptr @words)
  call void @_ZNSt13runtime_errorD1Ev(ptr %base)
  ret void
}
"""
    assert accesses(text, "make") == []
    assert accesses(text.replace("[16 x i8], i32", "[8 x i8], i32"), "make") == [("make", "library_call")]


def test_the_rule_for_an_exception_made_from_a_string_uses_both_objects() -> None:
    text = RUNTIME + """
%struct.Error = type { [16 x i8], i32 }
%struct.Named = type { [32 x i8], i32 }
define dso_local void @make(ptr noundef %e, ptr noundef %s) {
  %base = getelementptr inbounds %struct.Error, ptr %e, i32 0, i32 0
  %name = getelementptr inbounds %struct.Named, ptr %s, i32 0, i32 0
  call void @_ZNSt12out_of_rangeC2ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(ptr %base, ptr %name)
  ret void
}
"""
    assert accesses(text, "make") == []
    for whole, part in ("[16 x i8]", "[8 x i8]"), ("[32 x i8]", "[24 x i8]"):
        assert accesses(text.replace(whole, part), "make") == [("make", "library_call")]


HANDLER = """
define dso_local void @fill(ptr noundef %p) {
  store i8 0, ptr %p, align 1
  ret void
}
define internal void @pick(ptr noundef %out) {
  store ptr @fill, ptr %out, align 8
  ret void
}
define dso_local void @run(ptr noundef %p) {
  %f = alloca ptr, align 8
  call void @pick(ptr noundef %f)
  %h = load ptr, ptr %f, align 8
  call void %h(ptr noundef %p)
  ret void
}
"""


def test_a_function_behind_a_pointer_may_get_a_part_of_any_length() -> None:
    limits = Limits(Library(project(HANDLER)))
    assert limits.places(("0.cpp", "fill")) == []
    (found,) = limits.places(("0.cpp", "run"))
    (call,) = [s for s in limits.body(("0.cpp", "run")) if s.op == "through"]
    assert (found.function, found.access) == (("0.cpp", "fill"), "write") and found.called_from == (call.dbg,)


AS_A_NUMBER = """
%struct.Pair = type {{ i32, i32 }}
define internal {ty} @less(i64 %c.coerce) {{
  %p = inttoptr i64 %c.coerce to ptr
  %v = load {ty}, ptr %p, align 4
  ret {ty} %v
}}
define dso_local {ty} @f(ptr noundef %x) {{
  %first = getelementptr inbounds %struct.Pair, ptr %x, i32 0, i32 0
  %i = ptrtoint ptr %first to i64
  %r = call {ty} @less(i64 %i)
  ret {ty} %r
}}
"""


@pytest.mark.parametrize(("ty", "listed"), [("i32", []), ("i64", ["read"])], ids=["the-member", "past-the-member"])
def test_a_pointer_that_is_passed_as_a_number_keeps_its_part(ty: str, listed: list[str]) -> None:
    limits = Limits(Library(project(AS_A_NUMBER.format(ty=ty))))
    assert [p.access for p in limits.places(("0.cpp", "f"))] == listed


SENT = """
%struct.Address = type {{ i32, i32 }}
%struct.Peer = type {{ %struct.Address, i64 }}
define dso_local void @f(ptr noundef %x) {{
  %a = getelementptr inbounds %struct.Peer, ptr %x, i32 0, i32 0
  call void @send(ptr noundef {how} %a)
  ret void
}}
declare void @send(ptr noundef {how})
"""


@pytest.mark.parametrize(
    ("how", "listed"), [("byval(%struct.Address) align 8", []), ("", ["outside_call"])], ids=["a-copy", "the-part"]
)
def test_an_outside_function_that_gets_a_copy_cannot_leave_the_part(how: str, listed: list[str]) -> None:
    limits = Limits(Library(project(SENT.format(how=how))))
    assert [p.access for p in limits.places(("0.cpp", "f"))] == listed


WALKED = """
%struct.Parts = type {{ [{size} x i8], [40 x i8] }}
define dso_local i8 @f() {{
  %x = alloca %struct.Parts, align 8
  %p = getelementptr inbounds %struct.Parts, ptr %x, i32 0, i32 0
  %next = call ptr @_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base(ptr noundef %p)
  %q = getelementptr inbounds i8, ptr %next, i64 {offset}
  %v = load i8, ptr %q, align 1
  ret i8 %v
}}
declare ptr @_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base(ptr noundef)
"""


@pytest.mark.parametrize(
    ("size", "offset", "listed"),
    [(32, 31, []), (24, 0, ["library_call"]), (32, 32, ["read"])],
    ids=["a-node", "less-than-a-node", "behind-the-node"],
)
def test_a_step_in_a_tree_uses_whole_nodes(size: int, offset: int, listed: list[str]) -> None:
    limits = Limits(Library(project(WALKED.format(size=size, offset=offset))))
    assert [p.access for p in limits.places(("0.cpp", "f"))] == listed


COMPARED = """
%struct.Name = type {{ [8 x i8], [8 x i8] }}
define dso_local i32 @f() {{
  %x = alloca %struct.Name, align 8
  %p = getelementptr inbounds %struct.Name, ptr %x, i32 0, i32 0
  %r = call i32 @strncmp(ptr noundef %p, ptr noundef %p, i64 noundef {n})
  ret i32 %r
}}
declare i32 @strncmp(ptr noundef, ptr noundef, i64 noundef)
"""


@pytest.mark.parametrize(("n", "listed"), [(8, []), (9, ["library_call"]), (-1, ["library_call"])])
def test_a_comparison_of_texts_ends_at_its_limit(n: int, listed: list[str]) -> None:
    limits = Limits(Library(project(COMPARED.format(n=n))))
    assert [p.access for p in limits.places(("0.cpp", "f"))] == listed


IN_A_PAIR = """
%struct.Row = type { [8 x i8], i32 }
define dso_local void @f(i64 noundef %n) {
  %x = alloca %struct.Row, align 4
  %name = getelementptr inbounds %struct.Row, ptr %x, i32 0, i32 0
  %pair = insertvalue { ptr, i64 } undef, ptr %name, 0
  %both = insertvalue { ptr, i64 } %pair, i64 %n, 1
  %p = extractvalue { ptr, i64 } %both, 0
  call void @llvm.memset.p0.i64(ptr align 1 %p, i8 0, i64 %n, i1 false)
  ret void
}
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
"""


def test_a_pointer_in_a_pair_of_registers_keeps_its_part() -> None:
    limits = Limits(Library(project(IN_A_PAIR)))
    assert [p.access for p in limits.places(("0.cpp", "f"))] == ["library_call"]


def test_a_pointer_that_nothing_describes_can_be_any() -> None:
    limits = Limits(Library(project(IN_A_PAIR)))
    key = ("0.cpp", "f")
    limits.body(key)[:] = [s for s in limits.body(key) if s.dst != "p"]
    assert [p.access for p in limits.places(key)] == ["library_call"]
