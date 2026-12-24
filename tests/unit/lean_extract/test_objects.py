"""Which functions can change an object, in a small program with one class for each way to reach it."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from pathlib import Path

import pytest

from appsec_review.lean.extract import objects as solver
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.extract.object_facts import Changes, Found, Listed, parameters
from appsec_review.lean.extract.objects import Objects
from appsec_review.lean.extract.pointers import TABLES, Address, outside
from appsec_review.lean.extract.translate import Project, Translated

from .programs import TARGET

COMPILED = Path(__file__).resolve().parents[2] / "fixtures/lean_extract/objects/objects.ll"
APART = COMPILED.with_name("apart.ll")
#: What a fact can say about a Counter: a number in it, memory it owns, and a string in it.
HITS, CELLS, OWNED, NAME = (
    "initialized(this_, 4)", "initialized(ptr(this_ + 8), 16)", "from_malloc(ptr(this_ + 8))",
    "terminated(ptr(this_ + 16))",
)
MADE = [f"_ZN7CounterILi{case}EEC2Ev" for case in range(10)]
#: The functions of apart.cpp that the facts are stated for.
ADD_SCORE, ADD_LIMIT, COUNT, RELEASE, NEVER_SET = (
    "_Z9add_scoreR6ServerP5Score", "_Z9add_limitR6ServerP5Score", "_Z9may_countP5Named",
    "_Z11may_releasePNSt3pmr15memory_resourceEP5Score", "_Z19other_calls_nothingPi",
)


def objects(folder: Path, text: str, asked: Collection[str], path: str = "0.cpp") -> Objects:
    ir = folder / "0.ll"
    ir.write_text(text, "utf-8")
    unit = CapturedUnit(path, ("clang++", "-c", path), "/target", None, ir)
    program = Program(Capture(folder, {"clang++": "clang 18"}, {path: unit}))
    found = Objects(program, asked)
    found.solve()
    return found


@pytest.fixture(scope="module")
def changes(tmp_path_factory: pytest.TempPathFactory) -> Changes:
    return Changes(objects(tmp_path_factory.mktemp("ir"), COMPILED.read_text("utf-8"), MADE, "src/objects.cpp"))


def about(changes: Changes, case: int, text: str) -> Found:
    """A fact about ``Counter<case>``, stated for its constructor."""
    return changes.about([Listed(MADE[case], text)])


def plain(keys: Iterable[str]) -> set[str]:
    """The names, without parameters, of the functions written for these tests."""
    found = (re.match(r"_Z(\d+)(.*)", key) for key in keys)
    names = {m[2][: int(m[1])] for m in found if m}
    return {name for name in names if name.startswith(("may_", "other_", "never_"))}


@pytest.mark.parametrize("case,expected", [
    (0, {"may_write_directly", "may_overflow_into"}),
    (1, {"may_write_through_field"}),
    (2, {"may_write_through_variable"}),
    (3, {"may_write_through_vector"}),
    (4, {"may_write_through_void", "may_write_through_number", "may_clear"}),
    (5, {"may_write_through_base", "may_write_through_first"}),
    (6, {"may_write_when_called"}),
    (7, {"may_write_what_outside_returns"}),
    (8, set()),
    (9, set()),
], ids=["directly", "field", "variable", "container", "void-or-number", "offset-0", "callback", "outside", "owned", "unused"])
def test_every_way_to_write_a_member_is_found(changes: Changes, case: int, expected: set[str]) -> None:
    assert plain(about(changes, case, HITS).changes) == expected


def test_methods_and_lambdas_that_get_the_object_from_what_they_hold_are_named(changes: Changes) -> None:
    names = set(about(changes, 6, HITS).changes)
    assert "_ZN5Holds5touchEv" in names
    assert any(name.startswith("_ZZ4mainENK3$_0") for name in names)
    assert not any(name.startswith("_ZZ4mainENK3$_1") for name in names)


@pytest.mark.parametrize("text,expected", [
    (CELLS, {"may_write_cells", "may_release_cells"}),
    (OWNED, {"may_release_cells"}),
    (NAME, {"may_change_name"}),
], ids=["written-or-released", "released", "string"])
def test_memory_that_the_object_owns_counts(changes: Changes, text: str, expected: set[str]) -> None:
    assert plain(about(changes, 8, text).changes) == expected


def test_code_outside_the_build_is_named_only_for_objects_it_was_given(changes: Changes) -> None:
    unclear = about(changes, 7, HITS).unclear
    assert plain(unclear) == {"may_write_what_outside_returns"}
    assert "main" in unclear and "given_away" in " ".join(unclear["main"])
    assert not about(changes, 1, HITS).unclear


def test_a_fact_about_an_object_that_never_exists_is_not_answered(changes: Changes) -> None:
    key = next(k for k in changes.objects.program.by_key if k.startswith("_Z10never_runs"))
    found = changes.about([Listed(key, "initialized(c, 4)")])
    assert found.unreached == [key] and not found.things


@pytest.fixture(scope="module")
def apart(tmp_path_factory: pytest.TempPathFactory) -> Changes:
    asked = [ADD_SCORE, ADD_LIMIT, COUNT, RELEASE, NEVER_SET]
    return Changes(objects(tmp_path_factory.mktemp("ir"), APART.read_text("utf-8"), asked))


@pytest.mark.parametrize("key,text,expected", [
    (ADD_SCORE, "initialized(score, 4)", {"may_write_score"}),
    (ADD_LIMIT, "initialized(limit, 4)", {"other_write_limit"}),
    (COUNT, "initialized(n + 32, 4)", {"may_count", "may_leave_text"}),
], ids=["one-map", "the-other-map", "beside-a-text"])
def test_objects_of_the_same_kind_stay_apart(apart: Changes, key: str, text: str, expected: set[str]) -> None:
    found = apart.about([Listed(key, text)])
    assert plain(found.changes) == expected and found.things


def test_a_library_function_only_known_at_run_time_may_release_what_it_is_given(apart: Changes) -> None:
    assert "may_release" in plain(apart.about([Listed(RELEASE, "initialized(s, 4)")]).unclear)
    assert "may_release" not in plain(apart.about([Listed(COUNT, "initialized(n, 4)")]).unclear)


def test_a_call_through_a_pointer_that_leads_to_no_function_is_named(apart: Changes) -> None:
    assert plain(apart.about([Listed(COUNT, "initialized(n, 4)")]).unclear) == {"other_calls_nothing"}


@pytest.mark.parametrize("many,groups,few,huge", [(0, 1, 9, 400), (1, 1, 1, 400), (2, 2, 2, 400), (0, 1, 9, 0), (2, 2, 2, 3)],
                         ids=["one-group", "one-each", "two", "one-group-at-once", "two-at-once"])
def test_describing_objects_together_loses_no_change(
    changes: Changes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, many: int, groups: int, few: int, huge: int,
) -> None:
    for name, value in (("MANY", many), ("GROUPS", groups), ("FEW", few), ("HUGE", huge)):
        monkeypatch.setattr(solver, name, value)
    together = Changes(objects(tmp_path, COMPILED.read_text("utf-8"), MADE, "src/objects.cpp"))
    assert any(isinstance(t, solver.Group) for t, _ in together.objects.places)
    for case, text in [(k, HITS) for k in range(9)] + [(8, CELLS), (8, OWNED), (8, NAME)]:
        exact, got = about(changes, case, text), about(together, case, text)
        assert set(exact.changes) <= set(got.changes)
        assert set(exact.unclear) <= set(got.unclear)


PAIR = """define {ptr, i64} @look_up(ptr %source) {
entry:
  %whole = insertvalue {ptr, i64} undef, ptr %source, 0
  %pair = insertvalue {ptr, i64} %whole, i64 4, 1
  ret {ptr, i64} %pair
}
define i32 @main() {
entry:
  %one = alloca i32, align 4
  %two = alloca i32, align 4
  %pair = call {ptr, i64} @look_up(ptr %one)
  store i32 1, ptr %WRITTEN, align 4
  ret i32 0
}
"""


@pytest.mark.parametrize("text", ["initialized(result.1, 4)", "initialized(source, 4)"])
@pytest.mark.parametrize(("written", "how"), [("one", {"create", "write"}), ("two", {"create"})])
def test_a_function_that_returns_two_values_can_keep_a_fact(tmp_path: Path, text: str, written: str, how: set) -> None:
    changes = Changes(objects(tmp_path, TARGET + PAIR.replace("WRITTEN", written), ["look_up"]))
    found = changes.about([Listed("look_up", text)])
    assert {name: set(ways) for name, ways in found.changes.items()} == {"main": how}


NULL = """@slot = global ptr null, align 8
define void @set(ptr %object, ptr %to) {
entry:
  store ptr %to, ptr %object, align 8
  ret void
}
define i32 @main() {
entry:
  %object = alloca [2 x ptr], align 8
  call void @set(ptr %object, ptr null)
  %to = load ptr, ptr %object, align 8
  %field = getelementptr inbounds i8, ptr %to, i64 4
  store i32 1, ptr %field, align 4
  call void %to()
  ret i32 0
}
"""


def test_an_address_that_can_only_be_null_is_known_and_one_that_nothing_sets_is_not(tmp_path: Path) -> None:
    assert not objects(tmp_path, TARGET + NULL, []).blind()
    unset = NULL.replace("  call void @set(ptr %object, ptr null)\n", "")
    assert len(objects(tmp_path, TARGET + unset, []).blind()["main"]) == 2


THREAD = """@_ZTVNSt6thread6_StateE = external constant { [5 x ptr] }, align 8
declare void @_ZdlPv(ptr)
define i32 @main() {
entry:
  %state = call ptr @_Znwm(i64 16)
  %own = alloca i32, align 4
  %kept = getelementptr inbounds i8, ptr %state, i64 8
  store ptr %own, ptr %kept, align 8
  store ptr getelementptr inbounds ({ [5 x ptr] }, ptr @_ZTVNSt6thread6_StateE, i32 0, i32 0, i32 2), ptr %state, align 8
  %table = load ptr, ptr %state, align 8
  %entry1 = getelementptr inbounds ptr, ptr %table, i64 1
  %deleting = load ptr, ptr %entry1, align 8
  call void %deleting(ptr %state)
  ret i32 0
}
declare ptr @_Znwm(i64)
"""


def test_a_function_stays_one_place_when_a_distance_is_added_to_it(tmp_path: Path) -> None:
    text = TARGET + """
@data = global [4 x ptr] zeroinitializer
@slot = global ptr null
define void @called() {
  ret void
}
define i32 @main(i32 %n, ptr %args) {
  %which = icmp eq i32 %n, 1
  %either = select i1 %which, ptr @called, ptr @data
  store ptr %either, ptr @slot
  %first = load ptr, ptr @slot
  %later = getelementptr i8, ptr %first, i64 8
  store ptr @called, ptr %later
  call void %later()
  %got = load ptr, ptr %later
  call void %got()
  ret i32 0
}
"""
    found = objects(tmp_path, text, ())
    assert {at for thing, at in found.places if thing.kind == "function"} == {solver.ZERO}
    assert list(found.targets.values()) == [{"called"}, {"called"}]
    assert [at for at in found.variable("data").cells] == [solver.Shift(8)]


PARTS = """@small = global [2 x ptr] zeroinitializer, align 8
@big = global [8 x ptr] zeroinitializer, align 8
define void @go_on(ptr %from) {
  %back = getelementptr inbounds i8, ptr %from, i64 -32
  store i32 1, ptr %back, align 4
  ret void
}
define void @move(ptr %object) {
  %far = getelementptr KIND i8, ptr %object, i64 40
  call void @go_on(ptr %far)
  %end = getelementptr inbounds i8, ptr %object, i64 16
  call void @go_on(ptr %end)
  ret void
}
define i32 @main() {
  call void @move(ptr @small)
  call void @move(ptr @big)
  ret i32 0
}
"""


@pytest.mark.parametrize("kind,far", [("inbounds", False), ("", True)], ids=["may-not-leave", "may-leave"])
def test_an_address_outside_its_object_is_kept_only_if_it_may_come_back(tmp_path: Path, kind: str, far: bool) -> None:
    found = objects(tmp_path, of_the_target(TARGET + PARTS.replace("KIND", kind)), ())
    places = {name: {at.at for thing, at in found.places if thing is found.variable(name)} for name in ("small", "big")}
    assert (40 in places["small"], 40 in places["big"]) == (far, True)
    assert 16 in places["small"]  # the end belongs to the object
    changed = {at.at for access in found.index()[found.variable("small")] for at in (access.at,) if access.size == 4}
    assert (8 in changed) is far


def test_the_virtual_functions_of_a_library_class_are_known(tmp_path: Path) -> None:
    solved = objects(tmp_path, TARGET + THREAD, [])
    assert not solved.lost and not solved.blind()
    assert "_ZNSt6thread6_StateD0Ev" in set().union(*solved.targets.values())
    assert not any(thing.escaped for thing in solved.things.values())


#: What the headers of the C++ library do for ``std::call_once(flag, [&] { ? })``.
ONCE = """@_ZSt15__once_callable = external thread_local global ptr, align 8
@_ZSt11__once_call = external thread_local global ptr, align 8
declare ptr @llvm.threadlocal.address.p0(ptr)
declare i32 @pthread_once(ptr, ptr)
declare void @__once_proxy()
declare ptr @malloc(i64)
define void @invoke() {
  %place = call ptr @llvm.threadlocal.address.p0(ptr @_ZSt15__once_callable)
  %object = load ptr, ptr %place, align 8
  store i32 1, ptr %object, align 4
  ret void
}
define i32 @main() {
  %flag = alloca i32, align 4
  %object = call ptr @malloc(i64 8)
  %place = call ptr @llvm.threadlocal.address.p0(ptr @_ZSt15__once_callable)
  store ptr %object, ptr %place, align 8
  %call = call ptr @llvm.threadlocal.address.p0(ptr @_ZSt11__once_call)
  store ptr @invoke, ptr %call, align 8
  %done = call i32 @pthread_once(ptr %flag, ptr @__once_proxy)
  ret i32 0
}
"""


def test_what_runs_once_is_known(tmp_path: Path) -> None:
    solved = objects(tmp_path, of_the_target(TARGET + ONCE), [])
    assert not solved.lost and not solved.blind()
    assert "invoke" in {key.rsplit("\0", 1)[-1] for keys in solved.targets.values() for key in keys}
    [made] = [thing for thing in {t for t, _ in solved.places} if thing.kind == "heap"]
    assert {user[0].rsplit("\0", 1)[-1] for users in solved.index()[made].values() for user in users} == {"invoke"}


#: Code in Rust is given an object of a class, and a function of the bridge changes an object of that class.
BRIDGED = """@_ZTVCLASS = constant { [1 x ptr] } { [1 x ptr] [ptr @"cxxbridge1$194$Log$add"] }
@other = global ptr @unrelated
declare ptr @malloc(i64)
declare ptr @"cxxbridge1$194$start"(ptr)
define void @"cxxbridge1$194$Log$add"(ptr %self) {
  %at = getelementptr i8, ptr %self, i64 8
  store i32 1, ptr %at, align 4
  ret void
}
define void @unrelated() {
  ret void
}
define ptr @_Z5startR3Log(ptr %log) {
  %made = call ptr @"cxxbridge1$194$start"(ptr %log)
  ret ptr %made
}
define i32 @main() {
  %object = call ptr @malloc(i64 16)
  store ptr @_ZTVCLASS, ptr %object, align 8
  %run = call ptr @_Z5startR3Log(ptr %object)
  call void %run(ptr null)
  ret i32 0
}
"""


def test_rust_uses_an_object_only_through_its_bridge(tmp_path: Path) -> None:
    solved = objects(tmp_path, of_the_target(TARGET + BRIDGED.replace("CLASS", "3Log")), [])
    assert not solved.lost
    assert not any(thing.escaped for thing in solved.things.values())
    [made] = [thing for thing in {t for t, _ in solved.places} if thing.kind == "heap"]
    assert {user[0].rsplit("\0", 1)[-1]: a.at.at for a, users in solved.index()[made].items() if a.size == 4
            for user in users} == {"cxxbridge1$194$Log$add": 8}


def test_rust_can_change_an_object_without_virtual_functions_itself(tmp_path: Path) -> None:
    solved = objects(tmp_path, of_the_target(TARGET + BRIDGED.replace("CLASS", "5Other")), [])
    assert any("cxxbridge1$194$start" in reason for reasons in solved.lost.values() for reason in reasons)
    assert any(thing.escaped for thing in solved.outside.members)


def test_outside_code_cannot_change_a_constant(tmp_path: Path) -> None:
    text = """@table = constant [2 x ptr] [ptr @first, ptr @second]
@variable = global [2 x ptr] [ptr @first, ptr @second]
declare void @elsewhere(ptr, ptr, ptr)
define void @first() {
  ret void
}
define void @second() {
  ret void
}
define void @third() {
  ret void
}
define i32 @main() {
  call void @elsewhere(ptr @table, ptr @variable, ptr @third)
  %a = load ptr, ptr @table, align 8
  call void %a()
  %b = load ptr, ptr @variable, align 8
  call void %b()
  ret i32 0
}
"""
    solved = objects(tmp_path, of_the_target(TARGET + text), [])
    found = [solved.targets[site] for site, (_, e, _) in enumerate(solved.calls) if not isinstance(e.callee, Address)]
    assert [sorted(names - {"second"}) for names in found] == [["first"], ["first", "library"]]


#: ``main`` makes an object, gives it to a library, and calls ``may``.
GIVEN = """declare ptr @malloc(i64)
declare ptr @curl_easy_init()
declare i32 @curl_easy_setopt(ptr, i32, ...)
declare i32 @curl_easy_getinfo(ptr, i32, ...)
declare i32 @curl_easy_perform(ptr)
declare i32 @curl_multi_socket_all(ptr, ptr)
declare i32 @sqlite3_bind_text(ptr, i32, ptr, i32, ptr)
declare i32 @sqlite3_finalize(ptr)
declare i32 @setvbuf(ptr, ptr, i32, i64)
declare i32 @fputc(i32, ptr)
declare void @_ZNSoC1EPSt15basic_streambufIcSt11char_traitsIcEE(ptr, ptr)
declare ptr @_ZNSolsEi(ptr, i32)
declare i32 @recvmmsg(i32, ptr, i32, i32, ptr)
declare void @_ZNSt8__detail15_List_node_base7_M_hookEPS0_(ptr, ptr)
define void @kept(ptr %object) {
  ret void
}
define void @may(ptr %given) {
  MAY
  ret void
}
define i32 @main() {
  %object = call ptr @malloc(i64 64)
  call void @kept(ptr %object)
  %library = call ptr @curl_easy_init()
  %own = alloca [16 x i64], align 8
  MAIN
  ret i32 0
}
"""
WRITES = "%at = getelementptr i8, ptr %given, i64 8\n  store i32 1, ptr %at, align 4"


@pytest.mark.parametrize("main,may,changes,unclear", [
    ("store ptr %object, ptr %library\n  call void @may(ptr %library)",
     "%back = load ptr, ptr %given\n  %at = getelementptr i8, ptr %back, i64 8\n  store i32 1, ptr %at", {"may"}, set()),
    ("call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 10103, ptr %object)\n  call void @may(ptr %library)",
     "%own = alloca ptr\n  call i32 (ptr, i32, ...) @curl_easy_getinfo(ptr %given, i32 1048597, ptr %own)\n"
     "  %back = load ptr, ptr %own\n  %at = getelementptr i8, ptr %back, i64 8\n  store i32 1, ptr %at", {"may"}, set()),
    ("call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 10010, ptr %object)\n  call void @may(ptr %library)",
     "call i32 @curl_easy_perform(ptr %given)", {"may"}, set()),
    ("call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 10001, ptr %object)\n"
     "  call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 20011, ptr @may)\n"
     "  call i32 @curl_easy_perform(ptr %library)", WRITES, {"main", "may"}, set()),
    ("%option = load i32, ptr %own\n"
     "  call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 10001, ptr %object)\n"
     "  call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 %option, ptr @may)\n"
     "  call i32 @curl_easy_perform(ptr %library)", WRITES, {"main", "may"}, set()),
    ("call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 10010, ptr %object)\n  call void @may(ptr %library)",
     "call i32 @curl_multi_socket_all(ptr %given, ptr null)", set(), {"may"}),
    ("call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 10001, ptr %object)\n"
     "  call i32 (ptr, i32, ...) @curl_easy_setopt(ptr %library, i32 20011, ptr @may)\n"
     "  call i32 @curl_multi_socket_all(ptr %library, ptr null)", WRITES, {"may"}, {"main"}),
    ("call i32 @sqlite3_bind_text(ptr %library, i32 1, ptr %object, i32 3, ptr @may)", WRITES, {"may"}, set()),
    ("call i32 @sqlite3_bind_text(ptr %library, i32 1, ptr %object, i32 3, ptr @free)\n  call void @may(ptr %library)",
     "call i32 @sqlite3_finalize(ptr %given)", {"main", "may"}, set()),
    ("call i32 @setvbuf(ptr %library, ptr %object, i32 0, i64 64)\n  call void @may(ptr %library)",
     "call i32 @fputc(i32 7, ptr %given)", {"may"}, set()),
    ("call void @_ZNSoC1EPSt15basic_streambufIcSt11char_traitsIcEE(ptr %own, ptr %object)\n  call void @may(ptr %own)",
     "call ptr @_ZNSolsEi(ptr %given, i32 7)", {"may"}, {"main"}),
    ("%parts = getelementptr i8, ptr %own, i64 16\n  store ptr %own, ptr %parts\n"
     "  %second = getelementptr i8, ptr %own, i64 80\n  %buffers = call ptr @malloc(i64 32)\n  store ptr %buffers, ptr %second\n"
     "  %buffer = getelementptr i8, ptr %buffers, i64 16\n  store ptr %object, ptr %buffer\n  call void @may(ptr %own)",
     "call i32 @recvmmsg(i32 3, ptr %given, i32 2, i32 0, ptr null)", {"may"}, set()),
    ("call void @may(ptr %object)",
     "%node = call ptr @malloc(i64 64)\n"
     "  call void @_ZNSt8__detail15_List_node_base7_M_hookEPS0_(ptr %node, ptr %given)", {"may"}, set()),
], ids=["library-memory", "asked-back", "while-it-works", "callback", "callback-of-some-option", "no-rule",
        "callback-without-a-rule", "release", "later-release", "buffer",
        "stream-buffer", "messages", "list"])
def test_what_a_library_was_given_can_change_later(
    tmp_path: Path, main: str, may: str, changes: set[str], unclear: set[str],
) -> None:
    text = of_the_target(TARGET + GIVEN.replace("MAIN", main).replace("MAY", may))
    found = Changes(objects(tmp_path, text, ["kept"])).about([Listed("kept", "initialized(object + 8, 4)")])
    assert {name for name, ways in found.changes.items() if {"write", "release"} & set(ways)} == changes
    assert set(found.unclear) == unclear


#: ``main`` has an object and ``may`` gets it from code outside the build.
UNKNOWN = """declare void @take(ptr)
declare ptr @give()
declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)
define void @kept(ptr %object) {
  ret void
}
define void @may() {
  MAY
  %at = getelementptr i8, ptr %back, i64 8
  store i32 1, ptr %at, align 4
  ret void
}
define i32 @main() {
  %object = alloca [4 x i64], align 8
  %holder = alloca [2 x ptr], align 8
  call void @kept(ptr %object)
  MAIN
  call void @may()
  ret i32 0
}
"""


@pytest.mark.parametrize("many", [solver.MANY, 0], ids=["alone", "in-groups"])
@pytest.mark.parametrize("main,may", [
    ("call void @take(ptr %object)", "%back = call ptr @give()"),
    ("call void @take(ptr %holder)\n  store ptr %object, ptr %holder", "%back = call ptr @give()"),
    ("%to = call ptr @give()\n  store ptr %object, ptr %holder\n"
     "  call void @llvm.memcpy.p0.p0.i64(ptr %to, ptr %holder, i64 16, i1 false)", "%from = call ptr @give()\n  %back = load ptr, ptr %from"),
    ("call void @take(ptr %object)",
     "%from = call ptr @give()\n  %own = alloca [2 x ptr], align 8\n"
     "  call void @llvm.memcpy.p0.p0.i64(ptr %own, ptr %from, i64 16, i1 false)\n  %back = load ptr, ptr %own"),
], ids=["given", "stored-later", "copied-there", "copied-back"])
def test_code_outside_the_build_can_hand_on_every_object_it_can_reach(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, main: str, may: str, many: int) -> None:
    monkeypatch.setattr(solver, "MANY", many)
    text = of_the_target(TARGET + UNKNOWN.replace("MAIN", main).replace("MAY", may))
    found = Changes(objects(tmp_path, text, ["kept"])).about([Listed("kept", "initialized(object + 8, 4)")])
    assert "write" in found.changes["may"] and "main" in found.unclear


#: ``fill`` makes a condition true, ``drop`` ends it and ``use`` needs it. ``hold`` has the object.
ORDER = """declare void @outside(ptr, ptr)
declare ptr @malloc(i64)
define void @fill(ptr %p) {
  store i32 1, ptr %p, align 4
  ret void
}
define void @drop(ptr %p) {
  store i32 9, ptr %p, align 4
  ret void
}
define void @use(ptr %p) {
  %v = load i32, ptr %p, align 4
  ret void
}
define void @drops(ptr %p) {
  call void @drop(ptr %p)
  ret void
}
define void @uses(ptr %p) {
  call void @use(ptr %p)
  ret void
}
define void @relays(ptr %p) {
  call void @uses(ptr %p)
  ret void
}
define void @both(ptr %p) {
  call void @drops(ptr %p)
  call void @relays(ptr %p)
  ret void
}
define void @fills(ptr %p) {
  call void @fill(ptr %p)
  ret void
}
define void @hold() {
  %object = alloca i32, align 4
  call void @fills(ptr %object)
  call void @both(ptr %object)
  ret void
}
define void @runs() {
  call void @hold()
  ret void
}
define i32 @main() {
  call void @runs()
  ret i32 0
}
"""
WITHIN = {"drops", "uses", "relays", "both", "fills", "hold"}


def of_the_target(text: str) -> str:
    """The same code, with debug information that puts every function into the target."""
    rows = [text, '!0 = !DIFile(filename: "/target/0.cpp", directory: "/target")',
            "!1 = !DISubroutineType(types: !2)", "!2 = !{null}"]
    for number, name in enumerate(re.findall(r'^define .*@("[^"]+"|\w+)\(', text, re.MULTILINE), 10):
        rows[0] = re.sub(rf"^(define .*@{re.escape(name)}\(.*\)) {{$", rf"\1 !dbg !{number} {{\nentry:", rows[0], flags=re.MULTILINE)
        rows.append(f'!{number} = distinct !DISubprogram(name: "{name.strip(chr(34))}", scope: !0, file: !0, line: {number}, type: !1, '
                    f"scopeLine: {number}, spFlags: DISPFlagDefinition)")
    return "\n".join(rows) + "\n"


@pytest.mark.parametrize(("old", "new", "more"), [
    ("", "", set()),
    ("alloca i32, align 4", "call ptr @malloc(i64 4)", {"runs", "main"}),
    ("  call void @both(ptr %object)", "  call void @both(ptr %object)\n  call void @hold()", {"runs", "main"}),
    ("call void @both(ptr %object)", "call void @outside(ptr @both, ptr %object)", {"runs", "main"}),
], ids=["local", "heap", "recursion", "outside"])
def test_the_order_matters_where_an_object_exists_and_a_listed_function_can_run(
        tmp_path: Path, old: str, new: str, more: set[str]) -> None:
    listed = ("fill", "drop", "use")
    changes = Changes(objects(tmp_path, TARGET + of_the_target(ORDER.replace(old, new) if old else ORDER), listed))
    found = changes.about([Listed(key, "u32(p) \u2264 4") for key in listed])
    assert changes.order(listed, ("fill", "drop"), found.things) == WITHIN | more


def test_the_order_matters_in_a_function_that_calls_what_only_outside_code_returns(tmp_path: Path) -> None:
    code = "call void @both(ptr %object)"
    text = ORDER.replace(code, "call void @outside(ptr @both, ptr null)\n  call void @reaches(ptr %object)")
    text = text.replace("declare ptr @malloc", "declare ptr @give()\ndeclare ptr @malloc") + """define void @reaches(ptr %p) {
  %f = call ptr @give()
  call void %f(ptr %p)
  ret void
}
"""
    listed = ("fill", "drop", "use")
    changes = Changes(objects(tmp_path, TARGET + of_the_target(text), listed))
    found = changes.about([Listed(key, "u32(p) \u2264 4") for key in listed])
    assert changes.order(listed, ("fill", "drop"), found.things) >= WITHIN | {"reaches"}


#: ``kept`` has an object with a count, a list behind it and one more field after the list.
LIST = """define void @kept(ptr %p) {
  ret void
}
define void @first(ptr %p) {
  %at = getelementptr inbounds i8, ptr %p, i64 8
  store i8 1, ptr %at, align 1
  ret void
}
define void @later(ptr %p) {
  %at = getelementptr inbounds i8, ptr %p, i64 20
  store i8 1, ptr %at, align 1
  ret void
}
define i32 @main() {
  %object = alloca [32 x i8], align 8
  call void @kept(ptr %object)
  call void @first(ptr %object)
  call void @later(ptr %object)
  ret i32 0
}
"""


@pytest.mark.parametrize(("text", "writers"), [
    ("chained(i, u64(p), 4, u8(p + 8 + i), u8(p + 8 + i) \u2264 244)", {"first", "later"}),
    ("every(i, 16, u8(p + 8 + i) \u2264 244)", {"first", "later"}),
    ("every(i, 1, u8(p + 8 + i) \u2264 244)", {"first"}),
    ("every(i, 4, u8(p + 8 + 8 * i) \u2264 244)", {"first"}),
], ids=["chained", "every", "one-entry", "steps"])
def test_a_condition_about_each_entry_speaks_of_all_of_them(tmp_path: Path, text: str, writers: set[str]) -> None:
    changes = Changes(objects(tmp_path, TARGET + of_the_target(LIST), ["kept"]))
    assert {name for name, ways in changes.about([Listed("kept", text)]).changes.items() if "write" in ways} == writers


#: ``kept`` has a list of three entries. The first eight bytes of each are the address of the next one, a number follows.
LINKED = """declare ptr @malloc(i64)
define void @kept(ptr %p) {
  ret void
}
define void @other(ptr %p) {
  store i32 1, ptr %p
  ret void
}
define i32 @main() {
  %object = alloca [16 x i8], align 8
  %a = call ptr @malloc(i64 16)
  %b = call ptr @malloc(i64 16)
  %c = call ptr @malloc(i64 16)
  store ptr %a, ptr %object
  store ptr %b, ptr %a
  store ptr %c, ptr %b
  store ptr null, ptr %c
  %at = getelementptr inbounds i8, ptr ENTRY, i64 8
  call void @kept(ptr %object)
  call void @other(ptr %at)
  ret i32 0
}
"""


@pytest.mark.parametrize(("entry", "changed"), [("%a", True), ("%b", True), ("%c", True), ("%object", False)])
def test_a_condition_about_a_list_speaks_of_every_entry(tmp_path: Path, entry: str, changed: bool) -> None:
    changes = Changes(objects(tmp_path, TARGET + of_the_target(LINKED.replace("ENTRY", entry)), ["kept"]))
    text = "linked(x, ptr(p), ptr(x), from_malloc(x) \u2227 plain(x + 8, 4))"
    assert ("other" in changes.about([Listed("kept", text)]).changes) is changed


PARAMETERS = """define void @f(ptr %this, i32 %s.coerce, i64 %s.coerce1, i32 %0, ptr %fuel, i1 %a.b, double %x) {
entry:
  ret void
}
"""


def test_parameters_have_the_names_and_types_of_the_model() -> None:
    p = Project()
    p.add_unit("0.cpp", TARGET + PARAMETERS)
    fn = p.units["0.cpp"].module.function("f")
    result = p.translate("0.cpp", "f")
    assert isinstance(result, Translated)
    names = [name for name, _ in result.program.params if name not in ("ext", "fuel")]
    assert [name for name, _ in parameters(fn)] == names


#: A hash table: where its buckets are, a bucket of its own, and behind it a pointer and a number that are not part of the table.
TABLE = """define void @_ZNSt10_HashtableIiE6insertEmPv(ptr %this, i64 %n, ptr %node) {
entry:
  %buckets = load ptr, ptr %this, align 8
  %bytes = mul i64 %n, 8
  call void @llvm.memset.p0.i64(ptr align 8 %buckets, i8 0, i64 %bytes, i1 false)
  %bucket = getelementptr inbounds ptr, ptr %buckets, i64 %n
  store ptr %node, ptr %bucket, align 8
  ret void
}
define void @write(ptr %to) {
entry:
  store i32 1, ptr %to, align 4
  ret void
}
define void @look(ptr %object, ptr %node, ptr %apart) {
entry:
  ret void
}
define void @fill(ptr %object, i64 %n, ptr %node) {
entry:
  call void @_ZNSt10_HashtableIiE6insertEmPv(ptr %object, i64 %n, ptr %node)
  %buckets = load ptr, ptr %object, align 8
  %bucket = getelementptr inbounds ptr, ptr %buckets, i64 PLACE
  %found = load ptr, ptr %bucket, align 8
  call void @write(ptr %found)
  ret void
}
define i32 @main(i32 %count) {
entry:
  %object = alloca {ptr, ptr, ptr, i64}, align 8
  %node = alloca i32, align 4
  %apart = alloca i32, align 4
  %n = zext i32 %count to i64
  %own = getelementptr inbounds {ptr, ptr, ptr, i64}, ptr %object, i32 0, i32 1
  %bytes = mul i64 %n, 8
  %made = call ptr @_Znwm(i64 %bytes)
  store ptr BUCKETS, ptr %object, align 8
  %behind = getelementptr inbounds {ptr, ptr, ptr, i64}, ptr %object, i32 0, i32 2
  store ptr %apart, ptr %behind, align 8
  call void @fill(ptr %object, i64 %n, ptr %node)
  call void @look(ptr %object, ptr %node, ptr %apart)
  ret i32 0
}
declare ptr @_Znwm(i64)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
"""


def written(folder: Path, buckets: str, text: str, *, place: str = "0", name: str = "") -> bool:
    """Whether the program writes what the text speaks of."""
    ir = TABLE.replace("BUCKETS", buckets).replace("PLACE", place)
    if name:
        ir = ir.replace("_ZNSt10_HashtableIiE6insertEmPv", name)
    found = Changes(objects(folder, TARGET + ir, ["look"])).about([Listed("look", text)])
    assert not found.unclear and not found.unreached and list(found.changes) == ["main"]
    return "write" in found.changes["main"]


def test_the_single_bucket_of_a_hash_table_is_one_field(tmp_path: Path) -> None:
    assert written(tmp_path, "%own", "initialized(node, 4)")
    assert not written(tmp_path, "%own", "initialized(apart, 4)")
    assert not written(tmp_path, "%own", "initialized(object + 24, 8)")
    # a function that is not the library's may leave the field
    assert written(tmp_path, "%own", "initialized(object + 24, 8)", name="other")


@pytest.mark.parametrize("place", ["0", "3", "%n"])
def test_a_hash_table_with_more_buckets_uses_all_of_them(tmp_path: Path, place: str) -> None:
    assert written(tmp_path, "%made", "initialized(node, 4)", place=place)
    assert not written(tmp_path, "%made", "initialized(apart, 4)", place=place)


STARTED = """declare ptr @malloc(i64)
declare void @outside(...)
define void @kept(ptr %object) {
  ret void
}
define void @may(ptr %given) {
  %back = load ptr, ptr %given
  store i32 1, ptr %back
  ret void
}
define i32 @main(i32 %count, ptr %argv, ptr %environment) {
  %object = call ptr @malloc(i64 64)
  call void @kept(ptr %object)
  MAIN
  ret i32 0
}
"""


@pytest.mark.parametrize(("main", "changes", "unclear"), [
    ("%text = load ptr, ptr %argv\n  store i8 0, ptr %text\n  call void (...) @outside(ptr %text)", set(), set()),
    ("%next = getelementptr ptr, ptr %argv, i64 1\n  store ptr %object, ptr %next\n  call void @may(ptr %argv)", {"may"}, set()),
    ("store ptr %object, ptr %argv\n  call void (...) @outside()", set(), set()),
    ("store ptr %object, ptr %argv\n  call void (...) @outside(ptr %argv)", set(), {"main"}),
    ("%text = load ptr, ptr %argv\n  store ptr %object, ptr %text\n  call void @may(ptr %text)", {"may"}, set()),
    ("store ptr %object, ptr %environment\n  call void (...) @outside()", set(), {"main"}),
], ids=["read", "own", "kept", "given", "text", "environment"])
def test_outside_code_does_not_change_the_arguments_of_main_without_their_address(
        tmp_path: Path, main: str, changes: set[str], unclear: set[str]) -> None:
    found = Changes(objects(tmp_path, of_the_target(STARTED.replace("MAIN", main)), ("kept",))).about(
        [Listed("kept", "u32(object) \u2264 4")])
    assert {name for name, how in found.changes.items() if how - {"create"}} == changes
    assert set(found.unclear) == unclear


#: The object of the last call is any address in the table of ``Log``, so it can be what describes the class.
DESCRIBED = """@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTI3Log = DESCRIPTION
@_ZTV3Log = constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr @_ZTI3Log, ptr @run] }
define void @run(ptr %self) {
  ret void
}
define i32 @main(i32 %count) {
  %n = zext i32 %count to i64
  %slot = getelementptr ptr, ptr @_ZTV3Log, i64 %n
  %object = load ptr, ptr %slot, align 8
  %table = load ptr, ptr %object, align 8
  %f = load ptr, ptr %table, align 8
  call void %f(ptr %object)
  ret i32 0
}
"""


def led_to(solved: Objects) -> list[set[str]]:
    """Where each call through a pointer can lead."""
    return [{key.rsplit("\0", 1)[-1] for key in solved.targets[site]}
            for site, (_, e, _) in enumerate(solved.calls) if not isinstance(e.callee, Address)]


@pytest.mark.parametrize("description", [
    "constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr null }",
    "external constant ptr",
], ids=["own", "of-a-library"])
def test_a_call_that_meets_the_description_of_a_class_is_known(tmp_path: Path, description: str) -> None:
    solved = objects(tmp_path, of_the_target(TARGET + DESCRIBED.replace("DESCRIPTION", description)), [])
    assert not solved.lost and not solved.blind()
    assert "_ZN10__cxxabiv117__class_type_infoD1Ev" in led_to(solved)[-1]


def test_every_virtual_function_of_a_library_class_has_a_rule() -> None:
    assert [name for table in TABLES.values() for name in table.split() if outside(name) is None] == []


#: ``main`` has an address of a library in ``%handle`` and calls what it finds there.
HANDLES = """@stdout = external global ptr, align 8
declare ptr @curl_easy_init()
declare ptr @getenv(ptr)
declare i32 @sqlite3_open(ptr, ptr)
declare ptr @elsewhere()
define void @run(ptr %self) {
  ret void
}
define void @other(ptr %self) {
  ret void
}
define i32 @main() {
  %place = alloca ptr, align 8
  %name = alloca i64, align 8
  GET
  STORE
  %f = load ptr, ptr %handle, align 8
  call void %f(ptr %handle)
  ret i32 0
}
"""


@pytest.mark.parametrize("get", [
    "%handle = load ptr, ptr @stdout, align 8", "%handle = call ptr @curl_easy_init()", "%handle = call ptr @getenv(ptr %name)",
    "%done = call i32 @sqlite3_open(ptr %name, ptr %place)\n  %handle = load ptr, ptr %place, align 8",
], ids=["file", "curl", "environment", "sqlite"])
@pytest.mark.parametrize(("store", "ran"), [
    ("", False), ("store ptr @run, ptr %handle, align 8", True),
    ("%unknown = call ptr @elsewhere()\n  store ptr @run, ptr %unknown, align 8", True),
], ids=["nothing", "stored", "stored-somewhere"])
def test_a_handle_of_a_library_holds_only_what_the_program_stores_there(
        tmp_path: Path, get: str, store: str, ran: bool) -> None:
    solved = objects(tmp_path, of_the_target(TARGET + HANDLES.replace("GET", get).replace("STORE", store)), [])
    assert led_to(solved) == [{"run"} if ran else set()]
    assert not solved.lost or "elsewhere" in store


SIGNALS = """declare ptr @signal(i32, ptr)
declare i32 @sigaction(i32, ptr, ptr)
declare void @outside(ptr)
define void @first(i32 %signal) {
  ret void
}
define void @second(i32 %signal) {
  ret void
}
define void @third(i32 %signal) {
  ret void
}
define i32 @main() {
  %action = alloca [152 x i8], align 8
  %old = alloca [152 x i8], align 8
  %before = call ptr @signal(i32 2, ptr @first)
  store ptr @second, ptr %action, align 8
  %done = call i32 @sigaction(i32 2, ptr %action, ptr %old)
  MORE
  GET
  call void %handler(i32 2)
  ret i32 0
}
"""


@pytest.mark.parametrize("get", ["%handler = call ptr @signal(i32 2, ptr null)", "%handler = load ptr, ptr %old, align 8"],
                         ids=["signal", "sigaction"])
@pytest.mark.parametrize("given", [False, True], ids=["own", "of-a-library"])
def test_the_signal_handler_before_can_be_one_of_the_program(tmp_path: Path, get: str, given: bool) -> None:
    text = SIGNALS.replace("GET", get).replace("MORE", "call void @outside(ptr @third)" if given else "")
    solved = objects(tmp_path, of_the_target(TARGET + text), [])
    assert led_to(solved)[-1] >= {"first", "second"}
    outside_too = {key.rsplit("\0", 1)[-1] for key in solved.known_outside()} if solved.open else led_to(solved)[-1]
    assert ("third" in outside_too) is given
