"""Generated inputs that are changed until they meet a statement's conditions.

The cases come from the real generator and the conditions from a rendered statement. The checks read
the changed input themselves and do not use the module's own reading of a condition.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.compare.inputs import Case
from appsec_review.lean.compare.variables import places
from appsec_review.lean.determination import counterexample as C
from appsec_review.lean.determination import stated
from appsec_review.lean.determination.component import Precondition
from appsec_review.lean.determination.counterexample import Entry
from appsec_review.lean.determination.model import ModelVariable, NamedFunction, RegisterLayout, RegisterMember
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_counterexample import CARRIES, UNIT, comparer

#: ``void item(frame *f, const char *text, size_t n, const std::string &s, const std::vector<int> &v)``, where a
#: frame is ``char name[64]; char tag[8]; size_t used; mode kind; bool on; frame *next;``.
IR = """
source_filename = "/target/src/row.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

define dso_local void @item(ptr noundef %f, ptr noundef %text, i64 noundef %n, ptr noundef %s, ptr noundef %v) !dbg !10 {
entry:
  store i8 0, ptr %f, align 1, !dbg !20
  ret void, !dbg !20
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}

!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "clang", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "/target/src/row.c", directory: "/scratch")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!10 = distinct !DISubprogram(name: "item", scope: !1, file: !1, line: 1, type: !12, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!12 = !DISubroutineType(types: !13)
!13 = !{null, !30, !31, !14, !32, !33}
!14 = !DIBasicType(name: "size_t", size: 64, encoding: DW_ATE_unsigned)
!15 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!16 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!17 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!20 = !DILocation(line: 2, column: 10, scope: !10)
!30 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !40, size: 64)
!31 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !34, size: 64)
!32 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !60, size: 64)
!33 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !70, size: 64)
!34 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !15)
!40 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "frame", file: !1, line: 9, size: 768, elements: !41)
!41 = !{!42, !43, !44, !45, !46, !47}
!42 = !DIDerivedType(tag: DW_TAG_member, name: "name", scope: !40, file: !1, line: 9, baseType: !50, size: 512)
!43 = !DIDerivedType(tag: DW_TAG_member, name: "tag", scope: !40, file: !1, line: 9, baseType: !52, size: 64, offset: 512)
!44 = !DIDerivedType(tag: DW_TAG_member, name: "used", scope: !40, file: !1, line: 9, baseType: !14, size: 64, offset: 576)
!45 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !40, file: !1, line: 9, baseType: !54, size: 32, offset: 640)
!46 = !DIDerivedType(tag: DW_TAG_member, name: "on", scope: !40, file: !1, line: 9, baseType: !17, size: 8, offset: 672)
!47 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !40, file: !1, line: 9, baseType: !30, size: 64, offset: 704)
!50 = !DICompositeType(tag: DW_TAG_array_type, baseType: !15, size: 512, elements: !51)
!51 = !{!56}
!52 = !DICompositeType(tag: DW_TAG_array_type, baseType: !15, size: 64, elements: !53)
!53 = !{!57}
!54 = distinct !DICompositeType(tag: DW_TAG_enumeration_type, name: "mode", file: !1, line: 8, baseType: !14, size: 32, elements: !55)
!55 = !{!58, !59}
!56 = !DISubrange(count: 64)
!57 = !DISubrange(count: 8)
!58 = !DIEnumerator(name: "plain", value: 3)
!59 = !DIEnumerator(name: "packed", value: 9)
!60 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "basic_string<char, std::char_traits<char>, std::allocator<char> >", file: !1, line: 7, size: 256, elements: !61)
!61 = !{}
!70 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "vector<int, std::allocator<int> >", file: !1, line: 7, size: 192, elements: !61, templateParams: !71)
!71 = !{!72}
!72 = !DITemplateTypeParameter(name: "_Tp", type: !16)
"""
#: The same with ``void (*text)()`` and with ``void (*tag)()`` and a pointer to a virtual table in the frame.
HOOKED = IR.replace("!34 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !15)", "!34 = !DISubroutineType(types: !35)\n!35 = !{null}").replace(
    "baseType: !52, size: 64, offset: 512", "baseType: !31, size: 64, offset: 512").replace(
    'name: "name", scope: !40', 'name: "_vptr$frame", scope: !40').replace("elements: !41)", 'elements: !41, identifier: "_ZTS5frame")').replace(
    "define", "@_ZTV5frame = dso_local constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr null, ptr @hook] }, align 8\n"
    "define dso_local void @hook() !dbg !11 {\n  ret void, !dbg !21\n}\n\ndefine", 1) + """
!11 = distinct !DISubprogram(name: "hook", scope: !1, file: !1, line: 5, type: !34, scopeLine: 5, spFlags: DISPFlagDefinition, unit: !0)
!21 = !DILocation(line: 5, column: 1, scope: !11)
"""
#: The same with the variables ``int tries; frame *first; char title[8];`` and ``hidden``, an ``int`` without debug information.
VARIABLES = {"tries": 4, "first": 8, "title": 8, "hidden": 4}
STATIC = IR.replace("define", """@tries = dso_local global i32 0, align 4, !dbg !80
@first = dso_local global ptr null, align 8, !dbg !82
@title = dso_local global [8 x i8] zeroinitializer, align 1, !dbg !84
@hidden = dso_local global i32 0, align 4

define""", 1).replace("  store i8 0, ptr %f", """  %a = load i32, ptr @tries, align 4, !dbg !20
  %b = load ptr, ptr @first, align 8, !dbg !20
  %c = load i8, ptr @title, align 1, !dbg !20
  %d = load i32, ptr @hidden, align 4, !dbg !20
  store i8 0, ptr %f""", 1) + "".join(f"""
!{n} = !DIGlobalVariableExpression(var: !{n + 1}, expr: !DIExpression())
!{n + 1} = distinct !DIGlobalVariable(name: "{name}", scope: !0, file: !1, line: 3, type: !{of}, isLocal: false, isDefinition: true)
""" for n, name, of in ((80, "tries", 16), (82, "first", 30), (84, "title", 52)))
F, TEXT, N, S, V = range(5)
PARAMETERS = (("f", "frame *", "Ptr"), ("text", "const char *", "Ptr"), ("n", "size_t", "BitVec 64"),
              ("s", "const std::string &", "Ptr"), ("v", "const std::vector<int> &", "Ptr"))
Check = Callable[[Case], bool]


def cases(tmp: Path, *needs: str, limit: str = "", count: int = 200, ir: str = IR,
          variables: Mapping[str, int] | None = None, parameters: tuple[tuple[str, str, str], ...] = PARAMETERS,
          registers: tuple[RegisterLayout, ...] = ()) -> tuple[list[Case], list[Case]]:
    """The cases that are changed for a statement with these conditions, and those that are not."""
    scene = Scene.of(*needs, parameters=parameters, result="Unit", registers=registers, variables=tuple(
        ModelVariable(name, name, "", size, False) for name, size in (variables or {}).items()))
    scene = replace(scene, manifest=replace(scene.manifest, named_functions=(NamedFunction("hook", ()),)))
    if limit:
        row = scene.contract.functions[0]
        assert row.function_id == "parse"
        known = Precondition("limit", "limit", limit, ("length",), confirms_only=True)
        contract = replace(scene.contract, functions=(
            replace(row, preconditions=(*row.preconditions, known)), *scene.contract.functions[1:]))
        scene = replace(scene, contract=contract, manifest=replace(scene.manifest, contract=contract.ref))
    found = C.planned(comparer(tmp, ir=ir), Entry("item", (UNIT, "item"), scene.statement(NO_UB)), count, 1).cases
    return found[1::2], found[::2]


def raw(case: Case, n: int, at: int = 0, size: int | None = None) -> list[int | None]:
    """The bytes from an argument on, or none if it is null."""
    kind, to, off = case.args[n]
    data = case.buffers[to].data[off + at:] if kind == "p" else []
    return data[:size]


def number(case: Case, n: int, at: int, size: int = 8) -> int | None:
    found = raw(case, n, at, size)
    return int.from_bytes(bytes(found), "little") if len(found) == size and None not in found else None  # type: ignore[arg-type]


def text(case: Case, n: int, at: int = 0) -> bytes | None:
    """The zero-terminated text there."""
    found = raw(case, n, at)
    if 0 not in found or None in found[:found.index(0)]:
        return None
    return bytes(found[:found.index(0)])  # type: ignore[arg-type]


def link(case: Case, n: int, at: int) -> tuple[int, int] | None:
    kind, to, off = case.args[n]
    return case.buffers[to].links.get(off + at) if kind == "p" else None


def characters(case: Case) -> list[int | None]:
    """What the ``std::string`` holds, after a check that its parts belong together."""
    to, start = link(case, S, 0) or (-1, 0)
    count, data = number(case, S, 8), case.buffers[to].data
    assert to >= 0 and count is not None
    if to == case.args[S][1]:
        assert start == case.args[S][2] + 16 and count < 16
    else:
        assert (start, number(case, S, 16)) == (0, len(data) - 1) and count < len(data)
    assert data[start + count] == 0
    return data[start:start + count]


def items(case: Case) -> int:
    """How many numbers the ``std::vector`` holds, after a check that its parts belong together."""
    (to, start), (last, end), (spare, room) = (link(case, V, at) or (-1, 0) for at in (0, 8, 16))
    assert to == last == spare and start == 0 <= end <= room and end % 4 == room % 4 == 0
    assert to < 0 or room == len(case.buffers[to].data)
    return end // 4


CONDITIONS: tuple[tuple[str, Check], ...] = (
    ("n.toNat = 4242", lambda c: c.args[N][1] == 4242),
    ("300 < n.toNat /\\ n.toNat != 301 /\\ n.toNat < 303", lambda c: c.args[N][1] == 302),
    ("n.toInt = -5", lambda c: c.args[N][1] == 2**64 - 5),
    ("3 * n.toNat + 1 = 3001", lambda c: c.args[N][1] == 1000),
    ("text = null", lambda c: c.args[TEXT][0] == "n"),
    ("readable(text, 700)", lambda c: len(raw(c, TEXT)) >= 700),
    ("n.toNat = 90 /\\ readable(text, n.toNat) /\\ !(readable(text, n.toNat + 1))", lambda c: len(raw(c, TEXT)) == 90),
    ("initialized(text, n.toNat) /\\ 8 <= n.toNat",
     lambda c: 8 <= c.args[N][1] <= len(raw(c, TEXT)) and None not in raw(c, TEXT, 0, c.args[N][1])),
    ("terminated(text) /\\ strlen(text) = 77", lambda c: len(text(c, TEXT) or b"") == 77),
    ("terminated(text) /\\ strlen(text) = 3 /\\ lacks(text, 65) /\\ u8(text) = 66",
     lambda c: len(t := text(c, TEXT) or b"") == 3 and t[0] == 66 and 65 not in t),
    ("every(i, 4, u8(text + i) = 48 + i)", lambda c: raw(c, TEXT, 0, 4) == [48, 49, 50, 51]),
    ("i32(text) = -2", lambda c: number(c, TEXT, 0, 4) == 2**32 - 2),
    ("total(i, 3, u8(text + i) if u8(text + i) != 9) = 600",
     lambda c: None not in (r := raw(c, TEXT, 0, 3)) and sum(x for x in r if x and x != 9) == 600),
    ("n.toNat = 5000 \\/ u8(text) = 7", lambda c: c.args[N][1] == 5000 or raw(c, TEXT, 0, 1) == [7]),
    ("n.toNat = 0 -> text = null", lambda c: c.args[N][1] != 0 or c.args[TEXT][0] == "n"),
    ("aligned(text, 8) /\\ readable(text, 24)", lambda c: len(raw(c, TEXT)) >= 24 and c.args[TEXT][2] % 8 == 0),
    ("from_malloc(text) /\\ readable(text, 1)",
     lambda c: c.args[TEXT][0] == "p" and c.args[TEXT][2] == 0 and c.buffers[c.args[TEXT][1]].kind == "m"),
    ("f != null /\\ u64(f + 72) = 12", lambda c: number(c, F, 72) == 12),
    ("u32(f + 80) = 9 /\\ u8(f + 84) = 1", lambda c: (number(c, F, 80, 4), number(c, F, 84, 1)) == (9, 1)),
    ("ptr(f + 88) = f", lambda c: c.args[F][0] == "p" and link(c, F, 88) == c.args[F][1:]),
    ("ptr(f + 88) != null /\\ u64(ptr(f + 88) + 72) = 5",
     lambda c: (to := link(c, F, 88)) is not None and c.buffers[to[0]].data[to[1] + 72:to[1] + 80] == [5, *[0] * 7]),
    ("same(f, f + 64, 8) /\\ u8(f) = 200", lambda c: raw(c, F, 0, 8) == raw(c, F, 64, 8) and raw(c, F, 0, 1) == [200]),
    ("u64(s + 8) = 200", lambda c: len(characters(c)) == 200),
    ("u64(s + 8) = 2 /\\ u8(ptr(s) + 1) = 47", lambda c: len(characters(c)) == 2 and characters(c)[1] == 47),
    ("distance(ptr(v), ptr(v + 8)) = 40", lambda c: items(c) == 10),
)


@pytest.mark.parametrize("condition, met", CONDITIONS, ids=[f"{n}" for n in range(len(CONDITIONS))])
def test_changed_inputs_meet_a_condition(condition: str, met: Check, tmp_path: Path) -> None:
    changed, generated = cases(tmp_path, condition)
    before, after = (sum(map(met, found)) for found in (generated, changed))
    assert 25 <= after >= 2 * before or after == len(changed), (before, after)


def entries(data: list[int | None], end: int | None, low: int, size: Callable[[int], int], tag: int) -> int:
    """How many entries with this first byte fill ``data`` up to ``end``. The second byte says how long each is. 0 if
    they do not."""
    start = count = 0
    while end is not None and start < end:
        if start + 2 > len(data) or data[start] != tag or (stored := data[start + 1]) is None:
            return 0
        if not low <= size(stored) <= end - start:
            return 0
        start, count = start + size(stored), count + 1
    return count


CHAINED: tuple[tuple[str, Callable[[Case], int]], ...] = (
    ("n.toNat != 0 /\\ chained(i, n.toNat, 3, u8(text + i + 1), u8(text + i) = 7)",
     lambda c: entries(raw(c, TEXT), c.args[N][1], 3, lambda x: x, 7)),
    ("20 <= u64(f + 72) /\\ u64(f + 72) <= 64 /\\ chained(i, u64(f + 72), 4, 4 + u8(f + i + 1), u8(f + i) = 35)",
     lambda c: entries(raw(c, F, 0, 64), number(c, F, 72), 4, lambda x: 4 + x, 35)),
)


@pytest.mark.parametrize("condition, count", CHAINED, ids=["argument", "member"])
def test_entries_follow_each_other_up_to_the_end(condition: str, count: Callable[[Case], int], tmp_path: Path) -> None:
    changed, generated = cases(tmp_path, condition)
    found = list(map(count, changed))
    assert sum(n > 0 for n in found) >= 50 and max(found) > 1 and not any(map(count, generated))


OBJECTS = ("ptr(f + 88) != null /\\ different_objects(f, ptr(f + 88))", "!(dangling(text))")


def test_two_pointers_lead_into_different_objects(tmp_path: Path) -> None:
    changed, _ = cases(tmp_path, *OBJECTS)
    assert sum((to := link(case, F, 88)) is not None and to[0] != case.args[F][1] for case in changed) >= 60


def test_an_input_keeps_a_contracts_limits_when_they_are_exact_contents(tmp_path: Path) -> None:
    """The limits that a published contract has for a function that fills a frame."""
    word = "reply"
    letters = " /\\ ".join(f"u8(f + {k}) = {ord(c)}" for k, c in enumerate(word))
    limit = (f"terminated(f) /\\ strlen(f) = 5 /\\ {letters} /\\ u64(f + 72) = 0 /\\ terminated(f + 64) /\\ "
             "1 <= strlen(f + 64) /\\ strlen(f + 64) <= 3 /\\ separate(f, 96, text, 1)")
    changed, generated = cases(tmp_path, "writable(f, 96)", "terminated(text)", limit=limit)

    def kept(case: Case) -> bool:
        return (text(case, F) == word.encode() and number(case, F, 72) == 0
                and 1 <= len(text(case, F, 64) or b"") <= 3 and text(case, TEXT) is not None)

    assert not any(map(kept, generated))
    assert 40 <= sum(map(kept, changed)) <= 80  # the others aim only for what the statement allows
    assert sum(len(raw(case, F)) >= 96 and text(case, TEXT) is not None for case in changed) >= 80


def test_library_objects_and_typed_fields_stay_possible(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No condition here can be met without an object that no program could make."""
    pairs, change = [], C.repaired

    def noted(case: Case, *given: Any) -> Case:
        pairs.append((case, change(case, *given)))
        return pairs[-1][1]

    monkeypatch.setattr(C, "repaired", noted)
    cases(tmp_path, "u64(s + 16) = 7 /\\ ptr(s) = null \\/ u32(f + 80) = 4 /\\ u8(f + 84) = 2",
          "ptr(f + 88) = text \\/ ptr(f + 88) = f + 8 \\/ ptr(v) = text", "u64(v + 16) = 1 \\/ readable(f, 5000)",
          "from_malloc(ptr(v)) \\/ u8(ptr(s) + u64(s + 8)) = 1")
    assert len(pairs) == 100
    for before, case in pairs:
        characters(case), items(case)
        assert case.args[F][0] == "n" or len(case.buffers[case.args[F][1]].data) % 96 == 0
        for old, new in zip(before.buffers, case.buffers, strict=True):
            for at in range(0, len(new.data) - 95, 96) if 88 in new.links else ():
                assert old.data[at + 80:at + 85] == new.data[at + 80:at + 85]
                to = new.links.get(at + 88)
                assert to is None or to[1] % 96 == len(case.buffers[to[0]].data) % 96 == 0


def test_pointers_to_functions_and_virtual_tables_stay_what_they_are(tmp_path: Path) -> None:
    changed, _ = cases(tmp_path, "ptr(f) = text \\/ ptr(f) = null \\/ u64(f) = 7 \\/ u64(f + 72) = 9",
                       "text != null \\/ text = f", "ptr(f + 64) != ptr(f)", "readable(text, 9) \\/ n.toNat = 4242", ir=HOOKED)
    frames = [(b, at) for case in changed for b in case.buffers for at in range(0, len(b.data) - 95, 96) if at in b.links]
    assert {case.args[TEXT] for case in changed} == {("p", "f:hook", 0), ("n", 0, 0)} and len(frames) > 60
    assert {b.links[at] for b, at in frames} == {("g:_ZTV5frame", 16)}
    assert {b.links.get(at + 64) for b, at in frames} == {("f:hook", 0), None}
    assert sum(number(case, F, 72) == 9 and case.args[N][1] == 4242 for case in changed) > 60

    cleared, before = cases(tmp_path / "null", "text = null /\\ f != null /\\ ptr(f + 64) = null", ir=HOOKED)

    def met(case: Case) -> bool:
        return case.args[TEXT][0] == "n" and link(case, F, 64) is None and number(case, F, 64) == 0
    assert sum(map(met, cleared)) > 60 > sum(map(met, before))


def test_an_input_whose_pointer_leads_to_the_named_function_meets_the_condition(tmp_path: Path) -> None:
    changed, _ = cases(tmp_path, 'is_function(text, "hook") -> n.toNat = 4242', ir=HOOKED)
    assert {(case.args[TEXT][0], case.args[N][1] == 4242) for case in changed} >= {("p", True), ("n", False)}
    assert all(case.args[N][1] == 4242 for case in changed if case.args[TEXT] == ("p", "f:hook", 0))


def test_variables_meet_conditions_and_keep_their_size_and_kind(tmp_path: Path) -> None:
    changed, generated = cases(
        tmp_path, "i32(variable(tries)) = 4242", "f != null", "ptr(variable(first)) = f",
        "terminated(variable(title))", "strlen(variable(title)) = 5", "i32(variable(hidden)) = 7",
        "readable(variable(title), 9) \\/ from_malloc(variable(title)) \\/ n.toNat = 9", ir=STATIC, variables=VARIABLES)

    def held(case: Case, name: str) -> bytes | None:
        data = case.buffers[places(case)[f"g:{name}"]].data
        return None if None in data else bytes(data)  # type: ignore[arg-type]

    def met(case: Case) -> bool:
        first = case.buffers[places(case)["g:first"]].links.get(0)
        return (held(case, "tries") == (4242).to_bytes(4, "little") and case.args[F] == ("p", *(first or ("", 0)))
                and (held(case, "title") or b"").find(b"\0") == 5 and case.args[N][1] == 9)

    assert sum(map(met, changed)) >= 60 and not any(map(met, generated))
    assert all(len(case.buffers[places(case)[f"g:{name}"]].data) == size
               for case in changed for name, size in VARIABLES.items())
    # Without its type it is not known which numbers it can hold.
    assert sum(held(case, "hidden") == (7).to_bytes(4, "little") for case in changed) < 10


def test_a_pointer_is_led_out_of_a_variable_that_it_must_not_lead_into(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    change = C.repaired

    def led(case: Case, *given: Any) -> Case:
        args = list(case.args)
        args[TEXT] = ("p", places(case)["g:title"], 0)
        return change(replace(case, args=args), *given)

    monkeypatch.setattr(C, "repaired", led)
    changed, _ = cases(tmp_path, "not_in_variable(text)", ir=STATIC, variables=VARIABLES)
    # Nothing else in these cases is a text that the argument could lead to.
    assert len(changed) == 100 and all(raw(case, TEXT) == [] for case in changed)


def test_a_pointer_is_led_into_the_variable_that_a_condition_names(tmp_path: Path) -> None:
    changed, generated = cases(tmp_path, "in_variable(text, variable(title))", ir=STATIC, variables=VARIABLES)

    def met(case: Case) -> bool:
        return case.args[TEXT][:2] == ("p", places(case)["g:title"])

    assert len(changed) == 100 and all(map(met, changed)) and sum(map(met, generated)) < 50


def test_a_pointer_can_stay_where_it_is_if_that_is_enough(tmp_path: Path) -> None:
    changed, _ = cases(tmp_path, "not_in_variable(text) \\/ in_variable(text, variable(title))", "¬in_variable(text, variable(title))",
                       ir=STATIC, variables=VARIABLES)
    assert len(changed) == 100 and not any(case.args[TEXT][1] == places(case)["g:title"] for case in changed)


#: The ``mark`` is ``long id; bool on; unsigned at;`` instead, whose second half has a register of its own.
HALVES = CARRIES
for old, new in (
        ("i64 %mark.coerce)", "i64 %mark.coerce0, i64 %mark.coerce1)"), ("alloca { i8, i32 }", "alloca { i64, i8, i32 }"),
        ("  store i64 %mark.coerce, ptr %mark, align 4, !dbg !20\n",
         "  store i64 %mark.coerce0, ptr %mark, align 8, !dbg !20\n  store i64 %mark.coerce1, ptr %half, align 8, !dbg !20\n"
         + "".join(f"  %{name}.addr = alloca {kind}, align 8\n  call void @llvm.dbg.declare(metadata ptr %{name}.addr, "
                   f"metadata !{60 + n}, metadata !DIExpression()), !dbg !20\n"
                   for n, (name, kind) in enumerate((("row", "ptr"), ("n", "i32"), ("then", "ptr"), ("scale", "double"))))),
        ('name: "mark", file: !1, line: 1, size: 64', 'name: "mark", file: !1, line: 1, size: 128'),
        ("baseType: !40, size: 8)", "baseType: !40, size: 8, offset: 64)"), ("size: 32, offset: 32)", "size: 32, offset: 96)"),
        ("  store i64 %mark.coerce1", "  %half = getelementptr inbounds i8, ptr %mark, i64 8, !dbg !20\n  store i64 %mark.coerce1")):
    assert HALVES.count(old) == 1
    HALVES = HALVES.replace(old, new)
HALVES += "".join(f'!{60 + n} = !DILocalVariable(name: "{name}", arg: {n + 1}, scope: !10, file: !1, line: 1, type: !{kind})\n'
                  for n, (name, kind) in enumerate((("row", 15), ("n", 17), ("then", 32), ("scale", 39))))
MARK = RegisterLayout("mark", 8, (RegisterMember("on", "bool", 0, 1, False), RegisterMember("at", "unsigned", 4, 4, False)))


@pytest.mark.parametrize("ir, before", ((CARRIES, ()), (HALVES, (("id", "long", "BitVec 64"),))), ids=("whole", "half"))
@pytest.mark.parametrize("condition, met", (
    ("mark.at.toNat = 4242 /\\ mark.on.toNat = 1", lambda on, at, n: (on, at) == (1, 4242)),
    ("mark.at.toInt < -7 /\\ -10 < mark.at.toInt", lambda on, at, n: at in (2**32 - 8, 2**32 - 9)),
    ("mark.on.toNat = 0 /\\ mark.at.toNat = n.toNat + 5", lambda on, at, n: on == 0 and at == n + 5),
    ("is_set(mark)", lambda on, at, n: None not in (on, at)),
    ("is_set(mark.at) /\\ n.toNat = 6", lambda on, at, n: at is not None and n == 6)),
    ids=("numbers", "signed", "other argument", "all set", "one set"))
def test_a_structure_in_a_register_meets_conditions_member_by_member(
        condition: str, met: Callable[[int | None, int | None, int], bool], ir: str, before: tuple[tuple[str, str, str], ...],
        tmp_path: Path) -> None:
    parameters = (("row", "const char *", "Ptr"), ("n", "unsigned", "BitVec 32"), ("then", "void (*)()", "Ptr"),
                  ("scale", "double", "BitVec 64"), *before, ("mark", "Mark", "Held 8"))

    def holds(case: Case) -> bool:
        kind, held, _ = case.args[-1]
        assert kind == "h" and len(str(held)) == 16 and str(held)[2:8] == "??????"  # these bytes belong to no member
        on, at = (None if "??" in part else int.from_bytes(bytes.fromhex(part), "little") for part in (str(held)[:2], str(held)[8:]))
        return met(on, at, int(case.args[1][1]))

    changed, generated = cases(tmp_path, condition, ir=ir, parameters=parameters, registers=(MARK,))
    assert sum(map(holds, changed)) >= 95 > sum(map(holds, generated))


def test_a_member_only_gets_numbers_that_its_type_has(tmp_path: Path) -> None:
    parameters = (("row", "const char *", "Ptr"), ("n", "unsigned", "BitVec 32"), ("then", "void (*)()", "Ptr"),
                  ("scale", "double", "BitVec 64"), ("mark", "Mark", "Held 8"))
    changed, _ = cases(tmp_path, "mark.on.toNat = 7", ir=CARRIES, parameters=parameters, registers=(MARK,))
    assert "07" not in {str(case.args[-1][1])[:2] for case in changed}


def test_changes_are_repeatable_and_leave_a_statement_without_conditions_alone(tmp_path: Path) -> None:
    def lines(name: str, *needs: str) -> list[list[str]]:
        return [[case.line("", 0) for case in part] for part in cases(tmp_path / name, *needs, count=60)]

    asked = "terminated(text) /\\ strlen(text) = 40"
    first = lines("a", asked)
    assert first == lines("b", asked)
    assert first[0] != lines("c")[0] and first[1] == lines("c2")[1]


def test_a_condition_that_cannot_be_read_does_not_stop_the_others(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(stated.HELPERS, "aligned'")
    changed, _ = cases(tmp_path, "aligned(text, 8)", "n.toNat = 4242")
    assert all(case.args[N][1] == 4242 for case in changed)
