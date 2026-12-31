"""Which maps of an input a program can build, judged by the order of their keys, and how the search builds them."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
import random
from typing import Any

import pytest

from appsec_review.lean.compare.inputs import NODE_LINKS, Buffer, Case
from appsec_review.lean.determination import counterexample as C
from appsec_review.lean.determination import stated
from appsec_review.lean.determination.counterexample import Entry
from appsec_review.lean.determination.layout import Walk
from appsec_review.lean.determination.map_keys import ascending, link_up, nodes, text_at, valid
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.repair import Attempt
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_counterexample import UNIT, comparer
from tests.unit.lean_determination.test_repair import IR, PARAMETERS, V, cases, number

STD = "!100"
NUMBER, FLAG, MODE, TEXT = "!16", "!17", "!54", "!60"
WIDE, TINY, PLACE, LONG, DOUBLE = "!101", "!102", "!31", "!14", "!103"
SIZES = {NUMBER: 4, FLAG: 1, MODE: 4, TEXT: 32, WIDE: 8, TINY: 1, PLACE: 8, LONG: 8, DOUBLE: 8}
Word = int | bytes | None


def typed(key: str = NUMBER, less: str = "less<key>", *, scope: str = STD, of: str = "_Select1st<item>",
          compared: str = "", value: str = LONG) -> str:
    """``item`` with a ``std::map`` from ``key`` to ``value`` in the place of its vector."""
    # The generator of inputs skips a member whose class has no members of its own.
    return IR.replace('!60 = distinct !DICompositeType(', f'!60 = distinct !DICompositeType(scope: {STD}, ').replace(
        "size: 256, elements: !61", "size: 256, elements: !128").replace(
        "!33 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !70", "!33 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !110") + f"""
{STD} = !DINamespace(name: "std", scope: null)
{WIDE} = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
{TINY} = !DIBasicType(name: "char8_t", size: 8, encoding: DW_ATE_UTF)
{DOUBLE} = !DIBasicType(name: "double", size: 64, encoding: DW_ATE_float)
!109 = !DINamespace(name: "detail", scope: null)
!110 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "map<key, item>", scope: {STD}, file: !1, line: 7, size: 384, elements: !111)
!111 = !{{!112}}
!112 = !DIDerivedType(tag: DW_TAG_member, name: "_M_t", scope: !110, file: !1, line: 7, baseType: !113, size: 384)
!113 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "_Rb_tree<key, item, first, less>", scope: {STD}, file: !1, line: 7, size: 384, elements: !128, templateParams: !114)
!114 = !{{!115, !116, !117, !118}}
!115 = !DITemplateTypeParameter(name: "_Key", type: {key})
!116 = !DITemplateTypeParameter(name: "_Val", type: !120)
!117 = !DITemplateTypeParameter(name: "_KeyOfValue", type: !121)
!118 = !DITemplateTypeParameter(name: "_Compare", type: !122)
!120 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "pair<const key, long>", scope: {STD}, file: !1, line: 7, size: {8 * entry(key, value)}, elements: !125)
!121 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "{of}", scope: {STD}, file: !1, line: 7, size: 8, elements: !61)
!122 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "{less}", scope: {scope}, file: !1, line: 7, size: 8, elements: !61, templateParams: !123)
!123 = !{{!124}}
!124 = !DITemplateTypeParameter(name: "_Tp", type: {compared or key})
!125 = !{{!126, !127}}
!126 = !DIDerivedType(tag: DW_TAG_member, name: "first", scope: !120, file: !1, line: 7, baseType: {key}, size: {8 * SIZES[key]})
!127 = !DIDerivedType(tag: DW_TAG_member, name: "second", scope: !120, file: !1, line: 7, baseType: {value}, size: {8 * SIZES[value]}, offset: {8 * (entry(key, value) - SIZES[value])})
!128 = !{{!129}}
!129 = !DIDerivedType(tag: DW_TAG_member, name: "_M_impl", scope: !113, file: !1, line: 7, baseType: {WIDE}, size: 64, offset: 64)
"""


def entry(key: str, value: str = LONG) -> int:
    return (SIZES[key] + 7) // 8 * 8 + SIZES[value]


def put(b: Buffer, at: int, n: int, size: int = 8) -> None:
    b.data[at:at + size] = list((n % (1 << 8 * size)).to_bytes(size, "little"))


def with_map(case: Case, key: str, keys: Sequence[Word]) -> int:
    """Add a map with these keys in the order in which it is walked, and say which buffer it is."""
    first = len(case.buffers)
    head = Buffer("n", 8, [0] * 48)
    case.buffers.append(head)
    for n, word in enumerate(keys, first + 1):
        b = Buffer("n", 16, [0] * (NODE_LINKS + entry(key)))
        case.buffers.append(b)
        if isinstance(word, bytes):
            put(b, NODE_LINKS + 8, len(word))
            # A short string is in the object itself, and a long one in a block of its own.
            if len(word) < 16:
                b.data[NODE_LINKS + 16:NODE_LINKS + 16 + len(word)] = list(word)
                b.links[NODE_LINKS] = (n, NODE_LINKS + 16)
            else:
                put(b, NODE_LINKS + 16, len(word))
                b.links[NODE_LINKS] = (first + 1 + len(keys), 0)
        elif word is None:
            b.data[NODE_LINKS + SIZES[key] - 1] = None
        else:
            put(b, NODE_LINKS, word, SIZES[key])
    case.buffers += [Buffer("n", 16, [*word, 0]) for word in keys if isinstance(word, bytes) and len(word) > 15]

    def tree(low: int, high: int, up: tuple[int, int]) -> tuple[int, int] | None:
        if low >= high:
            return None
        n = (low + high) // 2
        links = case.buffers[n].links
        links[8] = up
        links.update({at: child for at, child in ((16, tree(low, n, (n, 0))), (24, tree(n + 1, high, (n, 0)))) if child})
        return n, 0

    nodes = range(first + 1, first + 1 + len(keys))
    root = tree(nodes.start, nodes.stop, (first, 8))
    head.links = {24: (nodes[0], 0), 32: (nodes[-1], 0)} if root else {24: (first, 8), 32: (first, 8)}
    if root:
        head.links[16] = root
    put(head, 40, len(keys))
    return first


def judged(tmp: Path, keys: Sequence[Word], *needs: str, key: str = NUMBER, given: str = "v", change: Any = None,
           **types: Any) -> bool | None:
    """What the check says about a call of ``item`` with a map of these keys as ``given``."""
    runner = comparer(tmp, ir=typed(key, **types))
    start = Entry("item", (UNIT, "item"), Scene.of(*needs, parameters=PARAMETERS, result="Unit").statement(NO_UB))
    plan = C.planned(runner, start, 1, 1)
    known, case = C.Typed.of(runner, start, plan.translated), plan.cases[0]
    n = with_map(case, key, keys)
    names = [name for name, _, _ in PARAMETERS]
    case.args[names.index(given)] = ("p", n, 0)
    if given != "v":
        case.args[names.index("v")] = ("n", 0, 0)
    if change:
        change(case.buffers[n:])
    return ascending(Attempt(known.types, known.rows, stated.read(start.statement, start.space), case, (),
                             random.Random(0), known.held))


@pytest.mark.parametrize("key, keys, expected", [
    (NUMBER, [-2, 5, 9], True), (NUMBER, [5, -2, 9], False), (NUMBER, [5, 5], False), (NUMBER, [1, 3, 2, 4], False),
    (WIDE, [5, 1 << 63], True), (TINY, [7, 200], True), (FLAG, [0, 1], True), (FLAG, [0, 2], None),
    (NUMBER, [1, None, 3], None),
    (TEXT, [b"", b"a", b"a\x00", b"ab", b"b"], True), (TEXT, [b"b", b"a"], False), (TEXT, [b"a", b"\xc3\xa4"], True),
    (TEXT, [b"a rather long name", b"b"], True), (TEXT, [b"b", b"a rather long name"], False),
    (MODE, [3, 9], None), (PLACE, [3, 9], None)])
def test_only_keys_in_the_order_of_a_known_type_are_possible(tmp_path: Path, key: str, keys: list[Word],
                                                             expected: bool | None) -> None:
    assert judged(tmp_path, keys, f"map(v, {entry(key)})", key=key) is expected


@pytest.mark.parametrize("types", [
    {"less": "greater<key>"}, {"less": "ci_less"}, {"scope": "!109"}, {"compared": WIDE}, {"of": "other<item>"}],
    ids=["greater", "ci_less", "not of std", "less of another type", "another key"])
def test_the_order_of_another_comparison_is_unknown(tmp_path: Path, types: dict[str, str]) -> None:
    assert judged(tmp_path / "two", [1, 2], "map(v, 16)", **types) is None
    assert judged(tmp_path / "one", [1], "map(v, 16)", **types) is True, "a single key has no order"


def test_a_transparent_comparison_and_a_set_have_the_default_order(tmp_path: Path) -> None:
    assert judged(tmp_path / "ordered", [1, 2], "map(v, 16)", less="less<void>", of="_Identity<key>") is True
    assert judged(tmp_path / "swapped", [2, 1], "map(v, 16)", less="less<void>") is False


def test_a_map_that_only_its_type_shows_counts_when_it_is_out_of_order(tmp_path: Path) -> None:
    assert judged(tmp_path / "swapped", [2, 1]) is False
    assert judged(tmp_path / "ordered", [1, 2]) is None, "the statement names no map"
    assert judged(tmp_path / "other", [2, 1], less="ci_less") is None


def test_a_map_without_a_type_is_known_only_when_it_has_no_order(tmp_path: Path) -> None:
    assert judged(tmp_path / "two", [1, 2], "map(text, 16)", given="text") is None
    assert judged(tmp_path / "none", [], "map(text, 16)", given="text") is True
    assert judged(tmp_path / "size", [1, 2], "map(v, 24)") is None, "the type has another entry size"
    assert judged(tmp_path / "null", [2, 1], "text = null \\/ map(text, 16)", less="ci_less") is None


def broken(at: int, to: tuple[int, int]) -> Any:
    def change(buffers: list[Buffer]) -> None:
        buffers[2].links[at] = to
    return change


@pytest.mark.parametrize("change", [
    broken(8, (0, 0)), broken(16, (0, 0)), lambda b: put(b[0], 40, 4), lambda b: b[0].links.pop(24),
    lambda b: b[3].data.append(0), lambda b: b[3].data.__setitem__(16, None)],
    ids=["parent", "child", "count", "first", "node size", "unset link"])
def test_nothing_is_said_about_nodes_that_are_no_tree(tmp_path: Path, change: Any) -> None:
    assert judged(tmp_path, [1, 2, 3], "map(v, 16)", change=change) is None


def test_colors_do_not_matter_for_the_order(tmp_path: Path) -> None:
    assert judged(tmp_path, [1, 2, 3], "map(v, 16)", change=lambda b: put(b[1], 0, 7, 4)) is True


@pytest.mark.parametrize("need, size, places", [
    ("map(v, 16)", 16, [0]), ("apart(map(v, 16), string(s))", 16, [0]),
    ("every(i, 3, map(v + 48 * i, 16))", 16, [0, 48, 96]), ("each(i, n.toNat, map(v + 48 * i, 64))", 64, [0, 48]),
    ("map(v, 40) /\\ each(i, u64(v + 40), string(entry(v, 40, i)))", 40, [0]),
    ("every(i, 2, every(j, 2, map(v + 96 * i + 48 * j, 16)))", 16, [0, 48, 96, 144]),
    ("total(i, 2, u64(entry(v + 48 * i, 16, 0))) < 9", 16, [0, 48]),
    ("each(i, u64(v), map(v + 48 * i, 16))", 16, None)])
def test_each_map_of_a_condition_is_found(tmp_path: Path, need: str, size: int, places: list[int] | None) -> None:
    """Also when the search cannot aim at the condition itself."""
    runner = comparer(tmp_path, ir=typed())
    start = Entry("item", (UNIT, "item"), Scene.of(need, parameters=PARAMETERS, result="Unit").statement(NO_UB))
    known, said = C.Typed.of(runner, start, C.planned(runner, start, 1, 1).translated), stated.read(start.statement, start.space)
    case = Case([Buffer("n", 8, [0xff] * 8 + [0] * 184)], [("n", 0, 0), ("n", 0, 0), ("i", 2, 0), ("n", 0, 0), ("p", 0, 0)])
    input_ = Attempt(known.types, known.rows, said, case, (), random.Random(0), known.held)
    assert said.maps and {one.size for one in said.maps} == {size}
    if places is None:
        with pytest.raises(stated.Unreadable, match="too many places"):
            list(said.maps[0].places(input_.value))
    else:
        assert {p for one in said.maps for p in one.places(input_.value)} == {(0, at) for at in places}


# -- how the search builds them


@pytest.mark.parametrize("count", [0, 1, 2, 3, 4, 6, 7, 8, 11, 15, 20])
def test_nodes_are_linked_as_a_valid_map(count: int) -> None:
    case = Case()
    p = (with_map(case, NUMBER, [9] * 20), 0)
    chosen = [n for n in range(p[0] + 1, p[0] + 21)][::-1][:count]
    link_up(p, chosen, case.buffers.__getitem__)
    assert valid(case, p, 16) == chosen


@pytest.mark.parametrize("change", [
    lambda b: put(b[0], 8, 1, 4), lambda b: put(b[2], 0, 0, 4), lambda b: put(b[1], 0, 0, 4), lambda b: put(b[3], 0, 2, 4),
    lambda b: setattr(b[1], "kind", "m"), lambda b: setattr(b[1], "align", 32), lambda b: setattr(b[0], "align", 4),
    broken(24, (0, 0)), lambda b: b[1].data.__setitem__(2, None)],
    ids=["header", "red root", "one side", "color", "malloc", "alignment", "map alignment", "child", "unset color"])
def test_a_map_with_one_wrong_part_is_not_valid(change: Any) -> None:
    case = Case()
    p = (with_map(case, NUMBER, [1, 2, 3]), 0)
    link_up(p, range(p[0] + 1, p[0] + 4), case.buffers.__getitem__)
    assert valid(case, p, 16) == [1, 2, 3] and valid(case, p, 24) is None
    change(case.buffers)
    assert valid(case, p, 16) is None


def test_two_red_nodes_in_a_row_are_not_valid() -> None:
    case = Case()
    p = (with_map(case, NUMBER, [1, 2, 3, 4]), 0)
    link_up(p, range(1, 5), case.buffers.__getitem__)
    lowest = next(b for b in case.buffers[1:] if number_in(b, 0, 4) == 0)
    above = case.buffers[lowest.links[8][0]]
    sibling = [case.buffers[to[0]] for at in (16, 24) if (to := case.buffers[above.links[8][0]].links.get(at))]
    for b in sibling:
        put(b, 0, 0, 4)
    assert valid(case, p, 16) is None


def number_in(b: Buffer, at: int, size: int) -> int:
    return int.from_bytes(bytes(b.data[at:at + size]), "little")  # type: ignore[arg-type]


def entries(case: Case, size: int = 16) -> list[Buffer] | None:
    """The nodes of ``v`` in order, if it is a valid map."""
    kind, to, off = case.args[V]
    found = valid(case, (to, off), size) if kind == "p" else None
    return found and [case.buffers[b] for b in found]


def each(rows: list[Buffer] | None, met: Callable[[Buffer], bool]) -> bool:
    return len(rows or ()) > 1 and all(map(met, rows or ()))


def texts(case: Case, *at: int) -> list[tuple[bytes | None, ...]]:
    return [tuple(text_at(case, (b, NODE_LINKS + k)) for k in at) for b in nodes(case, case.args[V][1:], 64) or ()]


COUNT = "u64(v + 40)"
MAPS: tuple[tuple[str, dict[str, str], Callable[[Case], bool]], ...] = (
    (f"map(v, 16) /\\ 5 <= {COUNT}", {}, lambda c: len(entries(c) or ()) >= 5),
    (f"map(v, 16) /\\ {COUNT} = 40", {}, lambda c: len(entries(c) or ()) == 40),
    (f"map(v, 16) /\\ {COUNT} = 0", {}, lambda c: entries(c) == []),
    (f"map(v, 16) /\\ 1 <= {COUNT} /\\ {COUNT} < 3", {}, lambda c: len(entries(c) or ()) in (1, 2)),
    (f"map(v, 16) /\\ 2 <= {COUNT} /\\ each(i, {COUNT}, 1 <= u64(entry(v, 16, i) + 8) /\\ u64(entry(v, 16, i) + 8) < 9)", {},
     lambda c: each(entries(c), lambda b: 1 <= number_in(b, 40, 8) < 9)),
    (f"map(v, 16) /\\ 2 <= {COUNT} /\\ !(each(i, {COUNT}, u64(entry(v, 16, i) + 8) != 77))", {},
     lambda c: any(number_in(b, 40, 8) == 77 for b in entries(c) or ())),
    (f"map(v, 16) /\\ 3 <= {COUNT} /\\ each(i, {COUNT}, each(j, {COUNT}, i != j -> u64(entry(v, 16, i) + 8) = u64(entry(v, 16, j) + 8)))",
     {}, lambda c: each(rows := entries(c), lambda b: len(rows or ()) > 2 and b.data[40:48] == (rows or [])[0].data[40:48])),
    (f"map(v, 16) /\\ 2 <= {COUNT} /\\ each(i, {COUNT}, ptr(entry(v, 16, i) + 8) != null /\\ u8(ptr(entry(v, 16, i) + 8)) = 65)",
     {"value": PLACE},
     lambda c: each(entries(c), lambda b: 40 in b.links and c.buffers[(to := b.links[40])[0]].data[to[1]:to[1] + 1] == [65])),
    (f"map(v, 16) /\\ 2 <= {COUNT} /\\ each(i, {COUNT}, u64(entry(v, 16, i) + 8) < 0x7ff0000000000000)", {"value": DOUBLE},
     lambda c: each(entries(c), lambda b: number_in(b, 40, 8) >> 52 < 0x7ff)),
    (f"map(v, 64) /\\ 3 <= {COUNT} /\\ each(i, {COUNT}, text(entry(v, 64, i) + 32) = text(entry(v, 64, i)))",
     {"key": TEXT, "value": TEXT}, lambda c: len(rows := texts(c, 0, 32)) > 2 and all(a is not None and a == b for a, b in rows)),
    (f"map(v, 64) /\\ 3 <= {COUNT} /\\ each(i, {COUNT}, 1 <= u64(entry(v, 64, i) + 8) /\\ u64(entry(v, 64, i) + 40) < 4)",
     {"key": TEXT, "value": TEXT}, lambda c: len(rows := texts(c, 0, 32)) > 2 and all(a and b is not None and len(b) < 4 for a, b in rows)),
)


@pytest.mark.parametrize("condition, types, met", MAPS, ids=[
    "at least five", "many", "empty", "one or two", "limits", "one entry", "pairs", "pointers", "doubles", "equal texts", "lengths"])
def test_changed_maps_meet_a_condition_and_stay_ordered(condition: str, types: dict[str, str], met: Callable[[Case], bool],
                                                        tmp_path: Path) -> None:
    changed, generated = cases(tmp_path, condition, ir=typed(**types))
    before, after = (sum(map(met, found)) for found in (generated, changed))
    assert 40 <= after >= before, (before, after)
    size = entry(types.get("key", NUMBER), types.get("value", LONG))
    keys = [[key_of_node(case, b, types.get("key", NUMBER)) for b in rows]
            for case in (*changed, *generated) if (rows := nodes(case, case.args[V][1:], size))]
    assert len(keys) > 20 and all(row == sorted(set(row)) for row in keys)


def test_a_new_text_leaves_the_layout_that_a_new_walk_finds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recount, own = Attempt.recount, list[bool]()

    def checked(self: Attempt, p: tuple[int, int], n: int) -> bool:
        done = recount(self, p, n)
        if done:
            own.append(self.case.buffers[p[0]].links[p[1] - 8][0] == p[0])
            assert self.layout == Walk(self.types, self.case, self.rows, self.variables).out
        return done

    monkeypatch.setattr(Attempt, "recount", checked)
    cases(tmp_path, f"map(v, 64) /\\ 3 <= {COUNT} /\\ each(i, {COUNT}, text(entry(v, 64, i) + 32) = text(entry(v, 64, i)))",
          count=16, ir=typed(TEXT, value=TEXT))
    assert own.count(True) > 5 and own.count(False) > 5


def key_of_node(case: Case, b: int, key: str) -> Any:
    if key == TEXT:
        return text_at(case, (b, NODE_LINKS))
    return int.from_bytes(bytes(case.buffers[b].data[32:36]), "little", signed=True)  # type: ignore[arg-type]


def test_a_map_with_an_unknown_order_often_has_one_entry(tmp_path: Path) -> None:
    changed, generated = cases(tmp_path, "map(v, 16)", ir=typed(less="ci_less"))
    counts = [len(entries(case) or ()) for case in (*changed, *generated)]
    assert counts.count(1) > 40 and sum(n > 1 for n in counts) > 20


def test_a_grown_map_owns_its_texts(tmp_path: Path) -> None:
    changed, _ = cases(tmp_path, f"map(v, 64) /\\ {COUNT} = 12", ir=typed(TEXT, value=TEXT))
    grown = [case for case in changed if number(case, V, 40) == 12]
    assert len(grown) > 50
    for case in grown:
        found = nodes(case, case.args[V][1:], 64) or []
        outside = [to for b in found for at in (32, 64) if (to := case.buffers[b].links[at][0]) != b]
        assert len(outside) == len(set(outside)) and not set(outside) & set(found)


#: ``std::map<int, long> table;`` and ``std::string title;``. The file has only zeros there.
TABLES = """@table = dso_local global [48 x i8] zeroinitializer, align 8, !dbg !130
@title = dso_local global [32 x i8] zeroinitializer, align 8, !dbg !132

"""
TABLE_TYPES = "".join(f"""
!{n} = !DIGlobalVariableExpression(var: !{n + 1}, expr: !DIExpression())
!{n + 1} = distinct !DIGlobalVariable(name: "{name}", scope: !0, file: !1, line: 3, type: {of}, isLocal: false, isDefinition: true)
""" for n, name, of in ((130, "table", "!110"), (132, "title", "!60")))


def searched(tmp: Path, own: bool, *needs: str, ir: str = "") -> tuple[list[Case], C.Typed, stated.Stated]:
    """Inputs of ``item`` for a statement that names variables of its own file or of another one."""
    ir = ir or typed()
    with_both = ir.replace("define", TABLES + "define", 1) + TABLE_TYPES
    runner = comparer(tmp, ir=with_both if own else ir)
    if not own:
        runner.library.project.add_unit(
            "src/table.c", with_both.partition("define")[0] + "!llvm.dbg.cu" + with_both.partition("!llvm.dbg.cu")[2])
    scene = Scene.of(*needs, parameters=PARAMETERS, result="Unit")
    scene = replace(scene, manifest=replace(scene.manifest, named_variables=(
        ModelVariable("table", "table", "std::map<int, long>", 48, False),
        ModelVariable("title", "title", "std::string", 32, False))))
    start = Entry("item", (UNIT, "item"), scene.statement(NO_UB))
    plan = C.planned(runner, start, 200, 1)
    return plan.cases, C.Typed.of(runner, start, plan.translated), stated.read(start.statement, start.space)


def with_variables(tmp: Path, own: bool, *needs: str) -> tuple[list[Case], Callable[[Case], bool | None]]:
    """The same inputs, and the check of their maps."""
    found, known, said = searched(tmp, own, *needs)
    return found, lambda case: ascending(Attempt(known.types, known.rows, said, case, (), random.Random(0), known.held))


def variable(case: Case, name: str) -> int:
    return next(n for n, b in enumerate(case.buffers) if b.kind == f"g:{name}")


FILES = pytest.mark.parametrize("own", (True, False), ids=("own file", "other file"))


@FILES
def test_the_program_has_set_up_each_map_and_text_of_a_variable(tmp_path: Path, own: bool) -> None:
    found, check = with_variables(tmp_path, own, "u64(variable(table) + 40) \u2264 64", "u64(variable(title) + 8) \u2264 64")
    maps = [nodes(case, (variable(case, "table"), 0), 16) for case in found]
    keys = [[key_of_node(case, b, NUMBER) for b in row or ()] for case, row in zip(found, maps, strict=True)]
    assert all(row == sorted(set(row)) for row in keys) and sum(len(row) > 2 for row in keys) > 30
    # Now and then a byte of an input has no value. No program can start with such a map.
    wrong = [case for case, row in zip(found, maps, strict=True) if row is None]
    assert len(wrong) < 10 and all(check(case) is False for case in wrong)
    assert all(0 in case.buffers[variable(case, "title")].links for case in found)


@FILES
def test_swapped_keys_in_a_variable_are_noticed(tmp_path: Path, own: bool) -> None:
    found, check = with_variables(tmp_path, own, "map(variable(table), 16)")
    case, row = next((case, row) for case in found if len(row := nodes(case, (variable(case, "table"), 0), 16) or []) > 1)
    assert check(case) is True
    a, b = (case.buffers[n].data for n in row[:2])
    a[32:36], b[32:36] = b[32:36], a[32:36]
    assert check(case) is False
    # A pointer of another type that leads to the same map hides nothing.
    case.args[[name for name, _, _ in PARAMETERS].index("text")] = ("p", variable(case, "table"), 0)
    assert check(case) is False


@FILES
def test_a_pointer_to_a_structure_can_lead_to_a_variable(tmp_path: Path, own: bool) -> None:
    found, _ = with_variables(tmp_path, own, "in_variable(v, variable(table)) /\\ u64(v + 40) = 3")
    assert sum(case.args[V] == ("p", variable(case, "table"), 0) and number(case, V, 40) == 3 for case in found) > 30
