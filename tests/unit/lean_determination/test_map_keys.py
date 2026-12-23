"""Which maps of an input a program can build, judged by the order of their keys."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import random
from typing import Any

import pytest

from appsec_review.lean.compare.inputs import NODE_LINKS, Buffer, Case
from appsec_review.lean.determination import counterexample as C
from appsec_review.lean.determination import stated
from appsec_review.lean.determination.counterexample import Entry
from appsec_review.lean.determination.map_keys import ascending
from appsec_review.lean.determination.repair import Attempt
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_counterexample import UNIT, comparer
from tests.unit.lean_determination.test_repair import IR, PARAMETERS

STD = "!100"
NUMBER, FLAG, MODE, TEXT = "!16", "!17", "!54", "!60"
WIDE, TINY, PLACE = "!101", "!102", "!31"
SIZES = {NUMBER: 4, FLAG: 1, MODE: 4, TEXT: 32, WIDE: 8, TINY: 1, PLACE: 8}
Word = int | bytes | None


def typed(key: str = NUMBER, less: str = "less<key>", *, scope: str = STD, of: str = "_Select1st<item>",
          compared: str = "") -> str:
    """``item`` with a ``std::map`` from ``key`` to eight bytes in the place of its vector."""
    return IR.replace('!60 = distinct !DICompositeType(', f'!60 = distinct !DICompositeType(scope: {STD}, ').replace(
        "!33 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !70", "!33 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !110") + f"""
{STD} = !DINamespace(name: "std", scope: null)
{WIDE} = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
{TINY} = !DIBasicType(name: "char8_t", size: 8, encoding: DW_ATE_UTF)
!109 = !DINamespace(name: "detail", scope: null)
!110 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "map<key, item>", scope: {STD}, file: !1, line: 7, size: 384, elements: !111)
!111 = !{{!112}}
!112 = !DIDerivedType(tag: DW_TAG_member, name: "_M_t", scope: !110, file: !1, line: 7, baseType: !113, size: 384)
!113 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "_Rb_tree<key, item, first, less>", scope: {STD}, file: !1, line: 7, size: 384, elements: !61, templateParams: !114)
!114 = !{{!115, !116, !117, !118}}
!115 = !DITemplateTypeParameter(name: "_Key", type: {key})
!116 = !DITemplateTypeParameter(name: "_Val", type: !120)
!117 = !DITemplateTypeParameter(name: "_KeyOfValue", type: !121)
!118 = !DITemplateTypeParameter(name: "_Compare", type: !122)
!120 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "pair<const key, long>", scope: {STD}, file: !1, line: 7, size: {8 * entry(key)}, elements: !125)
!121 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "{of}", scope: {STD}, file: !1, line: 7, size: 8, elements: !61)
!122 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "{less}", scope: {scope}, file: !1, line: 7, size: 8, elements: !61, templateParams: !123)
!123 = !{{!124}}
!124 = !DITemplateTypeParameter(name: "_Tp", type: {compared or key})
!125 = !{{!126, !127}}
!126 = !DIDerivedType(tag: DW_TAG_member, name: "first", scope: !120, file: !1, line: 7, baseType: {key}, size: {8 * SIZES[key]})
!127 = !DIDerivedType(tag: DW_TAG_member, name: "second", scope: !120, file: !1, line: 7, baseType: !14, size: 64, offset: {8 * entry(key) - 64})
"""


def entry(key: str) -> int:
    return (SIZES[key] + 7) // 8 * 8 + 8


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
