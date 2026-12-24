"""Which inputs have a library object in a variable that no program is known to have like that."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.compare.inputs import NODE_LINKS, Buffer, Case
from appsec_review.lean.compare.variables import Variable
from appsec_review.lean.determination.layout import Types
from appsec_review.lean.determination.map_keys import link_up
from appsec_review.lean.determination.set_up import unproven
from appsec_review.lean.extract.llir import PTR, Module, Type
from appsec_review.lean.extract.statics import Storage
from tests.unit.lean_determination.test_map_keys import FILES, searched, typed, variable

Member = tuple[str, int, int] | tuple[str, int, int, str]
TEXT_NAME = "basic_string<char, std::char_traits<char>, std::allocator<char> >"
#: The start of an object of ``Shape``, and of ``Disc``, which is derived from it.
SHAPE, DISC = {0: ("g:_ZTV5Shape", 16)}, {0: ("g:_ZTV4Disc@shape.cpp", 16)}


class File:
    """The debug types of one source file."""

    def __init__(self) -> None:
        self.rows: list[str] = []
        self.std = self.row('!DINamespace(name: "std", scope: null)')
        self.game = self.row('!DINamespace(name: "game", scope: null)')
        self.int = self.row('!DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)')
        self.long = self.row('!DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)')
        self.bool = self.row('!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)')
        self.sizes = {self.int: 4, self.long: 8, self.bool: 1}

    def row(self, text: str) -> int:
        self.rows.append(text)
        return len(self.rows)

    def pointer(self, to: int) -> int:
        n = self.row(f"!DIDerivedType(tag: DW_TAG_pointer_type, baseType: !{to}, size: 64)")
        self.sizes[n] = 8
        return n

    def array(self, of: int, count: int) -> int:
        each = self.row(f"!{{!{self.row(f'!DISubrange(count: {count})')}}}")
        n = self.row(f"!DICompositeType(tag: DW_TAG_array_type, baseType: !{of}, size: {8 * count * self.sizes[of]}, elements: !{each})")
        self.sizes[n] = count * self.sizes[of]
        return n

    def type(self, name: str, size: int, *members: Member, of: Sequence[int] = (), scope: int | None = None,
             tag: str = "class", identifier: str = "", declared: bool = False) -> int:
        """A class with members ``(name, type, offset)``. A fourth part says that one is a base class.

        A class that is only declared still has a size if the file knows it, like ``std::string`` with clang.
        """
        rows = [self.row(f'!DIDerivedType(tag: {(*m, "DW_TAG_member")[3]}, name: "{m[0]}", baseType: !{m[1]}, '
                         f"size: {8 * self.sizes[m[1]]}, offset: {8 * m[2]})") for m in members]
        given = [self.row(f'!DITemplateTypeParameter(name: "_T", type: !{t})') for t in of]
        lists = [self.row(f"!{{{', '.join(f'!{n}' for n in ns)}}}") for ns in (rows, given)]
        n = self.row(f'distinct !DICompositeType(tag: DW_TAG_{tag}_type, name: "{name}", scope: !{scope or self.game}, '
                     + (f"size: {8 * size}, " if size else "")
                     + (f"elements: !{lists[0]}, " if not declared else "flags: DIFlagFwdDecl, ")
                     + f'templateParams: !{lists[1]}, identifier: "{identifier}")')
        self.sizes[n] = size
        return n

    def library(self, name: str, size: int, *members: Member, of: Sequence[int] = (), declared: bool = False) -> int:
        return self.type(name, size, *members, of=of, scope=self.std, declared=declared)

    @property
    def text(self) -> int:
        return self.library(TEXT_NAME, 32, ("_M_string_length", self.long, 8))

    @property
    def types(self) -> Types:
        return Types(Module("\n".join(f"!{n} = {row}" for n, row in enumerate(self.rows, 1))))


def word(*numbers: int, size: int = 8) -> list[int | None]:
    return [x for n in numbers for x in n.to_bytes(size, "little")]


def held(size: int, links: Any = None, **at: Any) -> Buffer:
    """The contents of the variable ``x``: zeros, except for the bytes from ``_N`` on."""
    b = Buffer("g:x", 8, [0] * size, dict(links or {}))
    for name, data in at.items():
        b.data[int(name[1:]):int(name[1:]) + len(data)] = data
    return b


def block(data: Any, links: Any = None, kind: str = "n", align: int = 16) -> Buffer:
    return Buffer(kind, align, list(data), dict(links or {}))


def judged(file: File, of: int | None, *buffers: Buffer, others: Sequence[File] = (), llvm: Type = ("int", 8),
           name: str = "x", args: Any = ()) -> tuple[str, ...]:
    """What is wrong with the first buffer, the variable ``x`` of type ``of``, without the name of the variable."""
    types = file.types
    x = Variable(Storage(name, 8, len(buffers[0].data), False, "game.cpp", name), types.module, of, llvm, None)
    buffers[0].kind = x.kind
    found = unproven(Case(list(buffers), list(args)), (types, *(o.types for o in others)), {} if of is None else {x.kind: of}, (x,))
    assert all(row.startswith(f"{name}: ") for row in found)
    return tuple(row.removeprefix(f"{name}: ") for row in found)


# -- library types


@pytest.mark.parametrize("name", [
    "unordered_map<int, int>", "unordered_set<int>", "list<int>", "deque<int>", "vector<bool, std::allocator<bool> >",
    "variant<int, long>", "mersenne_twister_engine<unsigned long>", "basic_ostream<char>", "basic_string<wchar_t>",
    "basic_regex<char>", "locale"])
def test_a_library_type_without_a_check_never_passes(name: str) -> None:
    file = File()
    of = file.library(name, 32, ("_M_count", file.long, 0))
    assert judged(file, of, held(32)) == (f"std::{name}",)
    assert judged(file, file.type("Server", 40, ("rows", of, 8)), held(40)) == (f"std::{name}",)
    assert judged(file, file.pointer(of), held(8, {0: (1, 0)}), block([0] * 32)) == (f"std::{name}",)
    assert judged(file, file.pointer(of), held(8)) == (), "a pointer that leads nowhere has no object"
    assert judged(file, file.type(name, 32, ("_M_count", file.long, 0)), held(32)) == (), "a class of the target"


@pytest.mark.parametrize("name", ["shared_ptr<int>", "function<void ()>", "mutex"])
def test_of_some_library_types_only_the_empty_object_passes(name: str) -> None:
    file = File()
    of = file.library(name, 16, ("_M_ptr", file.pointer(file.int), 0), ("_M_more", file.long, 8))
    assert judged(file, of, held(16)) == ()
    for used in (held(16, _8=[1]), held(16, {0: (1, 0)}), held(16, _8=[None])):
        assert judged(file, of, used, block([0] * 4)) == (f"std::{name}",)


@pytest.mark.parametrize("ok, buffers", [
    (True, [held(32, {0: (0, 16)}, _8=word(3), _16=b"abc")]),
    (True, [held(32, {0: (0, 16)}, _8=word(0), _17=[None] * 15)]),
    (True, [held(32, {0: (1, 0)}, _8=word(2, 20)), block([*b"ab", 0, *[None] * 18])]),
    (False, [held(32)]),
    (False, [held(32, {0: (0, 16)}, _8=word(3), _16=b"abcd")]),
    (False, [held(32, {0: (0, 16)}, _8=word(3), _16=[97, None])]),
    (False, [held(32, {0: (0, 16)}, _8=[3, None])]),
    (False, [held(32, {0: (0, 16)}, _8=word(16), _16=b"0123456789abcdef")]),
    (False, [held(32, {0: (1, 0)}, _8=word(21, 20)), block([*b"a" * 21, 0])]),
    (False, [held(32, {0: (1, 0)}, _8=word(2, 20)), block([97] * 21)]),
    (False, [held(32, {0: (1, 0)}, _8=word(2, 40)), block([*b"ab", 0, *[0] * 18])]),
    (False, [held(32, {0: (1, 0)}, _8=word(2, 20)), block([0] * 21, kind="p")]),
], ids=["inside", "empty", "block", "zeros", "no zero after it", "unset text", "unset length", "too long inside",
        "longer than the room", "no zero in the block", "more room than the block", "another kind of block"])
def test_only_a_string_that_was_set_up_passes(ok: bool, buffers: list[Buffer]) -> None:
    file = File()
    assert judged(file, file.text, *buffers) == (() if ok else (f"std::{TEXT_NAME}",))


@pytest.mark.parametrize("ok, buffers", [
    (True, [held(24)]),
    (True, [held(24, {0: (1, 0), 8: (1, 8), 16: (1, 12)}), block([*word(5, 6, size=4), *[None] * 4])]),
    (False, [held(24, {0: (1, 0), 8: (1, 8), 16: (1, 12)}), block([*word(5, 6, size=4), 0, 0, 0, 0], kind="p")]),
    (False, [held(24, {0: (1, 0), 8: (1, 8), 16: (1, 12)}), block([*word(5, size=4), None, 0, 0, 0, 0, 0, 0, 0])]),
    (False, [held(24, {0: (1, 0), 8: (1, 6), 16: (1, 12)}), block([0] * 12)]),
    (False, [held(24, {0: (1, 0), 8: (1, 12), 16: (1, 8)}), block([0] * 12)]),
    (False, [held(24, {0: (1, 0), 8: (2, 4), 16: (1, 12)}), block([0] * 12), block([0] * 12)]),
    (False, [held(24, {0: (1, 0)}), block([0] * 12)]),
], ids=["empty", "numbers", "another kind of block", "unset number", "half an element", "end after the room", "two blocks", "no end"])
def test_only_a_vector_that_was_set_up_passes(ok: bool, buffers: list[Buffer]) -> None:
    file = File()
    of = file.library("vector<int>", 24, ("_M_start", file.long, 0), of=(file.int,))
    assert judged(file, of, *buffers) == (() if ok else ("std::vector<int>",))


def test_each_element_of_a_vector_has_to_pass() -> None:
    file = File()
    of = file.library("vector<string>", 24, ("_M_start", file.long, 0), of=(file.text,))
    head = held(24, {0: (1, 0), 8: (1, 64), 16: (1, 96)})
    assert judged(file, of, head, block([0] * 96, {0: (1, 16), 32: (1, 48)})) == ()
    assert judged(file, of, head, block([0] * 96, {0: (1, 16)})) == (f"std::{TEXT_NAME}",)


def tree_of(file: File, value: int, size: int) -> int:
    key = file.int
    item = file.library("pair<const int, value>", 8 + size, ("first", key, 0), ("second", value, 8))
    first, less = file.library("_Select1st<item>", 1), file.library("less<int>", 1, of=(key,))
    inner = file.library("_Rb_tree<int, item, first, less>", 48, ("_M_impl", file.long, 0), of=(key, item, first, less))
    return file.library("map<int, value>", 48, ("_M_t", inner, 0))


@pytest.mark.parametrize("change, ok", [
    (None, True), (lambda b: b[1].data.__setitem__(16, None), False), (lambda b: b[2].data.__setitem__(NODE_LINKS, 9), False),
    (lambda b: b[2].data.__setitem__(NODE_LINKS, None), False), (lambda b: b[0].links.pop(24), False),
    (lambda b: b[3].data.__setitem__(0, 7), False), (lambda b: b[1].data.__setitem__(NODE_LINKS + 8, None), False),
], ids=["set up", "unset link", "keys out of order", "unset key", "no first entry", "color", "unset value"])
def test_only_a_map_that_was_set_up_passes(change: Callable[[list[Buffer]], object] | None, ok: bool) -> None:
    file = File()
    nodes = [block([0] * NODE_LINKS + word(k, 7)) for k in (1, 2, 3)]
    case = Case([held(48), *nodes])
    link_up((0, 0), (1, 2, 3), lambda b: case.buffers[b])
    if change is not None:
        change(case.buffers)
    assert (judged(file, tree_of(file, file.long, 8), *case.buffers) == ()) is ok


def test_a_map_of_zeros_does_not_pass_and_an_empty_one_does() -> None:
    file = File()
    of = tree_of(file, file.long, 8)
    assert judged(file, of, held(48)) == ("std::_Rb_tree<int, item, first, less>",)
    assert judged(file, of, held(48, {24: (0, 8), 32: (0, 8)})) == ()


@pytest.mark.parametrize("engaged, value, wrong", [
    (0, None, None), (1, 5, None), (1, None, "a library object with a member that was never set"),
    (None, 5, "std::_Optional_payload_base<int>"), (2, 5, "std::_Optional_payload_base<int>")])
def test_an_optional_says_itself_whether_its_value_counts(engaged: int | None, value: int | None, wrong: str | None) -> None:
    file = File()
    inner = file.library("_Optional_payload_base<int>", 8, ("_M_payload", file.int, 0), ("_M_engaged", file.bool, 4), of=(file.int,))
    of = file.library("optional<int>", 8, ("_M_payload", inner, 0))
    assert judged(file, of, held(8, _0=[value], _4=[engaged])) == ((wrong,) if wrong else ())


def test_the_members_of_a_library_object_have_a_value() -> None:
    file = File()
    pair = file.library("pair<int, bool>", 8, ("first", file.int, 0), ("second", file.bool, 4))
    never = ("a library object with a member that was never set",)
    assert judged(file, pair, held(8, _4=[1])) == ()
    assert judged(file, pair, held(8, _1=[None])) == judged(file, pair, held(8, _4=[2])) == never
    of = file.library("array<int, 2>", 8, ("_M_elems", file.array(file.int, 2), 0))
    assert judged(file, of, held(8, _1=[None])) == (), "an array leaves its elements unset"
    assert judged(file, file.type("Point", 8, ("x", file.int, 0)), held(8, _1=[None])) == (), "so does a class of the target"


@pytest.mark.parametrize("function", [False, True])
def test_a_smart_pointer_passes_unless_a_function_releases_the_object(function: bool) -> None:
    file = File()
    to = file.pointer(file.int)
    release = file.pointer(file.long) if function else file.library("default_delete<int>", 1)
    of = file.library("unique_ptr<int>", 8, ("_M_t", to, 0), of=(file.int, release))
    assert judged(file, of, held(8)) == (("std::unique_ptr<int>",) if function else ())


def test_no_two_library_objects_own_the_same_block() -> None:
    file = File()
    of = file.array(file.text, 2)
    buffers = [held(64, {0: (1, 0), 32: (1, 0)}, _8=word(2, 20), _40=word(2, 20)), block([*b"ab", 0, *[0] * 18])]
    assert judged(file, of, *buffers) == (f"std::{TEXT_NAME}",)
    buffers[0].links[32] = (2, 0)
    assert judged(file, of, *buffers, block([*b"ab", 0, *[0] * 18])) == ()


# -- classes of the target and what leads to a library object


def test_every_alternative_of_a_union_has_to_pass() -> None:
    file = File()
    of = file.type("Value", 32, ("number", file.long, 0), ("text", file.text, 0), tag="union")
    assert judged(file, of, held(32, _0=word(5))) == (f"std::{TEXT_NAME}",)
    assert judged(file, of, held(32, {0: (0, 16)})) == ()


def test_the_virtual_table_says_which_class_an_object_has() -> None:
    file, other = File(), File()
    table = file.pointer(file.long)
    shape = file.type("Shape", 8, ("_vptr$Shape", table, 0), identifier="_ZTS5Shape")
    base = other.type("Shape", 8, ("_vptr$Shape", other.pointer(other.long), 0), identifier="_ZTS5Shape")
    other.type("Disc", 40, ("Shape", base, 0, "DW_TAG_inheritance"), ("name", other.library("list<int>", 32, ("n", other.int, 0)), 8),
               identifier="_ZTS4Disc")
    of = file.pointer(shape)
    lead = held(8, {0: (1, 0)})
    assert judged(file, of, lead, block([0] * 8, SHAPE), others=[other]) == ()
    assert judged(file, of, lead, block([0] * 40, DISC), others=[other]) == ("std::list<int>",)
    assert judged(file, of, lead, block([0] * 40, DISC)) == ("an object of an unknown class where Shape is expected",)


def test_a_class_that_is_only_declared_is_looked_up_in_the_other_files() -> None:
    file, other = File(), File()
    of = file.pointer(file.type("Index", 0, declared=True, identifier="_ZTS5Index"))
    other.type("Index", 32, ("rows", other.library("list<int>", 32, ("n", other.int, 0)), 0), identifier="_ZTS5Index")
    buffers = [held(8, {0: (1, 0)}), block([0] * 64)]
    assert judged(file, of, *buffers, others=[other]) == ("std::list<int>",)
    assert judged(file, of, *buffers) == (), "no code of the model knows what is in it"
    stream = file.pointer(file.library("basic_ostream<char>", 0, declared=True))
    assert judged(file, stream, *buffers) == ("std::basic_ostream<char>",)


def test_a_string_is_checked_although_the_file_only_declares_it() -> None:
    file = File()
    text = file.library(TEXT_NAME, 32, declared=True)
    assert judged(file, text, held(32, {0: (0, 16)})) == ()
    assert judged(file, text, held(32)) == (f"std::{TEXT_NAME}",)
    assert judged(file, file.type("Session", 40, ("id", file.long, 0), ("name", text, 8)), held(40, {8: (0, 24)})) == ()
    assert judged(file, file.pointer(text), held(8, {0: (1, 0)}), block([0] * 32)) == (f"std::{TEXT_NAME}",)
    assert judged(file, file.library("list<int>", 24, declared=True), held(24)) == ("std::list<int>",)


def test_a_class_whose_contents_the_file_leaves_out_is_looked_up_or_reported() -> None:
    file, other = File(), File()
    index = file.type("Index", 32, declared=True, identifier="_ZTS5Index")
    other.type("Index", 32, ("rows", other.int, 0), identifier="_ZTS5Index")
    value, reported = held(32), ("Index, which the build only declares",)
    assert judged(file, index, value, others=[other]) == ()
    assert judged(file, index, value) == reported
    assert judged(file, file.array(index, 2), held(64)) == reported
    assert judged(file, file.pointer(index), held(8, {0: (1, 0)}), block([0] * 32)) == reported
    assert judged(file, file.pointer(index), held(8, {0: (1, 0)}), block([0] * 32), others=[other]) == ()


def test_a_pointer_into_too_few_bytes_leads_to_no_whole_object() -> None:
    file = File()
    of = file.pointer(file.type("Session", 40, ("name", file.text, 8)))
    assert judged(file, of, held(8, {0: (1, 0)}), block([0] * 16)) == ("a part of Session",)
    assert judged(file, of, held(8, {0: (1, 16)}), block([0] * 16)) == (), "past the end there is nothing"
    two = block([0] * 80, {8: (1, 24)})
    assert judged(file, of, held(8, {0: (1, 0)}), two) == (f"std::{TEXT_NAME}",), "the second one has no text"


def test_objects_that_lead_to_each_other_are_read_once() -> None:
    file = File()
    node = file.type("Node", 40, ("next", file.long, 0), ("name", file.text, 8))
    file.rows[node - 1], pointer = file.rows[node - 1], file.pointer(node)
    file.rows = [row.replace(f'name: "next", baseType: !{file.long}', f'name: "next", baseType: !{pointer}') for row in file.rows]
    assert judged(file, pointer, held(8, {0: (1, 0)}), block([0] * 40, {0: (1, 0), 8: (1, 24)})) == ()


# -- variables


@pytest.mark.parametrize("guard, lead, ok", [(0, False, True), (1, False, False), (0, True, False)],
                         ids=["constructed in the call", "constructed before", "reached another way"])
def test_a_static_variable_of_a_function_counts_once_its_constructor_ran(guard: int, lead: bool, ok: bool) -> None:
    file = File()
    of = file.library("list<int>", 32, ("n", file.long, 0))
    buffers = [held(32), Buffer("g:_ZGVZ5indexvE4rows", 8, [guard, *[0] * 7])]
    found = judged(file, of, *buffers, name="_ZZ5indexvE4rows", args=[("p", 0, 0)] if lead else [("i", 0, 0)])
    assert found == (() if ok else ("std::list<int>",))


@pytest.mark.parametrize("name, llvm, ok", [
    ("_ZSt4cerr", ("struct", False, (PTR, ("int", 32))), False), ("table", ("array", 2, ("struct", False, (PTR,))), False),
    ("__libc_single_threaded", ("int", 8), True), ("stderr", PTR, True), ("_ZSt7nothrow", ("struct", False, (("int", 8),)), True),
    ("_ZNSt5ctypeIcE2idE", ("struct", False, (("int", 64),)), True)])
def test_an_object_without_a_type_never_passes(name: str, llvm: Type, ok: bool) -> None:
    found = judged(File(), None, held(16), llvm=llvm, name=name)
    assert found == (() if ok else ("an object of a type that the build does not describe",))


@FILES
def test_the_search_knows_the_types_of_each_variable(tmp_path: Path, own: bool) -> None:
    needs = ("u64(variable(table) + 40) ≤ 64", "u64(variable(title) + 8) ≤ 64")
    built, known, _ = searched(tmp_path / "map", own, *needs)
    wrong = [case for case in built if unproven(case, known.files, known.held, known.found)]
    assert len(wrong) < 20, "only a byte without a value is wrong here"
    assert all(None in case.buffers[variable(case, "table")].data + case.buffers[variable(case, "title")].data
               or any(None in b.data[:NODE_LINKS] for b in case.buffers if b.align == 16) for case in wrong)
    unknown = typed().replace('"_Rb_tree<key, item, first, less>"', '"_List_base<key>"')
    built, known, _ = searched(tmp_path / "list", own, *needs, ir=unknown)
    assert built and all("table: std::_List_base<key>" in unproven(case, known.files, known.held, known.found) for case in built)
