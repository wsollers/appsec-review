"""The keys of each ``std::map`` in an input: whether they are in the order that every program keeps them in, and how
to put them into it.

``map(p, SIZE)`` says nothing about that order, because no access to memory depends on it. An input can
therefore have a map that no program can build, and code that looks something up in it then takes a path that it
never takes in reality. A failure on such an input confirms nothing.

The native run starts from exactly the memory of the case, so the case is what is read here, before the call.
Only the types say how two keys compare. The order is known for the default comparison of whole numbers
and of ``std::string``. A map with fewer than two entries has no order to get wrong, whatever its type is.

A generated map has correct links, but keys in any order and colors that follow no rule. ``arrange`` builds it again
as a program would have it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from random import Random
from typing import TYPE_CHECKING, Any

from ..compare.inputs import NODE_LINKS, Buffer, Case
from ..compare.variables import PREFIX
from ..extract.debuginfo import strip
from .layout import NULL, Pointer, Tree, Types, number_at, pointer
from .stated import Unreadable

if TYPE_CHECKING:
    from .repair import Attempt

#: The bytes of a ``std::map`` itself, and where in it the links to its nodes start.
MAP, HEAD = 48, 8
#: The colors of a node, as they are stored.
RED, BLACK = 0, 1
#: The type that ``std::string`` is an abbreviation of. Other strings compare or are stored in another way.
_STRING = re.compile(r"basic_string<char, std::char_traits<char>, std::allocator<char> ?>")
_SIGNED = {"DW_ATE_signed": True, "DW_ATE_signed_char": True, "DW_ATE_unsigned": False, "DW_ATE_unsigned_char": False,
           "DW_ATE_UTF": False, "DW_ATE_boolean": False}

#: The key at a place of an input, as something that Python orders as the map does, or none if it has no value.
Key = Callable[[Case, Pointer], Any]


def ascending(input_: Attempt) -> bool | None:
    """Whether each map of an input that the statement names has its keys in strictly ascending order.

    ``None`` stands for "not known": the statement names no map, or the place, the type or the keys of one that it
    names cannot be read. A map that only the types lead to counts when its keys are out of order, because no
    program can start with such an input either.
    """
    case, trees = input_.case, input_.trees()
    if any(ordered(types, case, p, tree) is False for p, types, tree in trees):
        return False
    if not input_.said.maps:
        return None
    try:
        named = {(p, one.size) for one in input_.said.maps for p in one.places(input_.value) if p != NULL}
    except (Unreadable, ValueError, IndexError, KeyError, TypeError):
        return None
    return True if all(any(ordered(types, case, p, tree, size) for types, tree in (
        [(types, tree) for at, types, tree in trees if at == p] or [(input_.types, None)])) for p, size in named) else None


def ordered(types: Types, case: Case, p: Pointer, tree: int | None, size: int | None = None) -> bool | None:
    """Whether the keys of the map at ``p`` are strictly ascending. ``tree`` is its ``_Rb_tree`` type, if known.

    ``size`` is what the statement says about the bytes of an entry, and the type has to agree with it. A map in a
    variable is set up before the program calls anything, so there one without correct links is wrong as well.
    """
    _, d = strip(types.module, tree)
    actual = types.size(types.held(d, 1)) if d is not None else None
    found = nodes(case, p, size or actual or 0)
    if found is None:
        return False if actual and p[0] >= 0 and case.buffers[p[0]].kind.startswith(PREFIX) else None
    if len(found) < 2:
        return True
    key = key_of(types, d) if d is not None and actual == (size or actual) else None
    keys = [key(case, (b, NODE_LINKS)) for b in found] if key is not None else [None]
    if any(k is None for k in keys):
        return None
    return all(a < b for a, b in zip(keys, keys[1:], strict=False))


def nodes(case: Case, p: Pointer, size: int) -> list[int] | None:
    """The buffers of a map's nodes in the order of its entries, or none if its links do not make up a tree.

    The colors do not matter here. ``valid`` looks at them.
    """
    room, head, found, met = NODE_LINKS + (size + 7) // 8 * 8, (p[0], p[1] + HEAD), list[int](), {p[0]}

    def link(b: int, at: int) -> Pointer | None:
        buffer = case.buffers[b]
        return pointer(*buffer.links[at]) if at in buffer.links else NULL if number_at(buffer, at, 8) == 0 else None

    def below(at: Pointer | None, up: Pointer) -> bool:
        if at is None or at == NULL:
            return at == NULL
        b = at[0]
        if b < 0 or at[1] or b in met or len(case.buffers[b].data) != room or link(b, 8) != up:
            return False
        met.add(b)
        if not below(link(b, 16), at):
            return False
        found.append(b)
        return below(link(b, 24), at)

    if p[0] < 0 or p[1] < 0 or p[1] + MAP > len(case.buffers[p[0]].data):
        return None
    root, first, last = (link(p[0], p[1] + at) for at in (16, 24, 32))
    if not below(root, head) or number_at(case.buffers[p[0]], p[1] + 40, 8) != len(found):
        return None
    ends = ((found[0], 0), (found[-1], 0)) if found else (head, head)
    return found if (first, last) == ends else None


def valid(case: Case, p: Pointer, size: int) -> list[int] | None:
    """The same buffers, if all of the map is as ``map(p, SIZE)`` asks."""
    found = nodes(case, p, size)
    if found is None:
        return None
    buffers, start = case.buffers, case.buffers[p[0]]
    if start.align % 8 or p[1] % 8 or number_at(start, p[1] + HEAD, 4) != RED:
        return None
    if any(buffers[b].kind != "n" or buffers[b].align != 16 for b in found):
        return None

    def black(to: Any, red: bool) -> int | None:
        """How many black nodes each way down has, or none if they differ or a red node is below another."""
        if to is None:
            return 0
        b = buffers[to[0]]
        color = number_at(b, 0, 4)
        if color not in (RED, BLACK) or red and color == RED:
            return None
        left, right = (black(b.links.get(at), color == RED) for at in (16, 24))
        return left + color if left is not None and left == right else None

    return found if black(start.links.get(p[1] + 16), True) is not None else None


def arrange(case: Case, trees: Iterable[Tree], rng: Random, change: Callable[[int], Buffer]) -> None:
    """Builds each map of a case again with its keys in order. ``change`` returns a buffer that may be changed.

    A key that is there several times stays once. Where nothing here knows how the keys compare, half of
    the maps keep only one entry, which has no order.
    """
    for p, types, tree in trees:
        _, d = strip(types.module, tree)
        found = nodes(case, p, types.size(types.held(d, 1))) if d is not None else None
        if d is None or not found:
            continue
        key = key_of(types, d)
        keys = [key(case, (b, NODE_LINKS)) for b in found] if key is not None else [None]
        if any(k is None for k in keys):
            if rng.random() < 0.5:
                found = [rng.choice(found)]
        else:
            found = [b for _, b in sorted(dict(zip(keys, found, strict=True)).items())]
        link_up(p, found, change)


def link_up(p: Pointer, found: Sequence[int], change: Callable[[int], Buffer]) -> None:
    """Makes these nodes, in this order, all that the map at ``p`` has.

    Each level of the tree is full except for the last. So the nodes there are red, if it is not full,
    and all others are black.
    """
    head, full = (p[0], p[1] + HEAD), (len(found) + 1).bit_length() - 1

    def write(b: int, at: int, n: int, size: int) -> None:
        change(b).data[at:at + size] = n.to_bytes(size, "little")

    def link(b: int, at: int, to: Pointer | None) -> None:
        write(b, at, 0, 8)
        change(b).links.pop(at, None)
        if to is not None:
            change(b).links[at] = to

    def tree(low: int, high: int, up: Pointer, depth: int) -> Pointer | None:
        if low == high:
            return None
        n = (low + high) // 2
        at = (found[n], 0)
        write(at[0], 0, BLACK if depth < full else RED, 4)
        link(at[0], 8, up)
        link(at[0], 16, tree(low, n, at, depth + 1))
        link(at[0], 24, tree(n + 1, high, at, depth + 1))
        return at

    write(p[0], head[1], RED, 4)
    link(p[0], p[1] + 16, tree(0, len(found), head, 0))
    link(p[0], p[1] + 24, (found[0], 0) if found else head)
    link(p[0], p[1] + 32, (found[-1], 0) if found else head)
    write(p[0], p[1] + 40, len(found), 8)


def key_of(types: Types, tree: dict[str, Any]) -> Key | None:
    """How to read a key of a tree, or none if nothing here knows how its keys compare."""
    m = types.module
    key, _, of, less = (types.held(tree, n) for n in range(4))
    first, compare = (m.di(ref) or {} for ref in (of, less))
    # Both ways to get from an entry to its key end at the start of the entry.
    if not str(first.get("name", "")).startswith(("_Select1st<", "_Identity<")) or not _in_std(types, first):
        return None
    name = str(compare.get("name", ""))
    if not name.startswith("less<") or not _in_std(types, compare):
        return None
    if name != "less<void>" and (key is None or types.held(compare, 0) != key):
        return None
    d = m.di(key) or {}
    if d.get("tag_") == "DIBasicType" and d.get("encoding") in _SIGNED:
        return _number(types.size(key), _SIGNED[d["encoding"]], 2 if d["encoding"] == "DW_ATE_boolean" else None)
    if _STRING.fullmatch(str(d.get("name", ""))) and types.size(key) == 32 and _in_std(types, d):
        return text_at
    return None


def _in_std(types: Types, d: dict[str, Any]) -> bool:
    """Whether a type belongs to the standard library and not to a class or namespace of the target."""
    names = []
    while (d := types.module.di(d.get("scope")) or {}).get("tag_") == "DINamespace":
        names.append(d.get("name"))
    return not d and names[-1:] == ["std"]


def _number(size: int, signed: bool, below: int | None) -> Key:
    def key(case: Case, p: Pointer) -> int | None:
        n = number_at(case.buffers[p[0]], p[1], size)
        if n is None or below is not None and n >= below:
            return None
        return n - (1 << 8 * size) if signed and n >> (8 * size - 1) else n

    return key


def text_at(case: Case, p: Pointer) -> bytes | None:
    """The characters of a ``std::string``. It compares them as unsigned bytes, and so does Python."""
    if p[0] < 0:
        return None
    b = case.buffers[p[0]]
    to, start = b.links.get(p[1], NULL)
    n = number_at(b, p[1] + 8, 8)
    if n is None or isinstance(to, str) or to < 0 or start < 0:
        return None
    there = case.buffers[to]
    raw = there.data[start:start + n]
    if len(raw) != n or any(start - 8 < at < start + n for at in there.links):
        return None
    return bytes(x for x in raw if x is not None) if None not in raw else None
