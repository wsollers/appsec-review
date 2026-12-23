"""Whether the keys of each ``std::map`` in an input are in the order that every program keeps them in.

``map(p, SIZE)`` says nothing about that order, because no access to memory depends on it. An input can
therefore have a map that no program can build, and code that looks something up in it then takes a path that it
never takes in reality. A failure on such an input confirms nothing.

The native run starts from exactly the memory of the case, so the case is what is read here, before the call.
Only the types say how two keys compare. The order is known for the default comparison of whole numbers
and of ``std::string``. A map with fewer than two entries has no order to get wrong, whatever its type is.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ..compare.inputs import NODE_LINKS, Case
from ..extract.debuginfo import strip
from .repair import NULL, Attempt, Pointer, Types, number_at, pointer
from .stated import Unreadable

#: The bytes of a ``std::map`` itself, and where in it the links to its nodes start.
MAP, HEAD = 48, 8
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
    case, trees, types = input_.case, input_.layout.trees, input_.types
    if any(ordered(types, case, p, tree) is False for p, tree in trees.items()):
        return False
    if not input_.said.maps:
        return None
    try:
        named = {(p, one.size) for one in input_.said.maps for p in one.places(input_.value) if p != NULL}
    except (Unreadable, ValueError, IndexError, KeyError, TypeError):
        return None
    return True if all(ordered(types, case, p, trees.get(p), size) for p, size in named) else None


def ordered(types: Types, case: Case, p: Pointer, tree: int | None, size: int | None = None) -> bool | None:
    """Whether the keys of the map at ``p`` are strictly ascending. ``tree`` is its ``_Rb_tree`` type, if known.

    ``size`` is what the statement says about the bytes of an entry, and the type has to agree with it.
    """
    _, d = strip(types.module, tree)
    actual = types.size(types.held(d, 1)) if d is not None else None
    found = nodes(case, p, size or actual or 0)
    if found is None:
        return None
    if len(found) < 2:
        return True
    key = key_of(types, d) if d is not None and actual == (size or actual) else None
    keys = [key(case, (b, NODE_LINKS)) for b in found] if key is not None else [None]
    if any(k is None for k in keys):
        return None
    return all(a < b for a, b in zip(keys, keys[1:], strict=False))


def nodes(case: Case, p: Pointer, size: int) -> list[int] | None:
    """The buffers of a map's nodes in the order of its entries, or none if its links do not make up a tree.

    The colors do not matter here. Lean checks them for each map that a statement names.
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
        return _string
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


def _string(case: Case, p: Pointer) -> bytes | None:
    """The characters of a string. ``std::string`` compares them as unsigned bytes, and so does Python."""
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
