"""Whether a program can have the library objects that the variables of an input hold.

A run starts with the contents that the input gives each variable. For many library types the generator cannot
build an object. The variable then has what the program file has: its state before its constructor ran, which no call
ever sees. A ``std::unordered_map`` like that has no buckets, so its lookup divides by zero. The model and the
compiled code agree on such a failure, and it confirms nothing.

So each library object that a variable holds or leads to has to pass here. Only the types below can. Any other
library type counts as not checked, whatever it holds. Classes of the target are followed to the library objects in
them, and nothing here says what their own constructors establish.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from ..compare.inputs import NODE_LINKS, Case
from ..compare.pointees import is_polymorphic
from ..compare.variables import PREFIX, Variable, always_set, places
from ..extract.debuginfo import strip
from ..extract.llir import Module, Type
from .layout import LINKED, NULL, Held, Pointer, Types, number_at, pointer
from .map_keys import STRING, ordered, text_at, valid

#: Library types that a program can have whenever it can have their parts.
_PARTS = frozenset((
    "pair", "tuple", "_Tuple_impl", "_Head_base", "complex", "duration", "time_point",
    "atomic", "atomic_flag", "__atomic_base", "__atomic_flag_base", "__atomic_float",
    "unique_ptr", "__uniq_ptr_data", "__uniq_ptr_impl", "optional", "_Optional_base", "_Optional_payload",
    "map", "multimap", "set", "multiset"))
#: Library types of which only the empty or unused object is known. All its bytes are zero.
_ZERO = frozenset((
    "shared_ptr", "weak_ptr", "function", "exception_ptr", "any", "bitset", "thread", "once_flag", "mutex",
    "timed_mutex", "shared_mutex", "shared_timed_mutex", "condition_variable"))
#: Library variables of which code only uses the address: ``std::nothrow`` and the numbers of the parts of a locale.
_ONLY_ADDRESS = re.compile(r"_ZSt7nothrow|_ZNSt\w+2idE")
#: How many variables of an input are named. One is enough to keep a failure from confirming.
_NAMED = 20


def unproven(case: Case, files: Sequence[Types], held: Mapping[str, Held], found: Iterable[Variable]) -> tuple[str, ...]:
    """The variables of a case that may hold a library object as no program has it, each with that object.

    ``files`` are the types of the files that the model has code from, the function's own file first. ``found`` are
    the variables of the model, and ``held`` has the types of those whose contents a type describes.
    """
    stored, reader, out = places(case), _Reader(case, files), list[str]()
    for v in found:
        b = stored.get(v.kind)
        if b is None or always_set(case.buffers[b]) or _set_up_by_the_call(case, v, stored):
            continue
        wrong = None
        if v.kind in held:
            of = held[v.kind]
            wrong = reader.object(*(of if isinstance(of, tuple) else (files[0], of)), b, 0)
        elif _is_object(v.module, v.llvm) and not _ONLY_ADDRESS.fullmatch(v.storage.symbol):
            wrong = "an object of a type that the build does not describe"
        if wrong is not None:
            out.append(f"{v.storage.name[:400]}: {wrong}")
    return tuple(dict.fromkeys(out[:_NAMED]))


def _is_object(module: Module, ty: Type) -> bool:
    """Whether a variable is more than numbers and pointers."""
    ty = module.expand(ty)
    return ty[0] in ("struct", "opaque") or ty[0] == "array" and _is_object(module, ty[2])


def _set_up_by_the_call(case: Case, v: Variable, stored: Mapping[str, int]) -> bool:
    """Whether a function runs the constructor of its own static variable during this call.

    Its guard is then still zero, and nothing reads what the variable held before. A pointer that already leads
    there is the exception, and then the contents count.
    """
    guard = stored.get(f"{PREFIX}_ZGV{v.storage.name[2:]}")
    if not v.storage.symbol.startswith("_ZZ") or guard is None or case.buffers[guard].data[0] != 0:
        return False
    here = stored[v.kind]
    leads = [to for kind, to, _ in case.args if kind == "p"]
    leads += [to for b, buffer in enumerate(case.buffers) if b != here for to, _ in buffer.links.values()]
    return here not in leads and v.kind not in leads


def _of_library(types: Types, d: dict[str, Any]) -> bool:
    """Whether a type belongs to the standard library, also as a member of one of its classes."""
    outermost = d
    while (around := types.module.di(d.get("scope"))) is not None:
        d = around
        if d.get("tag_") == "DINamespace":
            outermost = d
    return outermost.get("tag_") == "DINamespace" and outermost.get("name") in ("std", "__gnu_cxx")


def _named(d: dict[str, Any], library: bool = True) -> str:
    return f"{'std::' if library else ''}{str(d.get('name') or 'a type without a name')[:200]}"


class _Reader:
    """Follows the types through the variables of one case. Each answer names the first object that does not pass."""

    def __init__(self, case: Case, files: Sequence[Types]) -> None:
        self.case, self.files = case, files
        self.met: set[tuple[int, int | None, int, int]] = set()
        #: Which library object owns a buffer. No two do.
        self.owner: dict[int, Pointer] = {}

    def object(self, types: Types, ref: int | None, b: int, at: int, own: bool = False) -> str | None:
        """``own`` says that a library object has this as a member, and it never leaves one unset."""
        types, ref, d = self.whole(types, ref)
        size, buffer = types.size(ref), self.case.buffers[b]
        if d is None or (id(types), ref, b, at) in self.met or at + size > len(buffer.data):
            return None
        raw, tag = buffer.data[at:at + size], d.get("tag")
        if d["tag_"] == "DICompositeType" and tag != "DW_TAG_enumeration_type" and not types.numbers(ref):
            if tag == "DW_TAG_array_type":
                each = types.size(d.get("baseType"))
                return self.first(types, d.get("baseType"), b, range(at, at + size, each), own) if each else None
            self.met.add((id(types), ref, b, at))
            if _of_library(types, d):
                return self.library(types, ref, d, b, at)
            return f"{_named(d, False)}, which the build only declares" if _is_declared(d) else self.members(types, d, b, at)
        if own and (None in raw and at not in buffer.links or d.get("encoding") == "DW_ATE_boolean" and raw[0] not in (0, 1)):
            return "a library object with a member that was never set"
        return self.pointee(types, d.get("baseType"), b, at) if tag in LINKED else None

    def first(self, types: Types, ref: int | None, b: int, at: Iterable[int], own: bool = False) -> str | None:
        return next((wrong for n in at if (wrong := self.object(types, ref, b, n, own)) is not None), None)

    def pointee(self, types: Types, ref: int | None, b: int, at: int) -> str | None:
        """What a pointer leads to. There can be more than one object from there on."""
        to, start = self.case.buffers[b].links.get(at, NULL)
        types, ref, d = self.whole(types, ref)
        if isinstance(to, str) or to < 0 or d is None or types.numbers(ref):
            return None
        there = self.case.buffers[to]
        if _is_declared(d) and not types.size(ref):  # No code of the model knows what is in it.
            return _named(d) if _of_library(types, d) else None
        table, offset = there.links.get(start, NULL)
        if isinstance(table, str) and is_polymorphic(types.module, d):
            name = table.removeprefix(f"{PREFIX}_ZTV").partition("@")[0]
            whole = self.defined(types, f"_ZTS{name}") if offset == 16 else None
            if whole is None:
                return f"an object of an unknown class where {_named(d, False)} is expected"
            types, ref = whole
        each, left = types.size(ref), len(there.data) - start
        if d["tag_"] == "DICompositeType" and 0 < left < each:
            return f"a part of {_named(d, _of_library(types, d))}"
        return self.first(types, ref, to, range(start, start + left - each + 1, each)) if each else None

    def whole(self, types: Types, ref: int | None) -> tuple[Types, int | None, dict[str, Any] | None]:
        """A type without its other names. A class that its file only declares comes from the file that defines it.

        The compiler also leaves out the contents of a class that the file does define, for example of
        ``std::string``, which is in the compiled library, or of a class whose constructors are in another file. Only
        the size of such a class is there, while a class that the file does not know has none.
        """
        ref, d = strip(types.module, ref)
        if d is None or not _is_declared(d) or (found := self.defined(types, str(d.get("identifier")))) is None:
            return types, ref, d
        return *found, found[0].module.di(found[1])

    def defined(self, types: Types, identifier: str) -> tuple[Types, int] | None:
        """The definition of a class, from the file that names it or else from another file of the model."""
        return next(((one, one.classes[identifier]) for one in (types, *self.files) if identifier in one.classes), None)

    def members(self, types: Types, d: dict[str, Any], b: int, at: int, own: bool = False) -> str | None:
        """The members and base classes. Nothing says which part of a union is in use, so each has to pass."""
        for e, flags in _members(types, d):
            if "DIFlagVirtual" in flags and e.get("tag") == "DW_TAG_inheritance":
                return f"{_named(d, False)}, which has a virtual base class"
            if "DIFlagBitField" in flags or str(e.get("name", "")).startswith("_vptr"):
                continue
            if (wrong := self.object(types, e.get("baseType"), b, at + int(e.get("offset", 0)) // 8, own)) is not None:
                return wrong
        return None

    def library(self, types: Types, ref: int | None, d: dict[str, Any], b: int, at: int) -> str | None:
        name, size, buffer = str(d.get("name", "")), types.size(ref), self.case.buffers[b]
        kind = name.partition("<")[0]
        if STRING.fullmatch(name):
            fits = size == 32 and self.string(b, at)
        elif _is_declared(d):
            fits = False
        elif name.startswith("basic_string_view<char,"):
            fits = size == 16 and self.view(b, at)
        elif kind == "vector" and not name.startswith("vector<bool"):
            return self.vector(types, d, b, at) if size == 24 else _named(d)
        elif kind == "_Rb_tree":
            return self.tree(types, ref, d, b, at)
        elif kind == "_Optional_payload_base":
            return self.payload(types, d, b, at)
        elif kind == "array":
            return self.members(types, d, b, at)  # It has no constructor, so its elements can be without a value.
        elif kind == "unique_ptr" and (strip(types.module, types.held(d, 1))[1] or {}).get("tag") in LINKED:
            fits = False  # A function releases what it holds, and an empty one may lack that function.
        elif kind in _PARTS:
            return self.members(types, d, b, at, True)
        elif kind in _ZERO:
            fits = all(x == 0 for x in buffer.data[at:at + size]) and not any(at <= k < at + size for k in buffer.links)
        else:
            fits = _is_empty(types, d)
        return None if fits else _named(d)

    def owns(self, by: Pointer, b: int) -> bool:
        """Whether a library object can have this buffer as its own allocation."""
        return b >= 0 and self.case.buffers[b].kind == "n" and self.owner.setdefault(b, by) == by

    def link(self, b: int, at: int) -> Pointer | None:
        buffer = self.case.buffers[b]
        return pointer(*buffer.links[at]) if at in buffer.links else NULL if number_at(buffer, at, 8) == 0 else None

    def string(self, b: int, at: int) -> bool:
        """Text of a known length, which fits, with a zero after it. Up to 15 characters are in the object."""
        text, (to, start) = text_at(self.case, (b, at)), self.link(b, at) or NULL
        if text is None:
            return False
        room: int | None = 15
        if (to, start) != (b, at + 16):
            room = number_at(self.case.buffers[b], at + 16, 8)
            if start or room is None or not 15 < room < len(self.case.buffers[to].data) or not self.owns((b, at), to):
                return False
        return len(text) <= room and number_at(self.case.buffers[to], start + len(text), 1) == 0

    def view(self, b: int, at: int) -> bool:
        """Any text that is there, or none."""
        count, to = number_at(self.case.buffers[b], at, 8), self.link(b, at + 8)
        if count is None or to is None:
            return False
        text = self.case.buffers[to[0]].data[to[1]:to[1] + count] if to[0] >= 0 <= to[1] else []
        return count == 0 or len(text) == count and None not in text

    def vector(self, types: Types, d: dict[str, Any], b: int, at: int) -> str | None:
        """Nothing at all, or one allocation with whole elements at its start."""
        ends = [self.link(b, at + k) for k in (0, 8, 16)]
        if ends == [NULL] * 3:
            return None
        item, ((to, start), (last, end), (spare, room)) = types.held(d, 0), (e or NULL for e in ends)
        each = types.size(item)
        if start or not to == last == spare or not each or end % each or room % each or not self.owns((b, at), to) or (
                not 0 <= end <= room == len(self.case.buffers[to].data)):
            return _named(d)
        if types.numbers(item):
            return _named(d) if None in self.case.buffers[to].data[:end] else None
        return self.first(types, item, to, range(0, end, each), True)

    def tree(self, types: Types, ref: int | None, d: dict[str, Any], b: int, at: int) -> str | None:
        """Links and colors as in a program, keys that are known to be in order, and then each entry."""
        item = types.held(d, 1)
        nodes = valid(self.case, (b, at), types.size(item))
        if nodes is None or not ordered(types, self.case, (b, at), ref) or not all(self.owns((b, at), n) for n in nodes):
            return _named(d)
        return next((wrong for n in nodes if (wrong := self.object(types, item, n, NODE_LINKS, True)) is not None), None)

    def payload(self, types: Types, d: dict[str, Any], b: int, at: int) -> str | None:
        """A ``std::optional`` says itself whether its value is there."""
        where = {str(e.get("name")): at + int(e.get("offset", 0)) // 8 for e, _ in _members(types, d)}
        engaged = number_at(self.case.buffers[b], where.get("_M_engaged", -1), 1)
        if engaged not in (0, 1) or "_M_payload" not in where:
            return _named(d)
        return self.object(types, types.held(d, 0), b, where["_M_payload"], True) if engaged else None


def _is_declared(d: dict[str, Any]) -> bool:
    return "DIFlagFwdDecl" in str(d.get("flags", ""))


def _members(types: Types, d: dict[str, Any]) -> Iterator[tuple[dict[str, Any], str]]:
    for e in (types.module.di(x) or {} for x in types.module.di_list(d.get("elements"))):
        flags = str(e.get("flags", ""))
        if e.get("tag") in ("DW_TAG_member", "DW_TAG_inheritance") and "DIFlagStaticMember" not in flags:
            yield e, flags


def _is_empty(types: Types, d: dict[str, Any]) -> bool:
    """Whether a class has no data at all, like an allocator or a comparison."""
    return d.get("tag") in ("DW_TAG_structure_type", "DW_TAG_class_type") and not _is_declared(d) and all(
        e.get("tag") == "DW_TAG_inheritance" and _is_empty(types, strip(types.module, e.get("baseType"))[1] or {})
        for e, _ in _members(types, d))
