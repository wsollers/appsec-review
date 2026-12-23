"""Compare the sizes that a contract gives for library types with the debug information of the build.

A description says which bytes a library object has. If the number were too small, a write over the rest of the
object would look harmless, so nobody's word is taken for it.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from ..extract.debuginfo import NoTypeInfo, sizeof, strip
from ..extract.inventory import Places
from ..extract.llir import Module
from .component import ComponentContract
from .libraries import LibraryUse
from .vocabulary import TypeForm


class _Unsuitable(NoTypeInfo):
    """The type is known, but it is laid out in a way that a description cannot use."""


# Start, size, alignment, and whether the alignment is certain.
_Part = tuple[int, int, int, bool]
_POINTERS = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type")


def check_sizes(contract: ComponentContract, modules: Iterable[Module]) -> None:
    """Raises ``ValueError`` if the contract is wrong about a type of a library that one of its models calls."""
    called = {row.library.library_id for row in contract.assumptions if row.library is not None}
    modules = tuple(modules)
    for use in contract.libraries:
        if use.library_id in called and (problems := wrong_sizes(use, modules)):
            raise ValueError(f"library {use.library_id}: {' '.join(problems)}")


def wrong_sizes(use: LibraryUse, modules: Iterable[Module]) -> tuple[str, ...]:
    """What is wrong with the sizes of a library's types, one sentence each. Nothing if all of them are right.

    ``modules`` are the compiled files of the analysed build that use the library. An object has all bytes of
    its type. A value ends with its last member, because the compiled code passes it without what follows.
    A file may only declare a type of a member. Then the other files have to say what is in it.
    """
    if use.terms is None:
        raise ValueError(f"the contract has no copy of the words of library {use.library_id}")
    kinds = {row.name: row for row in use.terms.types}
    found: dict[str, set[tuple[int, int]]] = {name: set() for name in kinds}
    whole: dict[str, set[int]] = {name: set() for name in kinds}
    unknown: dict[str, dict[str, None]] = {name: {} for name in kinds}
    problems: dict[str, None] = {}
    for module in modules:
        places = Places(module)
        for ref, text in module.meta.items():
            if not text.startswith("!DICompositeType("):
                continue
            for row in kinds.values():
                if row.cxx.rpartition("::")[2].partition("<")[0] not in text or \
                        places.scope(ref).removesuffix("::") != row.cxx:
                    continue
                node = module.di(ref) or {}
                if "DIFlagFwdDecl" in str(node.get("flags", "")):
                    continue
                try:
                    whole[row.name].add(sizeof(module, ref))
                    found[row.name].add(_measured(module, ref, row.form))
                except _Unsuitable as error:
                    problems[f"{row.name}: {error}."] = None
                except NoTypeInfo as error:
                    unknown[row.name][f"{row.name}: {error}."] = None
    for name in kinds:
        if not found[name]:
            problems.update(unknown[name])
        if len(whole[name]) > 1:
            says = " and ".join(map(str, sorted(whole[name])))
            problems[f"{name}: the files of the build disagree about it. It has {says} bytes in them."] = None
    for size in use.sizes:
        real = found.get(size.type)
        if real is None:
            problems[f"{size.type}: the library has no such type."] = None
        elif not real and not any(row.startswith(f"{size.type}: ") for row in problems):
            problems[f"{size.type}: the build has no debug information about {kinds[size.type].cxx}."] = None
        elif real and real != {(size.bytes, size.align)}:
            says = " and ".join(f"{number} bytes, aligned to {align}" for number, align in sorted(real))
            problems[f"{size.type}: the contract says {size.bytes} bytes, aligned to {size.align}, and in the build it has {says}."] = None
    problems.update((f"{name}: the contract does not give its size.", None)
                    for name in kinds if name not in {row.type for row in use.sizes})
    return tuple(problems)


def _measured(module: Module, ref: int, form: TypeForm) -> tuple[int, int]:
    parts = sorted(_parts(module, ref, 0))
    align = max((row[2] for row in parts if row[3]), default=1)
    if hidden := [row for row in parts if not row[3] and (form is TypeForm.VALUE or row[2] > align)]:
        raise NoTypeInfo(f"the debug information does not say what the {hidden[0][1]} bytes at {hidden[0][0]} are")
    if form is TypeForm.OBJECT:
        return sizeof(module, ref), align
    end = 0
    for start, size, _, _ in parts:
        if start != end:
            raise _Unsuitable("a value with a gap between its members, or with members in the same place, cannot be described")
        end = start + size
    if not end:
        raise _Unsuitable("a value without members cannot be described")
    return end, align


def _parts(module: Module, ref: int | None, at: int, depth: int = 0) -> Iterator[_Part]:
    """The scalars in a type.

    Of a type that is only declared, the largest alignment that fits its size is given, marked as a guess.
    """
    if depth > 40:
        raise NoTypeInfo("type nesting is too deep")
    _, node = strip(module, ref)
    if node is None:
        raise NoTypeInfo("a member has no debug type")
    kind, tag = node["tag_"], node.get("tag")
    if kind == "DICompositeType" and tag == "DW_TAG_array_type":
        inner = node.get("baseType")
        step = sizeof(module, inner)
        count = sizeof(module, ref) // step if step else 0
        if count > 4096:
            raise NoTypeInfo("an array in it is too long")
        for number in range(count):
            yield from _parts(module, inner, at + number * step, depth + 1)
    elif kind == "DICompositeType" and tag != "DW_TAG_enumeration_type":
        yield from _members(module, node, at, depth)
    elif tag == "DW_TAG_ptr_to_member_type":
        yield at, sizeof(module, ref), 8, True
    else:
        size = 8 if tag in _POINTERS else sizeof(module, ref)
        if size:
            yield at, size, min(size, 16), True


def _members(module: Module, node: dict[str, Any], at: int, depth: int) -> Iterator[_Part]:
    if "size" not in node:
        raise NoTypeInfo(f"type {node.get('name', '?')} is incomplete")
    if "DIFlagFwdDecl" in str(node.get("flags", "")):
        size = int(node["size"]) // 8
        yield at, size, size & -size, False
        return
    if node.get("align"):
        yield at, 0, int(node["align"]) // 8, True
    for item in module.di_list(node.get("elements")):
        row = module.di(item) or {}
        flags = str(row.get("flags", ""))
        if row.get("tag") not in ("DW_TAG_member", "DW_TAG_inheritance") or "DIFlagStaticMember" in flags:
            continue
        if "DIFlagBitField" in flags or "DIFlagVirtual" in flags:
            raise _Unsuitable("bit fields and virtual base classes cannot be measured")
        if row.get("align"):
            yield at, 0, int(row["align"]) // 8, True
        yield from _parts(module, row.get("baseType"), at + int(row.get("offset", 0)) // 8, depth + 1)
