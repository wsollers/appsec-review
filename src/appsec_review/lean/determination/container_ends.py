"""Reads of an element that a container does not have, which no model reports.

``m.find(k)->second`` without a comparison with ``end()``, ``begin()`` of an empty map and ``front()`` of an empty
list read the container object itself as if it were an element. That memory is there, so a proof that nothing
goes wrong would dismiss a finding about it although the code is wrong. The same can happen in the unused rest of
a vector or in an empty ``std::optional``.

A finding about that can sound like almost anything: a null pointer is used, a session was removed, the code assumes
that a player exists, or an iterator is released twice. So where the code reads such an element without a check,
every claim counts, except one that is only about a calculation. ``v[0]`` is such a read as much as ``front()`` is,
and after ``clear()`` or ``pop_back()`` it still finds the removed element. ``v.erase(std::find(...))`` counts too: if
nothing was found, it removes the last element. Removing a range does not count, because an empty one removes nothing.

This is needed only as long as the generated models do not check these reads themselves.
"""
from __future__ import annotations

from collections.abc import Collection
from pathlib import PurePosixPath
import re

from .claims import Claim
from .member_bounds import ONLY_NUMBERS, why_out_of_bounds
from .model import ModelFunction, ModelManifest
from .vocabulary import ModelErrorKind

_LIBRARY = re.compile(r"(?:std|__gnu_cxx|__gnu_debug)::")
# A member of std::string that only the installed library contains. A model has no function for it.
_OF_STRING = re.compile(r"(?:library|external):_ZN[KRO]*(?:Ss|(?:Sb|S\w+?12basic_string)I\w+?E)(\d+)([a-z_]\w*)")
_STEP = r"operator(?:\*|->|\+\+|--)"
_READS_NODES = re.compile(
    rf"std::(?:_Rb_tree|_List|_Fwd_list)(?:_const)?_iterator::{_STEP}|std::(?:multi)?(?:map|set)::(?:erase|extract)"
    r"|std::(?:__cxx11::)?(?:forward_)?list::(?:front|back|pop_\w+|erase\w*|splice\w*)|std::reverse_iterator::operator(?:\*|->)")
_READS_ELEMENTS = re.compile(
    r"__gnu_cxx::__normal_iterator::operator(?:\*|->|\[\])|std::_(?:Deque|Bit)(?:_const)?_iterator::operator(?:\*|->|\[\])"
    r"|std::(?:vector|deque|span|basic_string_view|queue|stack|priority_queue|(?:__cxx11::)?basic_string)::(?:front|back|top|pop\w*)"
    r"|std::(?:vector|deque|span|basic_string_view|valarray)::(?:operator\[\]|data)|std::basic_string_view::c?begin"
    r"|std::(?:vector|deque)::erase|std::(?:data|c?begin)|std::ranges::\w+::_C?(?:Data|Begin)::operator\(\)"
    r"|std::(?:optional|expected)::(?:operator(?:\*|->)|error)")
_NODES = re.compile(r"std::(?:__cxx11::)?(?:_Rb_tree|_List_|_Fwd_list_|list::|forward_list::)")
_NODE_HEADERS = frozenset({"stl_tree.h", "stl_list.h", "list.tcc", "forward_list.h", "forward_list.tcc"})


def without_arguments(name: str) -> str:
    """The name of a function without template arguments."""
    while (shorter := re.sub(r"(?<!operator)(?<!operator<)<[^<>]*>", "", name)) != name:
        name = shorter
    return name.strip()


def is_library(function: ModelFunction) -> bool:
    """Whether the function comes with the standard library. The program can also write one, such as for ``std::hash<Player>``."""
    return function.outside is not None and _LIBRARY.match(function.qualified_name) is not None


def _name(function: ModelFunction) -> str:
    name = without_arguments(function.qualified_name)
    return f"{name} of a range" if name.endswith("::erase") and any(row.name == "last" for row in function.parameters) else name


def called_directly(function: ModelFunction, manifest: ModelManifest) -> tuple[str, ...]:
    """The functions of the standard library that code outside it calls. What the library does inside is not meant."""
    names = {row.function_id: _name(row) for row in manifest.functions}
    callers = [row for row in manifest.closure(function.function_id) if not is_library(row)]
    found = {names[item] for row in callers for item in row.callees if item in names}
    found |= {f"std::basic_string::{of[2][:int(of[1])]}" for row in callers for item in row.assumption_ids
              if (of := _OF_STRING.match(item))}
    return tuple(sorted(filter(_LIBRARY.match, found)))


def why_absent(claim: Claim, kinds: Collection[ModelErrorKind], function: ModelFunction, manifest: ModelManifest,
               derived_failure: str | None = None) -> str | None:
    """Why the claim could be about reading an element that is not there, or None. ``kinds`` are the claimed faults."""
    if kinds and ONLY_NUMBERS.issuperset(kinds) and why_out_of_bounds(claim, kinds, derived_failure) is None:
        return None
    where = reads_absent(function, manifest)
    return None if where is None else f"the claim could be about an element that a container does not have. {where}"


def reads_absent(function: ModelFunction, manifest: ModelManifest) -> str | None:
    """How the function, or one it calls, reads an element that a container may not have. None if it does not."""
    return reads_nodes(function, manifest) or reads_elements(function, manifest)


def reads_nodes(function: ModelFunction, manifest: ModelManifest) -> str | None:
    """How the function, or one it calls, reads the nodes of a map, set or list. None if it does not."""
    if found := [name for name in called_directly(function, manifest) if _READS_NODES.fullmatch(name)]:
        return f"The code uses {_listed(found)}. {_NOT_REPORTED}"
    rows = function.unchecked_limits
    if (any(row.source_path is not None and PurePosixPath(row.source_path).name in _NODE_HEADERS for row in rows)
            if rows is not None else any(_NODES.match(row.qualified_name) for row in manifest.closure(function.function_id))):
        return f"The code uses a std::map, std::set or std::list, whose nodes are read in the library. {_NOT_REPORTED}"
    return None


def reads_elements(function: ModelFunction, manifest: ModelManifest) -> str | None:
    """How the function, or one it calls, reads an element of a vector or the like without a check. None if it does not."""
    found = [name for name in called_directly(function, manifest) if _READS_ELEMENTS.fullmatch(name)]
    return f"The code uses {_listed(found)}. {_NOT_REPORTED}" if found else None


_NOT_REPORTED = ("The model reports nothing when the element is not there, as after a search that found nothing or in an empty "
                 "container, as long as the memory at that place belongs to the container.")


def _listed(names: Collection[str]) -> str:
    return ", ".join(re.sub(r"__cxx11::|__gnu_cxx::(?=__)", "", name) for name in names)