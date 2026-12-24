"""Reads of an element that a container does not have, which no model reports.

``m.find(k)->second`` without a comparison with ``end()``, ``begin()`` of an empty map and ``front()`` of an empty
list read the container object itself as if it were an element. That memory is there, so a proof that nothing
goes wrong would dismiss a finding about it although the code is wrong. The same can happen in the unused rest of
a vector or in an empty ``std::optional``.

Such a finding often only says that a null pointer is used. So where the code reads the nodes of a tree or a
list, every claim about a bad pointer or an access outside an object counts as one, whatever its words are.
Where it only reads elements that lie in one block, the words have to say so: the end of the block is reported.

This is needed only as long as the generated models do not check these reads themselves.
"""
from __future__ import annotations

from collections.abc import Collection
from pathlib import PurePosixPath
import re

from .blind_spots import words_of
from .claims import Claim
from .model import ModelFunction, ModelManifest
from .vocabulary import ModelErrorKind

_POINTER_FAULTS = {
    ModelErrorKind.NULL_DEREFERENCE: "a null pointer", ModelErrorKind.DANGLING_POINTER: "a dangling pointer",
    ModelErrorKind.UNINITIALIZED_READ: "a pointer or value that was never set",
    ModelErrorKind.INVALID_POINTER_ARITHMETIC: "invalid pointer arithmetic",
    ModelErrorKind.OUT_OF_BOUNDS_READ: "a read outside an object",
    ModelErrorKind.OUT_OF_BOUNDS_WRITE: "a write outside an object"}
_THING = (r"(?:keys?|entr(?:y|ies)|elements?|items?|nodes?|records?|ids?|identifiers?|names?|sessions?|clients?|players?|users?"
          r"|peers?|connections?|objects?|members?|values?)")
_ABSENT = re.compile("|".join((
    r"\biterators?\b|\bpast[- ]the[- ]end\b|\bsentinel\b|\bend(?:\(\)| (?:iterator|position|node)\b)",
    r"\bfind(?:s|_\w+)?\b(?! (?:out|that)\b)|\blook(?:s|ed|ing)?[- ]?ups?\b|\bsearch\w*",
    r"\b(?:c?r?begin|front|back|top|pop\w*|lower_bound|upper_bound|equal_range|extract|erase|m(?:ax|in)_element|has_value|empty)\(",
    r"\b(?:empty|no) (?:\w+ ){0,2}(?:maps?|sets?|lists?|vectors?|deques?|queues?|stacks?|containers?|collections?|optionals?|tables?"
    r"|registr(?:y|ies)|caches?|entr(?:y|ies)|elements?|items?|nodes?)\b|\b(?:is|are|was|were|be|being) empty\b|\bemptiness\b",
    r"\babsent\b|\bnot (?:found|present|registered|contained|in the (?:map|set|list|table|registry|cache))\b"
    r"|\b(?:does|do|did|may|might|could)(?: not|n't) (?:exist|contain|have (?:an?|any|the|such)\b)|\bno such\b|\bnon-?exist\w*",
    rf"\b(?:missing|unknown|unregistered|invalid) (?:(?!check|valid|verif|length|size|bound|null|of\b)\w+ ){{0,2}}{_THING}\b",
    r"\boptionals?\b|\bnullopt\b|\bwithout a value\b")), re.I)

_LIBRARY = re.compile(r"(?:std|__gnu_cxx|__gnu_debug)::")
_STEP = r"operator(?:\*|->|\+\+|--)"
_READS_NODES = re.compile(
    rf"std::(?:_Rb_tree|_List|_Fwd_list)(?:_const)?_iterator::{_STEP}|std::(?:multi)?(?:map|set)::(?:erase|extract)"
    r"|std::(?:__cxx11::)?(?:forward_)?list::(?:front|back|pop_\w+|erase\w*|splice\w*)|std::reverse_iterator::operator(?:\*|->)")
_READS_ELEMENTS = re.compile(
    r"__gnu_cxx::__normal_iterator::operator(?:\*|->|\[\])|std::_(?:Deque|Bit)(?:_const)?_iterator::operator(?:\*|->|\[\])"
    r"|std::(?:vector|deque|span|basic_string_view|queue|stack|priority_queue)::(?:front|back|top|pop\w*)"
    r"|std::(?:optional|expected)::(?:operator(?:\*|->)|error)")
_NODES = re.compile(r"std::(?:__cxx11::)?(?:_Rb_tree|_List_|_Fwd_list_|list::|forward_list::)")
_NODE_HEADERS = frozenset({"stl_tree.h", "stl_list.h", "list.tcc", "forward_list.h", "forward_list.tcc"})


def without_arguments(name: str) -> str:
    """The name of a function without template arguments."""
    while (shorter := re.sub(r"(?<!operator)(?<!operator<)<[^<>]*>", "", name)) != name:
        name = shorter
    return name.strip()


def called_directly(function: ModelFunction, manifest: ModelManifest) -> tuple[str, ...]:
    """The functions of the standard library that code outside it calls. What the library does inside is not meant."""
    names = {row.function_id: row.qualified_name for row in manifest.functions}
    return tuple(sorted({name for row in manifest.closure(function.function_id) if _LIBRARY.match(row.qualified_name) is None
                         for item in row.callees if _LIBRARY.match(name := without_arguments(names.get(item, "")))}))


def why_absent(claim: Claim, kinds: Collection[ModelErrorKind], function: ModelFunction, manifest: ModelManifest,
               derived_failure: str | None = None) -> str | None:
    """Why the claim could be about reading an element that is not there, or None. ``kinds`` are the claimed faults."""
    said = _ABSENT.search(words_of(claim, derived_failure))
    faults = [text for kind, text in _POINTER_FAULTS.items() if kind in kinds]
    if said:
        about = f"the claim says {said[0].rstrip('(')!r}"
        where = reads_nodes(function, manifest) or reads_elements(function, manifest)
    else:
        about = f"the claim is about {' or '.join(faults)}"
        where = reads_nodes(function, manifest) if faults else None
    return None if where is None else f"{about}, so it could be about an element that a container does not have. {where}"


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