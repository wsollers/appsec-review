"""Which cited code belongs to the asked function for sure, although the code graph has no link between the two.

The graph misses calls inside a class when its build is incomplete, and it has no link to the class itself. Three things
are certain from the text of the whole reviewed source alone: the body of the function's own class; a method that a
method of the same class calls without an object; and a function that is called with its class or namespace. Each needs
that nothing else in the source can be meant. A call through an object, and one that a derived class can take over,
stays unlinked.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from . import c_subjects
from .read_focus import simple_name
from .whole_source import FUNCTION, MAX_BASES, MAX_LEVELS, _ARMS, WholeSource, _closed, blank, fits

_BASIS = "the text of the whole reviewed source; the prerequisite remains analyst_assessed"
_MAX_STEPS = 8


def binding(whole: WholeSource | None, primary: Mapping[str, Any], resolved: Mapping[str, Any],
            others: Iterable[Mapping[str, Any]], called: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any] | None:
    """The prerequisite binding of a cited record, or ``None`` if it isn't certain.

    A way through the ``others`` that the answer cites counts if each of its calls is certain. ``called`` are those of
    them that the graph already links.
    """
    if whole is None or not _is_code(primary, "function"):
        return None
    if _is_code(resolved, "type"):
        return _bound("declaration", primary, resolved) if _is_own_class(whole, primary, resolved) else None
    if not _is_code(resolved, "function"):
        return None
    reached, left = [primary, *called], [item for item in others if _is_code(item, "function")]
    for caller in reached:
        if caller is not resolved and _calls(whole, caller, resolved):
            return _bound("callee", primary, resolved, through=None if caller is primary else _name(caller))
        if len(reached) <= _MAX_STEPS:
            reached += [item for item in left if not any(item is one for one in reached) and _calls(whole, caller, item)]
    return None


def _bound(kind: str, primary: Mapping[str, Any], resolved: Mapping[str, Any], *, through: str | None = None) -> dict[str, Any]:
    return {"kind": kind, "basis": _BASIS, "primary": dict(primary["reference"]), "context": dict(resolved["reference"]),
            **({"through": [through]} if through else {})}


def _name(record: Mapping[str, Any]) -> str:
    return str((record.get("source_subject") or {}).get("name") or "")


def _is_code(record: Mapping[str, Any], kind: str) -> bool:
    subject = record.get("source_subject") or {}
    return (record.get("category") == "source" and subject.get("language") == c_subjects.LANGUAGE
            and subject.get("kind") == kind and bool(subject.get("complete")) and bool(_name(record))
            and bool(record["reference"]["locator"].get("lines")))


def _is_own_class(whole: WholeSource, primary: Mapping[str, Any], resolved: Mapping[str, Any]) -> bool:
    owner = _name(primary).rpartition("::")[0]
    if not owner or not fits(owner, _name(resolved)):
        return False
    declared = whole.declared(owner, simple_name(_name(primary)), inherited=False)
    path, (first, last) = resolved["reference"]["locator"]["path"], resolved["reference"]["locator"]["lines"]
    full = f"::{owner}::{simple_name(_name(primary))}"
    return bool(declared) and all(
        f"::{place.name}".endswith(full) and place.path == path and first <= place.lines[0] and place.lines[1] <= last
        for place in declared)


def _calls(whole: WholeSource, caller: Mapping[str, Any], callee: Mapping[str, Any]) -> bool:
    """If this caller surely calls this function and no other one of its name."""
    short, text = simple_name(_name(callee)), c_subjects.blank_excerpt(caller["excerpt"])
    body = text.find("{") + 1
    if not body or not re.fullmatch(r"[A-Za-z_]\w*", short) or short == simple_name(_name(caller)):
        return False
    if (sure := _surely_run(caller["excerpt"], text, body)) is None:
        return False
    word = re.escape(short)
    for found in re.finditer(rf"(?<![\w:])(?P<of>(?:\w+\s*::\s*)+){word}\s*\(", sure[body:]):
        if _is_only(whole, re.sub(r"\s", "", found["of"])[:-2], short, callee, _name(caller)):
            return True
    owner = _name(caller).rpartition("::")[0]
    if not owner:
        return False
    for found in re.finditer(rf"(?:(?<![\w.>:~])|(?<![\w.>:])this\s*->\s*){word}\s*\(", sure[body:]):
        before = text[body:body + found.start()]
        if re.search(rf"(?<![\w.>:]){word}(?!\w|\s*\()", text[:body] + before):
            return False  # A variable or parameter has the name.
        said = re.split(r"[;{}]", before)[-1].strip()
        words = said.replace("*", " ").replace("&", " ").split()
        if words and words[-1] not in {"return", "else", "do", "co_return", "co_await"} and all(
                re.fullmatch(r"[A-Za-z_]\w*", one) for one in words):
            return False  # It is declared here.
        return _is_only(whole, owner, short, callee, _name(caller)) and _is_final(whole, owner, short)
    return False


def _surely_run(excerpt: str, text: str, body: int) -> str | None:
    """The code of a function without what may not be compiled, only names a type, or belongs to a function inside it.

    ``None`` if that can't be told. A macro can drop what it is given, as `assert` does.
    """
    if _NEVER.search(text, body):
        return None
    written, depth = text, 0
    for arm in _ARMS.finditer(excerpt):
        if arm[1].startswith("if"):
            start = start if depth else arm.start()
            depth += 1
        elif not depth:
            return None  # The function begins inside an arm that ends here.
        elif arm[1] == "endif":
            depth -= 1
            if not depth:
                written = _without(written, start, arm.end())
    if depth or len(text) != len(excerpt):
        return None
    for found in _UNSURE.finditer(text, body):
        end = _closed(text, found.end() - 1)
        if end is not None and found["lambda"]:
            inner = _LAMBDA_BODY.match(text, end if found[0].endswith("(") else found.end() - 1)
            if inner is None:
                continue  # `table[index](value)`
            end = _closed(text, inner.end() - 1)
        if end is None:
            return None
        written = _without(written, found.start(), end)
    return written


_NEVER = re.compile(r"\bif\s*(?:constexpr\b|consteval\b|\(\s*(?:0|false|!\s*true)\b)|\bwhile\s*\(\s*(?:0|false)\s*\)\s*[^;\s]")
_UNSURE = re.compile(r"\b(?:\w*(?:assert|Assert)\w*|[A-Z][A-Z0-9_]+|decltype|sizeof|alignof|noexcept|typeid|requires)\s*\("
                     r"|\b(?:class|struct|union)\b[^;{}()=]*\{|(?P<lambda>\[[^\[\]]*\]\s*[({])")
_LAMBDA_BODY = re.compile(r"[^;{}()]*\{")


def _without(text: str, start: int, end: int) -> str:
    return text[:start] + re.sub(r"[^\n]", " ", text[start:end]) + text[end:]


def _is_only(whole: WholeSource, holder: str, name: str, callee: Mapping[str, Any], caller: str) -> bool:
    """If the whole source has one definition of this name in this class or namespace, and it is the cited one.

    The class as it is written has to be that of the definition. Namespaces that are left out have to be around the caller.
    """
    places = whole.members(holder, name)
    path, (first, last) = callee["reference"]["locator"]["path"], callee["reference"]["locator"]["lines"]
    if not (whole.look(name, holder).complete and len(places) == 1 and places[0].kind == FUNCTION
            and places[0].path == path and first <= places[0].lines[0] and places[0].lines[1] <= last):
        return False
    left_out = f"::{places[0].name}".removesuffix(f"::{holder}::{name}")
    return (left_out != f"::{places[0].name}" and f"::{caller}::".startswith(f"{left_out}::")
            and not any(_has_other_meaning(whole, part) for part in holder.split("::")))


def _has_other_meaning(whole: WholeSource, name: str) -> bool:
    """If any file makes this name stand for something of another name."""
    word = re.escape(name)
    other = re.compile(rf"\busing\s+(?:typename\s+)?(?:::\s*)?(?:\w+\s*::\s*)+{word}\s*;|\b(?:using|namespace)\s+{word}\s*=|"
                       rf"\btypedef\b[^;{{}}]*(?<!\w){word}\s*;")
    macro = re.compile(rf"(?m)^[ \t]*#[ \t]*define[ \t]+{word}\b")
    return any(text is None or macro.search(text) or other.search(blank(text)) for *_, text in whole.holding(name))


def _is_final(whole: WholeSource, owner: str, name: str) -> bool:
    """If the class declares the method once and no derived class can take it over.

    A base class can make it virtual without a word here, so that every base has to be known.
    """
    declared = whole.declared(owner, name, inherited=False)
    if len(declared) != 1:
        return False
    source = whole.source(declared[0].identity)
    head = "\n".join(source.lines[declared[0].lines[0] - 1:declared[0].lines[1]]).split("{")[0]
    if re.search(r"\b(?:virtual|override)\b", c_subjects.blank_excerpt(head)):
        return False
    family = whole.family(owner)
    if len(family) > MAX_LEVELS or any(len(whole.bases(one)) >= MAX_BASES for level in family for one in level):
        return False  # There can be more bases than were looked at.
    return all(whole.is_one_class(one) and not whole.declared(one, name, inherited=False) for level in family[1:] for one in level)
