"""Look for function definitions in source text, including text no compiled unit contains.

An inventory lists compiled functions only, so code excluded by ``#if``, or in a file no unit reads,
looks the same there as deleted code. A claim's code may be called removed only after this search
finds no definition left. The search errs towards finding one: a false match leaves a claim
undecided, while a missed definition would hide live code. It cannot see a definition whose name a
macro builds or renames.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import re

from .inventory import FunctionFingerprint, SnapshotInventory

_NOT_CODE = re.compile(r"""
    //(?:\\\n|[^\n])*
  | /\*.*?\*/
  | (?:u8|[uUL])?R"(?P<fence>[^\s()\\]{0,16})\(.*?\)(?P=fence)"
  | "(?:\\.|[^"\\\n])*"
  | '(?:\\.[0-9A-Fa-f]*|[^'\\\n])'
""", re.DOTALL | re.VERBOSE)
_SYMBOLS = (r"(?:\(\s*\)|\[\s*\]|<=>|<<=|>>=|->\*|<<|>>|->|&&|\|\||\+\+|--|[-+*/%^&|!<>=]=|[-+*/%^&|!<>=~,]"
            r"|(?:new|delete)\b(?:\s*\[\s*\])?|bool\b)")
_OPERATOR = re.compile(rf"(?:^|::)(operator\s*{_SYMBOLS})\s*(?:<.*>)?$", re.DOTALL)
_NAME = re.compile(r"~?[^\W\d][\w$]*")
_TOKEN = re.compile(rf"\boperator\s*{_SYMBOLS}|~?[^\W\d][\w$]*")
_PARAMETER_DECLARATIONS = re.compile(r"\s*(?:[A-Za-z_][\w\s*,\[\]]*;\s*)+\{")
_DEFAULTED = re.compile(r"\s*=\s*default\b")
_BRACKET_BEFORE = re.compile(r"(\w*)\s*(\()(?:[^(){};]*,)?\s*$")
_CONTROL = frozenset({"if", "for", "while", "switch", "return", "sizeof", "catch"})
_ASSEMBLER = (".s", ".asm", ".inc")


@dataclass(frozen=True, slots=True)
class FoundDefinition:
    """``other_function`` is set when the definition is a different function that was there before."""

    name: str
    path: str
    line: int
    other_function: str | None


@dataclass(frozen=True, slots=True)
class SourceSearch:
    names: tuple[str, ...]
    files: int
    unreadable: tuple[str, ...]
    definitions: tuple[FoundDefinition, ...]
    mentions: tuple[tuple[str, int], ...]

    def remaining(self, names: Iterable[str | None]) -> int | None:
        """How many definitions of these names may still be the code in question.

        ``None`` when that is not known: a name could not be searched, or a file could not be read
        and nothing was found in the others.
        """
        wanted = set(names)
        count = sum(row.name in wanted and row.other_function is None for row in self.definitions)
        if count:
            return count
        return None if not wanted or self.unreadable or not wanted <= set(self.names) else 0


def _without_arguments(name: str) -> str:
    """The name without template arguments, however deeply they nest."""
    kept, depth = [], 0
    for char in name:
        depth += char == "<"
        if not depth:
            kept.append(char)
        depth -= char == ">" and depth > 0
    return "".join(kept)


def _spelling(token: str) -> str:
    return "".join(token.split())


def source_name(row: FunctionFingerprint) -> str | None:
    """The name a function's definition has in source, or ``None`` when it has none to look for."""
    if row.compiler_generated or row.qualified_name is None:
        return None
    if re.search(r"\((?:unnamed|lambda)\)::[^:]*$", row.qualified_name):
        return None
    operator = _OPERATOR.search(row.qualified_name)
    if operator:
        return _spelling(operator[1])
    plain = _without_arguments(row.qualified_name)
    if re.search(r"(?:^|::)operator\b", plain):
        # A conversion can be written with another name of its type, so its definition may be missed.
        return None
    name = plain.rpartition("::")[2]
    return name if _NAME.fullmatch(name) else None


def _closing(text: str, start: int, opening: str, closing: str) -> int | None:
    """The index after the bracket that closes the one at ``start``."""
    depth = 0
    for match in re.compile(f"[{re.escape(opening + closing)}]").finditer(text, start):
        depth += 1 if match[0] == opening else -1
        if not depth:
            return match.end()
    return None


def _has_body(text: str, position: int) -> bool:
    """Whether a parameter list and then a body follow, before the statement or its bracket ends."""
    while position < len(text) and text[position].isspace():
        position += 1
    arguments = re.compile(r"<[^;{}]*?>(?=\s*\()").match(text, position)
    if arguments:
        position = arguments.end()
        while position < len(text) and text[position].isspace():
            position += 1
    if text[position:position + 1] != "(":
        return False
    after = _closing(text, position, "(", ")")
    if after is None:
        return False
    if _PARAMETER_DECLARATIONS.match(text, after) or _DEFAULTED.match(text, after):
        return True
    depth = 0
    for match in re.compile(r"[(){};]").finditer(text, after):
        if match[0] == "{" and not depth:
            return True
        if match[0] in ";}" and not depth:
            return False
        depth += (match[0] == "(") - (match[0] == ")")
        if depth < 0:
            return False
    return False


def _is_bracketed_definition(text: str, start: int, end: int) -> bool:
    """Whether this is ``MACRO(name) {``, ``MACRO(name)(parameters) {`` or ``(name)(parameters) {``."""
    before = _BRACKET_BEFORE.search(text, max(0, start - 500), start)
    if before is None or before[1] in _CONTROL or not re.compile(r"\s*[,)]").match(text, end):
        return False
    after = _closing(text, before.start(2), "(", ")")
    if after is None:
        return False
    return (bool(before[1]) and re.compile(r"\s*\{").match(text, after) is not None) or _has_body(text, after)


def _defines(text: str, match: re.Match[str], path: str) -> bool:
    line = text[text.rfind("\n", 0, match.start()) + 1:match.start()]
    if re.fullmatch(r"[ \t]*#[ \t]*define[ \t]+", line):
        return True
    if path.lower().endswith(_ASSEMBLER) and re.compile(r"[ \t]*:").match(text, match.end()):
        return True
    if re.search(r"(?:\.|->)\s*$", line):
        return False
    return _has_body(text, match.end()) or _is_bracketed_definition(text, match.start(), match.end())


def find_definitions(names: Iterable[str], files: Iterable[tuple[str, bytes | None]], *,
                     before: SnapshotInventory, after: SnapshotInventory) -> SourceSearch:
    """Search every file for definitions of the names. A file's content is ``None`` if unreadable.

    A definition is another function when the compiled code at its line is a function that both
    inventories have, because the function searched for is no longer among those.
    """
    wanted = tuple(sorted(set(names)))
    known_names = set(wanted)
    known = {row.key for row in before.functions}
    compiled: dict[str, list[FunctionFingerprint]] = {}
    for row in after.functions:
        if row.source_path is not None and row.start_line is not None and row.in_target:
            compiled.setdefault(row.source_path, []).append(row)
    searched, unreadable, found, mentions = 0, [], [], dict.fromkeys(wanted, 0)
    for path, content in files if wanted else ():
        if content is None:
            unreadable.append(path)
            continue
        searched += 1
        raw = content.replace(b"\0", b"").decode("utf-8", "replace").replace("\r\n", "\n")
        if known_names.isdisjoint(_spelling(match[0]) for match in _TOKEN.finditer(raw)):
            continue
        text = _NOT_CODE.sub(lambda match: re.sub(r"[^\n]", " ", match[0]), raw)
        for match in _TOKEN.finditer(text):
            name = _spelling(match[0])
            if name not in known_names:
                continue
            mentions[name] += 1
            if not _defines(text, match, path):
                continue
            line = text.count("\n", 0, match.start()) + 1
            here = [row for row in compiled.get(path, ()) if source_name(row) == name
                    and row.start_line <= line <= (row.end_line or row.start_line)]
            other = here[0].qualified_name if here and all(row.key in known for row in here) else None
            found.append(FoundDefinition(name, path, line, other))
    return SourceSearch(wanted, searched, tuple(unreadable), tuple(found), tuple(mentions.items()))
