"""Which functions the code that a compile error costs can call.

A database without some code shows no call from it. The query ``gaps.ql`` gives every place where code is missing or has an
error, and the complete source around it. Only a function that this source names, or that code can call without its name
for something that the source names, can have lost a caller. Where this can't be proved, the whole file counts, see
``Damage.wide``. A mistake here may only keep a function that nobody calls. It must never hide a caller.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
import re
from typing import NamedTuple

from .outside import CODE_TOKENS, WORD

Row = Mapping[str, str]
Place = tuple[str, int]                 # a file and a line in it
Lines = tuple[str, int, int]            # a file, and the first and last line of a part of it

RESULT_SETS = ("damage", "named_types", "class_parts", "class_functions", "default_calls", "command_macros")
# After these messages the compiler may have skipped any code, or have taken it for something else.
_SKIPS_CODE = re.compile(r"expected |unexpected |unrecognized |missing closing|extra |#|the #|this pragma|cannot open|"
                         r"static assertion failed", re.IGNORECASE)
_DIRECTIVE = re.compile(rb"\s*(?:#|%:)\s*(\w*)")
_DEFINE = re.compile(rb"^[ \t]*(?:#|%:)[ \t]*define[ \t]+(\w+)([^\n]*)", re.MULTILINE)
_PASTE = re.compile(rb"##|%:%:")
_SPLICE = re.compile(rb"\\[ \t]*\r?\n")
_OPERATORS = re.compile(rb"[^\w\s]+")
_OTHER_SPELLINGS = {"and": "&&", "or": "||", "not": "!", "xor": "^", "bitand": "&", "bitor": "|", "compl": "~", "and_eq": "&=",
                    "or_eq": "|=", "xor_eq": "^=", "not_eq": "!=", "for": "++ != * =="}
_COROUTINE = {"co_await", "co_yield", "co_return"}
_OPEN, _CLOSE = b"([{", b")]}"


class _Unclear(Exception):
    """The source doesn't show what belongs to a region, or what it calls."""


class Region(NamedTuple):
    path: str
    kind: str                           # ``function``, ``class`` or ``declaration``
    first: int
    column: int
    last: int                           # 0: the database doesn't know it


@dataclass(slots=True)
class Templates:
    """The source of the function templates. The database has no code for an instance that only lost code would make."""

    by_word: dict[str, set[Lines]] = field(default_factory=dict)        # by name, and a virtual one also by its class
    by_key: dict[str, Lines] = field(default_factory=dict)

    def add(self, key: str, words: Iterable[str], lines: Lines) -> None:
        self.by_key[key] = lines
        for word in words:
            self.by_word.setdefault(word.removeprefix("~"), set()).add(lines)


@dataclass(slots=True)
class Source:
    """What the search needs to know about the program."""

    texts: Callable[[str], list[bytes]]         # all files that a path can mean
    files: Iterable[str]                        # every file with code or macros
    rows: Callable[[str], Iterable[Row]]        # a result set of ``gaps.ql``
    key: Callable[[str], str | None]
    names: Iterable[str]                        # the words that call a function
    templates: Templates


@dataclass(slots=True)
class Damage:
    wide: dict[str, str] = field(default_factory=dict)          # the files where the whole text counts, and why
    regions: dict[Region, tuple[int, int]] = field(default_factory=dict)    # the others, and their first and last line
    words: dict[str, Place] = field(default_factory=dict)       # what lost code can name, and one place that does; line 0: anywhere
    unnamed: dict[str, Place] = field(default_factory=dict)     # keys of functions that it can call without their name
    overrides: set[Place] = field(default_factory=set)          # the classes that may have lost a base or an override


def assess(errors: Mapping[str, list[Row]], source: Source) -> Damage:
    """``errors`` has the rows of ``gaps.gaps`` about compile errors, by file."""
    return _Assessment(errors, source).result


class _Assessment:
    def __init__(self, errors: Mapping[str, list[Row]], source: Source) -> None:
        self.source, self.result = source, Damage()
        self.text = lru_cache(maxsize=256)(self._text)
        rows = list(source.rows("damage"))
        self._files_without_places(errors, rows)
        self.macros = self._macros(rows) if rows or self.result.wide else {}
        parts = [(region.path, *self.result.regions[region], (region.path, region.first), lines)
                 for region, lines in sorted(self._regions(rows).items())]
        for path in sorted(self.result.wide):
            try:
                count = len(self.text(path)[0])
            except _Unclear:
                continue
            parts.append((path, 1, count, (path, 0), range(1, count + 1)))
        if parts:
            self._called(parts)

    def _wide(self, reason: str, *paths: str) -> None:
        for path in filter(None, paths):
            self.result.wide.setdefault(path, reason)

    # Places

    def _files_without_places(self, errors: Mapping[str, list[Row]], rows: list[Row]) -> None:
        places = {(row["path"], row["lost_first"], row["detail"]) for row in rows if row["kind"] == "error"}
        for row in rows:
            if row["kind"] == "nowhere":
                self._wide("an error has no place", row["path"])
            elif not row["region"]:
                self._wide(f"nothing tells what code is around line {row['lost_first']}", row["path"], row["compiled"])
            elif _SKIPS_CODE.match(row["detail"]):
                self._wide(f"the error in line {row['lost_first']} can change other code", row["path"], row["compiled"])
        for path, found in errors.items():
            for row in found:
                if row["kind"] != "compile_error":
                    self._wide(row["kind"], path)
                elif (row["line"] or "0") != "0" and (path, row["line"], row["detail"]) not in places:
                    self._wide(f"nothing tells what code is around line {row['line']}", path)

    def _regions(self, rows: list[Row]) -> dict[Region, set[int]]:
        """The lines of each region that are lost."""
        by_region: dict[Region, list[Row]] = defaultdict(list)
        for row in rows:
            if row["region"]:
                by_region[Region(row["path"], row["region"], int(row["first"]), int(row["column"]), int(row["last"]))].append(row)
        lost: dict[Region, set[int]] = {}
        overrides: dict[Region, int] = {}       # the last line of the head of a class
        for region, found in by_region.items():
            message = any(row["kind"] == "error" for row in found)
            try:
                first, last, head = self._lines(region, message)
            except _Unclear as exc:
                self._wide(str(exc), region.path, *(row["compiled"] for row in found))
                continue
            self.result.regions[region] = first, last
            whole = set(range(first, last + 1))
            lines = lost[region] = set()
            for row in found:
                part = range(int(row["lost_first"]), int(row["lost_last"]) + 1)
                lines |= whole.intersection(part) if row["kind"] != "error" and int(row["lost_last"]) else whole
                if row["kind"] in ("signature", "base") or row["kind"] == "error" and (
                        region.kind == "function" or int(row["lost_first"]) <= head):
                    overrides[region] = head
        for region in list(self.result.regions):
            if region.path in self.result.wide:
                del self.result.regions[region]
            elif region in overrides:       # a function can have classes of its own
                first, last = self.result.regions[region]
                lines = range(region.first, last + 1) if region.kind == "function" else (region.first,)
                self.result.overrides.update((region.path, line) for line in lines)
        return {region: lost[region] for region in self.result.regions}

    # Source text

    def _text(self, path: str) -> tuple[list[bytes], list[bytes]]:
        """The lines of a file without comments, and the same without literals."""
        texts = set(self.source.texts(path))
        if len(texts) != 1:
            raise _Unclear(f"the text of {path} is {'not known' if not texts else 'ambiguous'}")
        code, structure = without_comments(texts.pop())
        return code.split(b"\n"), structure.split(b"\n")

    def _lines(self, region: Region, message: bool) -> tuple[int, int, int]:
        """First and last line, and the line where the body of a class starts. ``message``: the compiler had an error here."""
        code, structure = self.text(region.path)
        if not 0 < region.first <= max(region.last, region.first) <= len(code):
            raise _Unclear(f"{region.path} has no line {max(region.last, region.first)}")
        last, head = region.last, 0
        if message or not last:
            last, head = self._end(region, structure)
        for line in structure[region.first - 1:last]:
            if (found := _DIRECTIVE.match(line)) and found[1] in (b"include", b"import", b"include_next"):
                raise _Unclear(f"code of another file is a part of the code in line {region.first}")
        if any(_COROUTINE.intersection(_words(line)) for line in code[region.first - 1:last]):
            raise _Unclear(f"the code in line {region.first} is a coroutine")
        first = region.first
        while first > 1:        # the type of a function, a `template` and attributes can be in the lines before the name
            before = structure[first - 2].strip()
            if before.endswith((b";", b"{", b"}", b":")) or before.startswith((b"#", b"%:")):
                break
            first -= 1
        return first, last, head

    def _end(self, region: Region, structure: list[bytes]) -> tuple[int, int]:
        """Follow the brackets to the end. An error in them could be the reason why the database shows another end."""
        unclear = _Unclear(f"the brackets after line {region.first} don't show where the code ends")
        depth, head = 0, 0
        branches: list[list[int]] = []          # depth before an `#if`, and after each branch of it
        others: list[bool] = []                 # whether it has an `#else`
        directive = False
        for number in range(region.first, len(structure) + 1):
            line = structure[number - 1]
            if directive or (found := _DIRECTIVE.match(line)):
                if not directive:
                    name = found[1]
                    if name.startswith(b"if"):
                        branches.append([depth])
                        others.append(False)
                    elif name in (b"else", b"elif", b"elifdef", b"elifndef", b"endif"):
                        if not branches:
                            raise unclear
                        branches[-1].append(depth)
                        depth = branches[-1][0]
                        others[-1] |= name == b"else"
                        if name == b"endif":
                            ends = set(branches.pop()[others.pop():])
                            if len(ends) != 1:
                                raise unclear
                            depth = ends.pop()
                directive = line.rstrip().endswith(b"\\")
                continue
            start = region.column - 1 if number == region.first else 0
            for word in WORD.findall(line, start):
                if any(not _balanced(body) for body in self.macros.get(word.decode(), ())):
                    raise unclear
            for letter in line[max(start, 0):]:
                if letter in _OPEN:
                    if letter == _OPEN[2] and depth == 0 and not head:
                        head = number
                    depth += 1
                elif letter in _CLOSE:
                    depth -= 1
                    if depth < 0:
                        raise unclear
                    if depth == 0 and letter == _CLOSE[2] and number == region.last and not branches:
                        return number, head
                elif letter == 59 and depth == 0 and not region.last:       # a semicolon
                    if branches:
                        raise unclear
                    return number, head or number
            if number == region.last:
                break
        raise unclear

    def _macros(self, rows: list[Row]) -> dict[str, set[bytes]]:
        """Every text that a macro has anywhere, by name."""
        found: dict[str, set[bytes]] = defaultdict(set)
        for path in self.source.files:
            texts = self.source.texts(path)
            if not texts:
                self._wide(f"the text of {path} is not known, and it can define macros",
                           *(row[column] for row in rows for column in ("path", "compiled")))
            for text in texts:
                if b"define" not in text:
                    continue
                for name, body in _DEFINE.findall(without_comments(_SPLICE.sub(b" ", text))[0]):
                    found[name.decode()].add(_without_parameters(body))
        for row in self.source.rows("command_macros"):
            name, _, body = row["text"].partition("=")
            found[name.partition("(")[0]].add(body.encode())
        return found

    # What the lost code can call

    def _called(self, code: list[tuple[str, int, int, Place, Collection[int]]]) -> None:
        """Follow the names in the code through macros, types and the templates that only lost code would use.

        ``code``: parts of files with their first and last line, a place that names them, and the lines that are lost.
        """
        source, result = self.source, self.result
        types, parts = _groups(source.rows("named_types"), "name", "class_name"), \
            _groups(source.rows("class_parts"), "class_name", "part")
        members: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for row in source.rows("class_functions"):
            members[row["class_name"]].append((row["function_key"], row["token"]))
        defaults = _groups(source.rows("default_calls"), "name", "function_key")
        self.queue: deque[tuple[str, bool, Place]] = deque()
        self.seen: dict[str, bool] = {}         # each word, and whether lost code has it
        self.pieces: set[str] = set()           # what `##` can join
        self.operators: set[str] = set()
        read: set[Lines] = set()
        called: set[str] = set()
        pasted, paste = 0, False
        classes: dict[str, Place] = {}
        implicit: dict[tuple[str, str], Place] = {}     # functions that code can call with an operator, or with nothing

        def read_template(lines: Lines, origin: Place) -> None:
            if lines not in read:
                read.add(lines)
                path, first, last = lines
                # A file without a text makes every place with an error wide, see `_macros`.
                for text in self.source.texts(path):
                    self._read(b"\n".join(without_comments(text)[0].split(b"\n")[first - 1:last]), True, origin)

        def add_class(name: str, origin: Place) -> None:
            found = [name] if name not in classes else []
            while found:
                each = found.pop()
                if each in classes:
                    continue
                classes[each] = origin
                found += parts.get(each, ())
                for lines in source.templates.by_word.get(_last_name(each), ()):
                    read_template(lines, origin)
                for key, token in members.get(each, ()):
                    implicit.setdefault((key, token), origin)

        start = code[0][3]
        for key, token in members.get("", ()):
            implicit[key, token] = start
        for path, first, last, place, lost in code:
            for number, line in enumerate(self.text(path)[0][first - 1:last], first):
                self._read(line, number in lost, place)
        while True:
            while self.queue:
                word, is_lost, origin = self.queue.popleft()
                result.words.setdefault(word, origin)
                for body in self.macros.get(word, ()):
                    paste = paste or _PASTE.search(body) is not None
                    self._read(body, is_lost, origin)
                for name in types.get(word, ()):
                    add_class(name, origin)
                for key in defaults.get(word, ()):
                    implicit.setdefault((key, ""), origin)
                if is_lost and word != "operator":
                    for lines in source.templates.by_word.get(word, ()):
                        read_template(lines, origin)
            for (key, token), origin in implicit.items():
                if key not in called and self._uses(token):
                    called.add(key)
                    if (short := source.key(key)) is not None:
                        result.unnamed.setdefault(short, origin)
                    if lines := source.templates.by_key.get(short or ""):
                        read_template(lines, origin)
            if not self.queue and paste and pasted != len(self.pieces):
                pasted = len(self.pieces)
                for word in _joined({*source.names, *self.macros, *types, *source.templates.by_word} - self.seen.keys(),
                                    self.pieces):
                    self._add(word, True, start)
            if not self.queue:
                return

    def _read(self, text: bytes, lost: bool, origin: Place) -> None:
        for word in _words(text):
            self._add(word, lost, origin)
        self.pieces.update(piece.decode() for piece in re.findall(rb"\w+", text))
        self.operators.update(token.decode("latin-1") for token in _OPERATORS.findall(text))
        if re.search(rb"\bauto\b[\s&]*\[", text):
            self._add("get", lost, origin)

    def _add(self, word: str, lost: bool, origin: Place) -> None:
        if self.seen.get(word) or word in self.seen and not lost:
            return
        self.seen[word] = lost
        self.queue.append((word, lost, origin))
        if word in _OTHER_SPELLINGS:
            self.operators.update(_OTHER_SPELLINGS[word].split())
        if word == "for":
            self._add("begin", lost, origin)
            self._add("end", lost, origin)

    def _uses(self, token: str) -> bool:
        if token in ("", "()"):
            return True
        if token in ("new", "delete"):
            return token in self.seen
        if token == '""':
            return True
        wanted = {"[]": ("[",), "<=>": ("<", ">"), "==": ("==", "!=")}.get(token, (token,))
        return any(each in run for each in wanted for run in self.operators)


# Text


def without_comments(text: bytes) -> tuple[bytes, bytes]:
    """The text without comments, and also without literals. The lines stay."""
    def blank(found: re.Match[bytes]) -> bytes:
        return b" " + b"\n" * found[0].count(b"\n")

    code = CODE_TOKENS.sub(lambda found: blank(found) if found[2] else found[0], text)
    return code, CODE_TOKENS.sub(blank, code)


def _words(text: bytes) -> set[str]:
    return {word.decode() for word in WORD.findall(text)}


def _without_parameters(body: bytes) -> bytes:
    """The body of a macro. A parameter list starts right after the name."""
    return body[body.find(b")") + 1:] if body.startswith(b"(") else body


def _balanced(text: bytes) -> bool:
    depth = 0
    for letter in without_comments(text)[1]:
        depth += (letter in _OPEN) - (letter in _CLOSE)
        if depth < 0:
            return False
    return depth == 0


def _last_name(name: str) -> str:
    """``a::B<c::D>`` gives ``B``."""
    before = None
    while before != name:
        before, name = name, re.sub(r"<[^<>]*>", "", name)
    return name.rpartition("::")[2].strip()


def _joined(names: Iterable[str], pieces: set[str]) -> list[str]:
    """The names that are made of several of the pieces."""
    found = []
    for name in names:
        ends = {0}
        for end in range(1, len(name) + 1):
            if any(name[start:end] in pieces for start in ends if (start, end) != (0, len(name))):
                ends.add(end)
        if len(name) in ends:
            found.append(name)
    return sorted(found)


def _groups(rows: Iterable[Row], name: str, value: str) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        groups[row[name]].append(row[value])
    return groups


def summary(damage: Damage) -> Counter[str]:
    return Counter({"files_with_errors_that_count_whole": len(damage.wide), "places_of_errors": len(damage.regions),
                    "names_at_places_of_errors": len(damage.words),
                    "functions_called_there_without_name": len(damage.unnamed)})


__all__ = ["RESULT_SETS", "Damage", "Region", "Source", "Templates", "assess", "summary", "without_comments"]
