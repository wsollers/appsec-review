"""Which functions the code that a compile error costs can call.

A database without some code shows no call from it. The query ``gaps.ql`` gives every place where code is missing or has an
error, and the complete source around it. Only a function that this source names, or that code can call without its name
for something that the source names, can have lost a caller. Where this can't be proved, the whole file counts, see
``Damage.wide``. A mistake here may only keep a function that nobody calls. It must never hide a caller.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import groupby
import re
from typing import NamedTuple

from .macros import KEYWORD, Shared, read_shared, statements
from .outside import WORD, as_utf8, is_clear, source_text, without_comments

Row = Mapping[str, str]
Place = tuple[str, int]                 # a file and a line in it
Lines = tuple[str, int, int]            # a file, and the first and last line of a part of it
Type = tuple[str, str, str]             # a class that a name gives, the class with this member, and what it needs, see `gaps.ql`

RESULT_SETS = ("damage", "place_classes", "named_types", "class_parts", "class_functions", "result_types", "parameter_types",
               "template_heads", "default_calls", "command_macros", "namespaces")
_DIRECTIVE = re.compile(rb"\s*(?:#|%:)\s*(\w*)")
_NOT_IN_A_HEAD = re.compile(rb"[=;]")
_PASTE = re.compile(rb"##|%:%:")
_PRAGMA = re.compile(rb"\b(?:__pragma|_Pragma)\s*(?=\()")
_NUMBERS = {"__LINE__", "__COUNTER__"}
_NOT_OPENED = re.compile(r"\b(?:cannot|could not|can't|unable to) (?:open|find|read)\b|file not found|no such file", re.IGNORECASE)
_HIDDEN_ARGUMENT = "@"          # starts a row of ``gaps.command_macros`` that has no macro, see ``Damage::commandMacro``
_IDENTIFIER = re.compile(r"~?((?:[^\W\d]|[$\x80-\U0010ffff])[\w$\x80-\U0010ffff]*)$")
_ARGUMENTS = re.compile(r"[<>]")
_BRACKET_OR_SCOPE = re.compile(r"::|[<>()\[\]]")
_SPACE = "namespace "
_SUFFIX = re.compile(rb'""([\w$\x80-\xff]+)')
_NUMBER = re.compile(rb"\b\d[\w.'\x80-\xff]*")
_PIECE = re.compile(rb"[\w$\x80-\xff]+")
_BLOCK = re.compile(r"(?:^|[);:]|\b(?:else|do|try|const|noexcept|override|final|mutable))\s*$"
                    r"|^\s*(?:template\b.*>\s*)?(?:class|struct|union|enum|namespace|extern)\b[^=(]*$")
_TYPE_BODY = re.compile(rb"\b(?:class|struct|union|enum)\b[^=(]*$")
_ELSE = re.compile(r"\s*(?:else|catch|while)\b")
_OPERATORS = re.compile(rb"[^\w\s\x80-\xff]+")
_OTHER_SPELLINGS = {"and": "&&", "or": "||", "not": "!", "xor": "^", "bitand": "&", "bitor": "|", "compl": "~", "and_eq": "&=",
                    "or_eq": "|=", "xor_eq": "^=", "not_eq": "!=", "for": "++ != * =="}
_RETURN = {"return", "co_return"}
_COROUTINE = {"co_await", "co_yield", "co_return"}
# What these words do is looked for by their name. A macro can also make them from parts.
_WORDS_WITH_A_MEANING = {"for", "new", "delete", "this", "operator", "auto", *_COROUTINE, *_OTHER_SPELLINGS}
# What a coroutine uses without a name.
_OF_COROUTINES = {"promise_type", "await_ready", "await_suspend", "await_resume", "await_transform", "yield_value", "return_value",
                  "return_void", "initial_suspend", "final_suspend", "unhandled_exception", "get_return_object",
                  "get_return_object_on_allocation_failure", "new", "delete"}
# `auto [a, b]` calls `get`. A macro can have only one end of it.
_BINDING = re.compile(rb"\bauto\b[\s&*\w$\x80-\xff]*\[")
_BINDING_IN_MACRO = re.compile(rb"\bauto\b[\s&*\w$\x80-\xff]*(?:\[|\Z)|\A\s*\[(?!\s*\[)")
# A `{` with values for an object, not one that starts a block. In doubt it is one.
_VALUES = re.compile(rb"(?:(?<![\w$\x80-\xff])(?!(?:else|do|try|const|noexcept|override|final|mutable)\s*\{)[\w$\x80-\xff]+"
                     rb"|[^\s\w);{}\x80-\xff]|\A)\s*\{|\b(?:decltype|typeof|__typeof__)\b")
_OPEN, _CLOSE = b"([{", b")]}"
_MESSAGES = ("error", "skipped")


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

    by_word: dict[str, set[tuple[str, Lines]]] = field(default_factory=dict)    # by name, with the class it is a member of
    virtual: dict[str, set[Lines]] = field(default_factory=dict)                # by the class
    by_key: dict[str, tuple[str, Lines]] = field(default_factory=dict)

    def add(self, key: str, name: str, lines: Lines, *, virtual: bool) -> None:
        scope, last = split_scope(name)
        scope = without_arguments(scope)
        self.by_key[key] = scope, lines
        if virtual:
            self.virtual.setdefault(scope, set()).add(lines)
        # The code around a lambda has its text. Every operator has the same first word, and `by_key` has those.
        if (word := _IDENTIFIER.match(without_arguments(last))) and word[1] != "operator" and "lambda" not in scope:
            self.by_word.setdefault(word[1], set()).add((scope, lines))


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
    classes: dict[str, Place] = field(default_factory=dict)     # the classes that it can have an object of, or be in
    known: set[str] = field(default_factory=set)                # all classes
    usable: set[str] = field(default_factory=set)               # ``classes`` and ``known`` without what is in ``{}``
    names_known: set[str] = field(default_factory=set)
    spaces: dict[str, bool] = field(default_factory=dict)       # all namespaces, and whether lost code can use what is in them
    everywhere: set[str] = field(default_factory=set)           # the names that code can use without the namespace
    unnamed: dict[str, Place] = field(default_factory=dict)     # keys of functions that it can call without their name
    overrides: set[Place] = field(default_factory=set)          # the classes that may have lost a base or an override
    unread: dict[str, str] = field(default_factory=dict)        # the files that can define a macro that nobody knows, and why.
    #                                                             Lost code can use it, so it can call anything

    def names(self, name: str, virtual: bool) -> bool:
        """Whether lost code that has the last part of ``name`` can mean this function. A virtual one runs for its base too."""
        scope = split_scope(name)[0]
        while scope not in self.usable and scope not in self.spaces and _last_name(scope).startswith("(unnamed"):
            scope = split_scope(scope)[0]       # its members belong to what is around it
        return virtual or scope in self.usable or scope not in self.names_known and (
            self.spaces.get(scope, True) or _last_name(name) in self.everywhere)


def assess(errors: Mapping[str, list[Row]], source: Source) -> Damage:
    """``errors`` has the rows of ``gaps.gaps`` about compile errors, by file."""
    return _Assessment(errors, source).result


class _Assessment:
    def __init__(self, errors: Mapping[str, list[Row]], source: Source) -> None:
        self.source, self.result = source, Damage()
        self.lost_heads: set[Region] = set()
        self.returns: set[Region] = set()       # the lost code in these gives a result
        self.text, self.whole = lru_cache(maxsize=256)(self._text), lru_cache(maxsize=256)(self._whole)
        rows = list(source.rows("damage"))
        self._files_without_places(errors, rows)
        self._files_without_a_header(errors, rows)
        self.macros = self._macros(rows) if rows or self.result.wide else {}
        parts = [(region.path, *self.result.regions[region], (region.path, region.first), lines)
                 for region, lines in sorted(self._regions(rows).items())]
        for path in sorted(self.result.wide):
            count = len(self.whole(path)[0])
            parts.append((path, 1, count, (path, 0), range(1, count + 1)))
        if parts:
            self._called(parts)

    def _wide(self, reason: str, *paths: str) -> None:
        for path in filter(None, paths):
            self.result.wide.setdefault(path, reason)

    # Places

    def _files_without_places(self, errors: Mapping[str, list[Row]], rows: list[Row]) -> None:
        places = {(row["path"], row["lost_first"], row["detail"]) for row in rows if row["kind"] in _MESSAGES}
        for row in rows:
            if row["kind"] == "nowhere":
                self._wide("an error has no place", row["path"])
            elif not row["region"]:
                self._wide(f"nothing tells what code is around line {row['lost_first']}", row["path"], row["compiled"])
            elif row["kind"] == "skipped":
                self._wide(f"the error in line {row['lost_first']} can change other code", row["path"], row["compiled"])
        for path, found in errors.items():
            for row in found:
                if row["kind"] != "compile_error":
                    self._wide(row["kind"], path)
                elif (row["line"] or "0") != "0" and (path, row["line"], row["detail"]) not in places:
                    self._wide(f"nothing tells what code is around line {row['line']}", path)

    def _files_without_a_header(self, errors: Mapping[str, list[Row]], rows: list[Row]) -> None:
        """The database doesn't have a header that the compiler didn't open, so nobody knows the macros in it."""
        for row in (*rows, *(row for path in sorted(errors) for row in errors[path])):
            if _NOT_OPENED.search(row["detail"] or ""):
                self.result.unread[row["path"]] = "it includes a file that the database doesn't have"
            elif row["kind"] in ("nowhere", "compilation_failed"):
                self.result.unread.setdefault(row["path"], "the compiler can have stopped before it included all files")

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
                structure = self.text(region.path)[1]
            except _Unclear as exc:
                self._wide(str(exc), region.path, *(row["compiled"] for row in found))
                continue
            self.result.regions[region] = first, last
            whole = set(range(first, last + 1))
            lines: set[int] = set()
            around: set[int] = set()
            for row in found:
                start = int(row["lost_first"])
                try:
                    statements, heads = self._statements(region, start, max(start, int(row["lost_last"])), last)
                    lines |= statements
                    around |= heads
                except _Unclear:
                    lines |= whole
                if row["kind"] in ("signature", "base") or row["kind"] == "error" and (
                        region.kind == "function" or int(row["lost_first"]) <= head):
                    overrides[region] = head
            if region.first in lines:
                self.lost_heads.add(region)
            if any(self.returning.intersection(_words(structure[number - 1])) for number in lines):
                self.returns.add(region)
            lost[region] = lines | around
            if region.first in lost[region]:            # what is before the name belongs to it
                lost[region].update(range(first, region.first))
        for region in list(self.result.regions):
            if region.path in self.result.wide:
                del self.result.regions[region]
            elif region in overrides:       # a function can have classes of its own
                first, last = self.result.regions[region]
                lines = range(region.first, last + 1) if region.kind == "function" else (region.first,)
                self.result.overrides.update((region.path, line) for line in lines)
        return {region: lost[region] for region in self.result.regions}

    # Source text

    def _text(self, path: str) -> tuple[list[bytes], list[bytes], list[bytes]]:
        """The lines of a file without comments, the same without literals, and as they are in the file."""
        texts = set(self.source.texts(path))
        if len(texts) != 1:
            raise _Unclear(f"the text of {path} is {'not known' if not texts else 'ambiguous'}")
        data = texts.pop()
        if (text := source_text(data)) is None or not is_clear(text):
            raise _Unclear(f"nobody can tell where the text of {path} has names, comments and literals")
        code, structure = without_comments(text)
        if _without_directives(structure) != _without_directives(without_comments(text, one_line=True)[1]):
            raise _Unclear(f"a comment in a directive of {path} goes on in the next line, and so does the directive")
        lines = (as_utf8(data) or b"").split(b"\n")
        if not data[:1].isascii():          # nobody knows whether a column in the first line counts the byte order mark
            lines[0] = data[:1] + lines[0]
        return code.split(b"\n"), structure.split(b"\n"), lines

    def _whole(self, path: str) -> tuple[list[bytes], list[bytes]]:
        """The same for everything that the file can mean. ``tables.py`` rules nothing out for a file that nobody can read."""
        code, structure = zip(*(without_comments(source_text(text) or text) for text in {*self.source.texts(path), b""}))
        return b"\n".join(code).split(b"\n"), b"\n".join(structure).split(b"\n")

    def _lines(self, region: Region, message: bool) -> tuple[int, int, int]:
        """First and last line, and the line where the body of a class starts. ``message``: the compiler had an error here."""
        code, structure, lines = self.text(region.path)
        if not 0 < region.first <= max(region.last, region.first) <= len(code):
            raise _Unclear(f"{region.path} has no line {max(region.last, region.first)}")
        # The column counts what the file has there. Another text or a letter of more than one byte would move it.
        before = structure[region.first - 1][:region.column - 1]
        if len(before) != region.column - 1 or not before.isascii() or not lines[region.first - 1].startswith(before):
            raise _Unclear(f"nothing tells which character is column {region.column} of line {region.first}")
        last, head = region.last, 0
        if message or not last:
            last, head = self._end(region, structure)
        for line in structure[region.first - 1:last]:
            if (found := _DIRECTIVE.match(line)) and found[1] in (b"include", b"import", b"include_next"):
                raise _Unclear(f"code of another file is a part of the code in line {region.first}")
        if any(self.coroutine.intersection(_words(line)) for line in code[region.first - 1:last]):
            raise _Unclear(f"the code in line {region.first} is a coroutine")
        return _head(structure, region.first), last, head

    def _statements(self, region: Region, start: int, end: int, last: int) -> tuple[set[int], set[int]]:
        """The lines of the complete statements or declarations in lines ``start`` to ``end``, and of the blocks that belong to them.

        If they have a `return`, also the lines with the head of each block around them. One has the type of the result.
        An error costs no more than that: the front end goes on after it, and `skipped` has the errors where it doesn't.
        """
        unclear = _Unclear(f"the brackets after line {region.first} don't show where a statement ends")
        structure = self.text(region.path)[1]
        if not region.first <= start <= end <= last:
            raise unclear
        found: set[int] = set()
        heads: set[int] = set()
        # For each open bracket: whether it starts a block, the first line of its statement, and its own line.
        open_: list[tuple[bool, int, int]] = []
        before: list[tuple[list[tuple[bool, int, int]], list[int]]] = []    # the same for each `#if`, and the depths of its branches
        text, first = "", 0                     # the statement up to here
        lost = False                            # whether the statement before it is lost
        directive = False

        def lose(begin: int, end: int) -> None:
            found.update(range(begin, end + 1))
            if any(self.returning.intersection(_words(line)) for line in structure[begin - 1:end]):
                for block, head, bracket in open_[region.kind == "class":]:
                    if block:
                        heads.update(range(head, bracket + 1))

        for number in range(region.first, last + 1):
            line = structure[number - 1].decode("latin-1")
            if directive or (name := _DIRECTIVE.match(structure[number - 1])):
                if not directive:
                    if name[1].startswith(b"if"):
                        before.append((list(open_), []))
                    elif name[1] in (b"else", b"elif", b"elifdef", b"elifndef", b"endif"):
                        if not before:
                            raise unclear
                        before[-1][1].append(len(open_))
                        if name[1] != b"endif":
                            open_ = list(before[-1][0])
                        elif len({len(before[-1][0]), *before.pop()[1]}) > 1:
                            raise unclear
                directive = line.rstrip().endswith("\\")
                continue
            if not self.unbalanced.isdisjoint(_words(structure[number - 1])):
                raise unclear
            for letter in line[region.column - 1:] if number == region.first else line:
                if letter.isspace():
                    text += " "
                    continue
                first = first or number
                in_block = not open_ or open_[-1][0]
                ends = letter == ";" and in_block
                if letter in "([{":
                    block = letter == "{" and in_block and (bool(_BLOCK.search(text)) or region.kind == "class" and not open_)
                    open_.append((block, first, number))
                    if block:
                        # The error can be in what decides about the block. An `else` is a part of the `if` before it.
                        if first <= end and number >= start or lost and _ELSE.match(text):
                            found.add(-len(open_))
                        text, first, lost = "", 0, False
                        continue
                elif letter in ")]}":
                    if not open_:
                        raise unclear
                    ends, begin, _bracket = open_.pop()
                    if ends:
                        lost = -len(open_) - 1 in found
                        if lost:
                            found.remove(-len(open_) - 1)
                            lose(begin, number)
                        text, first = "", 0
                        continue
                text += letter
                if ends:
                    lost = first <= end and number >= start or lost and bool(_ELSE.match(text))
                    if lost:
                        lose(first, number)
                    text, first = "", 0
            text += " "
        if open_ or before or not found.issuperset(range(start, end + 1)):
            raise unclear
        return found, heads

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
            if any(_decoded(word) in self.unbalanced for word in WORD.findall(line, start)):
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

    def _shared(self) -> tuple[dict[str, list[Shared]], dict[str, list[bytes]], set[str]]:
        """What each file gives to code in all others, its texts, and the words that can start a namespace.

        The macros of the build's commands have no file.
        """
        templates = self.source.templates
        named = {lines[0] for held in (templates.by_key.values(), *templates.by_word.values()) for _, lines in held}
        named.update(lines[0] for held in templates.virtual.values() for lines in held)
        named.update(row["path"] for row in self.source.rows("template_heads"))
        commands = [row["text"].partition("=") for row in self.source.rows("command_macros") if not row["text"].startswith(_HIDDEN_ARGUMENT)]
        files = [path for path in dict.fromkeys(self.source.files) if path]
        texts = {path: list(self.source.texts(path)) for path in files}
        texts[""] = [" ".join(f"#define {head} {body}".split("\n")).encode() for head, _, body in commands]
        openers, takers = KEYWORD, frozenset[bytes]()
        found: dict[str, list[Shared]] = {}
        new = openers
        while new:          # each round knows more macros that take part in the head of a namespace
            # The last ones are for names that aren't there byte by byte: over two lines, with `\u`, or in UTF-16.
            uses = re.compile(b"|".join(map(re.escape, sorted(new))) + rb"|\\\r?\n[\w$\x80-\xff]|\\[uU]|\0")
            for path, held in texts.items():
                if path not in found or any(map(uses.search, held)):
                    found[path] = [read_shared(text, openers, takers, all_names=path in named) for text in held]
            shared = [each for held in found.values() for each in held]
            known = openers | takers
            openers, takers = openers.union(*(each.openers for each in shared)), takers.union(*(each.takers for each in shared))
            new = (openers | takers) - known
        return found, texts, set(map(_decoded, openers | takers))

    def _macros(self, rows: list[Row]) -> dict[str, set[bytes]]:
        """Every text that a macro has anywhere, by name."""
        found: dict[str, set[bytes]] = defaultdict(set)
        self.aliases: set[tuple[str, str]] = set()      # another name for a namespace, and the last part of its own name
        shared, sources, openers = self._shared()
        unread = self.result.unread
        if hidden := sorted({row["text"][1:] for row in self.source.rows("command_macros") if row["text"].startswith(_HIDDEN_ARGUMENT)}):
            unread[""] = (f"the database doesn't have all arguments of the build's commands, but only {hidden[0]}"
                          f"{f' and {len(hidden) - 1} more like this' if hidden[1:] else ''}")
        for path, texts in shared.items():
            if path and not texts:
                unread[path] = "its text isn't known"
            for each in texts:
                if each.unread:
                    unread.setdefault(path, each.unread[0] if path else "a command of the build has a macro that nobody can read")
                self.aliases.update((_decoded(name), _decoded(target)) for name, target in each.aliases)
                for name, body in each.macros:
                    found[_decoded(name)].add(_macro_body(body))
        users: dict[str, set[str]] = defaultdict(set)
        counted = found.keys() | _RETURN | _COROUTINE       # once: a large program has hundreds of thousands of macros
        for name, bodies in found.items():
            for word in set().union(*map(_words, bodies)) & counted:
                users[word].add(name)

        def with_users(names: set[str]) -> set[str]:
            queue = list(names)
            while queue:
                new = users.get(queue.pop(), set()) - names
                names |= new
                queue += new
            return names

        ending = with_users({name for name, bodies in found.items() if any(map(_NOT_IN_A_HEAD.search, bodies))})
        plain = {_decoded(name) for held in shared.values() for each in held for name, body in each.macros if not body.startswith(b"(")}
        for path, texts in shared.items():
            for each in texts:
                if (plain & set(map(_decoded, each.in_aliases)) or ending & plain & set(map(_decoded, each.in_heads))
                        or ending & set(map(_decoded, each.in_calls))):
                    unread.setdefault(path, "it gives a macro as the name of a namespace")
        self.pasting = with_users({name for name, bodies in found.items() if any(map(_PASTE.search, bodies))})
        for path in _with_joined_words(sources, found, self.pasting, openers) - unread.keys():
            unread[path] = "it can make the word namespace from parts"
        for path in sorted(unread):
            self._wide(f"{path or 'a command of the build'} can define macros that nobody knows: {unread[path]}",
                       *(row[column] for row in rows for column in ("path", "compiled")))
        self.unbalanced = with_users({name for name, bodies in found.items() if not all(map(_balanced, bodies))})
        self.returning, self.coroutine = with_users(set(_RETURN)), with_users(set(_COROUTINE))
        return found

    # What the lost code can call

    def _called(self, code: list[tuple[str, int, int, Place, Collection[int]]]) -> None:
        """Follow the names in the code through macros, types and the templates that only lost code would use.

        ``code``: parts of files with their first and last line, a place that names them, and the lines that are lost.
        """
        source, result = self.source, self.result
        bases: dict[str, list[str]] = defaultdict(list)         # the code can also use these
        arguments: dict[str, list[str]] = defaultdict(list)     # of a template: its code has other names for them
        inner: dict[str, list[str]] = defaultdict(list)         # objects that an object has in it
        around: dict[str, str] = {}
        for row in source.rows("class_parts"):
            result.known.update((row["class_name"], row["part"]))
            if row["kind"] == "around":
                around[row["class_name"]] = row["part"]
                continue
            if row["kind"] != "member":
                (arguments if row["kind"] == "argument" else bases)[row["class_name"]].append(row["part"])
            if row["kind"] != "argument":
                inner[row["class_name"]].append(row["part"])
        results = _groups(source.rows("result_types"), "function_key", "class_name")
        parameters = _groups(source.rows("parameter_types"), "function_key", "class_name")
        types: dict[str, list[Type]] = defaultdict(list)
        for row in self._usable_types(code):
            types[row["name"]].append((row["class_name"], row["scope"], row["needs"]))
            result.known.update(filter(None, (row["class_name"], row["scope"])))
        heads: dict[str, set[Place]] = defaultdict(set)
        for row in source.rows("template_heads"):
            heads[_general(row["class_name"])].add((row["path"], int(row["line"])))
        spaces = result.spaces
        in_file: dict[str, set[str]] = defaultdict(set)     # the namespaces that code in this file can be in, or has a `using` for
        by_word: dict[str, set[str]] = defaultdict(set)     # by the last part of their name, or by another name for them
        anywhere = {""}                         # a header has a `using` for these
        through: dict[str, list[str]] = defaultdict(list)   # the namespaces in one that need no name
        for row in source.rows("namespaces"):
            if row["kind"] == "name":
                result.everywhere.add(row["name"])
                continue
            if row["kind"] == "inline":
                through[split_scope(row["name"])[0]].append(row["name"])
            spaces[row["name"]] = False
            by_word[_last_name(row["name"])].add(row["name"])
            in_file[row["path"]].add(row["name"])
            if row["kind"] == "used":
                anywhere.add(row["name"])
        known = -1
        while known != (known := sum(map(len, by_word.values()))):      # a name can be for another such name
            for name, target in self.aliases:
                by_word[name] |= by_word.get(target, set())
        plain: dict[str, Place] = {}            # the classes without template arguments, and why lost code can use them
        waiting: dict[str, list[tuple[Type, Place]]] = defaultdict(list)    # by a class that they need
        later: dict[str, list[tuple[Lines, Place]]] = defaultdict(list)     # templates, by the class they are a member of
        members: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for row in source.rows("class_functions"):
            members[row["class_name"]].append((row["function_key"], row["token"]))
        defaults: dict[str, set[str]] = defaultdict(set)        # by the name and by the key of the function with the parameter
        for row in source.rows("default_calls"):
            for name in filter(None, (row["name"], row["function_key"])):
                defaults[name].add(row["called_key"])
        self.queue: deque[tuple[str, bool, Place]] = deque()
        self.seen: dict[str, bool] = {}         # each word, and whether lost code has it
        self.pieces: set[str] = set()           # what `##` can join: words of a macro that does it, and of its arguments
        self.operators: set[str] = set()
        self.signs: set[str] = set()            # the same for operators
        self.numbers: set[str] = set()
        self.suffixes: set[str] = set()         # of `pieces`: a literal can have it
        read: set[Lines] = set()
        called: set[tuple[str, str]] = set()
        converted: set[str] = set()             # the functions whose parameters lost code can make
        objects: tuple[set[str], set[str]] = set(), set()       # see `add_objects`
        self.values = False                     # whether lost code has a `{` with values
        with_objects: set[str] = set()          # of `classes`: lost code can have an object of these
        open_scopes: set[str] = set()           # `classes` without their arguments
        inside: set[str] = set()                # the classes whose templates lost code uses, without their arguments
        by_general: dict[str, list[str]] = defaultdict(list)    # the classes that it can use, by their name without arguments
        pasted = 0
        classes = result.classes
        implicit: dict[tuple[str, str], Place] = {}     # functions that code can call with an operator, or with nothing
        direct: set[tuple[str, str]] = set()    # of these: lost code can give the arguments, and not only make a parameter with it

        def open_space(name: str, origin: Place) -> None:
            """Code in a namespace can use what the ones around it have. Also a call finds what the class of an argument is in."""
            names = [name]
            while names:
                name = names.pop()
                if name and spaces.get(name) is not False:      # open, or a class
                    names += filter(None, [split_scope(name)[0]])
                    continue
                spaces[name] = True
                again.extend((other, origin) for other, _why in waiting.pop(_SPACE + name, ()))
                for lines, _why in later.pop(name, ()):
                    read_template(name, lines, origin)
                names += (split_scope(name)[0], *through.pop(name, ())) if name else through.pop(name, ())

        def open_file(path: str, origin: Place) -> None:
            for name in in_file.pop(path, ()):
                open_space(name, origin)

        def read_template(scope: str, lines: Lines, origin: Place) -> None:
            if scope and scope not in inside:       # this code can use what the classes around it have
                inside.add(scope)                   # also if these lines were read for another scope
                for name in by_general.get(scope, ()):
                    enter(name, origin)
            if lines not in read:
                read.add(lines)
                open_file(lines[0], origin)
                path, first, last = lines
                # If nobody can read all names in the file, the program can call anything, see `Damage.unread`.
                for text in filter(None, map(source_text, self.source.texts(path))):
                    clear = is_clear(text)
                    structure = without_comments(text)[1].split(b"\n")
                    if clear:       # else a line can belong to something else
                        structure = structure[_head(structure, first) - 1:last]
                    self._look(b"\n".join(structure), origin)
                    self._read(b"\n".join(structure), True, origin)

        def enter(name: str, origin: Place) -> None:
            while name := around.get(name, ""):
                add_class(name, origin, used=False)

        def add_type(found: Type, origin: Place) -> None:
            """Lost code has a name for the class. It can only use it if it also has the classes that this one needs."""
            name, scope, needs = found
            if name in with_objects:
                return
            if missing := next((each for each in (scope, *needs.split("\t")) if each and each not in classes
                                and spaces.get(each.removeprefix(_SPACE)) is not True), ""):
                waiting[missing].append((found, origin))
            else:
                add_class(name, origin)

        def add_member(scope: str, lines: Lines, origin: Place) -> None:
            if scope in plain or scope in open_scopes or scope not in plain_known and spaces.get(scope, True):
                read_template(scope, lines, origin)
            else:
                later[scope].append((lines, origin))

        def add_objects(names: Iterable[str], origin: Place, by_lost: bool) -> None:
            """What runs when code makes, copies or destroys such objects, for all objects in them.

            ``by_lost``: lost code can give the values. Else it only gives a value that is converted, or the database has the code.
            """
            queue, done = list(names), objects[by_lost]
            while queue:
                each = queue.pop()
                if each in with_objects or each in done:
                    continue
                done.add(each)
                queue += (*inner.get(each, ()), *arguments.get(each, ()))
                if _general(each) in heads:     # the constructor can be a template too, and only lost code uses this instance of it
                    instances.append((each, origin, each not in members))
                for key, token in members.get(each, ()):
                    if token in ("", "="):
                        add_call(key, token, origin, by_lost)

        def add_call(key: str, token: str, origin: Place, by_lost: bool) -> None:
            implicit.setdefault((key, token), origin)
            if by_lost:
                direct.add((key, token))

        def add_class(name: str, origin: Place, used: bool = True) -> None:
            """``used`` is false for a class that lost code is only in: it can name the members, but it needs no object.

            It can still use the arguments of a template, which the source has other names for.
            """
            found = [(name, used)]
            while found:
                each, used = found.pop()
                if each in with_objects or each in classes and not used:
                    continue
                if used:
                    with_objects.add(each)
                found += [(base, used) for base in bases.get(each, ())]
                found += [(argument, True) for argument in arguments.get(each, ())]
                if each not in classes:
                    classes[each] = origin
                    result.usable.add(_plain(each))
                    open_scopes.add(_general(each))
                    open_space(split_scope(_general(each))[0], origin)
                    again.extend((other, origin) for other, _why in waiting.pop(each, ()))
                    for lines, _why in later.pop(_general(each), ()):
                        read_template(_general(each), lines, origin)
                if not used:
                    continue
                general = _general(each)
                by_general[general].append(each)
                if general in inside:
                    enter(each, origin)
                if general not in plain:
                    plain[general] = origin
                    for path, line in heads.get(general, ()):
                        read_template("", (path, line, line), origin)
                    for lines in source.templates.virtual.get(general, ()):
                        read_template(general, lines, origin)
                    # Lost code could have the only use of another instance.
                    again.extend((other, origin) for other in types.get(_last_name(general), ())
                                 if _general(other[0]) == general)
                for key, token in members.get(each, ()):
                    add_call(key, token, origin, True)
                add_objects(inner.get(each, ()), origin, True)

        again: deque[tuple[Type, Place]] = deque()
        instances: deque[tuple[str, Place, bool]] = deque()     # arguments of `add_class`
        result.names_known.update(map(_plain, result.known))
        plain_known = {*map(without_arguments, result.names_known), *heads}
        start = code[0][3]
        for name in anywhere:
            open_space(name, start)
        for path, _first, _last, place, _lost in code:
            open_file(path, place)
        surrounding: list[tuple[str, Place]] = []
        regions = {(region.path, region.first, region.column): region for region in result.regions}
        for row in source.rows("place_classes"):
            region = regions.get((row["path"], int(row["first"]), int(row["column"])))
            if region is None and row["path"] not in result.wide or row["kind"] == "result" and region and region not in self.returns:
                continue
            place = (region.path, region.first) if region else (row["path"], 0)
            # What makes an object of a class depends on all its members, so also on the bad one.
            add_class(row["class_name"], place, used=row["kind"] != "around" or region is None or region.kind == "class"
                      or region in self.lost_heads)
            surrounding.append((row["class_name"], place))
        for key, token in members.get("", ()):
            add_call(key, token, start, True)
        free = set(_OF_COROUTINES)              # nobody knows in which class code with these names is
        for path, first, last, place, lost in code:
            if path in result.wide:
                free.update(*map(_words, self.whole(path)[1]))
            with_literals, structure = (lines[first - 1:last] for lines in (self.whole if path in result.wide else self.text)(path)[:2])
            for is_lost, lines in _runs(structure, [number in lost for number in range(first, first + len(structure))]):
                if is_lost:
                    self._look(b"\n".join(lines), place)
                for part in _balanced_parts(lines) if is_lost else lines:
                    self._read(part, is_lost, place)
            for word in sorted(set().union(*map(_words, with_literals))):       # a string can name a function
                result.words.setdefault(word, place)
        while True:
            while self.queue or again or instances:
                if instances:
                    add_class(*instances.popleft())
                    continue
                if again:
                    add_type(*again.popleft())
                    continue
                word, is_lost, origin = self.queue.popleft()
                result.words.setdefault(word, origin)
                for body in self.macros.get(word, ()):
                    self._read(body, is_lost, origin)
                    if is_lost:
                        self._look(body, origin, _BINDING_IN_MACRO)
                for name in by_word.get(word, ()):
                    open_space(name, origin)
                if not is_lost:         # the database has this code, and so everything that it calls
                    continue
                for name, scope, needs in types.get(word, ()):
                    if word in free or word in result.everywhere and scope.startswith(_SPACE):
                        scope = ""
                    add_type((name, scope, needs), origin)
                for key in defaults.get(word, ()):
                    add_call(key, "default", origin, False)
                if word == "this":
                    for name, place in surrounding:
                        add_class(name, place)
                if word != "operator":
                    for scope, lines in source.templates.by_word.get(word, ()):
                        add_member("" if word in free or word in result.everywhere and scope in spaces else scope, lines, origin)
            more = False
            for (key, token), origin in list(implicit.items()):
                if (key, token) not in called and self._uses(token):
                    more = True
                    called.add((key, token))
                    if (short := source.key(key)) is not None:
                        result.unnamed.setdefault(short, origin)
                    if template := source.templates.by_key.get(short or ""):
                        read_template(*template, origin)
                    for default in defaults.get(key, ()):
                        add_call(default, "default", origin, False)
                    if token == "default":      # the database has the code that uses the result, except where it ends
                        add_objects(results.get(key, ()), origin, False)
                    else:
                        for name in results.get(key, ()):
                            add_class(name, origin)
                # A value can be converted once, and only an inner `{` starts anew.
                if (key, token) in called and token != "default" and key not in converted and (
                        (key, token) in direct or self.values):
                    more = True
                    converted.add(key)
                    add_objects(parameters.get(key, ()), origin, False)
            if more:
                continue
            if not self.queue and not again and not instances and pasted != len(self.pieces):
                pasted = len(self.pieces)
                for word in _joined({*source.names, *self.macros, *types, *source.templates.by_word, *by_word, *_WORDS_WITH_A_MEANING}
                                    - self.seen.keys(), self.pieces):
                    self._add(word, True, start)
                    if word == "auto":
                        self._add("get", True, start)
            if not self.queue and not again and not instances:
                return

    def _look(self, text: bytes, origin: Place, binding: re.Pattern[bytes] = _BINDING) -> None:
        """What lost code uses that no word tells. It can be in several lines."""
        self.values = self.values or _VALUES.search(text) is not None
        if binding.search(text):
            self._add("get", True, origin)

    def _read(self, text: bytes, lost: bool, origin: Place) -> None:
        for word in _words(text):
            self._add(word, lost, origin)
        if not lost:
            return
        self._keep_pieces(text)
        self.operators.update(token.decode("latin-1") for token in _OPERATORS.findall(text))
        self.numbers.update(_decoded(number) for pattern in (_NUMBER, _SUFFIX) for number in pattern.findall(text))

    def _keep_pieces(self, text: bytes) -> None:
        if not self.pasting.isdisjoint(_words(text)) or _PASTE.search(text):
            self.pieces.update(map(_decoded, _PIECE.findall(text)))
            self.signs.update(token for run in _OPERATORS.findall(text) for token in run.decode("latin-1"))
            self.suffixes.update(map(_decoded, re.findall(rb"\b(?!if\s*(?:[(!]|consteval|constexpr))[\w$\x80-\xff]+", text)))

    def _usable_types(self, code: Iterable[tuple[str, int, int, Place, Collection[int]]]) -> Iterable[Row]:
        """A local variable means nothing in the code of another function."""
        parts: dict[str, list[tuple[int, int]]] = defaultdict(list)
        for path, first, last, _place, _lost in code:
            parts[path].append((first, last))
        for row in self.source.rows("named_types"):
            if not (path := row.get("path")) or any(first <= int(row["line"]) <= last for first, last in parts[path]):
                yield row

    def _add(self, word: str, lost: bool, origin: Place) -> None:
        if self.seen.get(word) or word in self.seen and not lost:
            return
        self.seen[word] = lost
        self.queue.append((word, lost, origin))
        if lost and word in _OTHER_SPELLINGS:
            self.operators.update(_OTHER_SPELLINGS[word].split())
        if word == "for":
            self._add("begin", lost, origin)
            self._add("end", lost, origin)
        if lost and word in _COROUTINE:
            for name in sorted(_OF_COROUTINES | {"co_await"}):
                self._add(name, lost, origin)

    def _uses(self, token: str) -> bool:
        if token in ("", "()", "conversion", "default"):
            return True
        if token in ("new", "delete", "co_await"):
            return token in self.seen
        if token.startswith('""'):
            suffix = token[2:]
            return suffix in self.suffixes or any(number.endswith(suffix) for number in self.numbers)
        wanted = {"[]": ("[",), "<=>": ("<", ">"), "==": ("==", "!=")}.get(token, (token,))
        return any(each in run for each in wanted for run in self.operators) or any(len(each) > 1 and self.signs.issuperset(each) for each in wanted)


def _plain(name: str) -> str:
    """The qualified name of a class, see ``Damage::nameOf`` in the query."""
    return name.partition("{")[0]


def _general(name: str) -> str:
    return without_arguments(_plain(name))


# Text


def _without_directives(structure: bytes) -> bytes:
    """What the lines outside of directives have, without blanks."""
    kept, directive = [], False
    for line in structure.split(b"\n"):
        if not (directive := directive or _DIRECTIVE.match(line) is not None):
            kept.append(line)
        directive = directive and line.rstrip().endswith(b"\\")
    return b"".join(b"".join(kept).split())


def _words(text: bytes) -> set[str]:
    return set(map(_decoded, WORD.findall(text)))


def _decoded(name: bytes) -> str:
    return name.decode("utf-8", "replace")


def _macro_body(definition: bytes) -> bytes:
    """What a macro adds to the code that uses it: without literals, parameters (that code has the arguments) and pragmas."""
    text = without_comments(definition)[1]
    if text.startswith(b"("):           # a parameter list starts right after the name
        end = text.find(b")") + 1
        parameters = {*WORD.findall(text[:end]), b"__VA_ARGS__"}
        text = WORD.sub(lambda word: b" " if word[0] in parameters else word[0], text[end:])
    parts, at = [], 0
    for found in _PRAGMA.finditer(text):
        depth = 0
        for end in range(found.end(), len(text)):
            depth += (text[end] in _OPEN) - (text[end] in _CLOSE)
            if depth == 0:
                if found.start() >= at:
                    parts.append(text[at:found.start()])
                    at = end + 1
                break
    return b" ".join([*parts, text[at:]])


def _balanced(text: bytes) -> bool:
    depth = 0
    for letter in without_comments(text)[1]:
        depth += (letter in _OPEN) - (letter in _CLOSE)
        if depth < 0:
            return False
    return depth == 0


def _runs(lines: list[bytes], lost: list[bool]) -> Iterable[tuple[bool, list[bytes]]]:
    """The lines in groups that are lost or not."""
    for is_lost, group in groupby(zip(lost, lines, strict=True), key=lambda pair: pair[0]):
        yield is_lost, [line for _lost, line in group]


def _balanced_parts(lines: list[bytes]) -> Iterable[bytes]:
    """The shortest parts that have both ends of each round bracket. The arguments of a macro can start in another line."""
    part: list[bytes] = []
    depth = 0
    for line in lines:
        if part and depth <= 0 and line.strip() and not line.lstrip().startswith(b"("):
            yield b"\n".join(part)
            part, depth = [], 0
        part.append(line)
        depth += line.count(b"(") - line.count(b")")
    yield b"\n".join(part)


def _brackets(line: bytes) -> tuple[int, int]:
    """How many brackets in the line close one of an earlier line, and how many are still open at its end."""
    closed = open_ = 0
    for letter in line:
        if letter in _OPEN:
            open_ += 1
        elif letter in _CLOSE:
            closed, open_ = closed + (not open_), max(open_ - 1, 0)
    return closed, open_


def _ends_declaration(structure: list[bytes], line: int) -> bool:
    """Whether the `}` at the end of ``line`` ends a declaration, not a value or the class before the name of an object."""
    if next(filter(None, map(bytes.strip, structure[line:])), b"").startswith((b">", b",", b")", b"]")):
        return False
    depth, text = 0, b""
    for number in range(line, 0, -1):
        for at in range(len(structure[number - 1]) - 1, -1, -1):
            letter = structure[number - 1][at]
            depth += (letter in _CLOSE) - (letter in _OPEN)
            if depth == 0 and letter in _OPEN:
                text = structure[number - 1][:at].rstrip()
                break
        else:
            continue
        while number > 1 and not _DIRECTIVE.match(before := structure[number - 2]) and not before.rstrip().endswith((b";", b"{", b"}", b":")):
            number, text = number - 1, before + b" " + text
        return (text.endswith(b"}") or _BLOCK.search(text.decode("latin-1")) is not None) and _TYPE_BODY.search(text) is None
    return True


def _head(structure: list[bytes], line: int) -> int:
    """The first line of a declaration with its name in ``line``: its type, a `template` and attributes can be before that."""
    first = line
    closed = _brackets(structure[line - 1].rstrip(b" \t;}"))[0]        # it starts before a bracket that ends before its name
    while line > 1:
        line -= 1
        before = structure[line - 1].strip()
        if found := _DIRECTIVE.match(before):
            if not found[1].startswith((b"if", b"el", b"endif", b"pragma")):
                break
            continue
        if not closed and (before.endswith((b";", b"{")) or before.endswith(b":") and not before.endswith(b"::")
                           or before.endswith(b"}") and _ends_declaration(structure, line)):
            break
        more, open_ = _brackets(before)
        closed = max(closed - open_, 0) + more
        first = line
    return first


@lru_cache(maxsize=1 << 20)
def split_scope(name: str) -> tuple[str, str]:
    """``a::B<c::D>::e`` gives ``a::B<c::D>`` and ``e``."""
    depth = at = 0
    for found in _BRACKET_OR_SCOPE.finditer(name):
        if found[0] == "::":
            at = at if depth else found.end()
        elif name[found.start() - 1:found.start()] != "-":
            depth = max(depth + (found[0] in "<(["), 1) - (found[0] in ">)]")
    return name[:max(at - 2, 0)], name[at:]


@lru_cache(maxsize=1 << 20)
def without_arguments(name: str) -> str:
    """``a::B<c::D>::e`` gives ``a::B::e``."""
    if "<" not in name:
        return name
    parts, depth, at = [], 0, 0
    for found in _ARGUMENTS.finditer(name):
        if found[0] == "<":
            if not depth:
                parts.append(name[at:found.start()])
            depth += 1
        elif depth and name[found.start() - 1] != "-":
            depth -= 1
            at = found.end()
    return "".join([*parts, name[at:] if not depth else ""])


def _last_name(name: str) -> str:
    """``a::B<c::D>`` gives ``B``."""
    return without_arguments(split_scope(name)[1])


def _joined(names: Iterable[str], pieces: set[str]) -> list[str]:
    """The names that are made of several of the pieces."""
    found = []
    any_number = not _NUMBERS.isdisjoint(pieces)
    for name in names:
        ends = {0}
        for end in range(1, len(name) + 1):
            if any(name[start:end] in pieces or any_number and name[start:end].isdecimal()
                   for start in ends if (start, end) != (0, len(name))):
                ends.add(end)
        if len(name) in ends:
            found.append(name)
    return sorted(found)


def _with_joined_words(sources: Mapping[str, list[bytes]], macros: Mapping[str, set[bytes]], pasting: set[str], wanted: set[str]) -> set[str]:
    """The files where a macro with `##` can make one of these words, from what a statement has or gets from other macros."""
    names = sorted(macros.keys() | wanted)
    parts = {name: {_decoded(part) for body in bodies for part in _PIECE.findall(body)} for name, bodies in macros.items()}

    def expanded(words: Iterable[str]) -> set[str]:
        queue, found = list(words), set(words)
        while queue:
            new = parts.get(queue.pop(), set()) - found
            found |= new
            queue += new
        return found

    @lru_cache(maxsize=1 << 16)
    def can_join(given: frozenset[str]) -> bool:
        pieces: set[str] = expanded(given)
        while True:
            pieces |= set("0123456789") if not _NUMBERS.isdisjoint(pieces) else set()
            joined, queue, seen = set(), list(pieces), set()
            while queue:
                start = queue.pop()
                longer = bisect_right(names, start)
                if longer == len(names) or not names[longer].startswith(start):
                    continue            # no name goes on after this
                for piece in pieces:
                    if (text := start + piece) in seen or not (at := bisect_left(names, text)) < len(names) or not names[at].startswith(text):
                        continue
                    seen.add(text)
                    queue.append(text)
                    if names[at] == text:
                        joined.add(text)
            if joined & wanted:
                return True
            if pieces.issuperset(more := expanded(joined)):
                return False
            pieces |= more

    encoded = {name.encode() for name in pasting}
    return {path for path, texts in sources.items() if path and any(
        can_join(frozenset(map(_decoded, words))) for text in texts for words in statements(text, encoded))}


def _groups(rows: Iterable[Row], name: str, value: str) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for row in rows:
        groups[row[name]].append(row[value])
    return groups


def summary(damage: Damage) -> Counter[str]:
    return Counter({"files_with_errors_that_count_whole": len(damage.wide), "files_with_unknown_macros": len(damage.unread), "places_of_errors": len(damage.regions),
                    "names_at_places_of_errors": len(damage.words),
                    "functions_called_there_without_name": len(damage.unnamed)})


__all__ = ["RESULT_SETS", "Damage", "Region", "Source", "Templates", "assess", "summary", "without_comments"]
