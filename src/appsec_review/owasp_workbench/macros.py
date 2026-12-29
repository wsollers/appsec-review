"""The macros a function uses, with every definition the reviewed builds hold, and the functions they call.

A question about a log line cannot be answered from ``REPORT_ERROR("...")`` alone: the macro behind it adds the time and
the place. The definition is mostly in a header that no question is about. ``Macros`` finds it in what each build
recorded (its command lines, and every file they read).

A name can have several definitions, and which one a line uses depends on everything the compiler read before it. That
is not worked out here: the definitions are given as possible ones, the nearest first, with the conditions around them,
the builds that have none, how many more there are and whether some may be unknown.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from pathlib import PurePosixPath
import re
from typing import Any, NamedTuple

from . import c_subjects, session_code, side_context
from .build_files import HEADER_SUFFIXES
from .preprocessor import (
    _DEFINE, _NAME, _OPAQUE, _without_comments, INCLUDE, NEXT, UNCLEAR, UNKNOWN_VALUE, WRAPPED, Build, Directive, ReadFile,
    _names, branches, is_unclear, pack, unpack,
)
from .standards import digest

MACRO, FUNCTION, HELPER, LOGGED = "macro", "macro_function", "log_helper", "logged_object"
MAX_TEXT = 600  # characters of one definition
MAX_NAMES = 40  # macros per function, with those their definitions use
MAX_LEVELS = 4  # of definitions that use other macros
MAX_CANDIDATES = 4  # different definitions shown of one name
MAX_INDEXED = 8  # and kept of one that no asked function uses, to choose from for an answer that names it
MAX_CONDITIONS, MAX_CONDITION = 6, 200  # around one definition, and the characters of one of them
MAX_FUNCTIONS, MAX_FUNCTION_LEVELS, MAX_FUNCTION_TEXT = 6, 5, 4_000
MAX_HELPERS, MAX_HELPER_LINES = 3, 20  # per function: what its log lines call by a logging name
MAX_OBJECTS, MAX_FILLED = 3, 16  # per function: what its log lines pass on, and the lines that fill one of them
_MAX_FILES = 64  # read for a file that no build read
_MAX_NODES = 60  # functions looked at behind one definition
_NEAR_FILES = 40  # around a macro's own file that are searched for the functions it calls
_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
_UNEVALUATED = re.compile(r"\b(?:sizeof|decltype|alignof|noexcept)\s*\(")
_BEFORE_CALL = re.compile(r"([A-Za-z_]\w*)\s*\(")
_LOG_CALL = re.compile(r"(\w+\s*(?:\(\s*\)\s*)?(?:->|\.(?!\.)|::)\s*)?\b([A-Za-z_]\w*)\s*\(")
_LOG_DEFINITION = re.compile(r"\b(\w*[Ll][Oo][Gg]\w*)\s*\([^;{}()]*(?:\([^()]*\)[^;{}()]*)*\)\s*"
                             r"(?:(?:const|noexcept|override|final)\s*)*\{")
_GETTER = re.compile(r"\b([A-Za-z_]\w*)\s*\(\s*(?:void\s*)?\)\s*(?:(?:const|noexcept|override|final)\s*)*"
                     r"\{\s*return\s+(?:this\s*->\s*)?([A-Za-z_]\w*)\s*;\s*\}")
_READ = re.compile(r"(\w+\s*(?:\(\s*\)\s*)?(?:->|\.|::)\s*)?\b([A-Za-z_]\w*)\s*\(\s*\)")
_WHOLE_NAME = re.compile(r"\s*[*&]?\s*(?:this\s*->\s*)?([A-Za-z_]\w*)\s*")
_PAIR = re.compile(r'"([^"\\\n]*)"\s*,\s*"((?:[^"\\\n]|\\.)+)"')
_FILL = r"\b{}\s*(?:(?:\.|->)\s*(?:add|append|emplace|insert|push|put|set|with)\w*\s*\(|\[[^\]\n]*\]\s*=(?!=))"
# System headers define some of these again for old compilers, which says nothing about the code.
_LANGUAGE = frozenset("""
    alignas alignof and and_eq asm auto bitand bitor bool break case catch char char8_t char16_t char32_t class compl
    concept const consteval constexpr constinit const_cast continue co_await co_return co_yield decltype default delete do
    double dynamic_cast else enum explicit export extern false final float for friend goto if inline int long mutable
    namespace new noexcept not not_eq nullptr operator or or_eq override private protected public register
    reinterpret_cast requires restrict return short signed sizeof static static_assert static_cast struct switch template
    this thread_local throw true try typedef typeid typename union unsigned using virtual void volatile wchar_t while xor
    xor_eq""".split())
_LOG_WORDS = frozenset({"log", "logger", "logging"})
_TEMPLATE = re.compile(r"<[^<>;(){}]*>")
_NO_FUNCTIONS = frozenset({"while", "void", "defined", "static_assert", "if", "for", "switch", "return", "sizeof",
                           "decltype", "alignof", "noexcept", "catch", "do"})
_LOGS = re.compile(r"(?i)log|warn|trace")
_STAMPS = frozenset({"time", "date", "stamp", "timestamp", "clock", "now", "utc"})
_WRITES = frozenset({"log", "logger", "write", "writer", "flush", "emit", "entry", "record", "message", "format"})
_INCLUDED = re.compile(rf'({NEXT})?\s*["<]([^">]+)[">]')
_BUILT_IN = frozenset({"stdarg.h", "cstdarg", "varargs.h"})  # the extractor has these in itself
COMMAND_LINE, OUTSIDE = "the compiler's command line", "outside"
NOT_GIVEN = {"outside": "defined outside the reviewed source", "arguments": "a macro with arguments; its text is not given",
             "file": "in a file that is not accepted as reviewed source; its text is not given"}
NOT_RECORDED = "a file that is included is not in a build's records"
NOT_READ = "a file of a build could not be read reliably"
NO_BUILD = "no recorded build read the asked file"
NO_RECORDS = "reviewed builds without usable compiler records: {}"
FILES_ONLY = "only the files that this request may read were searched, not the builds"
NONE_FOUND, NOT_SEARCHED = "none found", "not searched"
ONLY_A_HINT = "only a hint: none found"
MAX_PLACES = 3  # of the other definitions of a constant that are named
UNKNOWN_CONDITIONS = "not known: the preprocessor conditions of this file cannot be read"

side_context.register(MACRO, (
    " A `macro` lists the possible definitions of a name the asked function uses, as found in the files and on the "
    "compiler command lines of the builds in `read_by`. Which one applies to the asked lines, or whether any does, is not "
    "established. `conditions` are the preprocessor conditions around a definition; a definition in the asked file counts "
    "only for the lines below it. For the builds in `no_include_found_in` nothing was found that brings the definition "
    "into the asked file; a file that includes the asked one can still have read it before. With `includes_not_followed` "
    "this was not looked at. The builds in `no_definition_found_in` compile the asked file too and no definition was "
    "found there: in them the name can be an ordinary function or variable. One with arguments counts only where `(` "
    "follows the name. A macro that is `not_followed` is used "
    "through other macros, and its definitions were not looked at because there are too many. "
    "An answer may rest on a macro only if its conclusion holds for every definition listed, if none is said to be "
    "missing or `not_followed`, and if it also holds where the name is no macro on that line, but an ordinary function or "
    "variable of that name, or nothing. Only a `macro_expansion` that establishes the definition for a build takes the place of this, for "
    "that build. One is missing when `further_definitions` is above 0, `list_may_be_incomplete` or "
    "`includes_not_followed` is given, or a `note` or a cut text stands for a definition; with `also_removed` the name may "
    "have no definition at all. Otherwise the outcome is `cannot_verify`, and the rationale names the build, definition or "
    "condition that decides it. `other_meaning` is a place where the text of the reviewed source seems to declare the name "
    "as something else, such as a function, or what a search for one gave. Other files, such as headers of libraries, "
    "were not searched, and a declaration can have a form that the search does not know. Only where it is exactly "
    "`none found` has every listed definition no condition and is it brought into the asked file, before the name is used, "
    "in every build that compiles that file. Then, if you know no library function or variable of that name, a compiled "
    "line can hardly use it as anything but a macro: do not answer `cannot_verify` only because that is not proven. "
    "Where it starts with `only a hint`, the macro can be absent on the asked lines and a declaration can have been missed, "
    "so the conclusion must also hold for an ordinary function or variable. That none was found is never by itself a "
    "reason for `satisfied`. "
    "`in_other_builds` counts places in builds that did not read the asked file; those cannot apply to it."))
side_context.register(FUNCTION, (
    " A `macro_function` is called by the macros shown, matched by name among the files around the macro's own file. "
    "What it adds to an entry, such as the time or the place, counts for every line that uses a definition calling it."))
side_context.register(HELPER, (
    " A `log_helper` is a small function that a log line calls by that name: it writes the entry or gives a value for it. "
    "An `ambiguous` one is only one of several functions of that name that can be meant."))
side_context.register(LOGGED, (
    " A `logged_object` is an object that a log line passes on. Its `text` has the line that declares it and the lines that "
    "put values into it, each after its path and line number, as found in the files of its own class. They say what an "
    "entry can hold; one can run only under a condition. `further_lines` counts those left out. Code elsewhere can add to "
    "an object that it can reach, and that was not searched: this matters only if something shown points to it. An "
    "`ambiguous` one is only one of several objects that can be meant."))


def _joined(folder: str, name: str) -> str:
    parts: list[str] = []
    for part in [*folder.split("/"), *name.strip().split("/")]:
        if part == ".." and parts:
            parts.pop()
        elif part not in {"", ".", ".."}:
            parts.append(part)
    return "/".join(parts)


def _folder(path: str) -> str:
    return path.rpartition("/")[0]


def _spaced(text: str) -> str:
    return " ".join(text.split())


def _bare(definition: str) -> str:
    """A definition without comments and spaces, to compare two readings of it."""
    return "".join(_without_comments(definition.replace("\\\r\n", "").replace("\\\n", "")).split())


def _inside(text: str, opened: int) -> int:
    """The place after the parenthesis that closes the one at ``opened``."""
    depth = 0
    for place in range(opened, len(text)):
        depth += (text[place] == "(") - (text[place] == ")")
        if not depth:
            return place + 1
    return len(text)


def _called(text: str) -> list[str]:
    """The names in front of an opening parenthesis, also behind template arguments."""
    for _ in range(8):
        text, count = _TEMPLATE.subn(" ", text)
        if not count:
            break
    return _BEFORE_CALL.findall(text)


def _without(text: str, pattern: re.Pattern[str], drop: Callable[[str], bool] = lambda _: True) -> str:
    """The text with a plain 0 for every match of ``pattern`` and the arguments behind it."""
    place = 0
    while match := pattern.search(text, place):
        if drop(match[0]):
            text = f"{text[:match.start()]} 0 {text[_inside(text, match.end() - 1):]}"
            place = match.start()
        else:
            place = match.end()
    return text


class _Place(NamedTuple):
    """One definition in one build: the number of its file, or -1 for a command line, and the text behind ``#define``."""

    file: int
    line: int
    text: str
    conditions: tuple[str, ...] = ()
    commands: frozenset[int] = frozenset()  # of a command line: the compiler runs that have it


class _Defined(NamedTuple):
    """What one file says about a macro: its definitions, each with whether the include guard is around it."""

    places: list[tuple[_Place, bool]]
    removed: bool


class _Files:
    """What the files of one build include, and where they define a macro. Nothing says which definition is in force."""

    def __init__(self, build: Build) -> None:
        self.build = build
        self._ends: dict[str, list[int]] | None = None
        self._includes: dict[int, tuple[list[int], bool, list[tuple[int, int]]]] = {}
        self._brought: dict[int, dict[int, int]] = {}
        self._guards: dict[int, str] = {}
        self._defined: dict[int, dict[str, _Defined]] = {}
        self._reached: dict[int, tuple[dict[int, int], frozenset[str]]] = {}
        self._places: dict[str, tuple[list[_Place], bool]] = {}
        self._outside_unclear: bool | None = None

    def number(self, path: str) -> int | None:
        return self.build._read.get(self.build._key(path))

    def _off(self, number: int, arm: int, arms: Sequence[Any]) -> bool:
        """If a build compiles nothing in this arm of a conditional."""
        while arm >= 0:
            branch = arms[arm]
            self.build._learn(_names((branch.condition, *branch.earlier)))
            if self.build._off(branch, number if number in self.build._own else -1):
                return True
            arm = branch.parent
        return False

    def _named(self, folder: str, name: str) -> list[int]:
        """The files of the target that an include can mean: the one beside the includer, or all with that ending."""
        near = self.build._read.get(self.build._key(_joined(folder, name)))
        return self._ending(name) if near is None else [near]

    def _ending(self, name: str) -> list[int]:
        build = self.build
        if self._ends is None:
            self._ends = {}
            for path, number in build._read.items():
                self._ends.setdefault(path.rsplit("/", 1)[-1], []).append(number)
        plain = build._key(_joined("", name))
        return [number for number in self._ends.get(plain.rsplit("/", 1)[-1], ())
                if f"/{build._key(build._files[number].path)}".endswith(f"/{plain}")]

    def includes(self, number: int) -> tuple[list[int], bool, list[tuple[int, int]]]:
        """The files of the target that this one includes, and whether one it includes is missing from the records.

        Then, with their lines, the includes that no condition can switch off and that can only mean one file: the one
        beside this file for a name in quotes, else the only one with that ending, if the build read no file with that
        name outside the target. An ``#include_next`` goes on from a folder the records do not name, so it never does.

        The extractor stops at an include it cannot open. So where no run stopped, a file that is not in the records
        was not opened, and an include of it under a condition was not in force. Without a condition it was: then
        something is wrong with the records.
        """
        if number not in self._includes:
            build, missing = self.build, False
            found: dict[int, None] = {}
            folder = _folder(build._files[number].path or "")
            sure: list[tuple[int, int]] = []
            rows, arms, inside = build._file(number)
            always = {-1, 0} if _guard(rows, arms) else {-1}
            certain = {-1, 0} if self.guard(number) else {-1}
            for row, arm in zip(rows, inside, strict=True):
                match = _INCLUDED.match(row.text) if row.kind == INCLUDE else None
                if match is None or self._off(number, arm, arms):
                    continue  # An include that leaves the name to a macro is in the records under its own name.
                name = match[2].replace("\\", "/")
                following = match[1] is not None
                named = [other for other in self._ending(name) if other != number] if following else self._named(folder, name)
                found.update(dict.fromkeys(named))
                base = build._key(name.rsplit("/", 1)[-1])
                beside = '"' in match[0] and build._key(_joined(folder, name)) in build._read
                if arm in certain and not following and (beside or base not in build._outside and len(self._ending(name)) == 1):
                    sure.append((row.line, named[0]))
                missing |= (base not in build._names and base not in _BUILT_IN
                            and (arm in always or not build._complete))
            self._includes[number] = list(found), missing, sure
        return self._includes[number]

    def brought(self, number: int) -> dict[int, int]:
        """The files that are read with this one under no condition, with the line of the include here that leads there."""
        if number not in self._brought:
            found: dict[int, int] = {}
            for line, target in self.includes(number)[2]:
                pending = [target]
                while pending:
                    if (item := pending.pop()) not in found and item != number:
                        found[item] = line
                        pending += [behind for _, behind in self.includes(item)[2]]
            self._brought[number] = found
        return self._brought[number]

    def reached(self, number: int) -> tuple[dict[int, int], frozenset[str]]:
        """Every file of the target behind the includes of this one with its level, and why some may be unknown."""
        if number not in self._reached:
            levels, level, reasons = {number: 0}, [number], set()
            while level:
                following = []
                for item in level:
                    targets, missing, _ = self.includes(item)
                    if missing:
                        reasons.add(NOT_RECORDED)
                    if self._unclear(item):
                        reasons.add(NOT_READ)
                    for target in targets:
                        if target not in levels:
                            levels[target] = levels[item] + 1
                            following.append(target)
                level = following
            if self._outside_unclear is None:
                self._outside_unclear = any(self._unclear(item) for item, file in enumerate(self.build._files)
                                            if file.path is None)
            if self._outside_unclear:
                reasons.add(NOT_READ)
            self._reached[number] = levels, frozenset(reasons)
        return self._reached[number]

    def _unclear(self, number: int) -> bool:
        if self.build._files[number].path is None:
            return is_unclear(self.build._files[number].packed)
        rows, arms, _ = self.build._file(number)
        return any(row.kind == UNCLEAR for row in rows) or not arms and any(row.kind == "endif" for row in rows)

    def places(self, name: str) -> tuple[list[_Place], bool]:
        """Every definition of a macro in the files and on the command lines, and whether one of them removes it."""
        if name not in self._places:
            build, removed = self.build, any(name in item.removed for item in self.build._compilations)
            found: list[_Place] = []
            for number in build._sites.get(name, ()):
                if (there := self._of_file(number).get(name)) is None:
                    continue
                removed |= there.removed
                guarded = self.guard(number) not in {"", name}
                found += [place._replace(conditions=place.conditions[1:]) if guarded and inside else place
                          for place, inside in there.places]
            given: dict[str, set[int]] = {}
            for number, item in enumerate(build._compilations):
                if name in item.defines:
                    value = item.defines[name]
                    given.setdefault(f"{name}(" if value == UNKNOWN_VALUE else _spaced(f"{name} {value}"),
                                     set()).add(number)
            found += [_Place(-1, 0, text, commands=frozenset(numbers)) for text, numbers in sorted(given.items())]
            self._places[name] = found, removed
        return self._places[name]

    def _of_file(self, number: int) -> dict[str, _Defined]:
        """Every macro that a file defines or removes, read once for all names."""
        if number not in self._defined:
            rows, arms, inside = self.build._file(number)
            around: list[tuple[str, ...]] = []  # an arm comes after the one around it
            for arm in arms:
                around.append((*(around[arm.parent] if arm.parent >= 0 else ()), _condition_of(arm)))
            found: dict[str, _Defined] = {}
            for row, arm in zip(rows, inside, strict=True):
                match = _DEFINE.match(row.text) if row.kind in {"define", "undef"} else None
                if match is None:
                    continue
                known = found.get(match[1], _Defined([], False))
                if row.kind == "undef":
                    known = known._replace(removed=True)
                else:
                    known.places.append((_Place(number, row.line, _spaced(row.text), around[arm] if arm >= 0 else ()),
                                         arm >= 0))
                found[match[1]] = known
            self._defined[number] = found
        return self._defined[number]

    def guard(self, number: int) -> str:
        """The name that can only be the file's include guard: around all of it, and used by nothing else.

        Only then its condition says nothing about when a definition in the file applies.
        """
        if number not in self._guards:
            build = self.build
            rows, arms, _ = build._file(number)
            guard = _guard(rows, arms)
            whole = (guard != "" and any(row.kind == WRAPPED for row in rows)
                     and set(build._sites.get(guard, ())) == {number}
                     and sum(row.kind in {"define", "undef"} and row.text.split(" ")[0] == guard for row in rows) == 1
                     and not any(guard in item.defines or guard in item.removed for item in build._compilations))
            self._guards[number] = guard if whole else ""
        return self._guards[number]


def _guard(rows: Sequence[Directive], arms: Sequence[Any]) -> str:
    """The name that the first arm tests and then defines, if every directive of the file is in it."""
    found = [row for row in rows if row.kind not in {INCLUDE, UNCLEAR, WRAPPED}]
    if len(found) < 3 or not arms or found[1].kind != "define" or sum(arm.parent < 0 for arm in arms) != 1:
        return ""
    guard = found[1].text.split(" ")[0]
    first, last = found[0], found[-1]
    whole = (first.kind in {"if", "ifndef"} and last.kind == "endif"
             and not any(row.kind == INCLUDE and not first.line < row.line < last.line for row in rows)
             and arms[0].condition.replace(" ", "") in {f"!defined({guard})", f"!defined{guard}"})
    return guard if whole else ""


def _condition_of(branch: Any) -> str:
    parts = [*(f"not ({text})" for text in branch.earlier), *([branch.condition] if branch.condition != "1" else [])]
    return " and ".join(parts) or "1"


def _of_texts(texts: Mapping[str, str]) -> _Files:
    """These files alone, without any build."""
    files, sites = [], {}
    for path, text in texts.items():
        packed, names, _, _ = pack(text)
        for name in names:
            sites.setdefault(name, []).append(len(files))
        files.append(ReadFile(path, packed))
    return _Files(Build((), {}, files, sites, ()))


def conditions_at(text: str, line: int) -> list[str]:
    """The preprocessor conditions around a line, without the one of an include guard."""
    files = _of_texts({"": text})
    rows = files.build._file(0)[0]
    nested = branches(rows, text.count("\n") + 1)
    if nested is None or files._unclear(0):
        return [UNKNOWN_CONDITIONS]
    arms = nested[0]
    return [_condition_of(arm) for number, arm in enumerate(arms)
            if arm.lines[0] <= line <= arm.lines[1] and (number or not files.guard(0))]


# What stands in front of a name that is declared, after comments, texts and preprocessor lines are taken out.
_LINES_OUT = re.compile(r"(?m)^[ \t\f\v]*#(?:[^\n\\]|\\\r?\n|\\)*")
_DECLARED = re.compile(
    r"(?:\b([A-Za-z_]\w*)|[\w>*&]>)\s+(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)\s*(?=[;=({\[,:)])"
    r"|(?:\A|[;{}]|:[ \t]*\n)\s*(?:[\w:]+[ \t]+){0,6}[\w:]+(?:<[^<>;{}()]*>)?\s*[*&]+\s*(?:const\s+)?(?:[A-Za-z_]\w*::)*"
    r"([A-Za-z_]\w*)\s*(?=[;=(\[,])")
# ``void (*name)(...)``, ``void (name)(...)`` and ``struct S {...} name;``.
_BRACKETED = re.compile(
    r"\b([A-Za-z_]\w*)(?:\s*[*&]+\s*|\s+|(?=\(\s*(?:\w+\s+)*(?:\w+::)*[*&^]))\(\s*(?:[A-Za-z_]\w*\s+)*"
    r"(?:[A-Za-z_]\w*::)*(?:[*&^]\s*)*(?:const\s+)?([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\]\s*)?\)\s*\(")
_AFTER_BODY = re.compile(r"\s*(?:[*&]\s*)*([A-Za-z_]\w*)\s*(?=[;,]|\[[^\]\n]*\]\s*;|(?:\[[^\]\n]*\]\s*)?=\s*\{)")
# ``int a, *name = 0;``: a type, then more than one name.
_STATEMENT = re.compile(r"[^;{}]+")
_TYPE = re.compile(r"\s*((?:[A-Za-z_][\w:]*[\s*&]+)+)(?=[A-Za-z_])")
_IN_BRACKETS = re.compile(r"\([^()]*\)|\[[^\[\]]*\]")
_DECLARATOR = re.compile(r"[\s*&]*(?:const\s+)?([A-Za-z_]\w*)\s*(?:\Z|[=:])")
_ARGUMENTS = re.compile(r"(?<=\w)<(?![^<>]*\s&&\s)[\w\s:,*&()\[\].]*>")
_DECLTYPE = re.compile(r"(?<=\bdecltype)[ \t]*\([^()\n]*\)")
_BODY = re.compile(r"\b(?:struct|class|union|enum)\b[^;{}()]*\Z")
_ENUM = re.compile(r"\benum\b[^;{}()]*\{([^{}]*)\}")
_CONSTANT = re.compile(
    r"^(?=[^\n;(){}=]*\b(?:const|constexpr|constinit|static)\b)[^\n;(){}=]*\b([A-Za-z_]\w*)[ \t]*(?:\[[^\]\n]*\][ \t]*)*[={]"
    r"|\busing[ \t]+([A-Za-z_]\w*)[ \t]*=|^[ \t]*typedef\b[^;\n]*\b([A-Za-z_]\w*)[ \t]*;", re.M)
_NOT_A_TYPE = frozenset("""
    return else case new delete goto throw do sizeof alignof typeid co_return co_await co_yield and or not xor operator
    static inline extern virtual explicit friend constexpr volatile register public private protected if while for switch
    catch""".split())
_NO_DECLARATION = frozenset({"return", "throw", "delete", "goto", "case", "new", "else", "do", "co_return", "co_yield"})


def _code_only(text: str) -> str:
    """The text without comments, literals and preprocessor lines, with its line ends."""
    return _LINES_OUT.sub(lambda match: "\n" * match[0].count("\n"), _OPAQUE.sub(
        lambda match: "\n" * match[0].count("\n") + (" " if match[0][0] == "/" else '""'), text))


def _enumerators(plain: str) -> Iterator[tuple[str, int]]:
    for match in _ENUM.finditer(plain):
        for part in re.finditer(r"(?:^|,)\s*([A-Za-z_]\w*)", match[1]):
            yield part[1], match.start(1) + part.start(1)


def _type_ends(plain: str) -> set[int]:
    """The places right after the body of a struct, class, union or enum, where a variable can follow."""
    found, opened, last = set(), [], 0
    for match in re.finditer(r"[;{}]", plain):
        if match[0] == "{":
            opened.append(_BODY.search(plain, last, match.start()) is not None)
        elif match[0] == "}" and opened and opened.pop():
            found.add(match.end())
        last = match.end()
    return found


def _listed(plain: str, type_ends: Set[int]) -> Iterator[tuple[str, int]]:
    """The names after the first one in declarations of several."""
    for statement in _STATEMENT.finditer(plain):
        text = statement[0]
        if "," not in text:
            continue
        after_body = statement.start() in type_ends
        kind = _TYPE.match(text)
        words = set() if kind is None else {*re.findall(r"[A-Za-z_][\w:]*", kind[1])}
        if words & _NO_DECLARATION or not (after_body or words - _NOT_A_TYPE):
            continue
        rest = text[0 if kind is None else kind.end():]
        while (shorter := _IN_BRACKETS.sub(" ", rest)) != rest:
            rest = shorter
        for part in rest.split(",")[1:]:
            if match := _DECLARATOR.match(part):
                place = re.search(rf"\b{match[1]}\b", text[text.index(",") + 1:])
                yield match[1], statement.start() + (text.index(",") + 1 + place.start() if place else 0)


def _declared(plain: str) -> dict[str, int]:
    """The names that a file seems to declare as a function, variable, type or enumerator, with the first line.

    ``plain`` is the file as ``_code_only`` gives it. A search of the text finds many forms, not all.
    """
    plain = _DECLTYPE.sub(lambda match: " " * len(match[0]), plain)
    for _ in range(4):
        plain, count = _ARGUMENTS.subn(lambda match: re.sub(r"[^\n]", " ", match[0]), plain)
        if not count:
            break
    places: dict[str, int] = {}
    for match in _DECLARED.finditer(plain):
        if match[1] not in _NOT_A_TYPE:
            places.setdefault(match[2] or match[3], match.start(2 if match[2] else 3))
    for match in _BRACKETED.finditer(plain):
        if match[1] not in _NOT_A_TYPE:
            places.setdefault(match[2], match.start(2))
    type_ends = _type_ends(plain)
    for end in sorted(type_ends):
        if match := _AFTER_BODY.match(plain, end):
            places.setdefault(match[1], match.start(1))
    for name, place in (*_listed(plain, type_ends), *_enumerators(plain)):
        places.setdefault(name, place)
    line_of = _line_of(plain)
    return {name: line_of(place) for name, place in places.items()}


def _constants(plain: str) -> Iterator[tuple[str, int]]:
    """The constants, enumerators and other names of a type that a file defines, with their lines."""
    line_of = _line_of(plain)
    for match in _CONSTANT.finditer(plain):
        yield match[match.lastindex or 1], line_of(match.start(match.lastindex or 1))
    for name, place in _enumerators(plain):
        yield name, line_of(place)


def _line_of(text: str) -> Callable[[int], int]:
    ends = [match.start() for match in re.finditer("\n", text)]
    return lambda place: bisect_right(ends, place - 1) + 1


class Macros:
    """The possible definitions of a macro for a function of the reviewed source.

    ``paths`` are the files of the target and ``read`` gives the text of one: they serve the files that no build
    read. Only text from the ``accepted`` files is given, of all others the place at most. ``unrecorded`` is the
    number of reviewed builds without usable compiler records.
    """

    def __init__(self, builds: Mapping[str, Build], *, paths: Iterable[str] = (),
                 read: Callable[[str], str | None] = lambda _: None, accepted: Iterable[str] | None = None,
                 unrecorded: int = 0) -> None:
        self.paths = tuple(sorted(paths))
        self.recorded, self._read, self.unrecorded = dict(sorted(builds.items())), read, unrecorded
        self._files = {label: _Files(build) for label, build in self.recorded.items()}
        self._accepted = None if accepted is None else frozenset(accepted)
        self._folded = {path.casefold(): path for path in self._accepted or ()}
        self._given: dict[int, frozenset[str]] = {}
        self._paths: dict[str, list[str]] = {}
        self._folders: dict[str, list[str]] = {}
        for path in self.paths:
            self._paths.setdefault(path.rsplit("/", 1)[-1].casefold(), []).append(path)
            if PurePosixPath(path).suffix.lower() in c_subjects.SUFFIXES:
                self._folders.setdefault(_folder(path), []).append(path)
        self._own: dict[str, dict[str, tuple[_Files, int]]] = {}
        self._made: dict[tuple[str, str, bool], dict[str, Any] | None] = {}
        self._defined: dict[str, frozenset[tuple[int, str]]] = {}
        self._macros: frozenset[str] | None = None
        self._first: dict[str, dict[str, int]] = {}
        self._meanings: dict[str, dict[str, int]] | None = None  # name -> path -> line
        self._constants: dict[str, list[tuple[str, int]]] = {}
        self._not_read = 0

    def _readers(self, path: str) -> dict[str, tuple[_Files, int]]:
        """Per build that read the file its number there; one entry without a name if none did."""
        if path not in self._own:
            found = {label: (files, number) for label, files in self._files.items()
                     if (number := files.number(path)) is not None}
            if not found and (alone := self._unread(path)) is not None:
                found[""] = alone, 0
            self._own[path] = found
        return self._own[path]

    def _unread(self, path: str) -> _Files | None:
        """A file no build read, with the reviewed files its includes lead to."""
        seen: set[str] = set()
        files: list[ReadFile] = []
        sites: dict[str, list[int]] = {}
        pending = [path]
        while pending and len(files) < _MAX_FILES:
            path = pending.pop(0)
            text = self._read(path) if path not in seen else None
            if text is None:
                continue
            packed, names, _, _ = pack(text)
            seen.add(path)
            for name in names:
                sites.setdefault(name, []).append(len(files))
            files.append(ReadFile(path, packed))
            for item in unpack(packed):
                match = _INCLUDED.match(item.text) if item.kind == INCLUDE else None
                if match is None:
                    continue
                name = match[2].replace("\\", "/")
                plain, near = _joined("", name), _joined(_folder(path), name)
                own = path if match[1] else None  # The next file of a name is never the file that asks for it.
                same = [other for other in self._paths.get(plain.rsplit("/", 1)[-1].casefold(), ()) if other != own
                        and (other == near or f"/{other}".casefold().endswith(f"/{plain}".casefold()))]
                pending += [near] if near in same else same if len(same) == 1 else []
        return _Files(Build((), {}, files, sites, ())) if files else None

    def _defines(self, build: Build) -> frozenset[str]:
        if id(build) not in self._given:
            self._given[id(build)] = frozenset(name for item in build._compilations for name in item.defines)
        return self._given[id(build)]

    def known(self, path: str, names: Iterable[str]) -> list[str]:
        """The names that some file read together with this one, or a command line, defines as a macro."""
        builds = [files.build for files, _ in self._readers(path).values()]
        return [name for name in dict.fromkeys(names) if name not in _LANGUAGE
                and any(name in build._sites or name in self._defines(build) for build in builds)]

    def builds(self, path: str) -> list[str]:
        """The builds that read the file."""
        return [label for label in self._readers(path) if label]

    def _path(self, files: _Files, number: int) -> tuple[str | None, bool]:
        """The path of a definition, or ``None`` outside the target, and if its text may be given."""
        if number < 0:
            return COMMAND_LINE, True
        path = files.build._files[number].path
        if path is None or self._accepted is None:
            return path, path is not None
        reviewed = self._folded.get(path.casefold()) if files.build._folds_case else path
        return (reviewed, True) if reviewed in self._accepted else (path, False)

    def definitions(self, path: str, name: str, *, called: bool = True) -> dict[str, Any] | None:
        """The possible definitions of a macro for a file, nearest first and in whole. ``None`` if there is none.

        Without ``called`` the name has no arguments behind it, so a macro that needs them is not meant.
        """
        key = path, name, called
        if key not in self._made:
            self._made[key] = self._define(self._readers(path), name, called, path=path)
        return self._made[key]

    def index(self, paths: Set[str]) -> dict[str, dict[str, Any]]:
        """All definitions of every macro that one of these files or a command line of a build defines, by name.

        They are for a function that does not use the macro itself: ``of_index`` chooses those of its builds.
        """
        readers = {label: (files, None) for label, files in self._files.items()}
        names = {name for files in self._files.values() for name, numbers in files.build._sites.items()
                 if any(files.build._files[number].path in paths for number in numbers)}
        for files in self._files.values():
            names |= self._defines(files.build)
        found = {}
        for name in sorted(names - _LANGUAGE):
            entry = self._define(readers, name, True, most=MAX_INDEXED)
            if entry is not None:
                found[name] = entry
        return found

    def labels(self, path: str) -> list[str]:
        """The builds with usable records that read the file."""
        return sorted(filter(None, self._readers(path)))

    def _names(self) -> frozenset[str]:
        """Every name that a file or command line of a build defines as a macro."""
        if self._macros is None:
            self._macros = frozenset(name for files in self._files.values()
                                     for name in (*files.build._sites, *self._defines(files.build)))
        return self._macros

    def defined(self, name: str) -> bool:
        """If any file or command line of a build defines the name as a macro."""
        return name in self._names()

    def _search(self) -> dict[str, dict[str, int]]:
        """Read the reviewed C and C++ files once for what they declare."""
        if self._meanings is None:
            self._meanings = {}
            for source in self.paths:
                if PurePosixPath(source).suffix.lower() not in c_subjects.SUFFIXES | HEADER_SUFFIXES:
                    continue
                text = self._read(source)
                if text is None:
                    self._not_read += 1
                    continue
                plain = _code_only(text)
                for declared, line in _declared(plain).items():
                    if declared in self._names():
                        self._meanings.setdefault(declared, {})[source] = line
                for constant, line in _constants(plain):
                    self._constants.setdefault(constant, []).append((source, line))
        return self._meanings

    def constants(self, paths: Set[str]) -> dict[str, list[tuple[str, int]]]:
        """The constants that one of these files defines and that are defined at other places too, with every place."""
        self._search()
        return {name: places for name, places in sorted(self._constants.items())
                if len(places) > 1 and any(path in paths for path, _ in places)}

    def _other_meaning(self, name: str, path: str | None, certain: bool) -> dict[str, Any] | str:
        """Where the reviewed source declares the name as something else than a macro, by a search of its text.

        That none was found says something about the asked file only when the name is ``certain`` to be a macro there.
        """
        if found := self._search().get(name):
            place = path if path in found else next(iter(found))
            return {"path": place, "line": found[place], **({"further_files": len(found) - 1} if len(found) > 1 else {})}
        if not self.paths or not self.recorded:
            return NOT_SEARCHED
        if self._not_read:
            return f"{ONLY_A_HINT}, and {self._not_read} files could not be read"
        return NONE_FOUND if certain else ONLY_A_HINT

    def _first_use(self, path: str, name: str) -> int:
        """The first line of a file that uses the macro, or any macro if only another one uses it. 0 if not known."""
        if path not in self._first:
            text, first = self._read(path), {}
            for number, line in enumerate([] if text is None else _code_only(text).split("\n"), 1):
                for used in _NAME.findall(line):
                    if used in self._names():
                        first.setdefault(used, number)
            self._first[path] = first
        return self._first[path].get(name) or min(self._first[path].values(), default=0)

    def _applies(self, files: _Files, own: int, item: _Place, use: int) -> bool:
        """If every compiler run of a build that reads the file ``own`` has read this definition before line ``use``."""
        if item.conditions:
            return False
        if item.file < 0:
            return item.commands >= set(files.build._own.get(own) or range(len(files.build._compilations)))
        line = item.line if item.file == own else files.brought(own).get(item.file)
        return line is not None and line < use

    def _define(self, readers: Mapping[str, tuple[_Files, int | None]], name: str, called: bool, *,
                path: str | None = None, most: int = MAX_CANDIDATES) -> dict[str, Any] | None:
        """The definitions in these builds, by nearness where the number of the asked file is given."""
        shown: dict[Any, dict[str, Any]] = {}  # per text its nearest place
        places: dict[Any, set[Any]] = {}
        leads: dict[Any, set[str]] = {}  # per text the builds where something brings it into the asked file
        certain: dict[Any, set[str]] = {}  # and those where nothing can keep it out
        reasons = {NO_RECORDS.format(self.unrecorded)} if self.unrecorded else set()
        removed, without = False, []

        def meant(files: _Files) -> tuple[list[tuple[_Place, str | None, bool]], bool]:
            found, taken_away = files.places(name)
            return [(item, *self._path(files, item.file)) for item in found
                    if called or not item.text.startswith(f"{name}(")], taken_away

        for label, (files, own) in readers.items():
            levels, unknown = ({}, frozenset()) if own is None else files.reached(own)
            if path is not None:
                reasons |= unknown if label else {NO_BUILD}
            found, taken_away = meant(files)
            removed |= taken_away
            if label and not found:
                without.append(label)
            for item, where, given in found:
                level = levels.get(item.file)
                commands = files.build._own.get(own)
                if item.file < 0:
                    rank = 2 if item.commands & {*(commands or ())} else 4
                else:
                    rank = 4 if level is None else min(level, 3) if level != 2 else 3
                same = OUTSIDE if where is None else item.text if given else (where, item.line)
                if level is not None or item.file < 0 and (commands is None or item.commands & {*commands}):
                    leads.setdefault(same, set()).add(label)
                if path is not None and label and self._applies(files, own, item, self._first_use(path, name)):
                    certain.setdefault(same, set()).add(label)
                places.setdefault(same, set()).add((where, item.line, item.text))
                order = where is None, rank, where or "", item.line
                entry = shown.get(same)
                if entry is None or order < entry["order"]:
                    entry = shown[same] = {"order": order, "builds": entry["builds"] if entry else set(),
                                           "where": where, "given": given, "place": item}
                if label:
                    entry["builds"].add(label)
        if not shown:
            return None
        elsewhere = {(where, item.line, item.text) for label, files in self._files.items() if label not in readers
                     for item, where, _ in meant(files)[0]} - set().union(*places.values())
        items = []
        for same, entry in sorted(shown.items(), key=lambda pair: pair[1]["order"]):
            if len(items) >= most and entry["where"] is not None:
                continue
            where, item, more = entry["where"], entry["place"], len(places[same]) - 1
            note = (NOT_GIVEN["outside"] if where is None else NOT_GIVEN["file"] if not entry["given"]
                    else NOT_GIVEN["arguments"] if item.file < 0 and item.text == f"{name}(" else None)
            items.append({
                **({"path": where} if where else {}), **({"line": item.line} if where and item.line else {}),
                **({"note": note} if note else {"definition": f"#define {item.text}"}),
                **({"conditions": list(item.conditions)} if item.conditions and entry["given"] else {}),
                **({"read_by": sorted(entry["builds"])} if entry["builds"] else {}),
                **({"no_include_found_in": apart} if path is not None and where and (
                    apart := sorted(entry["builds"] - leads.get(same, set()))) else {}),
                **({"same_text_elsewhere": more} if more and where else {})})
        always = not (without or removed or reasons or len(shown) > len(items)) and all(
            entry["builds"] and not entry["place"].conditions and entry["builds"] <= certain.get(same, set())
            for same, entry in shown.items())
        return {"name": name, "definitions": items, "further_definitions": len(shown) - len(items),
                **({"no_definition_found_in": without} if without else {}),
                "other_meaning": self._other_meaning(name, path, always),
                **({"list_may_be_incomplete": sorted(reasons)} if reasons else {}),
                **({"also_removed": True} if removed else {}),
                **({"in_other_builds": len(elsewhere)} if elsewhere else {})}

    def holds(self, label: str, name: str, path: str | None, line: int, text: str) -> tuple[str, str | None] | None:
        """The path and the text of a definition that this build has at that place, a command line without ``path``.

        ``None`` if the build or the reviewed file has another text there. There is no text where it may not be given.
        """
        files, wanted = self._files.get(label), _bare(text)
        for item in files.places(name)[0] if files is not None else ():
            own = None if item.file < 0 else files.build._files[item.file].path
            if item.file < 0:
                same = path is None
            else:
                same = None not in (path, own) and files.build._key(own) == files.build._key(path) and item.line == line
            if not same:
                continue
            where, given = self._path(files, item.file)
            if item.file < 0 and item.text == f"{name}(":  # the text of one with arguments is not recorded
                if wanted.startswith(item.text):
                    return where, None
            elif _bare(item.text) == wanted and (not given or item.file < 0 or (line, wanted) in self._reviewed(where)):
                return where, item.text if given else None
        return None

    def _reviewed(self, path: str) -> frozenset[tuple[int, str]]:
        """The definitions in the reviewed text of a file, with their lines."""
        if path not in self._defined:
            text = self._read(path)
            self._defined[path] = frozenset() if text is None else frozenset(
                (item.line, _bare(item.text)) for item in unpack(pack(text)[0]) if item.kind == "define")
        return self._defined[path]

    def text(self, path: str) -> str | None:
        return self._read(path)

    def beside(self, path: str) -> list[str]:
        """The file and those with its name and another suffix, in the same part of the source."""
        own = PurePosixPath(path)
        others = [other for suffix in sorted(c_subjects.SUFFIXES)
                  for other in self._paths.get(f"{own.stem}{suffix}".casefold(), ())
                  if other != path and other.split("/")[0] == path.split("/")[0]]
        return [path, *others[:MAX_CANDIDATES]]

    def included(self, path: str) -> list[str]:
        """The headers a file includes, itself or through one of them, and the sources beside the direct ones.

        Where a header has several such sources, one per platform, only those that a build of this file read count.
        """
        levels: list[dict[str, None]] = [{}, {}]
        for files, number in self._readers(path).values():
            level = [number]
            for found in levels:
                level = list(dict.fromkeys(target for item in level for target in files.includes(item)[0]))
                found.update(dict.fromkeys(files.build._files[item].path for item in level))
        builds = [files.build for label, (files, _) in self._readers(path).items() if label]
        beside: list[str] = []
        for item in levels[0]:
            sources = [other for suffix in sorted(c_subjects.SUFFIXES)
                       for other in self._paths.get(f"{PurePosixPath(item).stem}{suffix}".casefold(), ())
                       if PurePosixPath(other).suffix != PurePosixPath(item).suffix
                       and other.split("/")[0] == item.split("/")[0]]
            beside += [other for other in sources
                       if any(build._key(other) in build._read for build in builds)] or sources
        return [item for item in dict.fromkeys([*levels[0], *beside, *levels[1]]) if item != path]

    def near(self, path: str, macro_path: str) -> list[str]:
        """The reviewed files around a macro's own file.

        They are the file itself, what it includes, the sources beside those headers, and the other files in the
        folders where the macro's own file and the sources beside it are.
        """
        found: dict[str, None] = {}
        for files, _ in self._readers(path).values():
            number = files.number(macro_path)
            level = [] if number is None else [number]
            for _ in range(3):
                found.update(dict.fromkeys(files.build._files[item].path for item in level))
                level = list(dict.fromkeys(target for item in level for target in files.includes(item)[0]))
        headers = list(found)[:_NEAR_FILES]
        beside = [other for item in headers for suffix in sorted(c_subjects.SUFFIXES)
                  for other in self._paths.get(f"{PurePosixPath(item).stem}{suffix}".casefold(), ())
                  if other.split("/")[0] == item.split("/")[0]]
        folder = _folder(macro_path)
        headers_there = {PurePosixPath(item).stem.casefold() for item in headers if _folder(item) == folder}
        folders = [folder, *(_folder(item) for item in beside
                             if PurePosixPath(item).stem.casefold() in headers_there)]
        siblings = [other for item in dict.fromkeys(folders) for other in self._folders.get(item, ())]
        return list(dict.fromkeys([*headers, *beside, *siblings]))[:3 * _NEAR_FILES]


def indexed(macros: Macros, paths: Set[str], hide: Callable[[str], str]) -> dict[str, dict[str, Any]]:
    """``Macros.index`` as it is kept beside the table and sent."""
    return {name: _shown(entry, hide) for name, entry in macros.index(paths).items()}


def of_index(found: Mapping[str, Any], path: str, name: str, near: Set[str]) -> dict[str, Any] | None:
    """What ``Macros.index`` holds of a macro for the builds that read this file, those in the ``near`` files first."""
    entry, readers = found.get("defined", {}).get(name), set(found.get("readers", {}).get(path, ()))
    if entry is None or not readers:
        return None
    held = sorted((item for item in entry["definitions"] if readers.intersection(item.get("read_by", ()))),
                  key=lambda item: item.get("path") not in near)
    if not held and not entry["further_definitions"]:
        return None
    others = len(entry["definitions"]) - len(held)
    without = readers.intersection(entry.get("no_definition_found_in", ()))
    if not entry["further_definitions"]:
        without = readers.difference(*(item["read_by"] for item in held))
    return {
        **{key: value for key, value in entry.items() if key not in {"no_definition_found_in", "in_other_builds"}},
        "definitions": [{**item, "read_by": sorted(readers.intersection(item["read_by"]))}
                        for item in held[:MAX_CANDIDATES]],
        "further_definitions": entry["further_definitions"] + len(held[MAX_CANDIDATES:]),
        **({"no_definition_found_in": sorted(without)} if without else {}),
        "includes_not_followed": True, **({"in_other_builds": others} if others else {})}


def in_files(texts: Mapping[str, str], names: Iterable[str], hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """The macros of these names that the files define, where no build's records say more."""
    alone = _of_texts(texts)
    found = [entry for name in names if name not in _LANGUAGE and name in alone.build._sites
             if (entry := Macros({})._define({"": (alone, None)}, name, True)) is not None]
    return [{**_shown(entry, hide), "list_may_be_incomplete": [FILES_ONLY]} for entry in found]


def _shown(entry: Mapping[str, Any], hide: Callable[[str], str]) -> dict[str, Any]:
    """The entry as it is sent. A credential is recognised in the whole text, so it is hidden before the text is cut."""
    def shown(item: Mapping[str, Any]) -> dict[str, Any]:
        conditions = item.get("conditions", ())
        return {**item, **({"definition": _cut(hide(item["definition"]), MAX_TEXT)} if "definition" in item else {}),
                **({"conditions": [_cut(hide(text), MAX_CONDITION) for text in conditions[:MAX_CONDITIONS]]}
                   if conditions else {}),
                **({"further_conditions": len(conditions) - MAX_CONDITIONS} if len(conditions) > MAX_CONDITIONS else {})}
    return {"kind": MACRO, **entry, "definitions": [shown(item) for item in entry["definitions"]]}


def _cut(text: str, most: int) -> str:
    return text[:most] + (" ..." if len(text) > most else "")


def _texts(entry: Mapping[str, Any]) -> list[str]:
    return [item["definition"] for item in entry.get("definitions", ()) if "definition" in item]


def _with_arguments(text: str) -> set[str]:
    """The names with an opening parenthesis behind them, there or, for the last one, possibly where the text is put."""
    return {*re.findall(r"([A-Za-z_]\w*)\s*\(", text), *re.findall(r"([A-Za-z_]\w*)\s*\Z", text)}


def _replacement(definition: str) -> str:
    """What a shown definition puts in the place of the macro."""
    match = _DEFINE.match(definition.removeprefix("#define "))
    body = "" if match is None else match[3].partition(")")[2] if match[2] else match[3]
    return _LITERAL.sub(" ", body)


def _calls(text: str) -> list[str]:
    return [name for name in dict.fromkeys(_called(_without(text, _UNEVALUATED))) if name not in _NO_FUNCTIONS]


def table(macros: Macros, evidence: Iterable[Mapping[str, Any]], *, source: Callable[[str], Any | None],
          hide: Callable[[str], str] = str, expansions: Any = None) -> dict[str, Any]:
    """The macros of every function in the evidence.

    ``entries`` holds each definition or function once, by key. ``used`` gives, per evidence record, its macro names
    with their keys, those that the function names first; one that was not followed is only named. ``behind`` gives, per
    record, the functions its log macros lead to: only there does an answer turn on what such a function adds.
    ``objects`` gives, per record, the objects its log lines pass on that are filled elsewhere.
    ``source`` reads an accepted file, with its lines and functions. ``expansions`` are the uses for which a compiler's
    own record says the definition; a macro that they settle on every line and in every build needs no possible
    definitions.
    """
    entries: dict[str, dict[str, Any]] = {}
    used: dict[str, dict[str, list[str]]] = {}
    behind: dict[str, list[str]] = {}
    objects: dict[str, list[str]] = {}
    called: dict[Any, list[str]] = {}
    helpers = _Helpers(macros, source, hide)

    def keep(entry: dict[str, Any]) -> str:
        key = digest(entry)[:16]
        entries.setdefault(key, entry)
        return key

    for record in evidence:
        subject = record.get("source_subject") or {}
        if subject.get("language") != c_subjects.LANGUAGE or not record.get("excerpt"):
            continue
        path = record["reference"]["locator"]["path"]
        text = c_subjects.blank(str(record["excerpt"]))
        known_uses = {} if expansions is None else expansions.of(record, text)
        wanted = _used(macros, path, text, {name for name, (_, settled) in known_uses.items() if settled})
        if help_ := [keep(item) for item in helpers.of(record)]:
            behind[record["evidence_id"]] = help_
        if logged := [keep(item) for item in helpers.objects(record)]:
            objects[record["evidence_id"]] = logged
        if not wanted and not known_uses:
            continue
        names = {name: [keep(entry)] for name, (entry, _) in known_uses.items()}
        for name, entry in wanted.items():
            names.setdefault(name, []).append(keep(_shown(entry, hide)))
        used[record["evidence_id"]] = names
        for name in _for_log_lines(record, names, entries):
            leads = tuple(dict.fromkeys(lead for key in names[name] for used_there in entries[key]["definitions"]
                                        for lead in _leads(name, used_there)))
            if not leads:
                continue
            keys = tuple(macros.builds(path)), *leads
            if keys not in called:
                called[keys] = [keep(item) for item in _functions(macros, path, leads, source, hide)]
            known = behind.setdefault(record["evidence_id"], [])
            known += [key for key in called[keys] if key not in known]
    return {"entries": entries, "used": used, "behind": {key: value for key, value in behind.items() if value},
            **({"objects": objects} if objects else {})}


def _used(macros: Macros, path: str, text: str, settled: Set[str] = frozenset()) -> dict[str, dict[str, Any]]:
    """The macros that this text and the shown definitions of its macros name, those the text names first.

    The ``settled`` ones count only where another macro uses them. Those behind too many others or too many levels of
    them are not followed: they come last, without their definitions but with the number of them.
    """
    called = _with_arguments(text)
    found: dict[str, dict[str, Any]] = {}
    named: dict[str, dict[str, Any]] = {}
    level = [name for name in macros.known(path, _NAME.findall(text)) if name not in settled]
    depth = 0
    while level:
        following: list[str] = []
        before = set(called)
        for name in level:
            if (entry := macros.definitions(path, name, called=name in called)) is None:
                continue
            if name not in found and (depth >= MAX_LEVELS or len(found) >= MAX_NAMES):
                named[name] = {**side_context.only_named(entry), "not_followed": True}
                continue
            found[name] = entry
            for definition in _texts(entry):
                following += _NAME.findall(_replacement(definition))
                called |= _with_arguments(_replacement(definition))
        level = [name for name in macros.known(path, following)
                 if name not in found and name not in named or name in called - before]
        depth += 1
    return {**found, **named}


def _for_log_lines(record: Mapping[str, Any], names: Mapping[str, Sequence[str]],
                   entries: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The macros that write the log lines of a function, and those their definitions use."""
    first = record["reference"]["locator"]["lines"][0]
    lines = c_subjects.blank(str(record.get("excerpt") or "")).split("\n")
    marked = (record["source_subject"].get("recognisers") or {}).get(c_subjects.LOG_SINK) or ()
    logged = {name for number in marked if 0 <= number - first < len(lines)
              for name in _called(lines[number - first])}
    pending = [name for name in dict.fromkeys(_NAME.findall("\n".join(lines)))
               if name in names and (name in logged or _LOGS.search(name))]
    chosen: dict[str, None] = {}
    while pending:
        name = pending.pop(0)
        if name not in chosen:
            chosen[name] = None
            pending += [used for key in names[name] for text in _texts(entries[key])
                        for used in _NAME.findall(_replacement(text)) if used in names]
    return list(chosen)


class _Lead(NamedTuple):
    """What a definition calls, and the files to look for it."""
    macro: str
    paths: tuple[str, ...]
    calls: tuple[str, ...]
    text: str


def _leads(name: str, item: Mapping[str, Any]) -> list[_Lead]:
    """What a shown definition calls: by the names in its text and, where that is known, by the record of its code.

    A recorded name says more than the same one in the text and takes its place. A call that never runs leads nowhere.
    """
    every = [{**item, "name": name}, *item.get("uses", ())]
    if "calls" in item or item.get("expands_to_no_code"):
        recorded = [_without_templates(call) for call in item.get("calls", ())]
        known = {_without_templates(call).rsplit("::", 1)[-1] for call in (*recorded, *item.get("never_run_calls", ()))}
        named = [call for there in every if "definition" in there for call in _calls(_replacement(there["definition"]))]
        paths = tuple(dict.fromkeys(there["path"] for there in every if there.get("path", COMMAND_LINE) != COMMAND_LINE))
        return [_Lead(name, paths, tuple(dict.fromkeys([*recorded, *(call for call in named if call not in known)])),
                      item.get("definition", ""))]
    return [_Lead(there["name"], (there["path"],), tuple(_calls(_replacement(there["definition"]))), there["definition"])
            for there in every if "definition" in there and there["path"] != COMMAND_LINE]


def _without_templates(name: str) -> str:
    while (shorter := _TEMPLATE.sub("", name)) != name:
        name = shorter
    return name


def _is_named(called: str, function: str) -> bool:
    """If both names agree as far as both are qualified."""
    one, other = called.split("::"), function.split("::")
    known = min(len(one), len(other))
    return one[-known:] == other[-known:]


def _functions(macros: Macros, path: str, leads: Sequence[_Lead], source: Callable[[str], Any | None],
               hide: Callable[[str], str]) -> list[dict[str, Any]]:
    """The functions these definitions lead to: those that set a time with the way there, then those that write."""
    found: list[dict[str, Any]] = []
    size = 0
    for lead in leads:
        if not lead.calls:
            continue
        near = dict.fromkeys(name for place in lead.paths for name in macros.near(path, place))
        files = [item for name in near if (item := source(name)) is not None]
        by_name: dict[str, list[Any]] = {}
        for file in files:
            for item in file.subjects:
                if item.kind == "function":
                    by_name.setdefault(item.name.rsplit("::", 1)[-1].lstrip("~"), []).append((file, item))
        nodes: dict[Any, tuple[int, int, Any, Any, Any]] = {}  # place -> level, rank, the place that calls it, ...
        level: list[tuple[Any, str]] = [(None, name) for name in lead.calls]
        for depth in range(MAX_FUNCTION_LEVELS):
            following = []
            for caller, name in level:
                for file, item in by_name.get(name.rsplit("::", 1)[-1].lstrip("~"), ()):
                    if not _is_named(name, item.name):
                        continue
                    place = file.path, item.first
                    text = c_subjects.blank("\n".join(file.lines[item.first - 1:item.last]))
                    rank = _rank(item.name, text)
                    if place in nodes or not text.partition("{")[2].strip(" \t\r\n;}") or len(nodes) >= _MAX_NODES:
                        continue
                    nodes[place] = depth, rank, caller, file, item
                    following += [(place, called) for called in _calls(text)]
            level = following
        first: dict[Any, None] = {}
        for place in sorted((place for place, node in nodes.items() if node[1] == 0), key=lambda key: nodes[key][:2]):
            way = [place]
            while (caller := nodes[way[-1]][2]) is not None:
                way.append(caller)
            first.update(dict.fromkeys(reversed(way)))
        rest = sorted((place for place, node in nodes.items() if node[1] == 1 or not node[0]),
                      key=lambda key: (nodes[key][1], nodes[key][0], key))
        for place in dict.fromkeys([*first, *rest]):
            *_, file, item = nodes[place]
            shown = side_context.excerpt(file.lines, item.first, item.last, hide=hide)
            if len(found) >= MAX_FUNCTIONS or size + len(shown) > MAX_FUNCTION_TEXT:
                continue
            size += len(shown)
            found.append({"kind": FUNCTION, "name": item.name, "used_by_macro": lead.macro, "path": file.path,
                          "lines": [item.first, item.last], "text": shown})
    return found


def _rank(name: str, text: str) -> int:
    if any(_STAMPS.intersection(session_code.words(item)) for item in set(_NAME.findall(text))):
        return 0
    return 1 if _WRITES.intersection(session_code.words(name.rsplit("::", 1)[-1])) else 2


class _Helpers:
    """The small functions with a logging name that the log lines of a function call."""

    def __init__(self, macros: Macros, source: Callable[[str], Any | None], hide: Callable[[str], str]) -> None:
        self._macros, self._source, self._hide = macros, source, hide
        self._known: dict[str, list[str]] = {}
        self._getters: dict[str, list[str]] = {}
        self._read = False
        self._members: dict[tuple[str, str, str], dict[str, Any] | None] = {}
        self._got: dict[tuple[str, str], list[dict[str, Any]]] = {}

    def _search(self) -> None:
        if self._read:
            return
        self._read = True
        for path in self._macros.paths:
            if PurePosixPath(path).suffix.lower() in c_subjects.SUFFIXES:
                text = self._macros.text(path) or ""
                for pattern, known in ((_LOG_DEFINITION, self._known), (_GETTER, self._getters)):
                    for defined in sorted({match[1] for match in pattern.finditer(text)}):
                        known.setdefault(defined, []).append(path)

    def _named(self, name: str) -> list[tuple[Any, Any]]:
        self._search()
        return self._functions(name, self._known.get(name, ())[:_NEAR_FILES])

    def _functions(self, name: str, paths: Iterable[str]) -> list[tuple[Any, Any]]:
        return [(file, item) for path in paths if (file := self._source(path)) is not None for item in file.subjects
                if item.kind == "function" and item.name.rsplit("::", 1)[-1] == name]

    @staticmethod
    def _worth(file: Any, item: Any) -> bool:
        """If a function is small and does something."""
        return item.last - item.first < MAX_HELPER_LINES and bool(
            c_subjects.blank("\n".join(file.lines[item.first - 1:item.last])).partition("{")[2].strip(" \t\r\n;}"))

    @staticmethod
    def _logged(record: Mapping[str, Any], text: str) -> Iterator[tuple[int, int, int]]:
        """Where each log line of a function begins, and where its arguments begin and end."""
        starts = [0, *(match.end() for match in re.finditer("\n", text))]
        first = record["reference"]["locator"]["lines"][0]
        for number in (record["source_subject"].get("recognisers") or {}).get(c_subjects.LOG_SINK) or ():
            if 0 <= number - first < len(starts):
                begin = starts[number - first]
                line = _BEFORE_CALL.search(text, begin, (text.find("\n", begin) + 1 or len(text)))
                if line is not None:
                    yield begin, line.end(), _inside(text, line.end() - 1)

    def objects(self, record: Mapping[str, Any]) -> list[dict[str, Any]]:
        """The objects that the log lines pass on and that other code has filled with values."""
        path, asked = record["reference"]["locator"]["path"], record["source_subject"]["name"]
        text = c_subjects.blank(str(record["excerpt"]))
        read: dict[tuple[str, str], None] = {}
        members: dict[str, None] = {}
        for _, begin, end in self._logged(record, text):
            for argument in _arguments(text[begin:end]):
                whole = _WHOLE_NAME.fullmatch(argument)
                if whole is not None:
                    given = re.search(rf"\b\w+(?:\s+const)?[\s*&]+{whole[1]}\s*(?:=|\(|\{{)([^;]*)", text)
                    if given is None and not re.search(rf"\b\w+[\s*&>]+{whole[1]}\s*[;,)]", text):
                        members[whole[1]] = None
                    argument = given[1] if given else ""
                read.update({(match[2], _owner(text, match[1] or "", asked)): None for match in _READ.finditer(argument)})
        entries: list[dict[str, Any]] = []
        for name in members:
            if "::" in asked and (entry := self._filled(path, asked.rsplit("::", 2)[-2], name)):
                entries.append({**entry, "name": name})
        for key in read:
            if key not in self._got:
                self._got[key] = self._returned(*key)
            entries += self._got[key]
        return entries[:MAX_OBJECTS]

    def _returned(self, name: str, owner: str) -> list[dict[str, Any]]:
        """The filled objects that a small function of that name returns, of the class ``owner`` if it has one.

        A name that many classes use says nothing about the object unless its class is known.
        """
        self._search()
        paths = self._getters.get(name, [])
        naming = [path for path in paths if owner and owner in (self._macros.text(path) or "")]
        meant = [item for item in self._functions(name, naming[:_NEAR_FILES]) if item[1].name.split("::")[-2:-1] == [owner]]
        if not meant and len(paths) <= MAX_CANDIDATES:
            meant = self._functions(name, paths)
        found = {}
        for file, item in meant:
            got = _GETTER.search("\n".join(file.lines[item.first - 1:item.last]))
            if got and "::" in item.name and (entry := self._filled(file.path, item.name.rsplit("::", 2)[-2], got[2])):
                found[item.name] = entry
        return [{**entry, "name": full, **({"ambiguous": True} if len(meant) > 1 else {})}
                for full, entry in list(found.items())[:MAX_CANDIDATES]]

    def _filled(self, path: str, owner: str, member: str) -> dict[str, Any] | None:
        key = path, owner, member
        if key not in self._members:
            self._members[key] = self._fills(*key)
        return self._members[key]

    def _fills(self, path: str, owner: str, member: str) -> dict[str, Any] | None:
        """Where the files of a class declare a member and put values into it."""
        files = [file for other in self._macros.beside(path) if (file := self._source(other)) is not None]
        fill = re.compile(_FILL.format(member), re.IGNORECASE)
        if not any(fill.search("\n".join(file.lines)) for file in files):
            return None
        declared: list[str] = []
        lines: list[str] = []
        for file in files:
            text = "\n".join(file.lines)
            if member not in text:
                continue
            plain = c_subjects.blank(text)
            at = _line_of(plain)
            for match in fill.finditer(plain):
                line = at(match.start())
                inside = [item.name for item in file.subjects if item.kind == "function" and item.first <= line <= item.last]
                if member not in match[0] or inside and inside[-1].split("::")[-2:-1] not in ([owner], []):
                    continue
                end = plain.find(";", match.end())
                shown = " ".join(self._hide(self._pairs(text[match.start():end + 1 or None])).split())
                lines.append(f"{file.path}:{line}: {_cut(shown, MAX_CONDITION)}")
            declared += [f"{file.path}:{at(match.start(1))}: {' '.join(self._hide(match[1]).split())}" for match in
                         re.finditer(rf"^[ \t]*([\w:][\w:<>(), \t*&]*[ \t*&>]{member}\s*;)", plain, re.MULTILINE)
                         if match[1].split()[0] not in {"return", "delete", "else"}]
        lines = list(dict.fromkeys(lines))
        if not lines:
            return None
        return {"kind": LOGGED, "path": path, "text": "\n".join([*declared[:1], *lines[:MAX_FILLED]]),
                **({"further_lines": len(lines) - MAX_FILLED} if len(lines) > MAX_FILLED else {})}

    def _pairs(self, text: str) -> str:
        """Without a literal value that follows the name of a credential as the next argument."""
        def value(match: re.Match[str]) -> str:
            plain = f'{match[1]} = "{match[2]}"'
            return match[0] if self._hide(plain) == plain else f'"{match[1]}", "[hidden]"'
        return _PAIR.sub(value, text)

    def of(self, record: Mapping[str, Any]) -> list[dict[str, Any]]:
        locator, subject = record["reference"]["locator"], record["source_subject"]
        text = c_subjects.blank(str(record["excerpt"]))
        calls: dict[tuple[str, str], None] = {}
        for begin, _, end in self._logged(record, text):
            calls.update({(match[2], _owner(text, match[1] or "", subject["name"])): None for match in
                          _LOG_CALL.finditer(text, begin, end)
                          if not match[2].isupper() and _LOG_WORDS.intersection(session_code.words(match[2]))})
        entries: list[dict[str, Any]] = []
        sent = {(locator["path"], locator["lines"][0])}
        for name, owner in list(calls)[:MAX_HELPERS]:
            every = self._named(name)
            exact = [item for item in every if item[1].name.split("::")[-2:-1] == [owner]]
            meant = exact or every
            for file, item in [found for found in meant if self._worth(*found)][:MAX_CANDIDATES]:
                if (file.path, item.first) not in sent:
                    sent.add((file.path, item.first))
                    entries.append({"kind": HELPER, "name": item.name, "path": file.path,
                                    "lines": [item.first, item.last],
                                    **({"ambiguous": True} if len(meant) > 1 else {}),
                                    "text": self._hide("\n".join(file.lines[item.first - 1:item.last]))})
        return entries


def _arguments(text: str) -> list[str]:
    """The arguments of a call, given what is between its parentheses."""
    found, depth, begin = [], 0, 0
    for position, character in enumerate(text):
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(character, 0)
        if character == "," and not depth or depth < 0:
            found.append(text[begin:position])
            begin = position + 1
            if depth < 0:
                return found
    return [*found, text[begin:]]


def _owner(text: str, before: str, asked: str) -> str:
    """The class of the object or scope in front of a call, as far as the function's own text names it."""
    if before.endswith("::"):
        return before[:-2].strip()
    variable = re.match(r"\w+", before)
    if variable is None or variable[0] == "this":
        return asked.rsplit("::", 2)[-2] if "::" in asked else ""
    declared = re.search(rf"\b([A-Za-z_]\w*)(?:\s+const)?[\s*&]+{variable[0]}\b", text)
    return declared[1] if declared else ""


def of_log_lines(found: Mapping[str, Any], record: Mapping[str, Any], *, most: int) -> list[dict[str, Any]]:
    """What a question about the log lines of a function needs: its log macros, what they use and what they call.

    The objects that they pass on come first. Entries over ``most`` characters are only
    named, the definitions being taken first in the order they are used.
    """
    names = found["used"].get(record["evidence_id"], {})
    chosen = [key for name in _for_log_lines(record, names, found["entries"]) for key in names[name]]
    entries, size = [], 0
    logged = found.get("objects", {}).get(record["evidence_id"], ())
    for key in dict.fromkeys([*logged, *chosen, *found["behind"].get(record["evidence_id"], ())]):
        entry = found["entries"][key]
        length = side_context.length(entry)
        fits = size + length <= most
        size += length if fits else 0
        entries.append(entry if fits else side_context.only_named(entry))
    return entries
