"""Which lines of a C or C++ file the preprocessor switched off in every recorded build that read the file.

A build's own records decide: the macros on its compiler command lines and the text of every file its compiler
read. A macro has the set of values it can have at any point of any of those compilations, so a condition is
only ever "always true", "always false" or undecided, and undecided lines count as compiled.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
import re
from threading import Lock
from typing import Any, NamedTuple, TypeVar
import zlib

Range = tuple[int, int]
#: What a macro can be: not defined, defined with an unknown value, or the text it is replaced by.
UNDEFINED, UNKNOWN_VALUE = "\0undefined", "\0unknown"
Possible = frozenset[str]
_ABSENT: Possible = frozenset({UNDEFINED})
_ANYTHING: Possible = frozenset({UNDEFINED, UNKNOWN_VALUE})
_MOST_VALUES = 16
#: Rows of a packed file besides its directives: an include, that the file cannot be read reliably, and that all of
#: it is between its first and its last directive.
INCLUDE, UNCLEAR, WRAPPED = "include", "unclear", "wrapped"
NEXT = "next "  # before the name in an ``#include_next``: the file is not the first one of that name
#: Any record of a function or type with its ``kind``, ``name``, ``first`` and ``last`` line.
Definition = TypeVar("Definition", bound=Any)

_OPAQUE = re.compile(
    r"//(?:[^\n\\]|\\\r?\n|\\)*|/\*.*?(?:\*/|\Z)"
    r'|(?<![A-Za-z0-9_])(?:u8|[uUL])?R"(?P<mark>[^()\\\s"]{0,16})\(.*?\)(?P=mark)"'
    r'|"(?:[^"\\\n]|\\(?:\r?\n|.))*"|' + r"(?<![0-9A-Za-z_])'(?:[^'\\\n]|\\.)*'", re.S)
_DIRECTIVE = re.compile(r"^[ \t\f\v]*(?:#|%:|\?\?=)[ \t]*"
                        r"(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif|define|undef)\b"
                        r"((?:[^\n\\]|\\\r?\n|\\(?!\r?\n))*)", re.M)
_INCLUDE = re.compile(r'^[ \t]*(?:#|%:|\?\?=)[ \t]*(?:include_next|include|import)[ \t]*'
                      r'(?:["<]([^">\n]+)[">]|([A-Za-z_][^\n]*))', re.M)
_FOLLOWED = re.compile(r"^[ \t\f\v]*(?:#|%:|\?\?=)[ \t]*(include_next|include|import)\b([^\n]*)", re.M)
_SAVED = re.compile(r'\b(?:push|pop)_macro\s*\(\s*\\?"\s*([A-Za-z_]\w*)\s*\\?"\s*\)')
# Line ends, characters and split directive words that this reader and a compiler can take differently.
_UNCLEAR = re.compile(r"\r(?!\n)|\0|\?\?/\r?\n|^[ \t\f\v]*(?:#|%:|\?\?=)[ \t]*\w*\\\r?\n", re.M)
_JOINED = re.compile(r"\\\r?\n")
_NO_CODE = re.compile(r"[ \t]*#[ \t]*pragma[ \t]+once\b|\\\r?\n|\s")
_DEFINE = re.compile(r"\s*([A-Za-z_]\w*)(\()?(.*)", re.S)
_NAME = re.compile(r"[A-Za-z_]\w*")
_TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F']+|0[bB][01']+|\d[\d']*)([uUlLzZ]*)(?![\w.])|([A-Za-z_]\w*)"
                    r"|(<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%<>!~&|^?:()])|(\S))")
_BINARY = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7,
           "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}

# Names the compiler itself may define. A build that does not record one says nothing about it.
_COMPILER_NAME = re.compile(r"__\w*|_(?:M|CPP|MSC|MSVC|ATL)_?\w*|_(?:DEBUG|DLL|MT|OPENMP|PREFAST_|MANAGED|WINRT_DLL"
                            r"|CHAR_UNSIGNED|CONTROL_FLOW_GUARD|INTEGRAL_MAX_BITS|ISO_VOLATILE|KERNEL_MODE"
                            r"|NATIVE_WCHAR_T_DEFINED|WCHAR_T_DEFINED|VC_NODEFAULTLIB|WIN32|WIN64|GNU_SOURCE"
                            r"|REENTRANT|LP64|FORTIFY_SOURCE|STDC_PREDEF_H)|linux|unix|i386|arm")
_OTHER_SYSTEMS = frozenset({
    "__APPLE__", "__MACH__", "__ANDROID__", "__FreeBSD__", "__NetBSD__", "__OpenBSD__", "__DragonFly__", "__sun",
    "__EMSCRIPTEN__", "__wasm__", "__CYGWIN__", "__ORBIS__", "__PROSPERO__", "__SCE__", "__SWITCH__", "__NX__",
    "__hpux", "_AIX", "__HAIKU__", "__QNX__", "__QNXNTO__", "__CELLOS_LV2__", "__PS3__", "__PS4__", "__PS5__"})
_UNIX = frozenset({"__linux__", "__linux", "linux", "__gnu_linux__", "__unix__", "__unix", "unix"})
_WINDOWS = frozenset({"_WIN32", "_WIN64", "_MSC_VER", "_MSC_FULL_VER", "__MINGW32__", "__MINGW64__"})


class Directive(NamedTuple):
    line: int
    last: int
    kind: str
    text: str


class Branch(NamedTuple):
    """One arm of a conditional: its lines, what must be true, and the arms before it that must be false."""

    lines: Range
    condition: str
    earlier: tuple[str, ...]
    parent: int


def _without_comments(text: str) -> str:
    text = text.removeprefix("\ufeff")

    def blank(match: re.Match[str]) -> str:
        found = match[0]
        if found[0] == "/":
            # A directive goes on after a comment that spans lines.
            return " " + "\\\n" * found.count("\n") if "\n" in found else " "
        return re.sub(r"[^\n]", "x", found) if "\n" in found and found[0] != "'" and 'R"' in found[:4] else found

    return _OPAQUE.sub(blank, text) if "/" in text or 'R"' in text else text


def directives(text: str) -> tuple[Directive, ...]:
    return _directives(_without_comments(text))


def _directives(text: str) -> tuple[Directive, ...]:
    found, line, position = [], 1, 0
    for match in _DIRECTIVE.finditer(text):
        line += text.count("\n", position, match.start())
        position = match.start()
        body = match[2]
        found.append(Directive(line, line + body.count("\n"), match[1], _JOINED.sub(" ", body).strip()))
    return tuple(found)


def _is_wrapped(text: str) -> bool:
    """If a file without comments has nothing before its first ``#if`` and after its last ``#endif``."""
    found = list(_DIRECTIVE.finditer(text))
    return (bool(found) and found[0][1] in {"if", "ifndef"} and found[-1][1] == "endif"
            and not _NO_CODE.sub("", text[:found[0].start()] + text[found[-1].end():]))


def _followed(text: str) -> list[Directive]:
    """The includes of a file without comments, each with what is written after the word, an ``include_next`` marked."""
    found, line, position = [], 1, 0
    for match in _FOLLOWED.finditer(text):
        line += text.count("\n", position, match.start())
        position = match.start()
        found.append(Directive(line, line, INCLUDE, (NEXT if match[1] == "include_next" else "") + match[2].strip()))
    return found


def _saved(text: str) -> list[Directive]:
    """Where a file saves or brings back a macro. What is in force afterwards is not known, as after an ``#undef``."""
    return [Directive(line := text.count("\n", 0, match.start()) + 1, line, "undef", match[1])
            for match in _SAVED.finditer(text)]


def branches(found: Sequence[Directive], last_line: int) -> tuple[list[Branch], list[int]] | None:
    """The arms of every conditional and, per directive, the innermost arm it is in. ``None`` if they do not nest."""
    arms: list[list] = []
    inside: list[int] = []
    # Per open conditional: its current arm, the arm around it, the conditions tried, and whether #else was seen.
    open_: list[tuple[int, int, tuple[str, ...], bool]] = []
    for item in found:
        around = open_[-1][0] if open_ else -1
        if item.kind in {"if", "ifdef", "ifndef"}:
            condition = _condition(item)
            arms.append([(item.last + 1, last_line), condition, (), around])
            open_.append((len(arms) - 1, around, (condition,), False))
        elif item.kind in {"elif", "elifdef", "elifndef", "else"}:
            if not open_ or open_[-1][3]:
                return None
            arm, outer, tried, _ = open_.pop()
            arms[arm][0] = (arms[arm][0][0], item.line - 1)
            condition = "1" if item.kind == "else" else _condition(item)
            arms.append([(item.last + 1, last_line), condition, tried, outer])
            open_.append((len(arms) - 1, outer, (*tried, condition), item.kind == "else"))
        elif item.kind == "endif":
            if not open_:
                return None
            arm = open_.pop()[0]
            arms[arm][0] = (arms[arm][0][0], item.line - 1)
        inside.append(around)
    return None if open_ else ([Branch(*arm) for arm in arms], inside)


def _condition(item: Directive) -> str:
    if item.kind in {"if", "elif"}:
        return item.text
    name = _NAME.match(item.text)
    wanted = f"defined({name[0]})" if name else "?"
    return wanted if item.kind in {"ifdef", "elifdef"} else f"!{wanted}"


@dataclass(frozen=True, slots=True)
class Compilation:
    """The macros one recorded compiler command line defines and removes, and the system it compiles for.

    ``system`` is ``windows`` or ``linux``. With any other value nothing is assumed about the compiler's own macros.
    """

    defines: Mapping[str, str]
    removed: frozenset[str] = frozenset()
    system: str = ""
    compiler_version: str | None = None
    clang: bool = False

    def value(self, name: str) -> Possible:
        if name in self.defines:
            return frozenset({self.defines[name]})
        if name in self.removed or self._never_defined(name):
            return _ABSENT
        if (self.system, name) in {("windows", "_WIN32"), ("linux", "__linux__"), ("linux", "__unix__")}:
            return frozenset({"1"})
        if self.system == "windows" and name == "_MSC_VER" and self.compiler_version:
            return frozenset({self.compiler_version})
        return _ANYTHING if _COMPILER_NAME.fullmatch(name) else _ABSENT

    def _never_defined(self, name: str) -> bool:
        if self.system == "windows":
            return (name in _OTHER_SYSTEMS or name in _UNIX or name in {"__GNUC__", "__clang__"} and not self.clang
                    or name in {"_M_IX86", "_M_ARM", "_M_ARM64"} and "_M_X64" in self.defines
                    or name == "_DEBUG" and "NDEBUG" in self.defines)
        return self.system == "linux" and (name in _OTHER_SYSTEMS or name in _WINDOWS)


@dataclass(frozen=True, slots=True)
class ReadFile:
    """A file a build's compiler read: its target-relative path, or ``None`` outside the target, and its directives."""

    path: str | None
    packed: bytes


class Build:
    """What one build recorded, and what follows from it about the macros a file can see.

    ``compiled`` gives per compiled target file the numbers of its command lines. ``sites`` names per macro the
    files that define or remove it, and ``included`` the names of compiled files another file includes. A macro one
    source file defines is not visible in another, unless that file is included. ``names`` are the names, without
    folders, of all files the build read, and ``outside`` those of the files that are not in the reviewed source.
    ``complete`` says that no compiler run stopped early, so that none is missing.
    """

    def __init__(self, compilations: Sequence[Compilation], compiled: Mapping[str, Sequence[int]],
                 files: Sequence[ReadFile], sites: Mapping[str, Sequence[int]], included: Iterable[str] = (),
                 *, folds_case: bool = False, names: Iterable[str] = (), outside: Iterable[str] = (),
                 complete: bool = False) -> None:
        self._compilations, self._files, self._sites = tuple(compilations), files, sites
        self._folds_case = folds_case
        self._names = frozenset(self._key(name) for name in names)
        self._outside = frozenset(self._key(name) for name in outside)
        self._complete = complete
        included = {self._key(name) for name in included}
        commands = {self._key(path): tuple(numbers) for path, numbers in compiled.items()
                    if self._key(path).rsplit("/", 1)[-1] not in included}
        self._read: dict[str, int] = {}
        # Per file only its own command lines compile, those command lines. Any other file may see all of them.
        self._own: dict[int, tuple[int, ...]] = {}
        for number, file in enumerate(files):
            if file.path is not None:
                key = self._key(file.path)
                self._read.setdefault(key, number)
                if key in commands:
                    self._own[number] = commands[key]
        self._values: dict[str, set[tuple[int, str]]] = {}
        self._parsed: dict[int, tuple[tuple[Directive, ...], list[Branch], list[int]]] = {}

    def _key(self, path: str) -> str:
        return path.casefold() if self._folds_case else path

    def _possible(self, name: str, reader: int) -> Possible:
        """Every state of a macro in a file; ``reader`` is -1 for a file more than one compilation can read."""
        own = self._own.get(reader)
        found = {value for owner, value in self._values.get(name, ()) if own is None or owner in {-1, reader}}
        for compilation in self._compilations if own is None else (self._compilations[number] for number in own):
            found |= compilation.value(name)
        return _ANYTHING if len(found) > _MOST_VALUES else frozenset(found)

    def _file(self, number: int) -> tuple[tuple[Directive, ...], list[Branch], list[int]]:
        if number not in self._parsed:
            found = unpack(self._files[number].packed)
            self._parsed[number] = (found, *(branches(found, 0) or ([], [-1] * len(found))))
        return self._parsed[number]

    def _learn(self, names: Iterable[str]) -> None:
        """Find every value the files give these macros, and the macros the conditions around them name.

        Starts from the command lines and adds a definition once its conditions can hold, until nothing changes.
        """
        pending, waiting = [name for name in names if name not in self._values], []
        while pending:
            name = pending.pop()
            if name in self._values:
                continue
            self._values[name] = set()
            pending += _names(item.defines[name] for item in self._compilations if name in item.defines)
            for number in self._sites.get(name, ()):
                found, arms, inside = self._file(number)
                owner = number if number in self._own else -1
                for item, arm in zip(found, inside, strict=True):
                    match = _DEFINE.match(item.text) if item.kind in {"define", "undef"} else None
                    if match is None or match[1] != name:
                        continue
                    value = UNDEFINED if item.kind == "undef" else UNKNOWN_VALUE if match[2] else match[3].strip()
                    around = []
                    while arm >= 0:
                        around.append(arms[arm])
                        arm = arms[arm].parent
                    waiting.append((name, (owner, value), around))
                    pending += _names([value, *(branch.condition for branch in around),
                                       *(text for branch in around for text in branch.earlier)])
        changed = True
        while changed:
            changed, later = False, []
            for name, value, around in waiting:
                if value in self._values[name]:
                    continue
                if any(self._off(branch, value[0]) for branch in around):
                    later.append((name, value, around))
                else:
                    self._values[name].add(value)
                    changed = True
            waiting = later

    def _off(self, branch: Branch, reader: int) -> bool:
        def values(text: str) -> frozenset[int] | None:
            return evaluate(text, lambda name: self._possible(name, reader))
        return values(branch.condition) == {0} or any(
            (found := values(text)) is not None and 0 not in found for text in branch.earlier)

    def was_read(self, path: str) -> bool:
        return self._key(path) in self._read

    def switched_off(self, path: str, found: Sequence[Directive], last_line: int) -> list[Range] | None:
        """The lines of ``path`` this build left out, or ``None`` when it did not read the file."""
        number = self._read.get(self._key(path))
        if number is None:
            return None
        nested = branches(found, last_line)
        if nested is None:
            return []
        arms = nested[0]
        self._learn(_names(text for arm in arms for text in (arm.condition, *arm.earlier)))
        reader = number if number in self._own else -1
        off: list[bool] = []
        for arm in arms:
            off.append(arm.parent >= 0 and off[arm.parent] or self._off(arm, reader))
        return _merged(arm.lines for arm, left_out in zip(arms, off, strict=True) if left_out)


def _names(texts: Iterable[str]) -> set[str]:
    return {name for text in texts if text not in _ANYTHING for name in _NAME.findall(text)}


def _merged(ranges: Iterable[Range]) -> list[Range]:
    found: list[Range] = []
    for first, last in sorted(ranges):
        if last < first:
            continue
        if found and first <= found[-1][1] + 1:
            found[-1] = (found[-1][0], max(found[-1][1], last))
        else:
            found.append((first, last))
    return found


def overlap(left: Sequence[Range], right: Sequence[Range]) -> list[Range]:
    """The lines both have."""
    return _merged((max(a, c), min(b, d)) for a, b in left for c, d in right if max(a, c) <= min(b, d))


class SwitchedOff:
    """The lines no recorded build compiled, per file.

    With ``decided``, only those files have an answer: any other may be in a build without usable records.
    """

    def __init__(self, builds: Sequence[Build] = (), decided: frozenset[str] | None = None) -> None:
        self._builds, self._decided = tuple(builds), decided
        self._lock = Lock()

    def was_read(self, path: str) -> bool:
        return any(build.was_read(path) for build in self._builds)

    def lines(self, path: str, text: str) -> tuple[Range, ...]:
        if not self._builds or self._decided is not None and path not in self._decided:
            return ()
        if "\r" in text.replace("\r\n", ""):
            return ()  # Compilers and the other readers of this text do not agree on its line numbers.
        found = directives(text)
        if not any(item.kind in {"if", "ifdef", "ifndef"} for item in found):
            return ()
        common: list[Range] | None = None
        with self._lock:
            for build in self._builds:
                off = build.switched_off(path, found, text.count("\n") + 1)
                if off is not None:
                    common = off if common is None else overlap(common, off)
        return tuple(common or ())


def without_lines(text: str, ranges: Sequence[Range], first_line: int = 1) -> str:
    """``text`` with these lines blanked. Every other character keeps its line and offset."""
    if not ranges:
        return text
    lines = text.split("\n")
    for first, last in ranges:
        for number in range(max(first - first_line, 0), min(last - first_line + 1, len(lines))):
            lines[number] = " " * len(lines[number])
    return "\n".join(lines)


def compiled_definitions(every: Iterable[Definition], compiled: Iterable[Definition], ranges: Sequence[Range],
                         first_line: int = 1) -> list[Definition]:
    """The definitions a build compiled at least one line of, as read without their switched-off lines.

    ``every`` was read from the whole text and ``compiled`` from the text with those lines blanked. A definition
    that only the whole text shows as complete stays as it is there.
    """
    known = {(item.kind, item.name, item.first, item.last): item for item in compiled}
    kept = []
    for item in every:
        span = (item.first + first_line - 1, item.last + first_line - 1)
        shared = overlap((span,), ranges)
        if shared == [span]:
            continue
        kept.append(known.get((item.kind, item.name, item.first, item.last), item) if shared else item)
    return kept


def pack(text: str) -> tuple[bytes, frozenset[str], frozenset[str], frozenset[str]]:
    """A file's directives and includes in a small form, the macros it defines or removes, and what it includes.

    That is the names of the files, and the text of every ``#include`` that leaves the name to a macro.
    """
    plain = _without_comments(text)
    unclear = [Directive(1, 1, UNCLEAR, "")] if _UNCLEAR.search(plain) else []
    wrapped = [Directive(1, 1, WRAPPED, "")] if _is_wrapped(plain) else []
    found = sorted([*unclear, *wrapped, *_directives(plain), *_followed(plain), *_saved(plain)],
                   key=lambda item: (item.line, item.kind != UNCLEAR))
    names = frozenset(match[1] for item in found if item.kind in {"define", "undef"}
                      if (match := _DEFINE.match(item.text)))
    rows = "\n".join(f"{item.line} {item.kind} {' '.join(item.text.split())}" for item in found)
    included, computed = set(), set()
    for match in _INCLUDE.finditer(text.removeprefix("\ufeff")):
        if match[1]:
            included.add(re.split(r"[\\/]", match[1])[-1])
        else:
            computed.add(match[2])
    return zlib.compress(rows.encode("utf-8", "replace"), 1), names, frozenset(included), frozenset(computed)


def unpack(data: bytes) -> tuple[Directive, ...]:
    rows = (row.split(" ", 2) for row in zlib.decompress(data).decode("utf-8").split("\n") if row)
    return tuple(Directive(int(line), int(line), kind, text) for line, kind, text in rows)


def is_unclear(data: bytes) -> bool:
    """If a packed file has text that a compiler can split into other lines than this reader."""
    return zlib.decompressobj().decompress(data, 32).startswith(f"1 {UNCLEAR} ".encode())


def replacements(computed: Iterable[str], compilations: Sequence[Compilation], files: Sequence[ReadFile],
                 sites: Mapping[str, Sequence[int]]) -> Iterator[str]:
    """These texts and every text the macros in them can stand for, whatever the conditions around a definition."""
    pending, seen = list(computed), set()
    while pending:
        text = pending.pop()
        yield text
        for name in _names([text]) - seen:
            seen.add(name)
            pending += [item.defines[name] for item in compilations if name in item.defines]
            pending += [match[3] for number in sites.get(name, ()) for item in unpack(files[number].packed)
                        if item.kind == "define" and (match := _DEFINE.match(item.text)) and match[1] == name]


def evaluate(text: str, possible: Callable[[str], Possible]) -> frozenset[int] | None:
    """Every value a preprocessor expression can have, or ``None`` when that is not known."""
    try:
        return _Expression(text, possible, ()).whole()
    except (_Unreadable, RecursionError):
        return None


class _Unreadable(ValueError):
    pass


class _Expression:
    def __init__(self, text: str, possible: Callable[[str], Possible], expanding: tuple[str, ...]) -> None:
        self.tokens = list(_tokens(text))
        self.position, self.possible, self.expanding = 0, possible, expanding

    def whole(self) -> frozenset[int] | None:
        value = self.ternary()
        if self.position != len(self.tokens):
            raise _Unreadable
        return value

    def peek(self) -> str:
        return self.tokens[self.position][1] if self.position < len(self.tokens) else ""

    def take(self, wanted: str | None = None) -> tuple[str, str]:
        if self.position >= len(self.tokens) or wanted is not None and self.tokens[self.position][1] != wanted:
            raise _Unreadable
        self.position += 1
        return self.tokens[self.position - 1]

    def ternary(self) -> frozenset[int] | None:
        value = self.binary(1)
        if self.peek() != "?":
            return value
        self.take()
        first = self.ternary()
        self.take(":")
        second = self.ternary()
        if value is not None and 0 not in value:
            return first
        if value == {0}:
            return second
        return None if first is None or second is None else first | second

    def binary(self, level: int) -> frozenset[int] | None:
        left = self.unary()
        while (rank := _BINARY.get(self.peek(), 0)) >= level:
            operator = self.take()[1]
            left = _apply(operator, left, self.binary(rank + 1))
        return left

    def unary(self) -> frozenset[int] | None:
        kind, token = self.take()
        if token in {"!", "~", "-", "+"} and kind == "operator":
            value = self.unary()
            if token == "!":
                return frozenset(int(not item) for item in value) if value is not None else frozenset({0, 1})
            if value is None:
                return None
            return frozenset({"~": lambda item: ~item, "-": lambda item: -item, "+": lambda item: item}[token](item)
                             for item in value)
        if token == "(":
            value = self.ternary()
            self.take(")")
            return value
        if kind == "number":
            digits = token.replace("'", "")
            try:
                return frozenset({int(digits, 0) if digits[:2].lower() in {"0x", "0b"} or set(digits) == {"0"}
                                  else int(digits, 8) if digits[0] == "0" else int(digits)})
            except ValueError:  # Such as 08, which is no octal number, or thousands of digits
                raise _Unreadable from None
        if kind != "name":
            raise _Unreadable
        if token == "defined":
            bracket = self.peek() == "("
            if bracket:
                self.take()
            kind, name = self.take()
            if kind != "name":
                raise _Unreadable
            if bracket:
                self.take(")")
            states = self.possible(name)
            return frozenset(int(state != UNDEFINED) for state in states)
        if self.peek() == "(":
            depth = 0
            while True:
                bracket = self.take()[1]
                depth += (bracket == "(") - (bracket == ")")
                if not depth:
                    return None
        return self.macro(token)

    def macro(self, name: str) -> frozenset[int] | None:
        if name in {"true", "false"}:
            return frozenset({int(name == "true")})
        if name in self.expanding:
            return None
        found: set[int] = set()
        for state in self.possible(name):
            if state == UNDEFINED:
                found.add(0)
                continue
            inner = _Expression(state, self.possible, (*self.expanding, name)) if state != UNKNOWN_VALUE else None
            # An unbracketed expression can bind differently once it is pasted into another one.
            if inner is None or not inner.stands_alone():
                return None
            value = inner.whole()
            if value is None:
                return None
            found |= value
        return frozenset(found) if len(found) <= _MOST_VALUES else None

    def stands_alone(self) -> bool:
        tokens = [token for _, token in self.tokens]
        if len(tokens) == 1 or len(tokens) == 2 and tokens[0] == "-":
            return self.tokens[-1][0] in {"number", "name"}
        if not tokens or tokens[0] != "(":
            return False
        depth = 0
        for number, token in enumerate(tokens):
            depth += (token == "(") - (token == ")")
            if not depth:
                return number == len(tokens) - 1
        return False


def _tokens(text: str) -> Iterator[tuple[str, str]]:
    position, text = 0, text.rstrip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None or match[5]:
            raise _Unreadable
        position = match.end()
        yield (("number", match[1]) if match[1] else ("name", match[3]) if match[3] else ("operator", match[4]))


def _apply(operator: str, left: frozenset[int] | None, right: frozenset[int] | None) -> frozenset[int] | None:
    if operator in {"&&", "||"}:
        states = [{0, 1} if value is None else {int(bool(item)) for item in value} for value in (left, right)]
        combine = min if operator == "&&" else max
        return frozenset(combine(a, b) for a in states[0] for b in states[1])
    if left is None or right is None:
        return frozenset({0, 1}) if operator in {"==", "!=", "<", ">", "<=", ">="} else None
    if operator in {"/", "%"} and 0 in right or operator in {"<<", ">>"} and any(not 0 <= n < 64 for n in right):
        return None
    actions = {
        "==": lambda a, b: int(a == b), "!=": lambda a, b: int(a != b), "<": lambda a, b: int(a < b),
        ">": lambda a, b: int(a > b), "<=": lambda a, b: int(a <= b), ">=": lambda a, b: int(a >= b),
        "|": lambda a, b: a | b, "^": lambda a, b: a ^ b, "&": lambda a, b: a & b, "<<": lambda a, b: a << b,
        ">>": lambda a, b: a >> b, "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b,
        "/": lambda a, b: abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1),
        "%": lambda a, b: abs(a) % abs(b) * (-1 if a < 0 else 1)}
    found = frozenset(actions[operator](a, b) for a in left for b in right)
    # Preprocessor arithmetic has 64 bits, and which signedness it uses is not tracked here.
    return found if len(found) <= _MOST_VALUES and all(abs(item) < 1 << 62 for item in found) else None
