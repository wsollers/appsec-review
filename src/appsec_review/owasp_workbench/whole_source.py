"""Where the whole reviewed source defines a name.

An answer names code that it was not given. The files of its component and those that it includes are searched first; this
searches every accepted file, whatever component it belongs to. The bytes are only looked at to choose the files: what is
given comes from the file as it was accepted, read with its checksum.

A name is said to be nowhere only after every file was searched and nothing was left that could define it unseen: a file
that can't be read, code of another origin, a language that isn't parsed, a macro that gets the name or can put it
together, a place that isn't understood.
"""
from __future__ import annotations

from array import array
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
import re
import threading
from typing import Any, NamedTuple

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.review.dispositions import FIRST_PARTY

from .read_focus import SourceText, simple_name
from .subject_selection import C_CPP, subject_language

MAX_PARSED = 16  # files read for one name; one that more files seem to define is too common to say which is meant
MAX_BASES, MAX_LEVELS = 8, 4
_HEAD = 4_000  # characters of the parameters and initialisers of a function
_STATEMENT_LINES, _SMALL_ENUM = 40, 20

FUNCTION, TYPE, VALUE, DECLARED = "function", "type", "value", "declaration"
_MAX_DECLARED = 4

# Comments, texts and preprocessor lines, each up to where it ends.
_NO_CODE = re.compile(r"""(?ms)//(?:\\\n|[^\n])*|/\*.*?(?:\*/|\Z)|^[ \t]*\#(?:\\\r?\n|/\*.*?\*/|[^\n])*|\bR"([^\s()\\]{0,16})\(.*?\)\1"|"""
                      r""""(?:\\.|[^"\\\n])*"|(?<![0-9A-Fa-f])'(?:\\.|[^'\\\n])+'|(?<=\b[LuU])'(?:\\.|[^'\\\n])+'""")
_WORD = re.compile(rb"[A-Za-z_]\w*")
_NOT_A_LINE = re.compile(r"[^\n]")
_ARMS = re.compile(r"(?m)^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b")
_SCOPE = re.compile(r"\b(class|struct|union|namespace|enum(?:\s+(?:class|struct))?)\b([^;{}()=]*(?:\([^()]*\)[^;{}()=]*)*)\{")
_NOT_A_NAME = re.compile(r"\b(?:final|sealed|abstract|alignas\s*\([^()]*\)|__declspec\s*\([^()]*\)|__attribute__\s*\(\([^()]*\)\))")
_TAIL = re.compile(r"\s*(?:(?:const|volatile|override|final|sealed|try|mutable)\b\s*|(?:noexcept|throw)\b\s*(?:\([^()]*\)\s*)?|&&?\s*|"
                   r"->\s*[\w:<>,*&\s]+?(?=\{)|[A-Z_][A-Z0-9_]+\b\s*(?:\([^()]*\)\s*)?)*")
_NO_RETURN_TYPE = re.compile(r"(?:\b(?:return|new|throw|else|case|goto|delete|do|not|and|or|co_\w+)|->|&&|\|\||[=(!,?+/|<\[.%^~-])\Z")
_ACCESS = re.compile(r"\b(?:public|private|protected|signals|slots|Q_\w+)\s*:\Z")
_WORDS_OF_LANGUAGE = frozenset("""
    alignof and auto bool break case catch char class const constexpr continue decltype default delete do double else enum
    explicit export extern false float for friend goto if inline int long namespace new noexcept not nullptr operator or
    private protected public register return short signed sizeof static static_assert static_cast dynamic_cast
    reinterpret_cast const_cast struct switch template this throw true try typedef typeid typename union unsigned using
    virtual void volatile while def lambda pass import from self None True False is in with yield assert""".split())


class Place(NamedTuple):
    """One definition; ``name`` has the classes and namespaces around it."""

    name: str
    kind: str
    identity: str
    path: str
    lines: tuple[int, int]
    at: int = -1  # where the name of a declared member is in `Code.text`: a line can declare several


class Found(NamedTuple):
    places: tuple[Place, ...]
    complete: bool  # every file was searched, and nothing else can define the name
    macros: tuple[str, ...] = ()  # the files that define a macro of this name
    declared: bool = False  # a namespace or variable has the name
    unread: tuple[str, ...] = ()  # the files whose text can define it, but that can't be parsed

    @property
    def nowhere(self) -> bool:
        return self.complete and not self.places and not self.declared


def _decoded(data: bytes) -> str:
    """The text of a file with the same line ends on every system. One in UTF-16 has a mark at its start or zero bytes."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", "replace")
    else:
        text = data.replace(b"\0", b"").decode("utf-8-sig", "replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def blank(text: str) -> str:
    """The text with spaces for what is no code; every line and offset stays."""
    return _NO_CODE.sub(lambda found: " " * len(found[0]) if "\n" not in found[0] else _NOT_A_LINE.sub(" ", found[0]), text)


class Code:
    """The scopes of a C or C++ file, read from its text without comments, texts and preprocessor lines."""

    def __init__(self, source: SourceText) -> None:
        self.source = source
        written = "\n".join(source.lines)
        self.text = text = blank(written)
        self._starts = [0, *(found.end() for found in re.finditer("\n", text))]
        self._opened: list[int] = []
        self._parents: dict[int, int] = {}
        self._ends: dict[int, int] = {}
        self._left: dict[int, int] = {}  # where the preprocessor arm ends that opened a brace and did not close it
        stack: list[int] = []
        arms: list[list[int]] = []
        for at, what in sorted([(found.start(), found[0]) for found in re.finditer(r"[{}]", text)]
                               + [(found.start(), found[1]) for found in _ARMS.finditer(written)]):
            if what == "{":
                self._opened.append(at)
                self._parents[at] = stack[-1] if stack else -1
                stack.append(at)
            elif what == "}":
                if stack:
                    self._ends[stack.pop()] = at + 1
            elif what.startswith("if"):
                arms.append([*stack])
            elif what == "endif":
                if arms:
                    arms.pop()
            elif arms:  # Another arm begins as the first one did.
                self._left.update(dict.fromkeys(set(stack) - set(arms[-1]), at))
                stack = [*arms[-1]]
        self.scopes: dict[int, tuple[str, str, tuple[str, ...]]] = {}  # by its brace: what it is, its name, its bases
        for found in _SCOPE.finditer(text):
            head = _NOT_A_NAME.sub(" ", found[2])
            for _ in range(4):
                head = re.sub(r"<[^<>]*>", " ", head)
            if "(" in head or "<" in head or ">" in head:
                continue  # a function that gives back a `struct X`, or the parameter of a template
            named, *listed = re.split(r"(?<!:):(?!:)", head, maxsplit=1)
            words = re.findall(r"(?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*", named)
            bases = [re.sub(r"\b(?:public|private|protected|virtual)\b", " ", base).split() for base in ",".join(listed).split(",")]
            self.scopes[found.end() - 1] = (found[1].split()[0], re.sub(r"\s", "", words[-1]) if words else "",
                                            tuple("".join(base) for base in bases if base)[:MAX_BASES])

    def line(self, offset: int) -> int:
        return bisect_right(self._starts, offset)

    def offset(self, line: int) -> int:
        """Where this line begins."""
        return self._starts[min(max(line, 1), len(self._starts)) - 1]

    def end(self, brace: int) -> int | None:
        return self._ends.get(brace)

    def around(self, offset: int) -> list[int]:
        """The braces that are open here, the innermost first."""
        at = bisect_right(self._opened, offset) - 1
        brace, found = self._opened[at] if at >= 0 else -1, []
        while brace >= 0:
            if offset < max(self._ends.get(brace, -1), self._left.get(brace, -1)) or brace not in self._ends and brace not in self._left:
                found.append(brace)
            brace = self._parents[brace]
        return found

    def holder(self, offset: int) -> str | None:
        """The classes and namespaces around this place, or ``None`` within a function."""
        names = []
        for brace in self.around(offset):
            if brace not in self.scopes:
                if re.search(r"\bextern\s*\Z", self.text[max(0, brace - 40):brace]):
                    continue  # extern "C"
                return None
            names.append(self.scopes[brace][1])
        return "::".join(name for name in reversed(names) if name)

    def defines_function(self, name: str) -> bool:
        return any(kind == FUNCTION for kind, *_ in _definitions(self.text, name))

    def first_line(self, offset: int) -> int:
        """Where the declaration that holds this place begins."""
        start = max(self.text.rfind(char, 0, offset) for char in ";{}") + 1
        for access in re.finditer(r"\b(?:public|private|protected)\s*:(?!:)", self.text[start:offset]):
            start += access.end()
            break
        while start < offset and self.text[start].isspace():
            start += 1
        return self.line(start)


def _body(text: str, opened: int) -> int | None:
    """The brace of the body of the function whose parameters begin here, or ``None`` if none is defined."""
    at = _closed(text, opened)
    if at is None:
        return None
    at = _TAIL.match(text, at).end()
    if text[at:at + 1] == ":" and text[at + 1:at + 2] != ":":  # the initialisers of a constructor
        while True:
            member = re.compile(r"[:,]\s*(?:[\w:\s]|<[^<>;{}]*>)+(?=[({])").match(text, at)
            if member is None or (at := _closed(text, member.end())) is None:
                return None
            at = re.compile(r"\s*(?:\.\.\.)?\s*").match(text, at).end()
            if text[at:at + 1] != ",":
                break
    return at if text[at:at + 1] == "{" else None


def _closed(text: str, opened: int) -> int | None:
    """Behind the bracket that closes this one."""
    depth, pairs = 0, {"(": ")", "{": "}"}
    opener, closer = text[opened], pairs[text[opened]]
    for found in re.compile(rf"[{re.escape(opener + closer)}]").finditer(text, opened, opened + _HEAD):
        depth += 1 if found[0] == opener else -1
        if not depth:
            return found.end()
    return None


_BEFORE_BRACE = r"""(?:[^;{}/"]++|/(?![/*])|//[^\n]*+|/\*(?:[^*]++|\*(?!/))*+\*/|"(?:[^"\\\n]++|\\.)*+"?)*+"""
_VALUE = re.compile(r"\b(?:const|constexpr|static)\b[^()=]*\Z")
_ARRAY = re.compile(r"\s*(?!(?:return|delete|else|new|goto|case)\b)[A-Za-z_][\w:<>,\s*&]*[\s*&](?:\w+\s*::\s*)*\Z")
_TYPE = re.compile(r"\b(?:class|struct|union|enum)\b(?:[^:()=<>,]|::|\([^()]*\))*\Z")
_TYPE_BODY = re.compile(r"\s*(?:<[^{};]*>\s*)?(?:(?:final|sealed|abstract)\s*)*(?::(?!:)[^;{}()=]*)?\{")
_WRITTEN = re.compile(r"((?:[A-Za-z_]\w*\s*(?:<[^<>;{}()]*>)?\s*::\s*)*)\Z")
_DIMENSIONS = re.compile(r"\s*(?:\[[^\]]*\]\s*)*")


def _maybe_defined(name: str) -> re.Pattern[str]:
    """What the text of a file has if it defines the name; it also finds much that is no definition."""
    word = re.escape(name)
    return re.compile(rf"(?<![\w.~]){word}\s*\({_BEFORE_BRACE}\{{"
                      rf"|(?<![\w.~]){word}\s*(?:(?://[^\n]*+|/\*(?:[^*]++|\*(?!/))*+\*/)\s*)*+(?:[\[={{}},;<]|:(?!:)|(?:final|sealed|abstract)\b)")


def _declares(name: str) -> re.Pattern[str]:
    """A namespace, parameter, member or variable of this name: it is no definition to show, but the source has it."""
    word = re.escape(name)
    return re.compile(rf"\bnamespace\s+(?:\w+\s*::\s*)*{word}(?!\w)"
                      rf"|(?<![\w.])(?!(?:return|class|struct|enum|union|else|new|delete|throw|case|goto|typename)\b)[A-Za-z_][\w>]*"
                      rf"(?:\s*[*&>]+\s*|\s+)(?:const\s+)?{word}\s*(?:[;,)=\[{{]|:(?!:))")


def _definitions(text: str, name: str) -> Iterator[tuple[str, int, int, str]]:
    """What seems to define the name: its kind, where the name is, where it ends, and the classes written before it.

    The text is without comments. The end of a function or type is the brace that begins its body.
    """
    for found in re.finditer(rf"(?<![\w~]){re.escape(name)}(?!\w)", text):
        at, after = found.start(), found.end()
        if re.search(r"\boperator\s+(?:const\s+)?(?:\w+\s*::\s*)*\Z", text[max(0, at - 200):at]):
            continue  # what converts to a type of this name
        written = _WRITTEN.search(text, max(0, at - 200), at)[1]
        outer = re.sub(r"\s|<[^<>]*>", "", written).rstrip(":")
        if re.compile(r"\s*\(").match(text, after):
            before = text[max(0, at - len(written) - 200):at - len(written)].rstrip()
            if _NO_RETURN_TYPE.search(before) or before.endswith(":") and not _ACCESS.search(before):
                continue
            if (brace := _body(text, text.index("(", after))) is not None:
                yield FUNCTION, at, brace, outer
            continue
        start = max(text.rfind(char, max(0, at - _HEAD), at) for char in ";{}") + 1
        before = text[max(start, at - _HEAD):at]
        if (body := _TYPE_BODY.match(text, after)) and _TYPE.search(before):
            yield TYPE, at, body.end() - 1, outer
            continue
        end = text.find(";", after)
        end = len(text) if end < 0 else end + 1
        behind = _DIMENSIONS.match(text, after)
        following = text[behind.end():behind.end() + 1]
        if (following and following in "={" and _VALUE.search(before)
                or following and following in "=;" and "[" in behind[0] and _ARRAY.match(before)
                or following == "=" and re.search(r"\busing\s+\Z", before)
                or following == ";" and re.search(r"\btypedef\b", before)):
            yield VALUE, at, end, outer
        elif following and following in "=,}" and start and text[start - 1] == "{" and re.search(
                r"\benum\b[^;{}()]*\Z", text[max(0, start - 400):start - 1]) and re.search(r"(?:\A|,)\s*\Z", before):
            yield VALUE, at, at, ""


class WholeSource:
    """Every accepted file of a run. One is shared by all threads of a step."""

    def __init__(self, files: Iterable[Any], *, open_source: Callable[[str], SourceText], root: Path | None = None) -> None:
        self._files = [(source.path, source.identity, getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY,
                        subject_language(source.path, source.language)) for source in files]
        self._open, self._root = open_source, root
        self._identities: dict[str, str] | None = None
        self._found: dict[tuple[str, str], Found] = {}
        self._codes: dict[str, Code] = {}
        self._index: tuple[dict[bytes, array[int]], set[int], list[int]] | None = None
        self._pasting: list[tuple[tuple[str | None, ...], frozenset[int]]] | None = None
        self._unclear: dict[tuple[str, str], bool] = {}
        self._lock = threading.RLock()

    def source(self, identity: str) -> SourceText:
        return self._open(identity)

    def code(self, identity: str) -> Code:
        with self._lock:
            if identity not in self._codes:
                if len(self._codes) >= 64:
                    self._codes.pop(next(iter(self._codes)))
                self._codes[identity] = Code(self._open(identity))
            return self._codes[identity]

    def holding(self, *words: str) -> Iterator[tuple[str, str, bool, str | None, str | None]]:
        """Path, identity, whether it is the reviewed code, language and text of the files with all these words.

        Those that can't be read are among them, without a text.
        """
        having, unread, _ = self._indexed()
        hits = [set(having.get(part, ())) for word in words for part in _WORD.findall(word.encode())]
        for number in sorted((set.intersection(*hits) if hits else set(range(len(self._files)))) | unread):
            path, identity, own, language = self._files[number]
            yield path, identity, own, language, None if number in unread else self._text(path, identity)

    def unreadable(self) -> list[str]:
        """The files of the reviewed C++ code without any text: each of them can define anything."""
        return [self._files[number][0] for number in sorted(self._indexed()[1])
                if self._files[number][2] and self._files[number][3] == C_CPP]

    def _indexed(self) -> tuple[dict[bytes, array[int]], set[int], list[int]]:
        with self._lock:
            if self._index is None:
                self._index = self._words()
            return self._index

    def _words(self) -> tuple[dict[bytes, array[int]], set[int], list[int]]:
        """The files that hold each word, by number, those that can't be read, and those with a `##`.

        A name is not worth reading them all.
        """
        having: dict[bytes, array[int]] = {}
        unread, pasting = set(), []
        for number, (path, identity, *_) in enumerate(self._files):
            if (data := self._bytes(path)) is None:
                if (text := self._text(path, identity)) is None:
                    unread.add(number)
                    continue
                data = text.encode()
            elif b"\0" in data:
                data = _decoded(data).encode()
            if b"##" in data:
                pasting.append(number)
            for word in set(_WORD.findall(data)):
                having.setdefault(word, array("I")).append(number)
        return having, unread, pasting

    def _bytes(self, path: str) -> bytes | None:
        if self._root is None:
            return None
        try:
            return (self._root / path).read_bytes()
        except OSError as exc:
            raise_machine_fault(exc)
            return None  # Code that a build made isn't in the tree of the target.

    def _text(self, path: str, identity: str) -> str | None:
        if (data := self._bytes(path)) is not None:
            return _decoded(data)
        try:
            return "\n".join(self._open(identity).lines)
        except ValueError as exc:
            raise_machine_fault(exc)
            return None

    def look(self, name: str, holder: str = "") -> Found:
        """The definitions of a name without its class, or those in the files that also hold the name of this class."""
        key = simple_name(name), simple_name(holder)
        with self._lock:
            if key not in self._found:
                self._found[key] = Found((), False) if key[0] in _WORDS_OF_LANGUAGE or not key[0] else self._look(*key)
            return self._found[key]

    def _look(self, name: str, holder: str) -> Found:
        word, maybe, complete = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)"), _maybe_defined(name), True
        declared = False
        made = re.compile(  # a macro that gets the name, at the start of a line and as no statement, or one that says so
            rf"(?m)^[ \t]*[A-Z][A-Z0-9_]{{2,}}[ \t]*\([^()\n;]*(?<!\w){re.escape(name)}(?!\w)[^()\n;]*\)[ \t]*(?:$|[^\s;,)])"
            rf"|\b\w*(?:DEFINE|DECLARE|IMPLEMENT|INSTANTIATE|GENERATE|define|declare|implement)\w*[ \t]*\([^()\n;]*(?<!\w){re.escape(name)}(?!\w)")
        macro = re.compile(rf"(?m)^[ \t]*#[ \t]*define[ \t]+{re.escape(name)}\b")
        likely, macros, unread = [], [], []
        for path, identity, own, language, text in self.holding(*filter(None, (name, holder))):
            if text is None:
                complete = False
            elif not word.search(text):
                continue
            elif language is None:
                complete = False
            elif language != C_CPP:
                if own and re.search(rf"(?m)^\s*(?:async\s+def|def|class)\s+{re.escape(name)}\b|^\s*{re.escape(name)}\s*[:=]", text):
                    likely.append((path, identity, language))
                elif not own:
                    complete = False
            else:
                if macro.search(text):
                    complete = False
                    macros += [identity] if own else []
                complete = complete and not (made.search(text) and made.search(blank(text)))
                declared = declared or bool(_declares(name).search(blank(text)))
                if maybe.search(text) and any(True for _ in _definitions(blank(text), name)):
                    if own:
                        likely.append((path, identity, language))
                    else:
                        complete = False
            if len(likely) > MAX_PARSED:
                return Found((), False, tuple(macros[:MAX_PARSED]), unread=tuple(unread))
        places: list[Place] = []
        for path, identity, language in likely:
            try:
                here = self._places(name, identity, language)
                places += here
                complete = complete and bool(here)
            except ValueError as exc:
                raise_machine_fault(exc)
                complete = False
                unread.append(path)
        return Found(tuple(dict.fromkeys(places)), complete, tuple(macros[:MAX_PARSED]), declared, tuple(unread))

    def _places(self, name: str, identity: str, language: str) -> list[Place]:
        if language != C_CPP:
            source = self._open(identity)
            return [Place(item.name, item.kind, identity, source.path, (item.first, item.last)) for item in source.subjects
                    if item.kind != "module" and simple_name(item.name) == name]
        code = self.code(identity)
        text, path, found = code.text, code.source.path, []
        for kind, at, end, written in _definitions(text, name):
            if (holder := code.holder(at)) is None:
                continue
            line, around = code.line(at), code.around(at)
            if kind != VALUE:
                if (closed := code.end(end)) is None:
                    continue
                lines = code.first_line(at), code.line(closed - 1)
            elif around and code.scopes.get(around[0], ("",))[0] == "enum":
                lines = code.line(around[0]), code.line((code.end(around[0]) or at) - 1)
                lines = lines if lines[1] - lines[0] < _SMALL_ENUM else (line, line)
            else:
                lines = max(code.first_line(at), line - _STATEMENT_LINES), min(code.line(end - 1), line + _STATEMENT_LINES)
            found.append(Place("::".join(filter(None, (holder, written, name))), kind, identity, path, lines))
        return found

    def _type(self, name: str) -> tuple[Code, int] | None:
        """The one class of this name, by the brace of its body."""
        types = [place for place in self.look(name).places if place.kind == TYPE and fits(place.name, name)]
        if len(types) != 1:
            return None
        code = self.code(types[0].identity)
        return next(((code, brace) for brace, (kind, named, _) in code.scopes.items()
                     if kind in {"class", "struct", "union"} and simple_name(named) == simple_name(name)
                     and types[0].lines[0] <= code.line(brace) <= types[0].lines[1]), None)

    def bases(self, name: str) -> list[str]:
        """The classes that the definition of a class names as its bases, if there is one definition."""
        found = self._type(name)
        return list(found[0].scopes[found[1]][2]) if found else []

    def family(self, name: str) -> list[list[str]]:
        """The class, then its bases by their distance."""
        levels, seen = [[name]], {simple_name(name)}
        while len(levels) <= MAX_LEVELS:
            level = list(dict.fromkeys(base for one in levels[-1] for base in self.bases(one) if simple_name(base) not in seen))
            if not level:
                break
            seen.update(map(simple_name, level))
            levels.append(level)
        return levels

    def is_one_class(self, name: str) -> bool:
        """If the source has one class of this name, and its body can be read."""
        return self._type(name) is not None

    def class_body(self, name: str) -> tuple[Code, int, int] | None:
        """The file with the one class of this name, and where its body begins and ends."""
        if (found := self._type(name)) is None:
            return None
        code, brace = found
        return code, brace, code.end(brace) or len(code.text)

    def declared(self, holder: str, name: str) -> list[Place]:
        """Where this class, or the nearest of its bases, declares a member of this name."""
        for level in self.family(holder):
            found = [place for one in level for place in self._declared(one, name)]
            if found:
                return found[:_MAX_DECLARED]
        return []

    def _declared(self, holder: str, name: str) -> list[Place]:
        if (within := self._type(holder)) is None:
            return []
        code, brace = within
        found = []
        for at in re.compile(rf"(?<![\w.>~:]){re.escape(name)}(?=\s*[;,=\[({{:])(?!\s*::)").finditer(
                code.text, brace, code.end(brace) or brace):
            if code.around(at.start())[:1] != [brace]:
                continue
            start = max(code.text.rfind(char, brace, at.start()) for char in ";{}") + 1
            before = code.text[start:at.start()]
            if before.count("(") != before.count(")") or re.search(r"\)[^:]*(?<!:):(?!:)", before):
                continue  # a parameter, or what a constructor initialises
            end = re.compile(r"[;{}]").search(code.text, at.end())
            found.append(Place(f"{code.holder(at.start())}::{name}", DECLARED, self._identity(code.source.path), code.source.path,
                               (code.first_line(at.start()), code.line(end.start() if end else at.start())), at.start()))
        return found

    def has_member_not_understood(self, holder: str, name: str) -> bool:
        """If this class can have a member of this name that ``declared`` doesn't find.

        That is so if a class of this family isn't read, as a template or one without its end, or if the name is in its body
        outside of a function, as in an unnamed union.
        """
        for one in (one for level in self.family(holder) for one in level):
            if (within := self._type(one)) is None:
                return True
            code, brace = within
            if any(code.holder(found.start()) is not None for found in re.compile(rf"(?<![\w~]){re.escape(name)}(?!\w)").finditer(
                    code.text, brace, code.end(brace) or len(code.text))):
                return True
        return False

    def is_namespace(self, name: str) -> bool:
        written = re.compile(rf"\bnamespace\s+(?:\w+\s*::\s*)*{re.escape(simple_name(name))}\s*\{{")
        return any(text is not None and written.search(blank(text)) for *_, text in self.holding("namespace", simple_name(name)))

    def _identity(self, path: str) -> str:
        found = self.identity(path)
        assert found is not None
        return found

    def identity(self, path: str) -> str | None:
        """The accepted record of this file."""
        if self._identities is None:
            self._identities = {known: identity for known, identity, *_ in reversed(self._files)}
        return self._identities.get(path)

    def members(self, holder: str, name: str) -> list[Place]:
        """The definitions of this name in this class or namespace."""
        return [place for place in self.look(name, holder).places if "::" in place.name and fits(place.name, f"{holder}::{name}")]

    def inherited(self, holder: str, name: str) -> tuple[str, list[Place]] | None:
        """The nearest base class of this one that defines the member; ``None`` if two of the same distance do."""
        for level in self.family(holder)[1:]:
            found = [(base, places) for base in level if (places := self.members(base, name))]
            if found:
                return found[0] if len(found) == 1 else None
        return None

    def is_unclear(self, name: str) -> bool:
        """If the source has this name in a form of which it isn't known whether it defines it, or can make it with `##`."""
        key = simple_name(name), simple_name(name.rpartition("::")[0])
        with self._lock:
            if key not in self._unclear:
                self._unclear[key] = self._is_pasted(key[0]) or any(
                    text is not None and language == C_CPP and _not_understood(text, key[0])
                    for *_, language, text in self.holding(*filter(None, key)))
            return self._unclear[key]

    def _is_pasted(self, name: str) -> bool:
        """If a macro of the source can put this name together from words that are in the files that use it."""
        having, *_ = self._indexed()
        return any(_pasted(name, parts, lambda word: not files.isdisjoint(having.get(word.encode(), ())))
                   for parts, files in self._pastings())

    def is_pasted(self, name: str) -> bool:
        """The same with words from anywhere: a macro can get them from another one."""
        having, *_ = self._indexed()
        return any(_pasted(name, parts, lambda word: word.encode() in having, least=1) for parts, _ in self._pastings())

    def _pastings(self) -> list[tuple[tuple[str | None, ...], frozenset[int]]]:
        """What the macros paste together, with ``None`` for a parameter, and the files that use the macro."""
        having, _, pasting = self._indexed()
        if self._pasting is None:
            defines = [(found[1], found[2] or "", found[3]) for number in pasting
                       if self._files[number][3] == C_CPP and (text := self._text(*self._files[number][:2])) is not None
                       for found in DEFINE.finditer(text) if "##" in found[3]]
            self._pasting = []
            for macro, parameters, body in defines:
                given = set(re.findall(r"\w+", parameters)) | ({"__VA_ARGS__"} if "..." in parameters else set())
                files = frozenset(having.get(macro.encode(), ()))
                for found in re.finditer(r"\w+(?:\s*##\s*\w+)+", body.replace("\\\n", " ")):
                    self._pasting.append((tuple(None if part in given else part for part in re.split(r"\s*##\s*", found[0])), files))
        return self._pasting

    def nowhere(self, name: str) -> bool:
        """If no file defines this name, of which every place where it could be is known."""
        return self._not_seen(name) and not self.is_unclear(name)

    def only_unclear(self, name: str) -> bool:
        """If the only thing against ``nowhere`` is a use of the name that isn't understood."""
        return self._not_seen(name) and self.is_unclear(name)

    def _not_seen(self, name: str) -> bool:
        short, holder = simple_name(name), name.rpartition("::")[0]
        if not holder:
            return self.look(short).nowhere
        for one in (one for level in self.family(holder) for one in level):
            found, outer = self.look(short, one), self.look(one)
            if not found.complete or found.declared or self.members(one, short) or not outer.complete:
                return False
            if len([place for place in outer.places if place.kind == TYPE]) > 1 or any(
                    place.kind == VALUE for place in outer.places):
                return False  # Another class or another name for one can have it.
        return True


def _pasted(name: str, parts: Sequence[str | None], used: Callable[[str], bool], *, least: int = 2) -> bool:
    """If these parts can make the name, with a word that is ``used`` or nothing for each parameter.

    With parameters alone, words shorter than ``least`` are left out, and one that has the whole name shows it where it is used.
    """
    fixed = any(part is not None for part in parts)
    least = 1 if fixed else least

    def made(at: int, number: int) -> bool:
        if number == len(parts):
            return at == len(name)
        part = parts[number]
        if part is not None:
            return name.startswith(part, at) and made(at + len(part), number + 1)
        return made(at, number + 1) or any(
            used(name[at:end]) and made(end, number + 1) for end in range(at + least, len(name) + 1) if fixed or end - at < len(name))
    return made(0, 0)


DEFINE = re.compile(r"(?m)^[ \t]*#[ \t]*define[ \t]+(\w+)(\([^()\n]*\))?((?:\\\n|[^\n])*)")
_PROTOTYPE_END = re.compile(r"\s*(?:->[^;{}()]*)?(?:=\s*(?:0|delete)\s*)?[;,]")


def _not_understood(text: str, name: str) -> bool:
    """If this C or C++ text has the name where it can be defined in a way that `_definitions` doesn't read.

    In a function a name is used. Outside of one, a name with brackets is a declaration, part of a value, or not understood.
    """
    word = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
    if any((found := word.search(define[3])) and "{" in define[3][found.end():] for define in DEFINE.finditer(text)):
        return True
    code = Code(SourceText("", "", text.split("\n"), (), None))
    for found in word.finditer(code.text):
        if code.holder(found.start()) is None:
            continue
        start = max(code.text.rfind(char, 0, found.start()) for char in ";{}") + 1
        before = code.text[start:found.start()]
        opened = re.compile(r"\s*(?:<[^;{}()]*>\s*)?\(").match(code.text, found.end())
        if re.search(r"\busing\b[^=]*::\s*\Z", before) or before.rstrip().endswith("(") and re.compile(
                r"\s*\)\s*\(").match(code.text, found.end()):
            return True
        if opened is None or "=" in before or before.count("(") > before.count(")"):
            continue
        end = _closed(code.text, opened.end() - 1)
        if end is None or not _PROTOTYPE_END.match(code.text, _TAIL.match(code.text, end).end()):
            return True
    return False


def fits(name: str, wanted: str) -> bool:
    """If a definition with this full name can be the wanted one, whose outer namespaces may be left out on either side."""
    return f"::{name}".endswith(f"::{wanted}") or f"::{wanted}".endswith(f"::{name}")


def is_exact(name: str, wanted: str) -> bool:
    """If the definition has the whole name that was written, so that nothing of it had to be left out."""
    return f"::{name}".endswith(f"::{wanted}")


NAMED, ONLY, BASE, ONE_OF = "named", "only_definition", "in_base_class", "one_of_several"


class Chosen(NamedTuple):
    """The definitions that can be meant with a name, and others of this name that are only listed."""

    places: list[Place]
    match: str
    others: list[Place]
    complete: bool


def choose(whole: WholeSource, name: str, own: str = "") -> Chosen | None:
    """What an answer can mean with a name; ``own`` is the class of the asked function."""
    short, holder = simple_name(name), name.rpartition("::")[0]
    if wanted := holder or own:
        places, match = whole.members(wanted, short), NAMED
        if not places and (inherited := whole.inherited(wanted, short)):
            wanted, places = inherited
            match = BASE
        if places:
            if holder:
                others, complete = [], whole.look(short, wanted).complete
            else:  # The answer named no class, so that it can mean any of them.
                found = whole.look(short)
                others, complete = [place for place in found.places if place not in places], found.complete
            return Chosen(places, match if len(places) == 1 and not others and complete else ONE_OF, others, complete)
    found = whole.look(short)
    types = {place.name for place in found.places if place.kind == TYPE}
    # The constructors belong to the type that has this name.
    places = [place for place in found.places if place.kind == TYPE or place.name.rpartition("::")[0] not in types]
    if not places:
        return None
    alone = len(places) == 1 and found.complete and not holder
    return Chosen(places, ONLY if alone else ONE_OF, [], found.complete and not holder)  # The class was another one.