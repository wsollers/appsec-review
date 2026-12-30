"""Reads C and C++ source as far as the questions about reachability need it: code without comments and strings, scopes, tokens and
declarations of variables. It doesn't know types or macros, so it only says what the text itself proves.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
import re
from typing import NamedTuple

TOKEN = re.compile(r"""""|[A-Za-z_]\w*|\.?\d(?:[\w.']|(?<=[eEpP])[+-])*|->\*|\.\*|<=>|<<=|>>=|\.\.\.|->|::|\+\+|--|&&|\|\||<<|>>|"""
                   r"""[-+*/%&|^!<>=]=|\S""")
NAME = re.compile(r"[A-Za-z_]\w*")
_TEXT = re.compile(r"""(?<!\w)\.?\d(?:'?[\w.])*|//.*|/\*|\b(?:u8|[uUL])?R"([^()\\\s]{0,16})\(|"(?:\\.|[^"\\])*("|\\?$)|"""
                   r"""'(?:\\[^']+|\\'|[^'\\])'""")
_END_OF_TEXT = re.compile(r"""(?:\\.|[^"\\])*("|\\?$)""")
_DIRECTIVE = re.compile(r"\s*#\s*(\w*)")

NUMBERS = frozenset((
    "unsigned", "signed", "long", "short", "int", "char", "bool", "float", "double", "size_t", "ssize_t", "ptrdiff_t", "time_t", "wchar_t",
    "char8_t", "char16_t", "char32_t", "intptr_t", "uintptr_t", *(f"{sign}int{size}_t" for sign in ("", "u") for size in (8, 16, 32, 64))))
# These begin or join a statement in C++. None is a type, a function or a variable, except in C after ``->``.
STATEMENT_WORDS = frozenset((
    "return", "co_return", "co_yield", "co_await", "case", "default", "goto", "delete", "throw", "new", "else", "do", "if", "while", "for",
    "switch", "catch", "try", "using", "typedef", "namespace", "template", "operator", "public", "private", "protected", "friend", "break",
    "continue", "not", "and", "or", "xor", "bitand", "bitor", "compl", "sizeof", "alignof", "decltype", "typeof", "typeid", "noexcept",
    "static_assert", "requires", "asm", "__asm", "__asm__", "this", "true", "false", "nullptr"))
# The same for other languages. In C++ these can be names.
OTHER_WORDS = frozenset((
    "await", "yield", "defer", "go", "in", "is", "ref", "out", "mut", "let", "var", "print", "echo", "del", "raise", "import", "from", "export",
    "function", "fn", "pub"))
_STORAGE = frozenset(("static", "extern", "inline", "constexpr", "constinit", "thread_local", "__thread", "mutable", "register", "volatile",
                      "struct", "class", "enum", "union", "typename"))
_ATTRIBUTES = frozenset(("alignas", "_Alignas", "__attribute__", "__declspec"))
_OPEN, _CLOSE = {"(": ")", "[": "]", "{": "}"}, frozenset(")]}")
_LITERAL = re.compile(r"\.?\d.*|\"\"|[A-Z][A-Z0-9_]*|[-+*/%,]|true|false|nullptr")


class Type(NamedTuple):
    """How a variable is declared."""

    names: tuple[str, ...]                  # ``("std", "vector")``, ``("unsigned", "int")``
    of: tuple[str, ...] = ()                # the tokens of its template arguments
    constant: bool = False                  # what is named, or what the pointer or the reference is to
    fixed: bool = False                     # a pointer that can't be set itself
    stars: int = 0
    reference: bool = False
    dimensions: int = 0
    words: frozenset[str] = frozenset()     # ``static``, ``extern``, ``constexpr`` ...

    @property
    def number(self) -> bool:
        """A number, or a pointer to numbers, or an array of them."""
        return not self.of and set(self.names[self.names[0] == "std":]) <= NUMBERS and len(self.names) > (self.names[0] == "std")

    @property
    def value(self) -> bool:
        """What it is set from is copied into a number."""
        return self.number and not self.stars and not self.reference and not self.dimensions

    @property
    def read_only(self) -> bool:
        """It is a pointer or a reference with which nothing can be changed."""
        return self.constant and self.stars + self.reference == 1 and not self.dimensions


class Code:
    """The lines of a file without comments and, unless ``texts`` are kept, the content of strings. Numbers of lines begin at 1."""

    def __init__(self, lines: Sequence[str], *, texts: bool = False):
        self.lines: list[str] = []
        self.directives: list[str] = []         # the directive that a line belongs to, empty if none
        inside, goes_on = "", ""
        for line in lines:
            text, inside = _without_text(line, inside, texts)
            self.lines.append(text)
            word = goes_on or ((match[1] or "#") if (match := _DIRECTIVE.match(text)) else "")
            self.directives.append(word)
            goes_on = word if line.rstrip("\r\n").endswith("\\") else ""
        self._outside: list[bool] = []

    def __len__(self) -> int:
        return len(self.lines)

    def in_namespace(self, number: int, before: int) -> bool:
        """Whether the token ``before`` of the line is outside every function, class and initialiser. False if that isn't sure."""
        if not self._outside:
            self._outside = _outside(self)
        own = tokens(self.lines[number - 1])[:before]
        return self._outside[number - 1] and all(_opens_namespace(own[:at]) for at, token in enumerate(own) if token == "{"
                                                  ) and "}" not in own


def _without_text(line: str, inside: str, texts: bool) -> tuple[str, str]:
    """The line's code, and what goes on in the next line: ``*/`` for a comment, ``\\`` for one to the end of the line, a quote for a
    string, or the end of a raw one."""
    found, at = [], 0
    line = line.rstrip("\r\n")
    while True:
        if inside == "\\":
            return "".join(found), "\\" if line.endswith("\\") else ""
        if inside == '"':
            match = _END_OF_TEXT.match(line, at)
            if texts:
                found.append(line[at:match.end() if match is not None else None])
            if match is None or match[1] != '"':
                return "".join(found), '"' if line.endswith("\\") else ""
            at, inside = match.end(), ""
        elif inside:
            end = line.find(inside, at)
            if texts and inside != "*/":
                found.append(line[at:end if end >= 0 else None])
            if end < 0:
                return "".join(found), inside
            at, inside = end + len(inside), ""
        match = _TEXT.search(line, at)
        if match is None:
            return "".join((*found, line[at:])), ""
        found.append(line[at:match.start()])
        at, text = match.end(), match[0]
        if text.startswith("//"):
            inside = "\\"
        elif text == "/*":
            found.append(" ")
            inside = "*/"
        elif match[1] is not None:
            found.append(text if texts else '""')
            inside = f'){match[1]}"'
        elif text[0] == '"':
            found.append(text if texts else '""')
            if match[2] != '"':
                return "".join(found), '"' if line.endswith("\\") else ""
        else:
            found.append('""' if text[0] == "'" and not texts else text)


def _outside(code: Code) -> list[bool]:
    """For each line, whether only namespaces are open where it begins. No line after one that isn't clear counts."""
    found: list[bool] = []
    open_: list[bool] = []
    head: list[str] = []
    branches: list[tuple[list[bool], list[bool] | None]] = []       # what was open before an ``#if``, and after its first branch
    clear = True
    for text, directive in zip(code.lines, code.directives, strict=True):
        found.append(clear and all(open_))
        if directive:
            first = _DIRECTIVE.match(text) is not None
            if directive.startswith("if") and first:
                branches.append((list(open_), None))
            elif directive in ("else", "elif", "elifdef", "elifndef") and first:
                if not branches:
                    clear = False
                    continue
                before, after = branches.pop()
                clear = clear and after in (None, open_)
                branches.append((before, open_))
                open_ = list(before)
            elif directive == "endif" and first:
                before, after = branches.pop() if branches else ([], [False])
                clear = clear and open_ == (before if after is None else after)
            continue
        for token in tokens(text):
            if token == "{":
                open_.append(_opens_namespace(head))
                head = []
            elif token == "}":
                clear = clear and bool(open_)
                open_ = open_[:-1]
                head = []
            elif token == ";":
                head = []
            else:
                head.append(token)
    return found


def end_is_sure(code: Code) -> bool:
    """Whether a function that ends where as many braces were closed as opened doesn't end later in some build: one brace in each branch
    of an ``#if`` counts as two, but only one is compiled."""
    branches: list[tuple[str, list[int], bool]] = []                    # the condition, the braces of each branch, has ``#else``
    only: dict[str, int] = defaultdict(int)                             # opened under a condition that has no other branch
    ahead = 0                                                           # how many braces fewer are open in a build than were counted
    for text, directive in zip(code.lines, code.directives, strict=True):
        if directive:
            if _DIRECTIVE.match(text) is None:
                continue
            if directive.startswith("if"):
                branches.append((" ".join(tokens(text)), [0], False))
            elif directive in ("else", "elif", "elifdef", "elifndef"):
                if not branches:
                    return False
                condition, counts, _ = branches.pop()
                branches.append((condition, [*counts, 0], directive == "else"))
            elif directive == "endif":
                if not branches:
                    return False
                condition, counts, every = branches.pop()
                if not branches and len(counts) == 1 and only[condition] + counts[0] >= 0:
                    only[condition] += counts[0]
                else:
                    more = sum(counts) - max(counts if every else (*counts, 0))
                    ahead += min(more, 0) if branches else more
                if ahead < 0:
                    return False
                if branches:
                    branches[-1][1][-1] += sum(counts)
            continue
        if branches:
            own = tokens(text)
            branches[-1][1][-1] += own.count("{") - own.count("}")
    return not branches


def _opens_namespace(head: Sequence[str]) -> bool:
    last = max((at for at, token in enumerate(head) if token in (";", "{", "}")), default=-1)
    head = [token for token in head[last + 1:] if token != "inline"]
    return head[:1] == ["namespace"] and all(NAME.fullmatch(token) or token == "::" for token in head) or head == ["extern", '""']


def tokens(text: str) -> list[str]:
    return TOKEN.findall(text)


def is_name(token: str) -> bool:
    return NAME.fullmatch(token) is not None and token not in STATEMENT_WORDS


class Tokens:
    """Tokens with their brackets. The empty string stands for what is before the first and after the last."""

    def __init__(self, found: Sequence[str]):
        self.all = list(found)
        self.partner: dict[int, int] = {}
        self.inside: list[int] = []             # the bracket that is open around a token, -1 if none is
        stack: list[int] = []
        for at, token in enumerate(self.all):
            if token in _CLOSE and stack:
                opened = stack.pop()
                if _OPEN[self.all[opened]] == token:
                    self.partner[at], self.partner[opened] = opened, at
            self.inside.append(stack[-1] if stack else -1)
            if token in _OPEN:
                stack.append(at)

    def __getitem__(self, at: int) -> str:
        return self.all[at] if 0 <= at < len(self.all) else ""

    def __len__(self) -> int:
        return len(self.all)

    def around(self, at: int) -> int:
        return self.inside[at]

    def template_end(self, at: int) -> int | None:
        """The ``>`` that closes the ``<`` here, if it can be one of a template."""
        depth = 0
        while at < len(self.all):
            token = self.all[at]
            if token in ("(", "["):
                if at not in self.partner:
                    return None
                at = self.partner[at]
            elif token in (";", "&&", "||", "{", "}", ")", "]"):
                return None
            else:
                depth += (token == "<") - {">": 1, ">>": 2}.get(token, 0)
                if depth <= 0:
                    return at
            at += 1
        return None

    def template_start(self, at: int) -> int | None:
        """The ``<`` that the ``>`` here closes, if they can be those of a template."""
        for start in range(at - 1, -1, -1):
            if self.all[start] in (";", "{", "}"):
                return None
            if self.all[start] == "<" and self.inside[start] == self.inside[at] and self.template_end(start) == at and is_name(self[start - 1]):
                return start
        return None

    def begin(self, at: int, stop: frozenset[str]) -> int:
        """The first token of what goes on up to here between the same brackets, after one of ``stop``."""
        while at > 0:
            token = self.all[at - 1]
            if token in _CLOSE:
                if at - 1 not in self.partner:
                    return at
                at = self.partner[at - 1]
            elif token in _OPEN or token in stop:
                return at
            else:
                at -= 1
        return 0

    def end(self, at: int, stop: frozenset[str]) -> int:
        """The first token from here on that is one of ``stop`` or closes the brackets."""
        while at < len(self.all):
            token = self.all[at]
            if token in _CLOSE or token in stop:
                return at
            at = self.partner.get(at, len(self.all)) + 1 if token in _OPEN else at + 1
        return len(self.all)


def type_of(found: Sequence[str]) -> Type | None:
    """The type that is all of these tokens. None if they aren't clearly one."""
    text = Tokens(found)
    words: set[str] = set()
    names: list[str] = []
    of: tuple[str, ...] = ()
    constant = fixed = reference = False
    stars = at = 0
    joined = True                               # a name can come here: at first, after ``::`` and after another word for a number
    while at < len(text):
        token = text[at]
        if token == "[" and text[at + 1] == "[" and at in text.partner and not names:
            at = text.partner[at]
        elif token in _ATTRIBUTES and text[at + 1] == "(" and at + 1 in text.partner:
            at = text.partner[at + 1]
        elif token in _STORAGE and not stars and not reference:
            words.add(token)
        elif token == '""' and text[at - 1] == "extern":
            words.add("extern")
        elif token in ("const", "constexpr"):
            if reference:
                return None
            if stars:
                fixed = True
            else:
                constant = True
        elif token == "::" and not stars and not reference and not of:
            joined = True
        elif is_name(token) and not stars and not reference and (joined or token in NUMBERS and names[-1] in NUMBERS):
            names.append(token)
            joined = False
        elif token == "<" and names and not of and not joined and not stars and not reference:
            end = text.template_end(at)
            if end is None or text[end] != ">":
                if end is None or end != len(text) - 1 and text[end + 1] not in ("*", "&", "&&", "const"):
                    return None
            of, at = tuple(text.all[at + 1:end]), end
        elif token == "*" and names and not reference:
            stars, fixed = stars + 1, False
        elif token in ("&", "&&") and names and not reference:
            reference = True
        else:
            return None
        at += 1
    if not names or joined:
        return None
    if "constexpr" in words:
        constant, fixed = constant or not stars, bool(stars) or fixed
    return Type(tuple(names), of, constant, fixed, stars, reference, 0, frozenset(words))


_COMMA, _STATEMENT, _END = frozenset((",",)), frozenset((";", "{", "}", ":")), frozenset((";",))
_FIRST = frozenset((",", "=", ";", "("))
AFTER_NAME = frozenset(("=", ";", ",", ":", "{"))
CONTROL = frozenset(("for", "if", "while", "switch", "catch", "constexpr"))


def declared(text: Tokens, at: int) -> tuple[Type, bool] | None:
    """How the name at this token is declared there, and whether as a parameter. None if it isn't clearly a declaration."""
    found = _declaration(text, at)
    return found[:2] if found is not None else None


def _declaration(text: Tokens, at: int) -> tuple[Type, bool, int] | None:
    """The same, with the first token of the type."""
    start = at
    while text[start - 1] == "::" and is_name(text[start - 2]):         # ``int Class::name = 4;``
        start -= 2
    after, dimensions = at + 1, 0
    while text[after] == "[" and after in text.partner:
        after, dimensions = text.partner[after] + 1, dimensions + 1
    around = text.around(at)
    opener = text[around] if around >= 0 else ""
    if opener == "(":
        if text[after] not in ("=", ",", ")", ":", ";"):
            return None
        control = text[around - 1] in CONTROL
        first, found = _parameter_type(text, start)
        if found is None or start != at:
            return None
        clear = is_name(text[at - 1]) or text[at - 1] in NUMBERS or text[at - 1] == ">" or control and text[after] in ("=", ":")
        if not clear:                                                   # ``Read(a * b)`` could also be a call
            name = around - 1
            while text[name - 1] == "::" and is_name(text[name - 2]):
                name -= 2
            clear = is_name(text[around - 1]) and type_of(text.all[text.begin(name, _STATEMENT):name]) is not None
        return (found._replace(dimensions=dimensions), not control, first) if clear else None
    if opener == "[":
        return None
    if text[after] == "(":
        end = text.partner.get(after)
        if end is None or end == after + 1 or text[end + 1] not in (";", ",") or not all(
                map(_LITERAL.fullmatch, text.all[after + 1:end])):      # ``int name();`` is a function
            return None
    elif text[after] == "{":
        if text[text.partner.get(after, after) + 1] not in (";", ","):
            return None
    elif text[after] not in AFTER_NAME:
        return None
    first = text.begin(start, _STATEMENT)
    found = type_of(text.all[first:start])
    comma = text.begin(start, _COMMA | _STATEMENT)
    if found is None and comma != first:                                # ``int first = 1, *name;``
        end = text.end(first, _FIRST)
        while text[end - 1] == "]" and end - 1 in text.partner:
            end = text.partner[end - 1]
        found = type_of(text.all[first:end - 1]) if is_name(text[end - 1]) else None
        own = type_of(["int", *text.all[comma:start]])
        if found is None or own is None or own.names != ("int",):
            return None
        found, first = found._replace(stars=own.stars, reference=own.reference, fixed=own.fixed), comma
    return (found._replace(dimensions=dimensions), False, first) if found is not None else None


def _parameter_type(text: Tokens, start: int) -> tuple[int, Type | None]:
    """The type before a parameter, and where it begins: ``Map<int, Item> &`` has a comma of its own."""
    first = text.begin(start, frozenset((",", ";")))
    while (found := type_of(text.all[first:start])) is None and text[first - 1] == "," and ">" in text.all[first:start]:
        first = text.begin(first - 1, frozenset((",", ";")))
    return first, found


def declares_function(text: Tokens, at: int) -> bool:
    """Whether a function with this name is clearly declared or defined here, and not called: ``CHECKED parse(packet);`` isn't clear."""
    around, opened = text.around(at), at + 1
    if around >= 0 and text[around] != "{" or text[opened] != "(" or opened not in text.partner:
        return False
    start = at - (text[at - 1] == "~")
    while text[start - 1] == "::" and is_name(text[start - 2]):
        start -= 2
    before = [token for token in text.all[text.begin(start, _STATEMENT):start] if token not in ("virtual", "explicit", "friend")]
    found = type_of(before) if OTHER_WORDS.isdisjoint(before) else None
    closed = text.partner[opened]
    if found is None or text[closed + 1] not in _AFTER_FUNCTION:
        return False
    if found.names[-1] in NUMBERS or found.names[-1] in ("void", "auto") or text[closed + 1] == "{":
        return True
    given, first = [], opened + 1
    while first < closed:
        end = text.end(first, _COMMA)
        given.append(text.all[first:end])
        first = end + 1
    return bool(given) and all(map(_is_parameter, given))


_AFTER_FUNCTION = frozenset((";", "{", "const", "noexcept", "override", "final", "=", "->", "&", "&&", "throw", "try", "__attribute__"))


def _is_parameter(given: Sequence[str]) -> bool:
    text = Tokens(given)
    if text.all == ["..."]:
        return True
    end = text.end(0, frozenset(("=",)))
    while text[end - 1] == "]" and end - 1 in text.partner:
        end = text.partner[end - 1]
    own = text.all[:end]
    found = type_of(own)
    if found is not None:
        return found.names[-1] in NUMBERS or found.constant or bool(own) and own[-1] in ("*", "&", "&&", ">")
    one = type_of(own[:-1]) if len(own) > 1 and is_name(own[-1]) else None
    return one is not None and (own[-2] not in ("*", "&", "&&") or one.constant or one.names[-1] in NUMBERS)


def declares_type(text: Tokens, at: int) -> bool:
    """Whether a type or namespace with this name is declared or defined here."""
    if text[at - 1] in _TYPE_WORDS and text[at + 1] in ("{", ";", ":", "final"):
        return True
    first = text.begin(at, frozenset((";", "{", "}")))
    return text[first] == "using" and first == at - 1 and text[at + 1] == "=" or text[first] == "typedef" and text[at + 1] == ";"


_TYPE_WORDS = frozenset(("class", "struct", "enum", "union", "namespace"))


class Use(NamedTuple):
    """How a function uses a name that it doesn't declare itself."""

    called: bool = False                    # somewhere as ``name(...)``, ``name{...}`` or ``object.name(...)``
    value: bool = False                     # somewhere in another way
    member: bool = False                    # somewhere as ``object.name``


# What every program has, and what stands for a type.
_KNOWN = frozenset(("auto", "void", "const", "volatile", "NULL", "__FILE__", "__LINE__", "__func__", "__FUNCTION__", "__PRETTY_FUNCTION__",
                    "__DATE__", "__TIME__", "__VA_ARGS__", "__VA_OPT__", "override", "final", "static_cast", "reinterpret_cast", "const_cast",
                    "dynamic_cast")) | NUMBERS | _STORAGE | _ATTRIBUTES
_NOT_RUN = frozenset(("sizeof", "alignof", "decltype", "typeof", "typeid", "noexcept"))
_CASTS = frozenset(("static_cast", "reinterpret_cast", "const_cast", "dynamic_cast"))


def used_names(code: Code, first: int, last: int, lines: tuple[int, int] | None = None) -> dict[str, Use]:
    """The names that the function in these lines of a file uses and doesn't clearly declare itself, without types and what is in
    ``std``. ``lines``: only what these of its lines use."""
    found: list[str] = []
    numbers: list[int] = []
    for number in range(first, min(last, len(code)) + 1):
        if not code.directives[number - 1]:
            own = tokens(code.lines[number - 1])
            found += own
            numbers += [number] * len(own)
    text = Tokens(found)
    head = next((at for at in range(len(text)) if text[at] in ("(", "{", ";")), 0)
    return _used(text, head if text[head] == "(" and head in text.partner else -1,
                 [at for at, number in enumerate(numbers) if lines is None or lines[0] <= number <= lines[1]])


def static_types(code: Code, first: int, last: int) -> dict[str, list[Type | None]]:
    """How the ``static`` variables of the function in these lines are declared, None if that isn't clear."""
    text = Tokens([token for number in range(first, min(last, len(code)) + 1) if not code.directives[number - 1]
                   for token in tokens(code.lines[number - 1])])
    found: dict[str, list[Type | None]] = defaultdict(list)
    for at in range(len(text)):
        if text[at] not in ("static", "thread_local"):
            continue
        name, end = at + 1, text.end(at, _END)
        while name < end:
            after = text[name + 1]
            closed = text.partner.get(name + 1, -1)
            if is_name(text[name]) and text[name] not in _KNOWN and after in ("(", "{", "=", ";", "[", ",") and (
                    after != "(" or text[closed + 1] in (";", ",")):    # not the beginning of the function itself
                one = _declaration(text, name)
                found[text[name]].append(one[0] if one is not None else type_of(text.all[text.begin(name, _STATEMENT):name]))
                name = text.end(name, _COMMA)
            elif text[name] == "<" and (template := text.template_end(name)) is not None:
                name = template
            name = text.partner.get(name, name) + 1 if text[name] in _OPEN else name + 1
    return dict(found)


def names_of_macro(code: Code, first: int, last: int) -> dict[str, Use] | None:
    """The names that a macro stands for. None if it makes names from others."""
    text = Tokens(tokens(" ".join(line.rstrip().removesuffix("\\") for line in code.lines[first - 1:last])))
    begin = text.all.index("define") + 2 if "define" in text.all else len(text)
    given: set[str] = set()
    if text[begin] == "(" and begin in text.partner and re.search(rf"\b{re.escape(text[begin - 1])}\(", code.lines[first - 1]):
        given, begin = set(text.all[begin:text.partner[begin]]), text.partner[begin] + 1
    if any(text[at] == text[at + 1] == "#" for at in range(begin, len(text))):
        return None
    return {name: use for name, use in _used(Tokens(text.all[begin:]), -1, range(len(text) - begin)).items() if name not in given}


def _used(text: Tokens, head: int, wanted: Iterable[int]) -> dict[str, Use]:
    """``head``: the bracket before the parameters of the function, -1 if it isn't there."""
    types: set[int] = set(range(text.partner[head] + 1)) if head >= 0 else set()
    scopes: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for at in range(len(text)):
        token = text[at]
        if token == "(" and at in text.partner and at != head:
            types.update(_type_between(text, at))
        elif token == "<" and (text[at - 1] in _CASTS or _first(text, at - 1) == "std") and (end := text.template_end(at)) is not None:
            types.update(range(at, end))
        elif is_name(token) and token not in _KNOWN:
            found = _declaration(text, at)
            if found is not None and not (found[0].reference and text[at + 1] == ";"):          # ``archive & name;``
                if "extern" not in found[0].words:
                    scopes[token].append((at, _scope(text, at, head)))
                types.update(range(found[2], at))
            elif (first := _declares_otherwise(text, at, head)) is not None:
                scopes[token].append((at, _scope(text, at, head)))
                types.update(range(first, at))
    uses: dict[str, Use] = {}
    for at in wanted:
        token, before, after = text[at], text[at - 1], text[at + 1]
        if (at in types or not (is_name(token) or _is_member(text, at)) or token in _KNOWN or after == "::" or _first(text, at) == "std"
                or before in _TYPE_WORDS or before in ("typename", "new", "goto") or after == ":" and before in ("", ";", "{", "}")):
            continue
        member = before in (".", "->", ".*", "->*")
        if not member and before != "::" and any(first <= at <= last for first, last in scopes[token]):
            continue
        called = after == "(" or after == "{" and not member or (
            after == "<" and (end := text.template_end(at + 1)) is not None and text[end + 1] == "(")
        use = uses.get(token, Use())
        uses[token] = Use(use.called or called, use.value or not called, use.member or member)
    return uses


def _is_member(text: Tokens, at: int) -> bool:
    """Whether a word that begins a statement in C++ is a name in C: ``list->new``."""
    return text[at - 1] in (".", "->") and NAME.fullmatch(text[at]) is not None and text[at] not in ("template", "operator")


def _first(text: Tokens, at: int) -> str:
    """The first part of ``one::two::name``."""
    while text[at - 1] == "::" and is_name(text[at - 2]):
        at -= 2
    return text[at]


def _type_between(text: Tokens, opened: int) -> range:
    """What is between brackets, if that is the type of a cast or isn't run. Otherwise nothing."""
    closed, before, after = text.partner[opened], text[opened - 1], text[text.partner[opened] + 1]
    if before in _NOT_RUN:
        return range(opened, closed)
    if before in (")", "]", ">") or is_name(before) or before in CONTROL or type_of(text.all[opened + 1:closed]) is None:
        return range(0)
    sure = text[closed - 1] == "*" or is_name(after) or after in ("this", "nullptr", "true", "false", '""') or after[:1].isdigit()
    return range(opened, closed) if sure else range(0)


def _declares_otherwise(text: Tokens, at: int, head: int) -> int | None:
    """The first token of a declaration of a local variable that ``declared`` doesn't take for a clear one."""
    around = text.around(at)
    opener = text[around] if around >= 0 else ""
    if opener == "[":                                                   # ``auto &[one, two] = ...``
        first = around - (text[around - 1] in ("&", "&&"))
        return first if text[first - 1] == "auto" and text[at + 1] in (",", "]") else None
    if opener == "(":
        if (around == head or text[around - 1] == "]") and text[at + 1] in (",", ")", "=", "["):
            first, found = _parameter_type(text, at)
            return first if found is not None else None
        if text[around + 1] == "*" and at == around + 2 and text[at + 1] == ")" and text[at + 2] == "(":        # ``void (*name)(int)``
            end = text.partner.get(at + 2)
            first = text.begin(around, _STATEMENT | _COMMA)
            if end is not None and (text[end + 1] == "=" or text.around(around) == head >= 0) and type_of(text.all[first:around]):
                return first
        return None
    if text[at + 1] == "(" and at + 1 in text.partner and text[text.partner[at + 1] + 1] in (";", ","):         # ``Reader name(packet);``
        first = text.begin(at, _STATEMENT)
        found = type_of(text.all[first:at])
        if found is not None and (len(found.names) > 1 or found.of or not found.names[0].isupper()):
            return first
    return None


def _scope(text: Tokens, at: int, head: int) -> int:
    """The last token for which the name declared here stands for that."""
    around = text.around(at)
    while around >= 0 and text[around] != "{":
        if around == head:
            return len(text)
        if text[around] == "(" and (text[around - 1] in CONTROL or text[around - 1] == "]"):
            end = text.partner.get(around)
            while end is not None:
                end = text.end(end + 1, frozenset(("{", ";")))
                end = text.partner.get(end) if text[end] == "{" else end
                if end is None or text[end + 1] != "else":
                    break
            return at if end is None else end
        around = text.around(around)
    if around < 0:
        return len(text)
    return text.partner.get(around) or next((end for end in range(at, len(text)) if text[end] == "}"), len(text))


def is_enumerator(name: str, code: Code, number: int, most: int = 4_000) -> bool:
    """Whether every mention of the name on this line is that of a constant that an ``enum`` declares there."""
    own = tokens(code.lines[number - 1])
    places = [at for at, token in enumerate(own) if token == name]
    if not places or any((own[at - 1] if at else "") not in ("", "{", ",") or (own[at + 1] if at + 1 < len(own) else "") not in (
            "", ",", "=", "}") for at in places):
        return False
    depth, before = 0, own[:places[0]]
    for at in range(number - 1, max(0, number - most), -1):
        for place in range(len(before) - 1, -1, -1):
            if before[place] == "}":
                depth += 1
            elif before[place] == "{":
                if not depth:
                    head = [*tokens(" ".join(code.lines[max(0, at - 3):at - 1])), *before[:place]]
                    begin = max((one for one, token in enumerate(head) if token in (";", "{", "}")), default=-1)
                    return "enum" in head[begin + 1:] and "(" not in head[begin + 1:]
                depth -= 1
            elif before[place] == ";" and not depth:
                return False
        if at < 2:
            return False
        before = [] if code.directives[at - 2] else tokens(code.lines[at - 2])
    return False


__all__ = ["CONTROL", "Code", "NAME", "NUMBERS", "OTHER_WORDS", "STATEMENT_WORDS", "Tokens", "Type", "Use", "declared", "declares_function",
           "declares_type", "end_is_sure", "is_enumerator", "is_name", "names_of_macro", "static_types", "tokens", "type_of", "used_names"]
