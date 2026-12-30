"""Finds where a variable may be changed by code that a list of the lines with its name doesn't show.

``Read(&size)`` changes ``size``, but the line that does it says ``*out = ...``. So a list of all lines that name the variable shows
everything that sets it only if none of them hands it to other code. Each mention counts as handed on unless it is one of the plain
reads and writes below: a form that isn't known here can only keep a no from counting.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Sequence
import re
from typing import NamedTuple

from appsec_review.review.reach_judgment_code import CONTROL, NUMBERS, Code, Tokens, Type, declared, is_name, tokens, type_of
from appsec_review.review.reach_judgment_types import is_standard_value

STATEMENT_LINES = 200               # a longer statement isn't read
STATEMENT_CHARACTERS = 20_000

# Functions of the C library, with the first argument that they only read. The others before it are set as the line shows.
LIBRARY = {"strlen": 0, "strnlen": 0, "strcmp": 0, "strncmp": 0, "memcmp": 0, "printf": 0, "fprintf": 1, "snprintf": 1, "memcpy": 1,
           "memmove": 1, "memset": 1, "strcpy": 1, "strncpy": 1, "strcat": 1, "strncat": 1}
# Others of the C library. The name says what each does, so the source isn't needed: none of them calls code that it gets.
WELL_KNOWN = frozenset(LIBRARY) | {
    "abort", "abs", "atof", "atoi", "atol", "calloc", "fclose", "feof", "ferror", "fflush", "fgets", "fopen", "fputc", "fputs", "fread", "free",
    "fseek", "ftell", "fwrite", "isalnum", "isalpha", "isdigit", "isspace", "isxdigit", "malloc", "memchr", "putchar", "puts", "realloc",
    "strcasecmp", "strchr", "strcspn", "strncasecmp", "strrchr", "strspn", "strstr", "strtol", "strtoul", "tolower", "toupper"}
_ONLY_NUMBERS = frozenset(("printf", "fprintf", "snprintf"))        # ``%n`` sets what it gets the address of
# Methods of the standard library that only read, and those that change their object in the way that the line shows.
_READS = frozenset(("size", "empty", "length", "capacity", "count", "contains", "c_str", "has_value", "compare", "starts_with",
                    "ends_with", "substr", "load"))
_SHOWN = frozenset(("clear", "push_back", "pop_back", "resize", "reserve", "store", "exchange", "fetch_add", "fetch_sub", "fetch_and",
                    "fetch_or"))
_CONTAINERS = frozenset(("vector", "array", "deque", "basic_string"))

_SETS = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="))
_COMPARES = frozenset(("==", "!=", "<", ">", "<=", ">=", "&&", "||", "and", "or"))
_ARITHMETIC = frozenset(("+", "-", "*", "/", "%"))
_OFTEN_READS = frozenset(("<<", ">>", "&", "|", "^"))                # ``input >> name``, ``archive & name``
_NOT_RUN = frozenset(("sizeof", "alignof", "decltype", "typeof", "typeid", "noexcept", "defined"))
_CASTS = frozenset(("static_cast", "reinterpret_cast", "const_cast", "dynamic_cast"))
_BEGINS = frozenset(("", ";", "{", "}", "else", "do"))
_ENDS_PART = frozenset((",", ";", "=", "?", ":", "return", "case", *_COMPARES, *_SETS))
_ENDS_CHOICE = frozenset((",", ";", "return", "{", "}", *_SETS))
_READ_BY_TEXT = frozenset(("if", "ifdef", "ifndef", "elif", "elifdef", "elifndef", "else", "endif", "undef", "include", "error", "line"))
# What can be around an expression without belonging to it.
_BEFORE = frozenset(("(", "[", "?", ":", ",", "return", "co_return", "case", "!", "not", *_BEGINS, *_COMPARES, *_SETS)) - {"<", ">"}
_AFTER = frozenset((")", "]", "}", "?", ":", ",", ";", *_COMPARES)) - {"<", ">"}
_LITERAL = re.compile(r'\.?\d.*|""')


class HandedOn(NamedTuple):
    """Code that may change the variable. ``receiver``: the function that gets it, empty if it isn't clear who does. ``argument``: as
    which one, -1 for the object of a method. ``library``: only if it isn't the function of the C library with this name. ``itself``: it
    gets the variable, not a part of it or a pointer to it."""

    line: int
    receiver: str = ""
    argument: int = -1
    library: bool = False
    itself: bool = False


class _Value(NamedTuple):
    """What an expression with the variable stands for: a number behind this many pointers, or something else."""

    number: bool = False
    depth: int = 0
    read_only: bool = False                 # a pointer or reference with which nothing can be changed

    @property
    def counts(self) -> bool:
        return self.number and not self.depth


_UNKNOWN = _Value()


def handed_on(name: str, code: Code, number: int, types: Sequence[Type] = (), around: tuple[int, int] | None = None) -> Iterator[HandedOn]:
    """Where line ``number`` (from 1) of a C or C++ file hands the variable to code that can change it.

    ``types``: how it is declared, once for each declaration; none if that isn't known. ``around``: the lines of the function."""
    line, directive = code.lines[number - 1], code.directives[number - 1]
    if name not in line:
        return
    if directive:
        if directive not in _READ_BY_TEXT and name in tokens(line):
            yield HandedOn(number)                                      # what uses the macro doesn't have the name
        return
    statement = _statement(code, number)
    if statement is None:
        if name in tokens(line):
            yield HandedOn(number)
        return
    before, own, after = statement
    if name not in own:
        return
    text = Tokens([*before, *own, *after])
    for at in range(len(before), len(before) + len(own)):
        if text[at] == name:
            found = _Mention(text, at, types, None if around is None else lambda: _returned(code, number, around)).handed_on()
            if found is not None:
                yield found._replace(line=number)


def constant(types: Sequence[Type]) -> bool:
    """Whether nothing can change a variable with these declarations."""
    return bool(types) and all(one.constant and not one.stars and not one.reference for one in types)


def only_reads(head: str, name: str, argument: int, types: Sequence[Type] = ()) -> bool:
    """Whether a function that begins with this text can't change what it gets as this argument. ``types``: how that is declared, none if
    it isn't known. For its own object (-1) that is never sure: a ``const`` method can write to what a member points to."""
    text = Tokens(tokens(head))
    opened = next((at for at in range(len(text)) if text[at] == "(" and text[at - 1] == name and at in text.partner), None)
    if opened is None or argument < 0:
        return False
    at = opened + 1
    for _ in range(argument):
        at = text.end(at, _COMMA) + 1
        if text[at - 1] != ",":
            return False
    end = text.end(at, _COMMA | {"="})
    dimensions = 0
    while end > at and text[end - 1] == "]" and end - 1 in text.partner:
        end, dimensions = text.partner[end - 1], dimensions + 1
    one = text.all[at:end]
    found = type_of(one) or (type_of(one[:-1]) if len(one) > 1 and is_name(one[-1]) else None)
    if found is None:
        return False
    if dimensions:
        return found.constant and dimensions == 1 and not found.stars and not found.reference
    return found.value or _binds(found, types)


def _binds(given: Type, types: Sequence[Type]) -> bool:
    """Whether nothing can be changed with a pointer or a reference of this type. ``const Writer &`` can be a new writer to a buffer, so
    with a reference it has to be the type of the variable."""
    return given.read_only and (given.stars > 0 or given.number or given.names == ("auto",) or bool(types) and all(
        (one.names, one.of, one.stars, one.dimensions) == (given.names, given.of, 0, 0) for one in types))


_COMMA, _STATEMENT = frozenset((",",)), frozenset((";", "{", "}", ":"))


def statement_lines(code: Code, number: int) -> tuple[int, int] | None:
    """The first and the last line of the statement that a line belongs to. None if it isn't clear where that begins or ends."""
    ends: list[int] = []
    size = len(code.lines[number - 1])
    for step in (-1, 1):
        last, directive = number, False
        at = number + step
        closed = step > 0 and code.lines[number - 1].rstrip().endswith((";", "{", "}"))
        while not closed and 1 <= at <= len(code):
            text = code.lines[at - 1].rstrip()
            if code.directives[at - 1]:
                directive = True
            elif text:
                closed = text.endswith((";", "{", "}"))
                if closed and step < 0:
                    break
                size += len(text)
                if directive or abs(number - at) > STATEMENT_LINES or size > STATEMENT_CHARACTERS:
                    return None                                         # ``#if`` in a statement: it can be one of two
                last = at
            at += step
        ends.append(last)
    return (ends[0], ends[1]) if size <= STATEMENT_CHARACTERS else None


def _statement(code: Code, number: int) -> tuple[list[str], list[str], list[str]] | None:
    """The tokens of the statement around a line, before, on and after it. None if it isn't clear where that begins or ends."""
    lines = statement_lines(code, number)
    if lines is None:
        return None
    first, last = lines
    return (tokens("\n".join(code.lines[first - 1:number - 1])), tokens(code.lines[number - 1]),
            tokens("\n".join(code.lines[number:last])))


def _returned(code: Code, number: int, around: tuple[int, int] | None) -> Type | None:
    """The type that the function returns in which the line is. None if that isn't clear."""
    if around is None or not around[0] <= number <= around[1] <= len(code):
        return None
    found: list[str] = []
    for at in range(around[0], number + 1):
        if not code.directives[at - 1]:
            found += tokens(code.lines[at - 1])
    text = Tokens(found)
    if any(text[at] == "[" and text[at + 1] != "[" and text[at - 1] != "[" and not _operand(text, at - 1) for at in range(len(text))):
        return None                                                     # it can be a lambda that returns
    opened = next((at for at in range(len(text)) if text[at] in ("(", "{", ";")), 0)
    if text[opened] != "(" or not is_name(text[opened - 1]) or "->" in text.all[opened:text.end(opened, frozenset(("{", ";")))]:
        return None                                                     # also ``auto name() -> int &``
    return _type_before(text, opened - 1)


def _type_before(text: Tokens, name: int) -> Type | None:
    """The type before the name of a function."""
    while text[name - 1] == "::" and is_name(text[name - 2]):
        name -= 2
    first = text.begin(name, _STATEMENT)
    return type_of([token for token in text.all[first:name] if token not in ("virtual", "explicit")])


def _operand(text: Tokens, at: int) -> bool:
    """Whether a value ends with this token, so that an operator after it has two sides."""
    token = text[at]
    return token in (")", "]") or is_name(token) or token in ("this", "true", "false", "nullptr") or _LITERAL.fullmatch(token) is not None


def _value(types: Sequence[Type]) -> _Value:
    """What all the declarations allow to say about the variable."""
    found = {_value_of(one) for one in types}
    return found.pop() if len(found) == 1 else _UNKNOWN


def _value_of(one: Type) -> _Value:
    if one.reference:
        return _UNKNOWN
    depth = one.stars + one.dimensions
    if one.names == ("std", "atomic") and _number(one.of):
        return _Value(True, depth)
    if one.names == ("std", "string") or one.names[0] == "std" and one.names[-1] in _CONTAINERS and _number(one.of[:1]):
        return _Value(True, depth + 1)
    return _Value(one.number, depth, one.read_only)


def _number(of: Sequence[str]) -> bool:
    found = type_of(of)
    return found is not None and found.value


class _Mention:
    """One place with the name of the variable. ``first`` and ``end`` are around the expression that is looked at."""

    def __init__(self, text: Tokens, at: int, types: Sequence[Type], returned: Callable[[], Type | None] | None):
        self.text, self.at, self.types, self.returned = text, at, types, returned
        self.first, self.end, self.value = at, at + 1, _value(types)
        self.itself = True

    def handed_on(self) -> HandedOn | None:
        """None if it is one of the plain reads and writes."""
        if any(one.reference for one in self.types):
            return HandedOn(0)                                          # what it is another name for can be changed without it
        if self._is_declared():
            return None
        done = self._chain()
        if done is not None:
            return done or None
        while True:
            before = self.first, self.end, self.value
            done = self._step()
            if done is not None:
                return done or None
            if before == (self.first, self.end, self.value):
                return HandedOn(0)

    def _is_declared(self) -> bool:
        """Whether this is the declaration of the variable, or of another one with this name."""
        text, found = self.text, declared(self.text, self.at)
        if found is None:
            return False
        if not found[1]:
            return not (found[0].reference and text[self.at + 1] in (";", ","))             # ``archive & name;``
        closed = text.partner.get(text.around(self.at), len(text))
        return self.returned is None or text[self.at - 1] not in ("*", "&", "&&") or text[closed + 1] not in (";", ",")    # ``T a(b & name);``

    # ``()`` stands for a plain read or write, None for: not known yet.
    def _chain(self) -> HandedOn | tuple[()] | None:
        """Take in ``object->part.name[0].part``. A call of a method ends it."""
        text = self.text
        while text[self.first - 1] in (".", "->", "::"):
            before = self.first - 2
            while text[before] in (")", "]") and before in text.partner:
                before = text.partner[before] - 1
            if text[self.first - 1] == "::" and not is_name(text[before]):
                self.first -= 1                                         # ``::name``
                break
            if not is_name(text[before]) and text[before] != "this":
                return HandedOn(0)
            self.first = before
            self.itself = self.itself and text[before + 1] == "::"
        while True:
            token, after = text[self.end], text[self.end + 1]
            if token == "[" and self.end in text.partner:
                self.end = text.partner[self.end] + 1
                if self._behind():
                    return HandedOn(0)
            elif token == "->":
                return HandedOn(0)                                      # as for ``*name``
            elif token == "." and is_name(after):
                if text[self.end + 2] == "(" and self.end + 2 in text.partner:
                    return self._method(after)
                self.end, self.value, self.itself = self.end + 2, _UNKNOWN, False
            else:
                return None

    def _behind(self) -> bool:
        """Go to what the pointer or the array has. True if the variable itself is the pointer: another name can change that."""
        depth = self.value.depth
        self.value = self.value._replace(depth=depth - 1, read_only=False) if depth else _UNKNOWN
        self.itself = False
        return any(one.stars and depth <= one.stars for one in self.types)

    def _method(self, method: str) -> HandedOn | tuple[()]:
        text, closed = self.text, self.text.partner[self.end + 2]
        standard = (self.end == self.at + 1 and bool(self.types)
                    and all(is_standard_value(one) and not one.stars and not one.dimensions for one in self.types))
        if standard and method in _READS and (method != "load" or self.value.counts):
            return ()
        if standard and method in _SHOWN and self._is_statement(self.first, closed + 1):
            return ()
        return HandedOn(0, method)

    def _step(self) -> HandedOn | tuple[()] | None:
        """Look at what is next to the expression: it reads or sets it, hands it on, or belongs to it."""
        text, first, end, value = self.text, self.first, self.end, self.value
        left, right = text[first - 1], text[end]
        plain_before = left in _BEFORE or left in ("<", ">") and self._compares(first - 1)
        plain_after = right in _AFTER or right in ("<", ">") and self._compares(end)
        if right in _SETS or right in ("++", "--") or left in ("++", "--"):
            return self._written(left, right)
        if self._is_statement(first, end) or left == "case" and right == ":":
            return ()
        if left in ("!", "not", *_COMPARES) and plain_before and plain_after:
            return ()
        if (right in _COMPARES or right == "?" and text[end + 1] != ":") and plain_before and plain_after:
            return ()
        around = text.around(first)
        if around >= 0 and text[around - 1] in _NOT_RUN:
            return ()
        binary = _operand(text, first - 2)
        if left == "*" and not (binary and value.counts):
            self.first = first - 1
            return HandedOn(0) if self._behind() else None
        if left == "&" and not binary:
            self.first, self.value, self.itself = first - 1, value._replace(depth=value.depth + 1, read_only=False), False
            return None
        if left == "(" and right == ")":
            return self._in_brackets(first - 1, end)
        if left == ")" and first - 1 in text.partner:
            return self._cast(text.partner[first - 1])
        if value.counts:
            if left == "[" and right == "]" and binary or right in _ARITHMETIC:
                return ()
            if left in _OFTEN_READS:                                    # ``1 << name``
                return () if _LITERAL.fullmatch(text[first - 2]) and text[first - 3] in _BEFORE else HandedOn(0)
            if left in _ARITHMETIC or left == "~" or right in _OFTEN_READS and plain_before:
                return ()
        elif right in ("+", "-") or left in ("+", "-"):
            self.first, self.end, self.itself = text.begin(first, _ENDS_PART), text.end(end, _ENDS_PART), False
            return None
        if left == "?" or left == ":" and text[text.begin(first - 1, _ENDS_CHOICE | {"?"}) - 1] == "?":
            self.first, self.end = text.begin(first, _ENDS_CHOICE), text.end(end, frozenset((",", ";")))
            return None
        if left == "=":
            return self._copied()
        if left in ("return", "co_return") and right == ";":
            return self._taken(None if self.returned is None else self.returned())
        if left == ":" and right == ")" and around >= 0 and text[around - 1] == "for":
            return self._each(first - 1)
        if left in ("(", ",") and right in (")", ",") and around >= 0 and text[around] == "(":
            return self._argument(around)
        return HandedOn(0)

    def _is_statement(self, first: int, end: int) -> bool:
        """Whether nothing uses the value between these two places."""
        text, left, right = self.text, self.text[first - 1], self.text[end]
        around = text.around(first)
        if around >= 0 and text[around] == "(":
            return text[around - 1] == "for" and left in ("(", ";", ",") and right in (";", ",", ")")
        if right not in (";", ",") or text[text.end(end, frozenset((";",)))] != ";":
            return False                                                # also a line of ``{first, name, last}``
        return (left in _BEGINS or left == "," and around < 0
                or left == ")" and text[text.partner.get(first - 1, 0) - 1] in CONTROL
                or left == ":" and text[text.begin(first - 1, _ENDS_CHOICE | {"?"}) - 1] != "?")

    def _written(self, left: str, right: str) -> HandedOn | tuple[()] | None:
        text = self.text
        if left in ("++", "--"):
            self.first -= 1
        elif right in ("++", "--"):
            self.end += 1
            if self.value.counts:
                return ()                                               # the value of ``name++`` is a copy
        else:
            self.end = text.end(self.end + 1, frozenset((",", ";")))
        return () if self._is_statement(self.first, self.end) else None

    def _compares(self, at: int) -> bool:
        """Whether the ``<`` or ``>`` at this token can't belong to the arguments of a template."""
        text = self.text
        if text[at] == ">":
            return text.template_start(at) is None
        end = text.template_end(at)
        return end is None or text[end + 1] not in ("(", "::", "{", ";", ",", ")", ">", "&", "*") and not is_name(text[end + 1])

    def _in_brackets(self, opened: int, closed: int) -> HandedOn | tuple[()] | None:
        text, before = self.text, self.text[opened - 1]
        if before in ("if", "while", "switch", "constexpr"):
            return ()
        if self.value.counts and before in NUMBERS:                     # ``int(name)``
            return ()
        if before == ">" and (start := text.template_start(opened - 1)) is not None and text[start - 1] in _CASTS:
            return self._as_type(type_of(text.all[start + 1:opened - 1]), start - 1, closed + 1)
        if before == ">" or _operand(text, opened - 1) or before in NUMBERS or before in ("catch", "for", "operator"):
            return self._argument(opened)
        self.first, self.end = opened, closed + 1
        return None

    def _cast(self, opened: int) -> HandedOn | tuple[()] | None:
        text = self.text
        if text[opened - 1] in CONTROL or _operand(text, opened - 1) or text[opened - 1] == ">":
            return HandedOn(0)
        return self._as_type(type_of(text.all[opened + 1:self.first - 1]), opened, self.end)

    def _as_type(self, given: Type | None, first: int, end: int) -> HandedOn | tuple[()] | None:
        if given is None or given.reference:
            return HandedOn(0)
        if self.value.counts or given.names == ("void",) and not given.stars:
            return ()                                                   # a copy
        if not given.stars:
            return HandedOn(0)
        self.first, self.end, self.value, self.itself = first, end, _Value(given.number, given.stars, given.read_only), False
        return None

    def _taken(self, given: Type | None) -> HandedOn | tuple[()]:
        """Whether something of this type can't change the variable that it is made from."""
        if given is None:
            return HandedOn(0)
        if given.value or _binds(given, self.types if self.itself else ()):
            return ()
        by_value = not given.reference and not given.stars and not given.dimensions and given.names == ("auto",)
        return () if by_value and (self.value.counts or self.value.read_only) else HandedOn(0)

    def _copied(self) -> HandedOn | tuple[()]:
        """What gets the value in ``target = name``."""
        text, around = self.text, self.text.around(self.first)
        if self.text[self.end] not in (";", ",", ")") or around >= 0 and text[around] == "[":
            return HandedOn(0)
        target = self.first - 2
        while text[target] == "]" and target in text.partner:
            target = text.partner[target] - 1
        if not is_name(text[target]):
            return HandedOn(0)
        found = declared(text, target)
        if found is not None:
            return self._taken(found[0])
        while text[target - 1] in (".", "->", "::"):
            target -= 2
            while text[target] in (")", "]") and target in text.partner:
                target = text.partner[target] - 1
            if not is_name(text[target]) and text[target] != "this":
                return HandedOn(0)                                      # also ``{.part = name}``
        if around >= 0 and text[around] == "(" and text[around - 1] != "for":
            return HandedOn(0)
        left = text[target - 1]
        begins = (left in _BEGINS or left == ":" or left == "," and around < 0 or left in ("(", ";", ",") and around >= 0 and text[around] == "("
                  or left == ")" and text[text.partner.get(target - 1, 0) - 1] in CONTROL)
        return () if begins and (self.value.counts or self.value.read_only) else HandedOn(0)

    def _each(self, colon: int) -> HandedOn | tuple[()]:
        """``for(int one : name)``"""
        found = declared(self.text, colon - 1)
        if found is None:
            return HandedOn(0)
        element = self.value._replace(depth=1) if self.value.depth else _UNKNOWN
        if found[0].names == ("auto",) and not found[0].reference and not found[0].stars:
            return () if element.number and self.value.depth == 1 else HandedOn(0)
        return () if found[0].value or _binds(found[0], ()) else HandedOn(0)

    def _argument(self, opened: int) -> HandedOn | tuple[()]:
        text = self.text
        count, at = 0, opened + 1
        while (at := text.end(at, _COMMA)) < self.first:
            count, at = count + 1, at + 1
        if "<" in text.all[opened:self.first]:
            return HandedOn(0)                                          # ``Read(Pair<int, int>(), name)``
        name = opened - 1
        if text[name] == ">":
            start = text.template_start(name)
            if start is None:
                return HandedOn(0)
            name = start - 1
        if text[name] in NUMBERS and self.value.counts:
            return ()
        if not is_name(text[name]):
            return HandedOn(0)                                          # ``(*callback)(name)``, ``table[2](name)``
        first = name
        while text[first - 1] == "::" and is_name(text[first - 2]):
            first -= 2
        before = text[first - 1]
        if before not in (".", "->") and (is_name(before) or before in NUMBERS or before in (">", "*", "&") and declared(text, name) is not None):
            if before in NUMBERS:
                return () if self.value.counts else HandedOn(0)         # ``int copy(name)``
            return HandedOn(0, before, count, False, self.itself) if is_name(before) else HandedOn(0)       # ``Reader reader(name)``
        library = before not in (".", "->") and (first == name or first == name - 2 and text[first] == "std")
        if library and text[name] in LIBRARY and (self.value.counts or text[name] not in _ONLY_NUMBERS):
            shown = count >= LIBRARY[text[name]] or self._is_statement(first - (before == "::"), text.partner.get(opened, opened) + 1)
            return HandedOn(0, text[name], count, True, self.itself) if shown else HandedOn(0)
        if text[first] == "std" and first != name:
            return HandedOn(0)
        return HandedOn(0, text[name], count, False, self.itself)


class Declared(NamedTuple):
    """How a variable is declared outside of functions and classes."""

    types: list[Type]
    lines: list[int]                        # of each type
    defined: bool                           # one of them says more than ``extern``
    otherwise: bool                         # something else of this name is declared too, like a member


def types_of(name: str, code: Code, numbers: Iterable[int]) -> Declared:
    """What these lines, which are outside of functions, say about a variable."""
    found, lines, otherwise = [], [], False
    pointer = re.compile(rf"\(\s*(?:\w+\s*::\s*)*\*[\s*]*(?:const\s+)?{re.escape(name)}\s*[)\[]")        # ``void (*name)(int)``
    for number in numbers:
        if code.directives[number - 1] or name not in code.lines[number - 1]:
            continue
        otherwise = otherwise or pointer.search(code.lines[number - 1]) is not None
        statement = _statement(code, number)
        if statement is None:
            continue
        before, own, after = statement
        text = Tokens([*before, *own, *after])
        for at, token in enumerate(own):
            if token == name and (one := declared(text, len(before) + at)) is not None and not one[1]:
                if code.in_namespace(number, at):
                    found.append(one[0])
                    lines.append(number)
                else:
                    otherwise = True
    return Declared(found, lines, any("extern" not in one.words for one in found), otherwise)


__all__ = ["Declared", "HandedOn", "LIBRARY", "WELL_KNOWN", "constant", "handed_on", "only_reads", "statement_lines", "types_of"]
