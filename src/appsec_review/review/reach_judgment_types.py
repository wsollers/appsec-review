"""Tells from the source whether a variable's type is plain: one whose object does nothing by itself.

An object of a class can register itself in its constructor, change in a ``const`` method or refer to something else. Then other code
changes it without its name, and a list of all lines that name it doesn't show that. A type is plain only if its text proves it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence

from appsec_review.review.reach_judgment_code import Code, Tokens, Type, is_name, tokens, type_of

HEAD_LINES = 20                     # before a name, up to where its statement begins
BODY_LINES = 400
DEPTH = 8                           # of types that consist of others

# Types of the standard library that own all of their value. ``string_view``, ``span``, iterators, smart pointers and the like refer to
# something else.
_VALUES = frozenset((
    "string", "wstring", "u8string", "u16string", "u32string", "basic_string", "vector", "array", "deque", "list", "forward_list", "map",
    "multimap", "set", "multiset", "unordered_map", "unordered_multimap", "unordered_set", "unordered_multiset", "queue", "stack",
    "priority_queue", "optional", "pair", "tuple", "variant", "bitset", "complex", "atomic", "atomic_bool", "atomic_flag", "atomic_char",
    "atomic_short", "atomic_int", "atomic_uint", "atomic_long", "atomic_ulong", "atomic_llong", "atomic_ullong", "atomic_size_t"))
_KEYWORDS = frozenset(("struct", "class", "union", "enum"))
_ENDS = frozenset((";", "{", "}"))
_COMMA = frozenset((",",))
# With one of these in it, a structure can do or be more than its members say.
_NOT_PLAIN = _KEYWORDS | {"(", "this", "&", "&&", "~", "template", "friend", "using", "typedef", "operator", "public", "private", "protected",
                          "static", "mutable", "virtual"}
# With one of these in its default value, a member can give the object away: ``int id = g_all.add(this);``
_GIVES_AWAY = frozenset(("(", "this", "&", "&&"))

Mentions = Callable[[str], Iterable[tuple[Code, int]] | None]


def is_standard_value(one: Type) -> bool:
    """Whether it is a type of the standard library that owns all of its value. What it holds can still be something else."""
    return len(one.names) == 2 and one.names[0] == "std" and one.names[1] in _VALUES


def is_plain(one: Type, mentions: Mentions, within: tuple[str, ...] = ()) -> bool:
    """Whether only code that names a variable of this type, or gets it from such code, can change it. ``mentions``: the lines of the
    project's code that name a type, None if they aren't all known."""
    if one.reference:
        return False
    if one.number or one.stars or "enum" in one.words:
        return True
    if is_standard_value(one):
        if one.names[1] == "atomic":                                    # a variable of its own, not one that holds others
            return all(_is_plain_text(given, mentions, within) for given in _arguments(one))
        return all(_is_plain_argument(given, mentions, within) for given in _arguments(one))
    if one.of or one.names[0] in ("std", "auto"):
        return False
    return _is_plain_name(one.names[-1], mentions, within)


def _arguments(one: Type) -> list[list[str]]:
    """What the template gets. Only the first argument of an array is a type, and none of a set of bits."""
    own = [part for token in one.of for part in ((">", ">") if token == ">>" else (token,))]
    own += [">"] * (own.count("<") - own.count(">"))                    # ``>>`` closed the type's own bracket too
    found: list[list[str]] = [[]]
    depth = 0
    for token in own:
        depth += (token in ("<", "(", "[")) - (token in (">", ")", "]"))
        if token == "," and not depth:
            found.append([])
        else:
            found[-1].append(token)
    return found[:{"array": 1, "bitset": 0}.get(one.names[1])] if own else []


def _is_plain_argument(given: Sequence[str], mentions: Mentions, within: tuple[str, ...]) -> bool:
    """Whether a container of these owns all of its value: a pointer in it, also as a member or behind a ``typedef``, refers to more."""
    one = type_of(given)
    return (one is not None and not one.stars and (one.number or "enum" in one.words or is_standard_value(one))
            and is_plain(one, mentions, within))


def _is_plain_name(name: str, mentions: Mentions, within: tuple[str, ...]) -> bool:
    lines = mentions(name) if name not in within and len(within) < DEPTH else None
    if lines is None:
        return False
    defined = False
    for code, number in lines:
        said = _says(name, code, number, mentions, (*within, name))
        if said is False:
            return False
        defined = defined or said is True
    return defined


def _says(name: str, code: Code, number: int, mentions: Mentions, within: tuple[str, ...]) -> bool | None:
    """Whether the line defines a plain type with this name. None if it only uses the name."""
    if code.directives[number - 1]:
        return False if code.directives[number - 1] == "define" and tokens(code.lines[number - 1])[2:3] == [name] else None
    own = tokens(code.lines[number - 1])
    found = None
    for at, token in enumerate(own):
        if token == name:
            said = _defines(name, code, number, own, at, mentions, within)
            if said is False:
                return False
            found = found or said
    return found


def _defines(name: str, code: Code, number: int, own: list[str], at: int, mentions: Mentions, within: tuple[str, ...]) -> bool | None:
    head, before = _head(code, number, own[:at])
    after = own[at + 1] if at + 1 < len(own) else _next(code, number)
    if before == "}" and not head and after in (";", ","):
        return _ends_plain(code, number, own[:at], mentions, within)
    if "using" in head:
        if after != "=":
            return None
        text = _from(code, number, own[at + 2:])
        return head == ["using"] and text is not None and _is_plain_text(text[:text.index(";")] if ";" in text else (), mentions, within)
    if not _KEYWORDS.isdisjoint(head) and after in ("{", ":", "final", "<") and ":" not in head:
        if "enum" in head:
            return True
        text = _from(code, number, own[at + 1:]) if [one for one in head if one not in ("typedef", "static", "const")] == ["struct"] else None
        if text is not None and text[:1] == ["final"]:
            text = text[1:]
        return text is not None and text[:1] == ["{"] and _is_plain_body(Tokens(text), 0, mentions, within)
    if "enum" in head and head[-1] in ("enum", "class", "struct") and after == ";":
        return True
    if head[:1] == ["typedef"]:
        one = type_of(head[1:])
        if after in (";", "["):
            if one is not None and one.names == (name,) and not one.stars:
                return None                                             # ``typedef struct Name Name;``
            return one is not None and is_plain(one, mentions, within)
        if after == ")" and head[-1] == "*":                            # ``typedef void (*Name)(int);``
            return True
        if after in (",", "(") and one is not None:
            return False
    return None


def _is_plain_text(given: Sequence[str], mentions: Mentions, within: tuple[str, ...]) -> bool:
    one = type_of(given)
    if one is None and list(given).count("(") == 2 and "*" in given:    # ``void (*)(int)``
        at = list(given).index("(")
        return list(given[at:at + 4]) == ["(", "*", ")", "("] and type_of(given[:at]) is not None
    return one is not None and is_plain(one, mentions, within)


def _head(code: Code, number: int, own: list[str]) -> tuple[list[str], str]:
    """The tokens before a name in its statement, and what ends the statement before."""
    found = own
    for line in range(number - 1, max(0, number - HEAD_LINES), -1):
        if not _ENDS.isdisjoint(found):
            break
        if not code.directives[line - 1]:
            found = tokens(code.lines[line - 1]) + found
    last = max((at for at, token in enumerate(found) if token in _ENDS), default=-1)
    return found[last + 1:], found[last] if last >= 0 else ""


def _next(code: Code, number: int) -> str:
    for line in range(number, min(len(code), number + HEAD_LINES)):
        if not code.directives[line] and (own := tokens(code.lines[line])):
            return own[0]
    return ""


def _from(code: Code, number: int, own: list[str]) -> list[str] | None:
    """The tokens from here to the end of the statement and its brackets. None if it is too long, or differs between builds."""
    found = list(own)
    depth = at = 0
    for line in range(number, min(len(code), number + BODY_LINES) + 1):
        while at < len(found):
            depth += (found[at] in ("(", "[", "{")) - (found[at] in (")", "]", "}"))
            at += 1
            if not depth and found[at - 1] in (";", "}"):
                return found[:at]
        if line >= len(code) or code.directives[line]:
            return None
        found += tokens(code.lines[line])
    return None


def _ends_plain(code: Code, number: int, own: list[str], mentions: Mentions, within: tuple[str, ...]) -> bool:
    """The same for ``typedef struct { ... } Name;``."""
    found = new = own
    for line in range(number - 1, max(0, number - BODY_LINES) - 1, -1):
        text = Tokens(found) if "{" in new else Tokens(())
        opened = text.partner.get(len(text) - 1)
        if opened is not None:
            head, _ = _head(code, line + 1, found[:opened])
            if head[:2] == ["typedef", "enum"]:
                return True
            return head[:2] == ["typedef", "struct"] and len(head) <= 3 and _is_plain_body(text, opened, mentions, within)
        if not line or code.directives[line - 1]:
            return False
        new = tokens(code.lines[line - 1])
        found = new + found
    return False


def _is_plain_body(text: Tokens, opened: int, mentions: Mentions, within: tuple[str, ...]) -> bool:
    """Whether a structure has nothing but variables of plain types."""
    closed = text.partner.get(opened)
    if closed is None:
        return False
    at = opened + 1
    while at < closed:
        end = text.end(at, frozenset((";",)))
        if text[end] != ";" or not _is_plain_member(Tokens(text.all[at:end]), mentions, within):
            return False
        at = end + 1
    return True


def _is_plain_member(text: Tokens, mentions: Mentions, within: tuple[str, ...]) -> bool:
    if not len(text):
        return True
    first = text.end(0, frozenset((",", "=", "{", ":")))                # ``int a = 1, *b, c[4];``
    if "<" in text.all[:first]:
        first = _after_template(text)
    own = text.all[:first]
    if not _NOT_PLAIN.isdisjoint(token for token in own if token not in ("struct", "enum")) or "(" in own:
        return False
    while own and own[-1] == "]":
        own = own[:text.partner[len(own) - 1]] if len(own) - 1 in text.partner else []
    rest = text.all[first:]
    several = "," in rest
    if len(own) < 2 or not is_name(own[-1]) or not _GIVES_AWAY.isdisjoint(rest):
        return False
    one = type_of(own[:-1])
    return one is not None and is_plain(one._replace(stars=0) if several else one, mentions, within)


def _after_template(text: Tokens) -> int:
    """Where the first name of ``std::map<int, int> one, two;`` ends."""
    end = text.template_end(text.all.index("<"))
    return len(text) if end is None else text.end(end + 1, frozenset((",", "=", "{", ":")))


__all__ = ["is_plain", "is_standard_value"]
