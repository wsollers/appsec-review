"""The macros of a source file, and its other names for namespaces.

Code in every file can use them, the database doesn't have them, and an error can cost code that does. So this module lists what
it knows and refuses the rest: a file counts as read only if everything in it that could define such a name has a form that is here.
"""
from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
import re

from .outside import WORD, as_utf8, is_clear, is_utf8, source_text, with_letters, without_comments

_NAME = rb"[A-Za-z_$\x80-\xff][\w$\x80-\xff]*"
_START, _END = rb"(?<![\w$\x80-\xff])", rb"(?![\w$\x80-\xff])"
# Compilers disagree about these, or they are other ways to write a character that has a meaning here.
_ODD_TEXT = {
    "it has a form feed or a vertical tab": re.compile(rb"[\x0b\x0c]"),
    "it has a line that ends in a carriage return only": re.compile(rb"\r"),
    "it has a control character": re.compile(rb"[\x01-\x08\x0e-\x1f\x7f]"),
    "it has blanks after a backslash at the end of a line": re.compile(rb"\\[ \t]+(?:\n|\Z)"),
    "it has a trigraph for a backslash or a quote": re.compile(rb"\?\?[/']"),
}
# In `<...>`, compilers can disagree about `/*`. It is the start of a comment here.
_COMMENT_IN_HEADER_NAME = re.compile(rb"(?:include|import|embed)[^\n]*<[^>\n]*/\*")
_OPEN_HEADER_NAME = re.compile(rb"(?:include\w*|import|embed)[\s(]*(<[^>]*)\Z")
_JOIN = b"\x01"         # for a backslash at the end of a line
_RAW_LITERAL = re.compile(rb"(?<![\w$\x80-\xff])(?:u\x01*8|[LuU])?\x01*R\x01*\"([^()\\\s\x01]{0,16})([(\x01])")
_TRIGRAPH = re.compile(rb"\?\?[=()!<>-]")
# In a code page of East Asia, a backslash can be the second half of a letter. It doesn't join two lines or end a literal then.
_HALF_A_LETTER = re.compile(rb"[\x80-\xff]\\[\s\"'\\]")
_DIRECTIVE = re.compile(rb"[ \t]*(?:#|%:)[ \t]*(" + _NAME + rb"|(?=\d|\Z))")
_KNOWN = frozenset(b" include include_next import using define undef if ifdef ifndef elif elifdef elifndef else endif error warning "
                   b"pragma line ident".split(b" "))
_PARAMETER = rb"[ \t]*(?:" + _NAME + rb"(?:[ \t]*\.\.\.)?|\.\.\.)[ \t]*"
_DEFINITION = re.compile(rb"[ \t]*(?:#|%:)[ \t]*define[ \t]+(" + _NAME + rb")(\((?:[ \t]*|" + _PARAMETER + rb"(?:," + _PARAMETER
                         + rb")*)\).*|[ \t].*|)")
_NO_DIRECTIVE = re.compile(rb"#|%:|\\")
_OPENER = re.compile(rb"\s*(?:inline\s+)?(" + _NAME + rb")\s*")
_USED = re.compile(rb"\s*(?:::\s*)?" + _NAME)
_BODY = re.compile(rb"([^=;{}\0]*)\{")
_ALIAS = re.compile(rb"\s*(" + _NAME + rb")\s*=\s*(?:::\s*)?(" + _NAME + rb"(?:\s*::\s*" + _NAME + rb")*)\s*;")
_MORE_THAN_A_NAME = re.compile(rb"[=;{}\0]")
_MODULE = re.compile(rb"^[ \t]*(?:export[ \t]+)?@?import" + _END, re.MULTILINE)
_PART_OF_STATEMENT = re.compile(rb"[\w$\x80-\xff]+|[(){};]")

KEYWORD = frozenset((b"namespace",))


@dataclass(slots=True)
class Shared:
    macros: list[tuple[bytes, bytes]] = field(default_factory=list)     # the name, and the rest of the line
    aliases: list[tuple[bytes, bytes]] = field(default_factory=list)    # another name for a namespace, and the last part of its own
    in_aliases: set[bytes] = field(default_factory=set)     # all words of ``aliases``. A macro with such a name would change them
    in_heads: set[bytes] = field(default_factory=set)       # the words before the `{` of a namespace
    in_calls: set[bytes] = field(default_factory=set)       # those where a macro with parameters can get them
    openers: set[bytes] = field(default_factory=set)        # the macros that are nothing but the word `namespace`
    takers: set[bytes] = field(default_factory=set)         # the macros with a parameter in such a head. It can be more than a name
    unread: list[str] = field(default_factory=list)         # why the file can define more than this


def read_shared(data: bytes, openers: frozenset[bytes] = KEYWORD, takers: frozenset[bytes] = frozenset(), *,
                all_names: bool = False) -> Shared:
    """``openers``: `namespace` and all macros that are nothing but this word. ``takers``: as in ``Shared``. Both of all files.

    ``all_names``: lost code can use other names of this file too, such as those in the source of a template.
    """
    result = Shared()
    unread = result.unread
    if (text := as_utf8(data)) is None:
        unread.append("it isn't text in a known encoding")
        return result
    text = text.replace(b"\r\n", b"\n")
    unread += [reason for reason, pattern in _ODD_TEXT.items() if pattern.search(text)]
    if b"\\\n" in text and b'R' in text and _joins_lines_in_raw_literal(text.replace(b"\\\n", _JOIN)):
        unread.append("it has a raw string with a backslash at the end of a line")
    encoded = is_utf8(text)
    if not encoded and _HALF_A_LETTER.search(text):
        unread.append("it has a backslash that can be half a letter")
    if all_names and source_text(data) is None:
        unread.append("it has classes or templates, and names in an unknown code page")
    whole = with_letters(text.replace(b"\\\n", b""))
    if not is_clear(whole):
        unread.append("compilers can disagree about its comments and literals")
        return result
    if _COMMENT_IN_HEADER_NAME.search(whole):
        unread.append("it has a comment in the name of an included file")
    code, structure = without_comments(whole, one_line=True)
    if whole != text and WORD.findall(structure) != _words_by_line(data):
        unread.append("it has a word that goes on in the next line in an unusual way")
    if _TRIGRAPH.search(structure):
        unread.append("it has a trigraph")
    rest = []
    for line, bare in zip(code.split(b"\n"), structure.split(b"\n"), strict=True):
        if (directive := _DIRECTIVE.match(bare)) is None:
            rest.append(bare)
            continue
        rest.append(b"\0")          # nothing goes on over a directive
        if directive[1] not in _KNOWN:
            unread.append("it has an unknown directive")
        if (name := _OPEN_HEADER_NAME.search(line)) and re.search(re.escape(name[1].rstrip()) + rb"\s*/\*", whole):
            unread.append("it has a comment in the name of an included file")
        if directive[1] != b"define":
            continue
        if (definition := _DEFINITION.fullmatch(line)) is None:
            unread.append("it has an unusual macro definition")
            continue
        if not encoded and not bare.isascii():
            unread.append("it has a macro with letters of an unknown code page")
        result.macros.append((definition[1], definition[2]))
        body = without_comments(definition[2])[1]
        if b"\\" in body:
            unread.append("it has a macro with a backslash")
        if (opener := _OPENER.fullmatch(body)) and opener[1] in openers:
            result.openers.add(definition[1])
        else:
            _namespaces(body, result, openers, in_macro=True)
            _uses(body, result, openers, takers, definition[1])
    outside = b"\n".join(rest)
    if _NO_DIRECTIVE.search(outside):
        unread.append("it has a # or a backslash outside of directives")
    if _MODULE.search(outside):
        unread.append("it imports a module")
    _namespaces(outside, result, openers, in_macro=False)
    _uses(outside, result, openers, takers)
    if not encoded and not all(map(bytes.isascii, result.in_aliases)):
        unread.append("it has a name for a namespace with letters of an unknown code page")
    return result


@lru_cache(maxsize=16)
def _pattern(openers: frozenset[bytes]) -> re.Pattern[bytes]:
    return re.compile(_START + rb"(using\s+)?(?:" + b"|".join(map(re.escape, sorted(openers))) + rb")" + _END)


def _namespaces(text: bytes, result: Shared, openers: frozenset[bytes], *, in_macro: bool) -> None:
    for found in _pattern(openers).finditer(text):
        if found[1]:
            known = _USED.match(text, found.end()) is not None
        elif (body := _BODY.match(text, found.end())) and body[1].count(b"(") == body[1].count(b")"):
            known = True
            (result.in_calls if b"(" in body[1] else result.in_heads).update(WORD.findall(body[1]))
        elif known := not in_macro and (alias := _ALIAS.match(text, found.end())) is not None:
            result.aliases.append((alias[1], WORD.findall(alias[2])[-1]))
            result.in_aliases.update((alias[1], *WORD.findall(alias[2])))
        if not known:
            result.unread.append("it has a macro that can give a namespace another name" if in_macro else
                                 "it uses the word namespace in an unusual way")


def _uses(text: bytes, result: Shared, openers: frozenset[bytes], takers: frozenset[bytes], macro: bytes = b"") -> None:
    """What the ``takers`` get in this text. ``macro``: the text is the body of this one, after its parameters."""
    parameters = {*WORD.findall(text[:text.find(b")")]), b"__VA_ARGS__"} if macro and text.startswith(b"(") else set()
    if parameters and any((body := _BODY.match(text, found.end())) and parameters.intersection(WORD.findall(body[1]))
                          for found in _pattern(openers).finditer(text)):
        result.takers.add(macro)
    for found in _pattern(takers).finditer(text) if takers else ():
        depth, end = 0, found.end()
        while end < len(text) and (depth or text[end:end + 1].isspace() or text[end:end + 1] == b"(" and b"(" not in text[found.end():end]):
            depth += (text[end] == ord("(")) - (text[end] == ord(")"))
            end += 1
        given = text[found.end():end].strip()
        words = set(WORD.findall(given))
        if macro and (not given.startswith(b"(") or parameters & words):
            result.takers.add(macro)
        elif not given.startswith(b"(") or depth or _MORE_THAN_A_NAME.search(given):
            result.unread.append("it gives a macro for a namespace more than a name")
        result.in_calls.update(words)


def _joins_lines_in_raw_literal(text: bytes) -> bool:
    """In such a literal, the backslash and the end of the line stay, so it can end elsewhere than in the joined text."""
    for found in _RAW_LITERAL.finditer(text):
        end = text.find(b")" + found[1] + b'"', found.end())
        if found[2] == _JOIN or text.find(_JOIN, found.end(), end if end >= 0 else len(text)) >= 0:
            return True
    return False


def statements(data: bytes, wanted: Collection[bytes]) -> Iterator[set[bytes]]:
    """The words and numbers of each statement outside of directives that has one of these words, with all that it gives a macro."""
    text = with_letters((as_utf8(data) or b"").replace(b"\r\n", b"\n").replace(b"\\\n", b""))
    if not any(word in wanted for word in WORD.findall(text)):
        return
    lines = without_comments(text, one_line=True)[1].split(b"\n")
    depth, words = 0, set[bytes]()
    for found in _PART_OF_STATEMENT.finditer(b"\n".join(line for line in lines if not _DIRECTIVE.match(line)) + b"\n;"):
        part = found[0]
        if part in b"()":
            depth = max(depth + (1 if part == b"(" else -1), 0)
        elif part not in b"{};":
            words.add(part)
        elif not depth or found.end() == len(found.string):
            if not words.isdisjoint(wanted):
                yield words
            words = set()


def _words_by_line(data: bytes) -> list[bytes]:
    """As everything else reads the file, which needs the numbers of the lines."""
    return WORD.findall(without_comments(source_text(data, linked=True) or b"")[1])


__all__ = ["KEYWORD", "Shared", "read_shared", "statements"]
