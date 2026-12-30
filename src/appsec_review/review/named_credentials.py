"""Values written next to a credential name in one line of source: ``password = "x"``, ``API_KEY=x``.

:func:`named_credential_values` finds the value that a credential name is given or compared with. A value is only what
could be a literal: code that produces or passes a value (a call, a member, a variable, a type) is left alone, and so
is a comparison operator, which is not a value at all. :func:`defined_credential_values` does the same for a value that
the preprocessor gives such a name: ``#define API_KEY "x"``, ``#define API_KEY x``, or ``-DAPI_KEY=\\"x\\"`` on a
command line. A string may have a prefix (``L"x"``), be raw (``R"(x)"``) or stand in ``_T("x")`` or ``TEXT("x")``.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
import re

_KINDS_OF_KEY = r"(?:api|private|access|session|signing|encryption|master|hmac|auth)"
_NAMES = rf"secret|password|passwd|pwd|passphrase|token|credential|authorization|{_KINDS_OF_KEY}[_-]?key"
# ``_T("x")`` and ``L"x"`` are the string itself. A raw string can go on in the next line; the line's part counts.
_AS_TEXT = r"(?:(?-i:__?T|_{0,2}TEXT)\s*\(\s*)?"
_PREFIX = r"(?:u8|[LuU])?"
_RAW = r"""R"(?P<delimiter>[^()\\\s"]{0,16})\((?P<raw>.*?)(?:\)(?P=delimiter)"|$)"""
_NAMED = re.compile(
    rf"""(?ix)(?<![A-Za-z0-9_.-])["'`]?(?P<name>(?=[A-Za-z0-9_.-]*(?:{_NAMES}))[A-Za-z0-9_.-]+)["'`]?
    (?:\s*:\s*[A-Za-z_][^=,;"'`(){{}}]{{0,80}}?(?=\s+=\s))?   # a type annotation before the value
    \s*(?P<op>=>|:=|[=!]==?|=|:(?!:))\s*
    (?:(?P<scheme>(?:Bearer|Basic)\s+)(?P<sent>[^\s,;"'`}}\])]+)
      |{_AS_TEXT}{_PREFIX}{_RAW}
      |{_AS_TEXT}{_PREFIX}(?P<quote>["'`])(?P<literal>(?:\\.|(?!(?P=quote))[^\\])+)(?P=quote)
      |(?P<bare>["'`]?[^\s,;"'`}}\])]))"""
)
# ``bare`` holds the first character only. The rest is read once for all the names in it: ``token=f(token=f(...``.
_BARE_REST = re.compile(r"""[^\s,;"'`}\])]*""")
# A macro's name up to the first word that makes it a credential, then to its end. Only the last letter can belong to
# the value instead (``R"(x)"``, or one letter as a word), so a very long name isn't tried again from each letter.
_MACRO = rf"(?:(?>[A-Za-z0-9_]*{_KINDS_OF_KEY}-key)|(?>[A-Za-z0-9_]*?(?:{_NAMES})))"
_TO_LAST_LETTER = r"(?>[A-Za-z0-9_]*(?=[A-Za-z0-9_](?![A-Za-z0-9_])))"
_DEFINED = re.compile(
    rf"""(?ix)(?:\#\s*define\s+(?P<name>{_MACRO}(?:[A-Za-z0-9_]*+|{_TO_LAST_LETTER}))(?:\([^()"]*\))?[\s(]*
      |(?<![\w-])-D\s*["']?(?P<option>{_MACRO}[A-Za-z0-9_]*+)=)
    (?:(?P<value>(?:{_AS_TEXT}{_PREFIX}(?:{_RAW}|"(?:\\.|[^"\\])+"|\\+"[^"\\]+\\+")[\s)]*)+)
      |(?(name)(?P<word>(?!/[/*]|\\$)[^\s"'(){{}}\[\]<>,;]+)(?=[\s)]*(?:\\?$|//|/\*))|(?!)))"""
)
_STRING = re.compile(rf"""(?i:{_RAW})|\\+"(?P<escaped>[^"\\]+)\\+"|"(?P<plain>(?:\\.|[^"\\])+)\"""")
# ``token_url`` or ``password_policy`` names something about a credential, not the credential.
_ABOUT = re.compile(
    r"(?i)[_.-](?:endpoints?|ur[il]s?|paths?|dir|file|filename|headers?|schemes?|types?|alg|algorithms?|methods?|"
    r"supported|fields?|column|table|names?|env|var|count|len|length|min_length|max_length|ttl|timeout|exp|expiry|"
    r"expires|expires_in|at|enabled|disabled|required|policy|regex|pattern|format|prefix|suffix|scopes?|issuer|"
    r"audience|error|msg|message|validator|handler|providers?|service|store|cache|bucket|status|ids?)$"
)
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_NUMBER = re.compile(r"(?i)[-+]?(?:0x[0-9a-f]{1,16}|[0-9]+(?:\.[0-9]+)?)[ulf]{0,3}")
# An identifier of several words: ``kApiKeyV2``, ``default_key``, but not ``hunter2abc``.
_SEVERAL_WORDS = re.compile(r"_*[A-Za-z][a-z]*[0-9]{0,3}(?:_+[A-Za-z0-9][a-z]*[0-9]{0,3}|[A-Z][a-z]*[0-9]{0,3})+_*")
_SETTINGS = frozenset("yes no on off enabled disabled default inline static extern".split())
_BLANKS = re.compile(r"[ \t]*")
_LETTER_OR_DIGIT = re.compile(r"[A-Za-z0-9]")
_CODE_START = tuple("([{<*&!~")
_VARIABLE = re.compile(r"\$[A-Za-z_{(][A-Za-z0-9_:.]*")
_CODE_PARTS = ("(", "[", "{", "<", "->", "::")
_CODE_NEXT = ("(", "[", "{", ".", "->", "::", "+", "-", "*", "/", "%", "?", "=", "!=", "|", "&", "<", ">")
_CODE_END = (",", ")", ";", "}", "]")
_ESCAPES = re.compile(r"(?:\\[nrt0])+")
# Words after ``name:`` that belong to code (a type, a statement after a label) or to a sentence.
_WORDS = frozenset(
    "str bytes bytearray int bool float string object any unknown char auto optional public private protected virtual "
    "return break continue if goto throw case default a an and are as at be but by can cannot does for from has if in "
    "is it its may must no none not null of on only or see should that the these this to was were when where which "
    "while with without".split()
)


@dataclass(frozen=True, slots=True)
class NamedValue:
    """Where a value is in the line, the name beside it, and whether it is compared rather than assigned."""

    start: int
    end: int
    name: str
    compared: bool

    @property
    def is_token(self) -> bool:
        """Parsers call every word a token, so a word compared with one is seldom a secret."""
        return "token" in self.name.lower() and not re.search(r"(?i)access|auth|secret|bearer|session", self.name)


class _BareText:
    """The text without blanks or quotes that a bare value is in: where it ends, and whether code follows in it.

    Values are asked for from left to right. Several can end at the same place, which is then looked up once.
    """

    def __init__(self, line: str) -> None:
        self.line = line
        self.end = self.after = self.last_part = -1

    def read(self, start: int) -> int:
        """Return where the value ends that has a character at ``start``."""
        if start >= self.end:
            self.end = _BARE_REST.match(self.line, start).end()
            self.after = _BLANKS.match(self.line, self.end).end()
            self.last_part = max(self.line.rfind(part, start, self.end) for part in _CODE_PARTS)
        return self.end

    def is_code(self, match: re.Match[str], start: int) -> bool:
        """Whether the value from ``start`` to ``end`` produces or passes a value rather than being one."""
        line, end, after = self.line, self.end, self.after
        if line.startswith(_CODE_START, start) or self.last_part >= start or line.startswith(_CODE_NEXT, after):
            return True
        if any(kind.fullmatch(line, start, end) for kind in (_VARIABLE, _NUMBER, _ESCAPES)):
            return True
        if not _LETTER_OR_DIGIT.search(line, start, end):
            return True
        name, value = match["name"], line[start:end]
        if match["op"] == ":" and (
            value.lower() in _WORDS
            or (value.isalpha() and value.islower() and line[after:after + 1].isalpha() and "token" in name.lower())
        ):
            return True
        if not _SYMBOL.fullmatch(value):
            return False
        quoted_name = line[match.end("name"):match.end("name") + 1] in ("'", '"', "`")
        spaced = match["op"] == "=" and line[match.start("op") - 1:match.start("op")].isspace()
        same = value.rsplit(".", 1)[-1].lower() == name.rsplit(".", 1)[-1].lower()
        return quoted_name or spaced or same or line.startswith(_CODE_END, after)


def _is_defined_as_code(name: str, word: str) -> bool:
    """Whether the one ``word`` that a macro stands for is a number, a name or an expression rather than a value."""
    if (
        len(word) < 4 or word.startswith((*_CODE_START, "_", "#")) or any(part in word for part in _CODE_PARTS)
        or _NUMBER.fullmatch(word) or word.lower() in _WORDS | _SETTINGS or not re.search(r"[A-Za-z0-9]", word)
    ):
        return True
    operands = re.split(r"\|\||&&|<<|>>|[-+*/%|&^]", word)
    if len(operands) > 1:
        # ``hunter2-abc`` has no operator: a difference is one of constants or numbers.
        kind = r"[A-Z_][A-Z0-9_]*" if "-" in word else r"[A-Za-z_][A-Za-z0-9_]*"
        return all(_NUMBER.fullmatch(operand) or re.fullmatch(kind, operand) for operand in operands)
    if not _SYMBOL.fullmatch(word):
        return False
    if not re.search(r"[0-9]", word):
        return "." in word or "_" in word or word.isupper() or not word[1:].islower() or "token" in name.lower()
    return all(_SEVERAL_WORDS.fullmatch(part) and re.search(r"[A-Za-z][a-z]{2}|[A-Z]{3}", part)
               for part in word.split("."))


def defined_credential_values(line: str) -> Iterator[NamedValue]:
    """Yield each value that a macro definition or a ``-D`` option in ``line`` gives a credential name.

    A value without quotes is reported for ``#define`` only; in ``-DAPI_KEY=x`` it is an assignment.
    """
    for match in _DEFINED.finditer(line) if "efine" in line.lower() or "-D" in line else ():
        name = match["name"] or match["option"]
        if _ABOUT.search(name):
            continue
        if match["word"]:
            if not _is_defined_as_code(name, match["word"]):
                yield NamedValue(*match.span("word"), name, False)
            continue
        for string in _STRING.finditer(line, *match.span("value")):
            start, end = string.span("raw" if string["raw"] else "escaped" if string["escaped"] else "plain")
            if re.search(r"[A-Za-z0-9]", line[start:end]):
                yield NamedValue(start, end, name, False)


def named_credential_values(line: str, keep: Callable[[str], bool] | None = None) -> Iterator[NamedValue]:
    """Yield each value beside a credential name in ``line``; ``keep`` spares a ``word:word`` label it accepts."""
    position = 0
    bare = _BareText(line)
    quotes = {quote: (0, 0) for quote in "\"'`"}  # how far the quotes are counted, and how many there are
    while (match := _NAMED.search(line, position)) is not None:
        position = match.end()
        compared = match["op"] in ("==", "===", "!=", "!==")
        group = "sent" if match["sent"] else "literal" if match["quote"] else "raw" if match["raw"] else "bare"
        if match[group] is None:  # R"()"
            continue
        start, end = match.span(group)
        if group == "bare":
            position = end = bare.read(end - 1)
        if keep is not None:
            value = line[start:end]
            left = re.search(r"[A-Za-z0-9:.-]*$", line[max(0, match.start("name") - 128):match.start("name")])[0]
            label = left + line[match.start("name"):end]
            if keep(value) or keep(label.strip("\"'`")) or keep(left + match["name"]):
                continue
        quote = match["quote"] or ('"' if group == "raw" else line[start] if line[start] in "\"'`" else "")
        if quote:
            opened = match.start("quote") if match["quote"] else match.end("op") if group == "raw" else start
            counted, number = quotes[quote]
            number += sum(1 for _ in re.compile(rf"(?<!\\){quote}").finditer(line, counted, opened))
            quotes[quote] = opened, number
            if number % 2:
                # The quote ends the string that holds the name: ``"password=" + value``.
                position = opened + 1
                continue
        if _ABOUT.search(match["name"]) and not match["sent"]:
            continue
        if group == "bare" and not quote and (compared or bare.is_code(match, start)):
            position = max(match.end("op"), match.start("bare"))
            continue
        if group == "sent" and line.startswith(("<", "$", "%", "{"), start):
            continue
        yield NamedValue(start, end, match["name"], compared)
