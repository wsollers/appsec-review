"""Values written next to a credential name in one line of source: ``password = "x"``, ``API_KEY=x``.

:func:`named_credential_values` finds the value that a credential name is given or compared with. A value is only what
could be a literal: code that produces or passes a value (a call, a member, a variable, a type) is left alone, and so
is a comparison operator, which is not a value at all.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
import re

_NAMES = (
    r"secret|password|passwd|pwd|passphrase|token|credential|authorization|"
    r"(?:api|private|access|session|signing|encryption|master|hmac|auth)[_-]?key"
)
_NAMED = re.compile(
    rf"""(?ix)(?<![A-Za-z0-9_.-])["'`]?(?P<name>[A-Za-z0-9_.-]*(?:{_NAMES})[A-Za-z0-9_.-]*)["'`]?
    (?:\s*:\s*[A-Za-z_][^=,;"'`(){{}}]{{0,80}}?(?=\s+=\s))?   # a type annotation before the value
    \s*(?P<op>=>|:=|[=!]==?|=|:(?!:))\s*
    (?:(?P<scheme>(?:Bearer|Basic)\s+)(?P<sent>[^\s,;"'`}}\])]+)
      |(?P<quote>["'`])(?P<literal>(?:\\.|(?!(?P=quote))[^\\])+)(?P=quote)
      |(?P<bare>["'`]?[^\s,;"'`}}\])]+))"""
)
# ``token_url`` or ``password_policy`` names something about a credential, not the credential.
_ABOUT = re.compile(
    r"(?i)[_.-](?:endpoints?|ur[il]s?|paths?|dir|file|filename|headers?|schemes?|types?|alg|algorithms?|methods?|"
    r"supported|fields?|column|table|names?|env|var|count|len|length|min_length|max_length|ttl|timeout|exp|expiry|"
    r"expires|expires_in|at|enabled|disabled|required|policy|regex|pattern|format|prefix|suffix|scopes?|issuer|"
    r"audience|error|msg|message|validator|handler|providers?|service|store|cache|bucket|status|ids?)$"
)
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_NUMBER = re.compile(r"(?i)[-+]?(?:0x[0-9a-f]{1,16}|[0-9]+(?:\.[0-9]+)?)[ulf]{0,3}")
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


def _is_code(line: str, match: re.Match[str], value: str) -> bool:
    if value.startswith(_CODE_START) or any(part in value for part in _CODE_PARTS):
        return True
    if any(kind.fullmatch(value) for kind in (_VARIABLE, _NUMBER, _ESCAPES)) or not re.search(r"[A-Za-z0-9]", value):
        return True
    rest = line[match.end():].lstrip(" \t")
    if rest.startswith(_CODE_NEXT):
        return True
    name = match["name"]
    if match["op"] == ":" and (
        value.lower() in _WORDS
        or (value.isalpha() and value.islower() and rest[:1].isalpha() and "token" in name.lower())
    ):
        return True
    if not _SYMBOL.fullmatch(value):
        return False
    quoted_name = line[match.end("name"):match.end("name") + 1] in ("'", '"', "`")
    spaced = match["op"] == "=" and line[match.start("op") - 1:match.start("op")].isspace()
    same = value.rsplit(".", 1)[-1].lower() == name.rsplit(".", 1)[-1].lower()
    return quoted_name or spaced or same or rest.startswith(_CODE_END)


def named_credential_values(line: str, keep: Callable[[str], bool] | None = None) -> Iterator[NamedValue]:
    """Yield each value beside a credential name in ``line``; ``keep`` spares a ``word:word`` label it accepts."""
    position = 0
    while (match := _NAMED.search(line, position)) is not None:
        position = match.end()
        compared = match["op"] in ("==", "===", "!=", "!==")
        group = "sent" if match["sent"] else "literal" if match["quote"] else "bare"
        start, end = match.span(group)
        value = match[group]
        if keep is not None:
            left = re.search(r"[A-Za-z0-9:.-]*$", line[max(0, match.start("name") - 128):match.start("name")])[0]
            label = left + line[match.start("name"):end]
            if keep(value) or keep(label.strip("\"'`")) or keep(left + match["name"]):
                continue
        quote = match["quote"] or (value[0] if value[0] in "\"'`" else "")
        if quote:
            opened = match.start("quote") if match["quote"] else start
            if len(re.findall(rf"(?<!\\){quote}", line[:opened])) % 2:
                # The quote ends the string that holds the name: ``"password=" + value``.
                position = opened + 1
                continue
        if _ABOUT.search(match["name"]) and not match["sent"]:
            continue
        if group == "bare" and not quote and (compared or _is_code(line, match, value)):
            position = max(match.end("op"), match.start("bare"))
            continue
        if group == "sent" and value.startswith(("<", "$", "%", "{")):
            continue
        yield NamedValue(start, end, match["name"], compared)
