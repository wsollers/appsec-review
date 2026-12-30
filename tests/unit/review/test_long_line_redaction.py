"""Very long lines are redacted in time that grows with their length, and exactly as before.

The text a model gets is part of the key under which its answer is kept, so the faster rules may not change one
character. ``_before`` builds the module with the rules it had before as the reference.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
import importlib.util
import itertools
from pathlib import Path
import random
import re
import sys
import time
from types import ModuleType
from typing import Any

import pytest

from appsec_review.review import named_credentials, secret_redaction

_NAMES = named_credentials._NAMES
_AS_TEXT, _PREFIX, _RAW = named_credentials._AS_TEXT, named_credentials._PREFIX, named_credentials._RAW
_NAMED = re.compile(
    rf"""(?ix)(?<![A-Za-z0-9_.-])["'`]?(?P<name>[A-Za-z0-9_.-]*(?:{_NAMES})[A-Za-z0-9_.-]*)["'`]?
    (?:\s*:\s*[A-Za-z_][^=,;"'`(){{}}]{{0,80}}?(?=\s+=\s))?   # a type annotation before the value
    \s*(?P<op>=>|:=|[=!]==?|=|:(?!:))\s*
    (?:(?P<scheme>(?:Bearer|Basic)\s+)(?P<sent>[^\s,;"'`}}\])]+)
      |{_AS_TEXT}{_PREFIX}{_RAW}
      |{_AS_TEXT}{_PREFIX}(?P<quote>["'`])(?P<literal>(?:\\.|(?!(?P=quote))[^\\])+)(?P=quote)
      |(?P<bare>["'`]?[^\s,;"'`}}\])]+))"""
)
_DEFINED = re.compile(
    rf"""(?ix)(?:\#\s*define\s+(?P<name>[A-Za-z0-9_]*(?:{_NAMES})[A-Za-z0-9_]*)(?:\([^()"]*\))?[\s(]*
      |(?<![\w-])-D\s*["']?(?P<option>[A-Za-z0-9_]*(?:{_NAMES})[A-Za-z0-9_]*)=)
    (?:(?P<value>(?:{_AS_TEXT}{_PREFIX}(?:{_RAW}|"(?:\\.|[^"\\])+"|\\+"[^"\\]+\\+")[\s)]*)+)
      |(?(name)(?P<word>(?!/[/*]|\\$)[^\s"'(){{}}\[\]<>,;]+)(?=[\s)]*(?:\\?$|//|/\*))|(?!)))"""
)
_QUOTED = re.compile(r"""(?P<open>["'`])(?P<body>(?:\\.|(?!(?P=open)).)+)(?P=open)""")
_QUOTED_NO_BACKTICK = re.compile(r"""(?P<open>["'])(?P<body>(?:\\.|(?!(?P=open)).)+)(?P=open)""")
_PROSE_QUOTED = re.compile(
    r"""(?P<dq>"(?P<dbody>(?:\\.|[^"\n])+)")|(?<![A-Za-z0-9_])(?P<sq>'(?P<sbody>(?:\\.|[^'\n])+)')(?![A-Za-z0-9_])"""
)
_WORDS_IN_NAME = (
    r"secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential|"
    r"authorization|{more}bearer|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|passphrase"
)
_BEFORE_VALUE = (
    r"(?i)(?P<head>(?<![A-Za-z0-9_.-])(?P<lhs>[A-Za-z0-9_.-]*(?:" + _WORDS_IN_NAME.format(more="oauth|cookie|")
    + r")[A-Za-z0-9_.-]*|(?:[A-Za-z0-9_.-]+[_.-])?auth(?:[_.-][A-Za-z0-9_.-]+)?)\s*"
)
_VALUE = r"""\s*)(?:(?P<q>["'])(?P<qval>(?:\\.|(?!(?P=q)).)+)(?P=q)|(?P<uval>[^\s,;"'`<>()\[\]{}]+))"""
_SECRET_NAME_ASSIGNED = re.compile(_BEFORE_VALUE + r"(?P<op>=|:|=>|:=)" + _VALUE)
_SHOWN_SECRET_ASSIGNED = re.compile(_BEFORE_VALUE + r"(?P<op>:=|=>|===?|=|:(?!:))" + _VALUE)
_CODE_SECRET_ASSIGNED = re.compile(
    r"""(?i)(?P<head>(?<![A-Za-z0-9_.-])["']?(?P<lhs>[A-Za-z0-9_.-]*(?:"""
    + _WORDS_IN_NAME.format(more=r"hmac[_-]?key|")
    + r""")[A-Za-z0-9_.-]*|(?:[A-Za-z0-9_.-]+[_.-])?(?:auth[_-]?key|auth[_-]?token|auth[_-]?secret))["']?"""
    r"""\s*(?P<op>=|:|=>|:=)""" + _VALUE
)
_SUBSCRIPT_BEFORE = re.compile(r"[A-Za-z0-9_)\]}]\s*\[\s*$")
_LOOKUP_CALL_BEFORE = re.compile(
    r"(?:\bgetenv|\benviron\.get|\.get|\.pop|\.setdefault|\.has_key|\.contains|\.find|\.at|\.value|\.header)\s*\(\s*$"
)


def _named_values(line: str, keep: Callable[[str], bool] | None = None) -> Iterator[named_credentials.NamedValue]:
    position = 0
    while (match := _NAMED.search(line, position)) is not None:
        position = match.end()
        compared = match["op"] in ("==", "===", "!=", "!==")
        group = "sent" if match["sent"] else "literal" if match["quote"] else "raw" if match["raw"] else "bare"
        start, end = match.span(group)
        value = match[group]
        if not value:
            continue
        if keep is not None:
            left = re.search(r"[A-Za-z0-9:.-]*$", line[max(0, match.start("name") - 128):match.start("name")])[0]
            label = left + line[match.start("name"):end]
            if keep(value) or keep(label.strip("\"'`")) or keep(left + match["name"]):
                continue
        quote = match["quote"] or ('"' if group == "raw" else value[0] if value[0] in "\"'`" else "")
        if quote:
            opened = match.start("quote") if match["quote"] else match.end("op") if group == "raw" else start
            if len(re.findall(rf"(?<!\\){quote}", line[:opened])) % 2:
                position = opened + 1
                continue
        if named_credentials._ABOUT.search(match["name"]) and not match["sent"]:
            continue
        if group == "bare" and not quote and (compared or _is_code(line, match, value)):
            position = max(match.end("op"), match.start("bare"))
            continue
        if group == "sent" and value.startswith(("<", "$", "%", "{")):
            continue
        yield named_credentials.NamedValue(start, end, match["name"], compared)


def _is_code(line: str, match: re.Match[str], value: str) -> bool:
    now = named_credentials
    if value.startswith(now._CODE_START) or any(part in value for part in now._CODE_PARTS):
        return True
    if any(kind.fullmatch(value) for kind in (now._VARIABLE, now._NUMBER, now._ESCAPES)) or not re.search(
        r"[A-Za-z0-9]", value
    ):
        return True
    rest = line[match.end():].lstrip(" \t")
    if rest.startswith(now._CODE_NEXT):
        return True
    name = match["name"]
    if match["op"] == ":" and (
        value.lower() in now._WORDS
        or (value.isalpha() and value.islower() and rest[:1].isalpha() and "token" in name.lower())
    ):
        return True
    if not now._SYMBOL.fullmatch(value):
        return False
    quoted_name = line[match.end("name"):match.end("name") + 1] in ("'", '"', "`")
    spaced = match["op"] == "=" and line[match.start("op") - 1:match.start("op")].isspace()
    same = value.rsplit(".", 1)[-1].lower() == name.rsplit(".", 1)[-1].lower()
    return quoted_name or spaced or same or rest.startswith(now._CODE_END)


def _is_lookup(body: str, start: int, end: int, inner: str) -> bool:
    now = secret_redaction
    if now._KNOWN_SECRET_TOKEN.search(inner) and now._valid_known_secret_match(inner):
        return False
    if now._PRIVATE_KEY_BEGIN.search(inner):
        return False
    before, after = body[:start], body[end:].lstrip(" \t")
    if after.startswith("]") and _SUBSCRIPT_BEFORE.search(before):
        return True
    trimmed = before.rstrip(" \t")
    if after.startswith(":") and not after.startswith("::") and (not trimmed or trimmed[-1] in "{,(["):
        return True
    return after.startswith((")", ",")) and _LOOKUP_CALL_BEFORE.search(before) is not None


class _Counted:
    def __init__(self, text: str) -> None:
        self.text = text

    def all_closed(self, place: int) -> bool:
        return all(self.text.count(quote, 0, place) % 2 == 0 for quote in "\"'`")


@pytest.fixture(scope="module")
def before() -> ModuleType:
    names = importlib.util.spec_from_file_location("named_credentials_before", named_credentials.__file__)
    spec = importlib.util.spec_from_file_location("secret_redaction_before", secret_redaction.__file__)
    assert names and names.loader and spec and spec.loader
    old_names, module = importlib.util.module_from_spec(names), importlib.util.module_from_spec(spec)
    with pytest.MonkeyPatch.context() as patch:
        for name, loaded in (("named_credentials_before", old_names), ("secret_redaction_before", module)):
            patch.setitem(sys.modules, name, loaded)
        names.loader.exec_module(old_names)
        spec.loader.exec_module(module)
    old_names.__dict__["_DEFINED"] = _DEFINED
    module.__dict__.update(
        {name: globals()[name] for name in _PATTERNS},
        named_credential_values=_named_values,
        defined_credential_values=old_names.defined_credential_values,
        _is_quoted_lookup_or_key_context=_is_lookup,
        _Quotes=_Counted,
        _replace_prose_quoted=lambda text, replace: _PROSE_QUOTED.sub(replace, text),
    )
    return module


_PATTERNS = (
    "_QUOTED", "_QUOTED_NO_BACKTICK", "_SECRET_NAME_ASSIGNED", "_SHOWN_SECRET_ASSIGNED", "_CODE_SECRET_ASSIGNED",
)
_MODES: dict[str, Callable[[Any, str], Any]] = {
    "source": lambda module, text: module.redact_source_text(text),
    "named": lambda module, text: module.redact_source_text(text, named_credentials=True),
    "keep": lambda module, text: module.redact_source_text(
        text, named_credentials=True, keep=lambda label: label.startswith("token:")
    ),
    "context": lambda module, text: module.redact_source_text(text, secret_context=True),
    "scanner": lambda module, text: module.redact_source_text(text, scanner_secrets=("hunter2Pass!9x", "abc")),
    "prose": lambda module, text: module.redact_prose_for_request(text),
    "prose_context": lambda module, text: module.redact_prose_for_request(text, secret_context=True),
    "message": lambda module, text: module.redact_message_for_request(text),
    "people": lambda module, text: module.redact_code_for_people(text),
}
_PARTS = (
    "hunter2Pass!9x", "aB3dE5fG7hI9kL1mN3pQ5", "0123456789abcdef0123456789abcdef", "correct-horse-7battery", "abc",
    "my_token_value_12", "swordfish", "12345678", "kApiKeyV2", '"', '"', '"', "'", "'", "`", "\\", "\\\\", '\\"', "\\n",
    " ", "  ", "\t", ", ", "; ", "(", ")", "[", "]", "{", "}", ":", "::", "=", " = ", "==", ":=", "=>", "!=", "->", ".",
    "/", "@", "\n", "\r\n", "password", "token", "api_key", "secret", "auth", "auth_key", "authorization", "Bearer ",
    "https://u:", "#define API_KEY ", "-DTOKEN=", "getenv(", "environ.get(", "x.pop( ", "headers[", "x [ ", 'L"',
    'R"(', ')"', 'R"()"', "_T(", "C:\\a\\b1", "x\u00e9", "\u2028", "\x1c", "\xa0", "\u017f", "\u212a", "token_url",
    "token : str = ", "token:", "$x", "- ",
)


def _spans(pattern: re.Pattern[str], text: str) -> list[tuple[Any, ...]]:
    return [(match.span(), *map(match.span, sorted(match.groupdict()))) for match in pattern.finditer(text)]


def test_quoted_text_is_found_as_before() -> None:
    def mark(match: re.Match[str]) -> str:
        return f"<{match.lastgroup}{match.group()}>"

    for length in range(6):
        for start, rest in itertools.product(("", "x'", 'x"', "\\"), itertools.product("\\'\"a \n", repeat=length)):
            text = start + "".join(rest)
            for name in _PATTERNS[:2]:
                assert _spans(getattr(secret_redaction, name), text) == _spans(globals()[name], text), (name, text)
            for name in _PATTERNS[2:]:
                assert _spans(getattr(secret_redaction, name), "token=" + text) == _spans(
                    globals()[name], "token=" + text), (name, text)
            assert secret_redaction._replace_prose_quoted(text, mark) == _PROSE_QUOTED.sub(mark, text), text


def test_names_and_definitions_are_found_as_before() -> None:
    for length in range(5):
        for rest in itertools.product(("TOKEN", "api-key", "_", "x", "R", '"', "(", ")", " ", "\\", "/", "L", "="),
                                      repeat=length):
            for start in ("#define ", "-D"):
                text = start + "".join(rest)
                assert _spans(named_credentials._DEFINED, text) == _spans(_DEFINED, text), text
    draw = random.Random(1)
    words = ("auth", "token", "secret", "api_key", "api", "key", "oauth", "cookie", ".", "_", "-", "=", ":", "=>", " ",
             "'", '"', "x", "A1", "\u017f", "\u212a", ",")
    for _ in range(20_000):
        text = "".join(draw.choice(words) for _ in range(draw.randint(1, 12)))
        for name in _PATTERNS[2:]:
            assert _spans(getattr(secret_redaction, name), text) == _spans(globals()[name], text), (name, text)


@pytest.mark.parametrize("mode", sorted(_MODES))
def test_generated_text_is_redacted_as_before(mode: str, before: ModuleType) -> None:
    draw, redact, changed = random.Random(mode), _MODES[mode], 0
    for _ in range(3_000):
        text = "".join(draw.choice(_PARTS) for _ in range(draw.randint(1, 40)))
        expected = redact(before, text)
        assert redact(secret_redaction, text) == expected, text
        changed += secret_redaction._MARK in str(expected)
    assert changed > 300


def test_real_source_is_redacted_as_before(before: ModuleType) -> None:
    root = Path(secret_redaction.__file__).parents[1]
    files = sorted(root.rglob("*.py"))[::25]
    assert len(files) > 10
    for path in files:
        text = path.read_text(encoding="utf-8")
        for mode in ("source", "named"):
            assert _MODES[mode](secret_redaction, text) == _MODES[mode](before, text), (path.name, mode)


_LONG = {
    "strings": '"abc1", ',
    "pairs": '"token": "aB3dE5fG7hI9kL1mN3pQ5", ',
    "lookups": 'get("a1") ',
    "one_token": "aB3dE5fG7hI9kL1mN3pQ5",
    "one_name": "token",
    "nested_calls": "token=get(",
    "labels": "token:",
    "single_quotes": "'a",
    "backslashes": "\\",
}


@pytest.mark.parametrize("mode", ["source", "named"])
@pytest.mark.parametrize("shape", sorted(_LONG))
def test_a_line_of_a_million_characters_takes_seconds(shape: str, mode: str) -> None:
    text = (_LONG[shape] * (1_000_000 // len(_LONG[shape]) + 1))[:1_000_000]
    started = time.process_time()
    _MODES[mode](secret_redaction, text + " + x")
    assert time.process_time() - started < 5


def test_a_macro_with_a_very_long_name_takes_no_time_per_letter() -> None:
    started = time.process_time()
    secret_redaction.redact_source_text("#define " + "token" * 100_000 + ", x")
    assert time.process_time() - started < 5


@pytest.mark.parametrize("mode", ["source", "context", "prose", "people"])
@pytest.mark.parametrize("quote", ["'", '"'])
def test_backslashes_after_an_open_quote_do_not_double_the_time(quote: str, mode: str) -> None:
    # Each two backslashes took twice as long as before them: this line took half a minute, a longer one never ended.
    started = time.process_time()
    assert _MODES[mode](secret_redaction, f"x = {quote}" + "\\" * 60) is not None
    assert time.process_time() - started < 1


def test_quotes_in_prose_that_nothing_closes_are_read_once() -> None:
    started = time.process_time()
    text = "' " + "\\'a " * 50_000
    assert secret_redaction.redact_prose_for_request(text) == text
    assert time.process_time() - started < 5


def test_an_empty_raw_string_does_not_stop_the_search() -> None:
    text = 'token = R"()"; password = "hunter2pass"'
    assert "hunter2" not in secret_redaction.redact_source_text(text, named_credentials=True)[0]
