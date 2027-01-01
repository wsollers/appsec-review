"""Redaction of credential literals in model-facing text (``secret-redaction/1``).

A ``secret`` lead says where a scanner found a credential; the reviewing model needs to reason about where
that credential is used, never to see it. Secret scanners run with ``--redact`` and the intake keeps no raw
match, so the only place a literal can still reach a model is the source excerpt of the package view, which
reads the target file. :func:`redact_source_line` replaces the literal on the lead's line(s) with
``<redacted:n chars>`` and keeps everything else on the line (names, operators, call structure).

General source scanning (:func:`redact_code_secrets`, :func:`redact_source_text`) is syntax-safe and
span-preserving: it never redacts source identifiers, dictionary/JSON lookup keys, HTTP auth scheme names,
JWT/JWS/PKCE algorithm constants, or short low-entropy words unless an explicit scanner-reported secret value
matches, and it preserves exact line counts, trailing whitespace, and trailing newlines so line/byte spans
never drift.

A source path or a code symbol is evidence, not a credential. Where a rule would hide a long token only because it
mixes letters and digits, the token is first read as a path or a symbol (:mod:`.readable_names`): each path segment
is judged separately, a segment that looks random or matches a known key pattern is hidden, and the rest stays
readable. The rules of a scanner-flagged secret line (``assignments=True``) do not use this.

A passphrase made of words has the shape of a symbol, so the text around a value goes first
(:mod:`.credential_context`): a value presented as a credential is hidden, and only a path to a known kind of file
without anything to hide stays readable there. The user information of a URL is hidden whatever it looks like, and so
is the password that a well-known command takes as an option (:mod:`.command_secrets`).

A caller that shows source to a model without a scanner lead beside it can ask for ``named_credentials``: a literal
written beside a credential name (:mod:`.named_credentials`) is then hidden however short or plain it is, and a code
symbol of several words stays readable even when it mixes digits and letter cases.

Narrative text has two readers and one entry point for each, over the same core:

* :func:`redact_prose_for_request` and :func:`redact_message_for_request` write text that can reach a model request. A
  paid answer is found again by the exact bytes of its request, so their output must not change while a run can resume.
* :func:`redact_prose_for_people`, :func:`redact_message_for_people` and :func:`redact_code_for_people` write logs,
  reports, dossiers and exported results. They also hide a short or plain password after its name (``password=x``) or
  passed as an argument (``login(user, "x")``, :mod:`.argument_credentials`), and keep code that only names one
  (``password = get_password()``).

They differ in :class:`_ProseRules`, which unquoted value after a credential name stays readable, and in
:func:`redact_with_arguments`, which only text for people goes through. A page that shows source uses
:func:`redact_source_for_display`, which cuts a very long line.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
import math
import re

from appsec_review.review.argument_credentials import credential_arguments, is_shown_literal
from appsec_review.review.command_secrets import command_secret_spans
from appsec_review.review.credential_context import (
    follows_credential_word,
    names_credential,
    presented_as_credential,
)
from appsec_review.review.named_credentials import NamedValue, defined_credential_values, named_credential_values
from appsec_review.review.readable_names import (
    reads_as_name,
    reads_as_symbol,
    split_known_suffix,
    technology_name,
)

REDACTION_RULE = "appsec-review/secret-redaction/1"
_MARK = "<redacted:"


def _quoted_text(group: str) -> str:
    """The text up to the quote in ``group``. An escaped quote ends it only when no other quote does.

    Each backslash is read in one way: with two ways, a quote that is never closed takes twice as long for each one.
    """
    return rf"(?!(?P={group}))(?:\\.|(?!(?P={group}))[^\\\n])*\\?"


_QUOTED = re.compile(rf"""(?P<open>["'`])(?P<body>{_quoted_text("open")})(?P=open)""")
_QUOTED_NO_BACKTICK = re.compile(rf"""(?P<open>["'])(?P<body>{_quoted_text("open")})(?P=open)""")
_PROSE_DOUBLE = r"""(?P<dq>"(?P<dbody>(?!")(?:\\.|[^"\\\n])*\\?)")"""
_DOUBLE_QUOTED = re.compile(_PROSE_DOUBLE)
# A quote before a letter doesn't close ``sq``, so after an even number of backslashes it belongs to the text there.
_SINGLE_TEXT = r"""(?!')(?:[^'\\\n]|\\+(?![\\'])|(?:\\\\)*\\'|(?:\\\\)+'(?=[A-Za-z0-9_]))"""
_PROSE_QUOTED = re.compile(
    rf"""{_PROSE_DOUBLE}|(?<![A-Za-z0-9_])(?:(?P<sq>'(?P<sbody>{_SINGLE_TEXT}*\\*)')(?![A-Za-z0-9_])"""
    rf"""|'(?P<unclosed>{_SINGLE_TEXT}++))"""
)
_INLINE_BACKTICK = re.compile(r"`(?P<code>[^`\n]+)`")
_ASSIGNED = re.compile(r"""(?P<head>(?<!:)[=:](?!:|=)\s*)(?P<value>[^\s,;"'`<>()\[\]{}]{6,})""")
_SECRET_KEY_TERM = re.compile(
    r"(?i)(?:secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"client[_-]?secret|credential|authorization|oauth|bearer|cookie|session[_-]?key|"
    r"(?:^|(?<=[_.-]))auth(?:$|(?=[_.-])))"
)
_NON_SECRET_LHS_SUFFIX = re.compile(
    r"(?i)(?:[_.-](?:endpoint|endpoints|url|urls|uri|uris|path|paths|dir|file|filename|"
    r"header|headers|scheme|schemes|type|types|alg|algorithm|algorithms|method|methods|"
    r"field|fields|column|table|name|names|env|var|count|len|length|min_length|max_length|"
    r"ttl|timeout|exp|expiry|expires|expires_in|at|enabled|disabled|required|policy|"
    r"regex|pattern|format|prefix|suffix|scope|scopes|issuer|audience|error|msg|message|"
    r"validator|handler|provider|service|store|cache|bucket|table_name))$"
)
# The word that makes a name a credential is looked for ahead, once: the name always goes on to its last character.
_NAME_BEFORE_ASSIGNED = (
    r"""(?i)(?P<head>(?<![A-Za-z0-9_.-])(?P<lhs>(?=[A-Za-z0-9_.-]*(?:secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential|authorization|oauth|bearer|cookie|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|passphrase)"""
    r"""|(?:[A-Za-z0-9_.-]+[_.-])?auth(?:[_.-][A-Za-z0-9_.-]|(?![A-Za-z0-9_.-])))[A-Za-z0-9_.-]+)\s*"""
)
_ASSIGNED_VALUE = (
    rf"""\s*)(?:(?P<q>["'])(?P<qval>{_quoted_text("q")})(?P=q)|(?P<uval>[^\s,;"'`<>()\[\]{{}}]+))"""
)
_SECRET_NAME_ASSIGNED = re.compile(_NAME_BEFORE_ASSIGNED + r"(?P<op>=|:|=>|:=)" + _ASSIGNED_VALUE)
# Also reads ``:=`` and ``==`` as one sign, and no scope (``secret::name``) as an assignment.
_SHOWN_SECRET_ASSIGNED = re.compile(_NAME_BEFORE_ASSIGNED + r"(?P<op>:=|=>|===?|=|:(?!:))" + _ASSIGNED_VALUE)
_CREDENTIAL_NAME = re.compile(r"(?i)secret|passw|pwd|passphrase|token|key|credential|auth|bearer|cookie")
# Names whose value a person can choose. A plain word after ``token`` or ``auth`` is a state or a symbol.
_CHOSEN_SECRET_NAME = re.compile(r"(?i)secret|passw|pwd|passphrase|credential|key")
_PASSWORD_NAME = re.compile(r"(?i)passw|pwd|passphrase")
# Names of errors and of counts of model tokens, such as ``ModelTokenCapExceeded`` or ``max_output_tokens``.
_DIAGNOSTIC_NAME = re.compile(
    r"(?:Error|Exception|Exceeded|Failure|Timeout|Gap|Rejected|Blocked|Aborted)$"
    r"|(?i:(?:^|[_.-])tokens$|(?:^|[_.-])tokens?_(?:cap|limit|budget|count|usage|ceiling|quota)(?:$|_))"
)
_NOT_A_VALUE = re.compile(r"&[A-Za-z_][A-Za-z0-9_]*|\$(?:[A-Za-z_][A-Za-z0-9_]*)?|%[A-Za-z_][A-Za-z0-9_]*%?|\*+|[xX]{3,}|=+|//.*")
_SHOWN_NUMBER = re.compile(r"[+-]?(?:0[xX][0-9A-Fa-f]{1,16}|[0-9]+(?:\.[0-9]+)?)")
_MEMBER_CHAIN = re.compile(r"[&*]*[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->|::)[A-Za-z_][A-Za-z0-9_]*)+")
_SENTENCE_WORD = re.compile(r"[A-Za-z][a-z]*(?:-[a-z]+)?")
_TYPE_NAMES = frozenset({
    "any", "bool", "boolean", "byte", "bytes", "char", "int", "integer", "long", "number", "object", "optional", "str",
    "string", "text", "varchar", "void",
})
_CODE_SECRET_ASSIGNED = re.compile(
    r"""(?i)(?P<head>(?<![A-Za-z0-9_.-])["']?(?P<lhs>(?=[A-Za-z0-9_.-]*(?:secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|credential|authorization|bearer|session[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|hmac[_-]?key|passphrase))[A-Za-z0-9_.-]+|(?:[A-Za-z0-9_.-]+[_.-])?auth[_-]?key)["']?\s*(?P<op>=|:|=>|:=)"""
    + _ASSIGNED_VALUE
)
_PROSE_BEARER = re.compile(r"(?i)\b(?P<head>(?:bearer|basic|token)\s+)(?P<value>[A-Za-z0-9._~+/=-]{4,512})")
_CODE_BEARER = re.compile(
    r"(?P<head>(?:(?i:authorization)\s*:\s*(?i:bearer|basic|token)|(?:\bBearer|\bBEARER))\s+)"
    r"(?P<value>[A-Za-z0-9._~+/=-]{20,512})"
)
_BASIC_AUTH_URL = re.compile(r"(?P<head>https?://[^/\s:@\"'`]+:)(?P<value>[^@\s/\"'`]+)(?=@)")
# The part before ``@`` in a URL of any scheme: the password after ``user:``, or all of it. A password may hold a
# slash that should have been escaped; ``host:8080/path@tag`` is not one. An apostrophe inside a word ends no string.
_URL_LOGIN = re.compile(
    r"(?P<head>://(?:[^/\s:@\"'`]{0,256}:)?)(?P<value>(?:[^/\s\"'`]|(?<=\w)'(?=\w)){1,1024})(?=@)"
    r"|(?P<slash_head>://[^/\s:@\"'`]{0,256}:)(?P<slash_value>(?![0-9]+/)(?:[^\s\"'`@]|(?<=\w)'(?=\w)){1,1024})(?=@)"
)
_PORT_AND_QUERY = re.compile(r"[0-9]{1,5}[/?#].*")
_TEMPLATE_VALUE = re.compile(r"(?:%[a-z]|%?\([^()]*\)s?|\$?\{+[^{}]*\}+|\$[A-Za-z_][A-Za-z0-9_]*|<[^<>]*>|[:*])+")
_KNOWN_SECRET_TOKEN = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{12,}"
    r"|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{8,})?"
    r")\b"
)
_PROSE_SECRET_INNER = re.compile(
    r"(?i)(?:secret|password|passwd|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|"
    r"session[_-]?key|credential|authorization\s*:|bearer\s+[A-Za-z0-9._~+/=-]{12,}|BEGIN [A-Z0-9 ]*PRIVATE KEY)"
)
_TOKEN = re.compile(r"[A-Za-z0-9+/_\-=.]{20,}")
# A run that can hold a path with either separator; ``_TOKEN`` alone would cut a Windows path into pieces.
_PATH_RUN = re.compile(r"[A-Za-z0-9+/\\_\-=.@~]+")
_PATH_LOOKBACK = 256
# Characters around a value that are read for a credential word, so a very long line stays cheap.
_CONTEXT_REACH = 128
# From this length on a stem with a technology word in it must also be readable without that word.
_LONG_TECHNOLOGY_NAME = 14
_CONTEXT_VALUE = 1024
_LINES_ABOVE = 12
_LIST_ENTRY = re.compile(r"\s*[-*]\s+[^\s:]+\s*$")
_SNAKE_WORDS = re.compile(r"(?=[^0-9]*[0-9])[A-Za-z0-9]+(?:_+[A-Za-z0-9]+)+")
_PATH_SEPARATORS = re.compile(r"([/\\]+)")
_PATH_OPTION = re.compile(r"(?P<key>-{0,2}[A-Za-z_][A-Za-z0-9_.-]{0,63})=(?P<path>[^=]+)")
_PATH_SEGMENT = re.compile(r"@?[A-Za-z0-9._~-]+(?:\+\+[A-Za-z0-9._-]*)?")
_LINE_SUFFIX = re.compile(r"(?::[0-9]+){0,2}(?:-[0-9]+(?::[0-9]+)?)?$")
_LINES = re.compile(r"L?[0-9]+(?::[0-9]+)?(?:-L?[0-9]+(?::[0-9]+)?)?")
_NUMBERED_STANDARD = re.compile(r"(?i)(?:rfc|cwe|cve|iso|iec|fips)[-_]?[0-9]+(?:[-_][0-9]+)?")
_CANONICAL_ID_TOKEN = re.compile(
    r"^(?:(?:gap|claim|finding|finding_package|finding_lead|hunt|dossier|score|evrel|adjudication|decision|"
    r"verdict|judge|chain|cell|pkg|unit|basis|verification)-[0-9a-f]{16,64}|[0-9a-f]{40,64})$"
)
_CANONICAL_FULL_REF = re.compile(
    r"^(?:asr:[a-z0-9_]+:[0-9a-f]{16,64}|(?:sha256:)?[0-9a-f]{40,64}|(?:appsec-review/)?[a-z0-9_.-]+/[0-9]+)$"
)
_PROSE_COLON_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "cannot", "could", "does",
    "for", "from", "has", "have", "if", "in", "into", "is", "it", "its", "may", "must", "neither",
    "no", "none", "nor", "not", "null", "nullptr", "of", "on", "only", "or", "see", "should",
    "so", "that", "the", "their", "then", "there", "these", "this", "those", "to", "true", "false",
    "unassessed", "unknown", "was", "were", "when", "where", "which", "while", "with", "without",
})
_NON_SECRET_CONSTANTS = frozenset({
    "bearer", "basic", "digest", "negotiate", "ntlm", "hoba", "mutual", "vapid", "token",
    "authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate",
    "cookie", "set-cookie", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
    "content-type", "accept", "user-agent", "cache-control", "application/json",
    "application/x-www-form-urlencoded", "application/jwt", "application/octet-stream",
    "true", "false", "null", "nullptr", "none", "nil", "undefined",
    "redacted", "[redacted]", "<redacted>",
})
_CRYPTO_ALG_RE = re.compile(
    r"^(?:"
    r"(?:RS|HS|ES|PS)(?:256|384|512)K?"
    r"|Ed(?:DSA|25519|448)"
    r"|S(?:256|384|512)"
    r"|plain"
    r"|SHA-?(?:1|224|256|384|512|3-256|3-384|3-512)"
    r"|(?:AWS4-)?HMAC-SHA-?(?:1|224|256|384|512)"
    r"|A(?:128|192|256)(?:GCM|KW|GCMKW|CBC(?:-HS(?:256|384|512))?)"
    r"|AES-(?:128|192|256)-(?:GCM|CBC|CTR|CFB|OFB)"
    r"|RSA(?:-OAEP(?:-256|-384|-512)?|1_5|-PSS)"
    r"|ECDH-ES(?:\+A(?:128|192|256)KW)?"
    r"|PBES2-HS(?:256|384|512)\+A(?:128|192|256)KW"
    r"|ChaCha20-Poly1305"
    r")$",
    re.IGNORECASE,
)
_BENIGN_TECH_TOKEN_DIGITS = re.compile(
    r"(?i)(?:^|(?<=[_.-]))(?:oauth2|http[123]|web3|sha(?:1|224|256|384|512)|"
    r"(?:rs|hs|es|ps)(?:256|384|512)|ed25519|x25519|aes(?:128|192|256)|"
    r"base(?:16|32|58|64)|utf(?:8|16|32)|u?int(?:8|16|32|64|128)|float(?:32|64)|"
    r"crc(?:16|32|64)|md5|lz4|bzip2|argon2(?:id|i|d)?|pbkdf2|pkcs(?:1|7|8|11|12)|"
    r"x509|ipv[46]|x86_64|arm64|aarch64|s256|v[0-9]{1,2})(?:$|(?=[_.-]))"
)
_CODE_SYMBOL_CHAIN = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::|->)[A-Za-z_][A-Za-z0-9_]*)*$"
)
_BLANKS = re.compile(r"[ \t]*")
_SUBSCRIPTED = re.compile(r"[A-Za-z0-9_)\]}]")
_LOOKUP_CALL = re.compile(
    r"(?:\bgetenv|\.get|\.pop|\.setdefault|\.has_key|\.contains|\.find|\.at|\.value|\.header)\Z"
)
_LOOKUP_REACH = 16  # longer than every name in ``_LOOKUP_CALL``
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_PRIVATE_KEY_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PRIVATE_KEY_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


_HIDDEN_PART = re.compile(r"(?i)\[redacted\]|<redacted[:>]|\[line cut: [0-9]")
_PLACEHOLDER = re.compile(re.escape(_MARK) + r"(?P<length>[0-9]{1,9}) chars>")


def placeholder(length: int) -> str:
    return f"{_MARK}{length} chars>"


def holds_hidden_part(text: str) -> bool:
    """Whether a part of ``text`` was hidden or cut, in the wording of any report: such code or patch can't be used."""
    return _HIDDEN_PART.search(text) is not None


def _already(value: str) -> bool:
    return _MARK in value


def _split_line_parts(line: str) -> tuple[str, str, str]:
    """Return ``(indent, body, trailing_ws_and_eol)`` without losing whitespace or line endings."""
    eol_idx = len(line)
    if line.endswith("\r\n"):
        eol_idx -= 2
    elif line.endswith(("\n", "\r")):
        eol_idx -= 1
    eol = line[eol_idx:]
    content = line[:eol_idx]
    stripped_left = content.lstrip(" \t")
    indent = content[:len(content) - len(stripped_left)]
    body = stripped_left.rstrip(" \t")
    trailing_ws = stripped_left[len(body):]
    return indent, body, trailing_ws + eol


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _valid_known_secret_match(token: str) -> bool:
    if token.startswith("sk-") and not token.startswith(("sk_live_", "sk_test_")):
        tail = token[3:]
        for prefix in ("proj-", "svcacct-"):
            if tail.startswith(prefix):
                tail = tail[len(prefix):]
                break
        return any(c.isdigit() for c in tail) and any(c.isupper() for c in tail)
    return True


def _redact_known_tokens(text: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        tok = match.group(0)
        if _already(tok) or not _valid_known_secret_match(tok):
            return tok
        return placeholder(len(tok))

    return _KNOWN_SECRET_TOKEN.sub(_sub, text)


def _redact_url_logins(text: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        kind = "slash_" if match.group("value") is None else ""
        value = match.group(kind + "value")
        if _already(value) or _TEMPLATE_VALUE.fullmatch(value):
            return match.group(0)
        return match.group(kind + "head") + placeholder(len(value))

    if "@" not in text:
        return text
    # First the pattern that reads a password up to the last ``@`` before the host.
    return _BASIC_AUTH_URL.sub(
        lambda m: m.group(0) if _already(m.group("value")) else m.group("head") + placeholder(len(m.group("value"))),
        _URL_LOGIN.sub(_sub, text),
    )


def redact_address_passwords(text: str) -> str:
    """Hide the password in every ``scheme://user:password@host``, and change nothing else.

    For a statement that a model wrote and that was never masked. The full rules for prose can also hide long names,
    which would change what is claimed.
    """
    def _sub(match: re.Match[str]) -> str:
        kind = "slash_" if match.group("value") is None else ""
        head, value = match.group(kind + "head"), match.group(kind + "value")
        if (not head.endswith(":") or "?" in head or "#" in head or _already(value)
                or _TEMPLATE_VALUE.fullmatch(value) or _PORT_AND_QUERY.fullmatch(value)):
            return match.group(0)
        return head + placeholder(len(value))

    return _URL_LOGIN.sub(_sub, text) if "://" in text and "@" in text else text


def _redact_command_options(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Runs on the whole text, because a command line can be continued on the next line."""
    pieces: list[str] = []
    cursor = 0
    for start, end in command_secret_spans(text):
        value = text[start:end]
        # A longer literal that a scanner reported is hidden as a whole later.
        if _already(value) or _is_plain_source_path(value) or any(value != one and value in one for one in secrets):
            continue
        pieces += (text[cursor:start], placeholder(end - start))
        cursor = end
    return "".join((*pieces, text[cursor:])) if pieces else text


def _is_readable_segment(segment: str, *, strict: bool = False) -> bool:
    if _KNOWN_SECRET_TOKEN.search(segment) and _valid_known_secret_match(segment):
        return False
    if _CANONICAL_ID_TOKEN.fullmatch(segment) and "-" in segment:
        return True
    stem = split_known_suffix(segment)[0]
    numbers = _BENIGN_TECH_TOKEN_DIGITS.sub("x", _NUMBERED_STANDARD.sub("x", stem))
    if _SECRET_KEY_TERM.search(stem) and re.search(r"[0-9]{3,}", numbers):
        return False
    return reads_as_name(stem, strict=strict)


def _hide_segment(segment: str) -> str:
    stem, suffix = split_known_suffix(segment)
    return placeholder(len(stem)) + suffix


def _readable_path(run: str, before: str = "") -> str | None:
    """``run`` with only its secret-looking segments hidden, or ``None`` when it is not a source path.

    A path that ends in a known file suffix may have hidden segments. Without one the suffix is no evidence, so
    every segment, and all of them together, must read as names; Base64 text with ``/`` in it does not.
    """
    word = re.split(r"[\s\"'`<>()\[\]{}]", before)[-1]
    if len(word) >= _PATH_LOOKBACK or ("://" in word + run[:2] and not word.lower().endswith("file:")):
        return None
    head = ""
    path = run
    if "=" in run:
        option = _PATH_OPTION.fullmatch(run)
        if option is None or _SECRET_KEY_TERM.search(option.group("key")) or names_credential(option.group("key")):
            return None
        if not reads_as_name(option.group("key")):
            return None
        head, path = option.group("key") + "=", option.group("path")
    body = path.rstrip(".")
    pieces = _PATH_SEPARATORS.split(body)
    segments = [piece for piece in pieces[::2] if piece]
    if len(segments) < 2 or any(_PATH_SEGMENT.fullmatch(segment) is None for segment in segments):
        return None
    if not split_known_suffix(segments[-1])[1]:
        if not all(_is_readable_segment(segment, strict=True) for segment in segments):
            return None
        return run if reads_as_name("_".join(segments), strict=True) else None
    readable = [index % 2 == 1 or not piece or _is_readable_segment(piece) for index, piece in enumerate(pieces)]
    if not any(keep and index % 2 == 0 and piece for index, (keep, piece) in enumerate(zip(readable, pieces))):
        return None
    shown = "".join(piece if keep else _hide_segment(piece) for keep, piece in zip(readable, pieces))
    return head + shown + path[len(body):]


def _is_readable_symbol(core: str, text: str, start: int) -> bool:
    """Whether ``core``, found at ``start`` in ``text``, is a code symbol that nothing there calls a credential."""
    return (
        not _SECRET_KEY_TERM.search(core)
        and not (_KNOWN_SECRET_TOKEN.search(core) and _valid_known_secret_match(core))
        and reads_as_symbol(core)
        and not presented_as_credential(text, start, start + len(core))
    )


def _is_snake_passphrase(core: str, text: str, start: int) -> bool:
    return bool(_SNAKE_WORDS.fullmatch(core)) and follows_credential_word(text, start, start + len(core))


def _is_plain_source_path(value: str) -> bool:
    """Whether ``value`` is a path to a known kind of file, with an optional line, and nothing in it to hide."""
    path = value[:_LINE_SUFFIX.search(value).start()]
    segments = [segment for segment in _PATH_SEPARATORS.split(path)[::2] if segment]
    return bool(segments and split_known_suffix(segments[-1])[1]) and _readable_path(path) == path


def _is_readable_path_at(value: str, text: str, start: int) -> bool:
    if _readable_path(value) != value:
        return False
    return _is_plain_source_path(value) or not presented_as_credential(text, start, start + len(value))


def _hide_tokens(text: str, hide_token: Callable[[re.Match[str], str, int], str], around: _Around) -> str:
    """Apply ``hide_token`` to every long token, letting a source path keep its readable segments.

    ``hide_token`` receives the match, the text to look back in, and the offset of the match in that text. A path is
    only consulted when a token of it would be hidden, so reading paths never hides more than the token rule.
    A path presented as a credential stays only when it names a known kind of file and has nothing to hide.
    """

    def run(match: re.Match[str]) -> str:
        value = match.group(0)
        hidden = _TOKEN.sub(lambda token: hide_token(token, text, match.start()), value)
        if hidden == value or ("/" not in value and "\\" not in value):
            return hidden
        path = _readable_path(value, text[max(0, match.start() - _PATH_LOOKBACK):match.start()])
        if path is None:
            return hidden
        if not _is_plain_source_path(value.rstrip(".")) and presented_as_credential(*around.span(match)):
            return hidden
        return path

    return _PATH_RUN.sub(run, text)


@dataclass(frozen=True)
class _Around:
    """The text next to the piece being redacted, read only to see whether a value is presented as a credential."""

    before: str = ""
    after: str = ""

    def place(self, text: str, start: int) -> tuple[str, int]:
        low, high = max(0, start - _CONTEXT_REACH), start + _CONTEXT_VALUE
        before = self.before[-_CONTEXT_REACH:] if low == 0 else ""
        after = self.after[:_CONTEXT_REACH] if high >= len(text) else ""
        return before + text[low:high] + after, len(before) + start - low

    def span(self, match: re.Match[str]) -> tuple[str, int, int]:
        text, start = self.place(match.string, match.start())
        return text, start, start + len(match.group(0))


def _around(above: str, body: str, start: int, end: int) -> _Around:
    before = body[max(0, start - _CONTEXT_REACH):start]
    return _Around((above if start < _CONTEXT_REACH else "") + before, body[end:end + _CONTEXT_REACH])


def _is_non_secret_protocol_or_alg(value: str) -> bool:
    trimmed = value.strip()
    if not trimmed:
        return True
    if trimmed.lower() in _NON_SECRET_CONSTANTS:
        return True
    if _CRYPTO_ALG_RE.fullmatch(trimmed):
        return True
    return False


def _replace_prose_quoted(text: str, replace: Callable[[re.Match[str]], str]) -> str:
    """Replace each quoted part. After a single quote that nothing closes, no other one before its end can be closed."""
    pieces: list[str] = []
    cursor = position = 0
    double, double_start = None, -1
    while (match := _PROSE_QUOTED.search(text, position)) is not None:
        if match["unclosed"] is not None:
            position = match.end()
            if double_start < match.start():
                double = _DOUBLE_QUOTED.search(text, match.start())
                double_start = double.start() if double is not None else len(text)
            if double is None or double_start >= position:
                continue
            match = double
        pieces += (text[cursor:match.start()], replace(match))
        cursor = position = match.end()
    return "".join((*pieces, text[cursor:]))


def _after_blanks(text: str, start: int) -> int:
    return _BLANKS.match(text, start).end()


def _opened_by(text: str, end: int, bracket: str) -> int:
    """Where the text before ``bracket`` ends if only that and white space stand before ``end``, otherwise 0."""

    def before_space(place: int) -> int:
        while place and text[place - 1].isspace():
            place -= 1
        return place

    place = before_space(end)
    return before_space(place - 1) if place and text[place - 1] == bracket else 0


def _is_quoted_lookup_or_key_context(body: str, start: int, end: int, inner: str) -> bool:
    if _KNOWN_SECRET_TOKEN.search(inner) and _valid_known_secret_match(inner):
        return False
    if _PRIVATE_KEY_BEGIN.search(inner):
        return False
    after = _after_blanks(body, end)
    if body.startswith("]", after):
        place = _opened_by(body, start, "[")
        return place > 0 and _SUBSCRIPTED.match(body, place - 1) is not None
    if body.startswith(":", after) and not body.startswith("::", after):
        while start and body[start - 1] in " \t":
            start -= 1
        return start == 0 or body[start - 1] in "{,(["
    if body.startswith((")", ","), after):
        place = _opened_by(body, start, "(")
        return _LOOKUP_CALL.search(body[max(0, place - _LOOKUP_REACH):place]) is not None
    return False


def _is_safe_code_identifier(core: str) -> bool:
    if not core or (_KNOWN_SECRET_TOKEN.search(core) and _valid_known_secret_match(core)):
        return False
    if re.search(r"[0-9a-fA-F]{16,}", core):
        return False
    if not _CODE_SYMBOL_CHAIN.fullmatch(core):
        return False
    cleaned = _BENIGN_TECH_TOKEN_DIGITS.sub("x", core)
    if not any(ch.isdigit() for ch in cleaned):
        return True
    if "_" in core and (core == core.lower() or core == core.upper()):
        digit_count = sum(ch.isdigit() for ch in cleaned)
        return digit_count <= 2
    return False


def _is_safe_snake_identifier(core: str) -> bool:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", core) or "_" not in core:
        return False
    if _KNOWN_SECRET_TOKEN.search(core) and _valid_known_secret_match(core):
        return False
    if re.search(r"[0-9a-fA-F]{16,}", core):
        return False
    cleaned = _BENIGN_TECH_TOKEN_DIGITS.sub("x", core)
    return sum(ch.isdigit() for ch in cleaned) <= 2


def _is_compound_symbol(core: str, longest_word: int) -> bool:
    """Whether ``core`` is made of code symbols of three or more words, such as ``X509_STORE_CTX_get1_certs``."""
    if _KNOWN_SECRET_TOKEN.search(core) and _valid_known_secret_match(core):
        return False
    parts = [part for part in re.split(r"[=+./-]+", core) if part]
    compound = [
        re.fullmatch(r"_*[A-Za-z][A-Za-z0-9]*(?:_+[A-Za-z0-9]+){2,}_*", part) is not None
        and max(map(len, part.split("_"))) <= longest_word
        for part in parts
    ]
    return any(compound) and all(
        whole or part.isdigit() or re.fullmatch(r"[A-Za-z_]{1,24}|0x[0-9A-Fa-f]{1,16}", part) is not None
        for whole, part in zip(compound, parts)
    )


class _Quotes:
    """Counts the quotes in ``text`` once, for places that are asked about from left to right."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._place = 0
        self._counts = dict.fromkeys("\"'`", 0)

    def all_closed(self, place: int) -> bool:
        for quote in self._counts:
            self._counts[quote] += self._text.count(quote, self._place, place)
        self._place = place
        return not any(count % 2 for count in self._counts.values())


def _is_used_as_code(text: str, start: int, end: int, quotes: _Quotes) -> bool:
    """Whether an unquoted name at ``start`` is dereferenced, called or used as a scope (``name->``, ``name(``)."""
    name = text[start:end]
    after = text[end:end + 2]
    if name.endswith("-") and after.startswith(">"):
        name = name[:-1]
    elif not after.startswith("(") and after != "::":
        return False
    return (
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is not None
        and not re.search(r"[0-9a-fA-F]{16,}", name)
        and not (_KNOWN_SECRET_TOKEN.search(name) and _valid_known_secret_match(name))
        and quotes.all_closed(start)
    )


_CODE_NAME = re.compile(r"[&*!]*(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]*)*)(?P<arrow>-?)")
_MEMBER_AFTER_ARROW = re.compile(r">\s*[~*(A-Za-z_]")
_TEMPLATE_CALL = re.compile(r"<[A-Za-z0-9_:<>,.&*\s]{1,256}>\s*[({]")


def _is_member_or_template_expression(line_body: str, val_start: int, val_end: int) -> bool:
    """Whether an unquoted value is the name before ``->member`` or ``<Type>(``; the value itself ends at ``<`` or ``>``.

    A name with more than two digits stays a possible secret.
    """
    code = _CODE_NAME.fullmatch(line_body, val_start, val_end)
    if code is None:
        return False
    name = code["name"]
    follows = _MEMBER_AFTER_ARROW if code["arrow"] else _TEMPLATE_CALL
    return (
        follows.match(line_body, val_end) is not None
        and sum(ch.isdigit() for ch in name) <= 2
        and not re.search(r"[0-9a-fA-F]{16,}", name)
        and not (_KNOWN_SECRET_TOKEN.search(name) and _valid_known_secret_match(name))
    )


def _is_safe_prose_snake_identifier(core: str) -> bool:
    return bool(
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", core)
        and "_" in core
        and not _KNOWN_SECRET_TOKEN.search(core)
        and not _SECRET_KEY_TERM.search(core)
        and not re.search(r"[0-9a-fA-F]{16,}", core)
    )


def _is_unquoted_code_expression(line_body: str, val_start: int, val_end: int, uval: str) -> bool:
    if _already(uval) or _is_non_secret_protocol_or_alg(uval):
        return True
    if uval.isdigit() or re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", uval):
        return True
    if line_body.startswith(("(", "[", ".", "->", "::"), _after_blanks(line_body, val_end)):
        return True
    if _KNOWN_SECRET_TOKEN.search(uval) and _valid_known_secret_match(uval):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{24,}", uval):
        return False
    if _is_safe_code_identifier(uval):
        return True
    if len(uval) < 12:
        return True
    return False


def _is_genuine_code_secret_literal(value: str, *, on_secret_lhs: bool, place: tuple[str, int] = ("", 0)) -> bool:
    """``place`` is the text that holds ``value`` and the offset of ``value`` in it."""
    if not value or _already(value):
        return False
    if _PRIVATE_KEY_BEGIN.search(value):
        return True
    if _KNOWN_SECRET_TOKEN.search(value) and _valid_known_secret_match(value):
        return True
    if _is_non_secret_protocol_or_alg(value) or _is_charset_table(value):
        return False
    if _CANONICAL_ID_TOKEN.fullmatch(value) or _CANONICAL_FULL_REF.fullmatch(value):
        return False
    if len(value) < 12:
        return False
    if any(ch.isspace() for ch in value):
        return False
    if _URL_SCHEME_RE.match(value):
        return bool(_BASIC_AUTH_URL.search(value))
    if value.startswith(("/", "./", "../", "~/")):
        return False
    if "_" in value and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
        if value == value.lower() or value == value.upper():
            if _is_safe_snake_identifier(value):
                return False
    if re.fullmatch(r"[A-Za-z]+(?:-[A-Za-z]+)*", value) and not on_secret_lhs:
        return False
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", value) and not any(c.isdigit() for c in value):
        return False
    if on_secret_lhs:
        if re.fullmatch(r"[0-9a-fA-F]{16,}", value):
            return True
        classes = (
            int(any(c.islower() for c in value))
            + int(any(c.isupper() for c in value))
            + int(any(c.isdigit() for c in value))
            + int(any(not c.isalnum() for c in value))
        )
        return classes >= 2 and _shannon_entropy(value) >= 3.0
    if len(value) < 24 or not re.fullmatch(r"[A-Za-z0-9+/=_-]{24,}", value):
        return False
    if not (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)):
        return False
    if _is_safe_code_identifier(value) or _is_readable_symbol(value, *place) or _is_readable_path_at(value, *place):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{32,}", value):
        return True
    classes = (
        int(any(c.islower() for c in value))
        + int(any(c.isupper() for c in value))
        + int(any(c.isdigit() for c in value))
        + int(any(c in "+/=" for c in value))
    )
    return classes >= 3 and _shannon_entropy(value) >= 3.7


def _apply_scanner_secrets(body: str, secrets: tuple[str, ...]) -> str:
    if not secrets or not body:
        return body
    out = body
    for secret in secrets:
        if secret not in out:
            continue
        pattern = re.compile(
            rf"""(?P<q>["'`])(?P<qbody>{re.escape(secret)})(?P=q)|(?P<bare>{re.escape(secret)})"""
        )

        def _repl(match: re.Match[str], sec_len: int = len(secret)) -> str:
            if match.group("q") is not None:
                q = match.group("q")
                return f"{q}{placeholder(sec_len)}{q}"
            after = _after_blanks(out, match.end())
            if out.startswith(("=", ":"), after) and not out.startswith(("==", "::"), after):
                return match.group(0)
            return placeholder(sec_len)

        out = pattern.sub(_repl, out)
    return out


def _normalize_scanner_secrets(scanner_secrets: Iterable[str]) -> tuple[str, ...]:
    unique = {s for s in scanner_secrets if isinstance(s, str) and s and not _already(s)}
    return tuple(sorted(unique, key=len, reverse=True))


def assignments_safe_prose_token(core: str) -> bool:
    return bool(_CANONICAL_FULL_REF.fullmatch(core))


def _is_benign_prose_kv(core: str) -> bool:
    if "=" not in core:
        return False
    lhs, sep, rhs = core.partition("=")
    if sep != "=" or not lhs or not rhs:
        return False
    if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,63}", lhs) or _SECRET_KEY_TERM.search(lhs):
        return False
    if _KNOWN_SECRET_TOKEN.search(rhs) or _PROSE_SECRET_INNER.search(rhs):
        return False
    return bool(
        rhs.isdigit()
        or re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", rhs)
        or re.fullmatch(r"[0-9a-f]{40,64}", rhs)
        or assignments_safe_prose_token(rhs)
        or (
            re.fullmatch(r"[a-z_][a-z0-9_.-]{0,63}", rhs)
            and not _SECRET_KEY_TERM.search(rhs)
            and not re.search(r"[0-9a-f]{16,}", rhs)
        )
    )


def _preserve_non_secret_token(full_text: str, start: int, end: int, value: str) -> bool:
    core = value.rstrip(".")
    if not core:
        return True
    if assignments_safe_prose_token(core):
        return True
    if _is_benign_prose_kv(core):
        return True
    if _CANONICAL_ID_TOKEN.fullmatch(core):
        if re.fullmatch(r"[0-9a-f]{40,64}", core):
            prefix = full_text[max(0, start - 32):start]
            if prefix.endswith(":") and (
                "asr:" in prefix or prefix.lower().endswith("sha256:")
            ):
                return True
            if start == 0 or full_text[start - 1] not in ("=", ":"):
                return True
            return False
        return True
    return False


def _redact_single_source_line(
    line: str,
    *,
    whole_line: bool,
    assignments: bool,
    backticks: bool | None,
    secrets: tuple[str, ...],
    around: _Around = _Around(),
) -> str:
    indent, body, suffix = _split_line_parts(line)
    if not body:
        return line
    if whole_line:
        return f"{indent}{placeholder(len(body))}{suffix}"
    redact_backticks = assignments if backticks is None else backticks
    redacted = _apply_scanner_secrets(body, secrets) if secrets else body
    redacted = _redact_url_logins(redacted)
    redacted = _CODE_BEARER.sub(
        lambda m: m.group(0) if _already(m.group("value")) else m.group("head") + placeholder(len(m.group("value"))),
        redacted,
    )

    def quoted(match: re.Match[str]) -> str:
        inner = match.group("body")
        if _already(inner):
            return match.group(0)
        if not assignments and _CANONICAL_FULL_REF.fullmatch(inner):
            return match.group(0)
        if _is_non_secret_protocol_or_alg(inner):
            return match.group(0)
        if _is_quoted_lookup_or_key_context(redacted, match.start(), match.end(), inner):
            return match.group(0)
        if not assignments:
            if len(inner) < 12 and not (_KNOWN_SECRET_TOKEN.search(inner) and _valid_known_secret_match(inner)):
                return match.group(0)
            if _is_plain_source_path(inner):
                return match.group(0)
        return f"{match.group('open')}{placeholder(len(inner))}{match.group('open')}"

    def assigned(match: re.Match[str]) -> str:
        value = match.group("value")
        if _already(value):
            return match.group(0)
        if _is_unquoted_code_expression(redacted, match.start("value"), match.end("value"), value):
            return match.group(0)
        return f"{match.group('head')}{placeholder(len(value))}"

    quote_re = _QUOTED if redact_backticks else _QUOTED_NO_BACKTICK
    redacted = quote_re.sub(quoted, redacted)
    if assignments:
        redacted = _ASSIGNED.sub(assigned, redacted)
    redacted = _redact_known_tokens(redacted)

    def token(match: re.Match[str], line: str, offset: int) -> str:
        value = match.group(0)
        start = offset + match.start()
        if _already(value):
            return value
        if not assignments and _preserve_non_secret_token(line, start, offset + match.end(), value):
            return value
        core = value.rstrip(".")
        trailing = value[len(core):]
        mixed = any(char.isdigit() for char in core) and not core.isdigit()
        if not mixed:
            return value
        if not assignments and _is_snake_passphrase(core, *around.place(line, start)):
            return placeholder(len(core)) + trailing
        if _is_safe_code_identifier(core) or _is_charset_table(core):
            return value
        if not assignments and _is_readable_symbol(core, *around.place(line, start)):
            return value
        if (
            assignments
            and re.fullmatch(r"[0-9a-f]{64}", core)
            and line[max(0, start - 32):start].endswith(":")
            and "asr:" in line[max(0, start - 32):start]
        ):
            return value
        return placeholder(len(core)) + trailing

    if assignments:
        redacted = _TOKEN.sub(lambda match: token(match, redacted, 0), redacted)
    else:
        redacted = _hide_tokens(redacted, token, around)
    return f"{indent}{redacted}{suffix}"


def _previous(lines: list[str], index: int) -> str:
    """The line above, as text before the line at ``index``: a name and its value can be on two lines.

    Blank lines are skipped, and an entry of a list is read under the line that introduces the list.
    """
    entry = index < len(lines) and _LIST_ENTRY.match(lines[index])
    for above in reversed(lines[max(0, index - _LINES_ABOVE):index]):
        if above.strip() and not (entry and _LIST_ENTRY.match(above)):
            return above.strip()[-_CONTEXT_REACH:] + "\n"
    return ""


def redact_source_line(
    text: str,
    *,
    whole_line: bool = False,
    assignments: bool = True,
    backticks: bool | None = None,
    scanner_secrets: Iterable[str] = (),
) -> str:
    """``text`` with credential literals replaced by ``<redacted:n chars>``; indentation and newlines are kept.

    When ``assignments=False`` (narrative prose, gap strings, schema/policy labels), Markdown inline-code
    backticks are preserved unless ``backticks=True`` is explicitly requested; tokens inside backticks are
    still checked by ``_TOKEN``.
    """
    if not text:
        return text
    secrets = _normalize_scanner_secrets(scanner_secrets)
    if not whole_line:
        text = _redact_command_options(text, secrets)
    if "\n" in text or "\r" in text:
        lines = text.splitlines(keepends=True)
        return "".join(
            _redact_single_source_line(
                raw_line,
                whole_line=whole_line,
                assignments=assignments,
                backticks=backticks,
                secrets=secrets,
                around=_Around(before=_previous(lines, index)),
            )
            for index, raw_line in enumerate(lines)
        )
    return _redact_single_source_line(
        text,
        whole_line=whole_line,
        assignments=assignments,
        backticks=backticks,
        secrets=secrets,
    )


_ALPHABET_SEQUENCES = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789abcdef",
    "0123456789ABCDEF",
)


def _is_charset_table(value: str) -> bool:
    if _SECRET_KEY_TERM.search(value) or (_KNOWN_SECRET_TOKEN.search(value) and _valid_known_secret_match(value)):
        return False
    if value in {"0123456789abcdef", "0123456789ABCDEF"}:
        return True
    return any(seq in value for seq in _ALPHABET_SEQUENCES[:2])


def _redact_pem_line_preserving_syntax(body: str, *, is_begin: bool, is_end: bool) -> str:
    if is_begin:
        begin_match = _PRIVATE_KEY_BEGIN.search(body)
        if begin_match is not None:
            prefix = body[:begin_match.start()]
            rest = body[begin_match.start():]
            if is_end:
                end_match = _PRIVATE_KEY_END.search(rest)
                if end_match is not None:
                    pem_span = rest[:end_match.end()]
                    tail = rest[end_match.end():]
                    return f"{prefix}{placeholder(len(pem_span))}{tail}"
            return f"{prefix}{placeholder(len(rest))}"
    if is_end:
        end_match = _PRIVATE_KEY_END.search(body)
        if end_match is not None:
            pem_span = body[:end_match.end()]
            tail = body[end_match.end():]
            return f"{placeholder(len(pem_span))}{tail}"
    for triple in ('"""', "'''"):
        idx = body.find(triple)
        if idx >= 0:
            before = body[:idx]
            after = body[idx:]
            return (placeholder(len(before)) if before else "") + after
    return placeholder(len(body))


def _redact_named_credentials(body: str, values: Iterable[NamedValue]) -> str:
    pieces: list[str] = []
    cursor = 0
    for found in values:
        value = body[found.start:found.end]
        if (
            _already(value)
            or _is_non_secret_protocol_or_alg(value)
            or _TEMPLATE_VALUE.fullmatch(value)
            or (_URL_SCHEME_RE.match(value) and not _BASIC_AUTH_URL.search(value))
            or (found.compared and found.is_token and not _is_genuine_code_secret_literal(value, on_secret_lhs=True))
        ):
            continue
        pieces += (body[cursor:found.start], placeholder(len(value)))
        cursor = found.end
    return "".join((*pieces, body[cursor:])) if pieces else body


def _defined(body: str, named_credentials: bool) -> Iterator[NamedValue]:
    return (found for found in defined_credential_values(body) if named_credentials
            or _is_genuine_code_secret_literal(body[found.start:found.end], on_secret_lhs=True))


def _redact_single_code_line(
    body: str,
    *,
    secrets: tuple[str, ...],
    around: _Around = _Around(),
    named_credentials: bool = False,
    keep: Callable[[str], bool] | None = None,
) -> str:
    out = _apply_scanner_secrets(body, secrets) if secrets else body
    out = _redact_url_logins(out)
    if named_credentials:
        out = _redact_named_credentials(out, named_credential_values(out, keep))
    # A definition has no sign between name and value, so the rules for assignments do not see it.
    out = _redact_named_credentials(out, _defined(out, named_credentials))

    def code_bearer(match: re.Match[str]) -> str:
        val = match.group("value")
        if _already(val) or _is_safe_code_identifier(val):
            return match.group(0)
        return match.group("head") + placeholder(len(val))

    out = _CODE_BEARER.sub(code_bearer, out)

    def secret_assign(match: re.Match[str]) -> str:
        head = match.group("head")
        lhs = match.group("lhs").strip("\"'")
        op = match.group("op")
        if _NON_SECRET_LHS_SUFFIX.search(lhs):
            return match.group(0)
        if match.group("q") is not None:
            q = match.group("q")
            qval = match.group("qval")
            if _already(qval):
                return match.group(0)
            if _is_quoted_lookup_or_key_context(out, match.start("q"), match.end(), qval):
                return match.group(0)
            if not _is_genuine_code_secret_literal(qval, on_secret_lhs=True):
                return match.group(0)
            return f"{head}{q}{placeholder(len(qval))}{q}"
        uval = match.group("uval")
        if op == ":" and last_equals >= match.end():
            return match.group(0)
        if _is_unquoted_code_expression(out, match.start("uval"), match.end("uval"), uval):
            return match.group(0)
        if _is_member_or_template_expression(out, match.start("uval"), match.end("uval")):
            return match.group(0)
        if not _is_genuine_code_secret_literal(uval, on_secret_lhs=True):
            return match.group(0)
        return f"{head}{placeholder(len(uval))}"

    last_equals = out.rfind("=")
    out = _CODE_SECRET_ASSIGNED.sub(secret_assign, out)
    out = _redact_known_tokens(out)

    def secret_quoted(match: re.Match[str]) -> str:
        inner = match.group("body")
        if _already(inner):
            return match.group(0)
        if _is_quoted_lookup_or_key_context(out, match.start(), match.end(), inner):
            return match.group(0)
        place = around.place(match.string, match.start("body"))
        if (
            named_credentials
            and _is_compound_symbol(inner, 16)
            and not presented_as_credential(place[0], place[1], place[1] + len(inner))
        ):
            return match.group(0)
        if _is_genuine_code_secret_literal(inner, on_secret_lhs=False, place=place):
            return f"{match.group('open')}{placeholder(len(inner))}{match.group('open')}"
        return match.group(0)

    out = _QUOTED_NO_BACKTICK.sub(secret_quoted, out)

    def bare_token(match: re.Match[str]) -> str:
        value = match.group(0)
        if _already(value):
            return value
        core = value.rstrip(".")
        trailing = value[len(core):]
        if not (any(c.isdigit() for c in core) and any(c.isalpha() for c in core)):
            return value
        if _is_charset_table(core) or _preserve_non_secret_token(out, match.start(), match.end(), value):
            return value
        if _is_safe_code_identifier(core) or (named_credentials and (
            _is_compound_symbol(core, 24) or _is_used_as_code(out, match.start(), match.end(), quotes)
        )):
            return value
        if not _is_genuine_code_secret_literal(
            core, on_secret_lhs=False, place=around.place(match.string, match.start())
        ):
            return value
        return placeholder(len(core)) + trailing

    quotes = _Quotes(out)
    return _TOKEN.sub(bare_token, out)


def redact_source_text(
    text: str,
    *,
    secret_context: bool = False,
    scanner_secrets: Iterable[str] = (),
    named_credentials: bool = False,
    keep: Callable[[str], bool] | None = None,
) -> tuple[str, bool]:
    """Redact credentials in source text while preserving syntax, line counts, and trailing newlines.

    ``named_credentials`` also hides a short or plain literal beside a credential name; ``keep`` says which
    ``word:word`` labels only look like one.
    """
    if not text:
        return text, False
    if secret_context:
        redacted = redact_source_line(
            text,
            assignments=True,
            backticks=True,
            scanner_secrets=scanner_secrets,
        )
        return redacted, redacted != text
    secrets = _normalize_scanner_secrets(scanner_secrets)
    raw_lines = _redact_command_options(text, secrets).splitlines(keepends=True)
    out_lines: list[str] = []
    in_private_key = False
    for index, raw_line in enumerate(raw_lines):
        indent, body, suffix = _split_line_parts(raw_line)
        if not body:
            out_lines.append(raw_line)
            continue
        has_begin = bool(_PRIVATE_KEY_BEGIN.search(body))
        has_end = bool(_PRIVATE_KEY_END.search(body))
        if has_begin:
            in_private_key = True
        if in_private_key or ("PRIVATE KEY-----" in body.upper()):
            redacted_body = _redact_pem_line_preserving_syntax(
                body, is_begin=has_begin, is_end=has_end
            )
            out_lines.append(f"{indent}{redacted_body}{suffix}")
            if has_end:
                in_private_key = False
            continue
        redacted_body = _redact_single_code_line(
            body, secrets=secrets, around=_Around(_previous(raw_lines, index)),
            named_credentials=named_credentials, keep=keep,
        )
        out_lines.append(f"{indent}{redacted_body}{suffix}")
    result = "".join(out_lines)
    return result, result != text


def redact_code_secrets(
    text: str,
    *,
    secret_context: bool = False,
    scanner_secrets: Iterable[str] = (),
) -> str:
    """Redact credential literals in non-secret code/patches without corrupting syntax or line spans."""
    return redact_source_text(
        text,
        secret_context=secret_context,
        scanner_secrets=scanner_secrets,
    )[0]


def _request_keeps_value(match: re.Match[str], core: str) -> bool:
    text, op, start = match.string, match.group("op"), match.start("uval")
    if _is_unquoted_code_expression(text, start, start + len(core), core):
        if len(core) < 16 or _is_safe_code_identifier(core):
            return True
    if op == ":" and (core.lower() in _PROSE_COLON_STOPWORDS or _is_plain_source_path(core)):
        return True
    if op == ":" and core.isalpha() and core == core.lower() and len(core) < 12 and not _PROSE_SECRET_INNER.search(core):
        return match.group("head").split(":", 1)[0].strip().lower() in {"token", "cookie", "auth"}
    return False


def _is_reference(match: re.Match[str], core: str) -> bool:
    """Whether the value is a call, a member, a template, a type or a mask, so it shows no literal."""
    after = match.string[match.end():match.end() + 2]
    return (
        after.startswith(("(", "["))
        or (core.endswith("-") and after.startswith(">"))
        or (core.endswith("$") and after.startswith("{"))
        or _NOT_A_VALUE.fullmatch(core) is not None
        or (_MEMBER_CHAIN.fullmatch(core) is not None and _is_safe_code_identifier(core.lstrip("&*")))
        or core.lower() in _TYPE_NAMES
    )


def _is_line_reference(match: re.Match[str], core: str) -> bool:
    """Whether the value is the line or line range written directly after a file name, as in ``auth.c:120-134``."""
    lhs = match.group("lhs")
    if match.group("head") != lhs + ":" or _LINES.fullmatch(core) is None:
        return False
    suffix = split_known_suffix(lhs)[1]
    return bool(suffix) and _CREDENTIAL_NAME.search(suffix) is None  # ``secret.key:`` is a setting


def _person_keeps_value(match: re.Match[str], core: str) -> bool:
    lhs, op = match.group("lhs"), match.group("op")
    if _is_line_reference(match, core):
        return True
    if _DIAGNOSTIC_NAME.search(lhs):
        return _request_keeps_value(match, core)
    if _is_reference(match, core):
        return True
    if _SHOWN_NUMBER.fullmatch(core):
        return len(core) < 4 or _PASSWORD_NAME.search(lhs) is None
    if op == ":" and _is_plain_source_path(core):
        return True
    if op.startswith("==") or not _CHOSEN_SECRET_NAME.search(lhs):
        return _is_safe_code_identifier(core)
    return (
        op == ":"
        and len(core) <= 16
        and _SENTENCE_WORD.fullmatch(core) is not None
        and not _PROSE_SECRET_INNER.search(core)
    )


def _hide_literals_in_code(line: str) -> str:
    """Code for a person: also hide a short literal after a credential name; a plain identifier stays readable."""

    def assigned(match: re.Match[str]) -> str:
        if _NON_SECRET_LHS_SUFFIX.search(match.group("lhs")):
            return match.group(0)
        if match.group("q") is not None:
            value = match.group("qval")
            if (
                _already(value)
                or _is_non_secret_protocol_or_alg(value)
                or value.lower() in _TYPE_NAMES
                or _TEMPLATE_VALUE.fullmatch(value)
                or _is_plain_source_path(value)
                or _is_quoted_lookup_or_key_context(line, match.start("q"), match.end(), value)
            ):
                return match.group(0)
            return f"{match.group('head')}{match.group('q')}{placeholder(len(value))}{match.group('q')}"
        core = match.group("uval").rstrip(".,;:")
        if (
            not core
            or _already(core)
            or _is_non_secret_protocol_or_alg(core)
            or _is_reference(match, core)
            or _is_line_reference(match, core)
            or _is_plain_source_path(core)
            or _SHOWN_NUMBER.fullmatch(core)
        ):
            return match.group(0)
        value = core.lstrip("&*!~+-")
        mixed = any(char.isdigit() for char in value) and any(char.isalpha() for char in value)
        if re.search(r"[!@#?^~]", value) or (len(value) >= 8 and mixed and not _is_safe_code_identifier(value)):
            return f"{match.group('head')}{placeholder(len(core))}{match.group('uval')[len(core):]}"
        return match.group(0)

    return _SHOWN_SECRET_ASSIGNED.sub(assigned, line)


@dataclass(frozen=True)
class _ProseRules:
    """Where text for a model request and text for a person differ; everything else in the core is shared."""

    assigned: re.Pattern[str]
    keeps_value: Callable[[re.Match[str], str], bool]
    inline_code: Callable[[str], str] | None = None


_REQUEST_RULES = _ProseRules(_SECRET_NAME_ASSIGNED, _request_keeps_value)
_PEOPLE_RULES = _ProseRules(_SHOWN_SECRET_ASSIGNED, _person_keeps_value, _hide_literals_in_code)


def _redact_assigned(text: str, rules: _ProseRules) -> str:
    def assigned(match: re.Match[str]) -> str:
        head = match.group("head")
        if _NON_SECRET_LHS_SUFFIX.search(match.group("lhs")):
            return match.group(0)
        if match.group("q") is not None:
            q = match.group("q")
            qval = match.group("qval")
            if _already(qval) or _is_non_secret_protocol_or_alg(qval):
                return match.group(0)
            if _is_quoted_lookup_or_key_context(text, match.start("q"), match.end(), qval):
                return match.group(0)
            if match.group("op") == ":" and _is_plain_source_path(qval):
                return match.group(0)
            return f"{head}{q}{placeholder(len(qval))}{q}"
        uval = match.group("uval")
        core = uval.rstrip(".,;:")
        if not core or _already(core) or _is_non_secret_protocol_or_alg(core) or rules.keeps_value(match, core):
            return match.group(0)
        return f"{head}{placeholder(len(core))}{uval[len(core):]}"

    return rules.assigned.sub(assigned, text)


def _redact_prose_segment(segment: str, around: _Around, rules: _ProseRules) -> str:
    if not segment:
        return segment
    out = _redact_url_logins(segment)

    def prose_bearer(match: re.Match[str]) -> str:
        head = match.group("head")
        value = match.group("value")
        if _already(value):
            return match.group(0)
        core = value.rstrip(".,;:")
        trailing = value[len(core):]
        if not core or _is_non_secret_protocol_or_alg(core):
            return match.group(0)
        prefix = out[max(0, match.start() - 24):match.start()].lower()
        auth_header = bool(re.search(r"authorization\s*:\s*$", prefix))
        if not auth_header and _is_plain_source_path(core):
            return match.group(0)
        scheme = head.strip().lower()
        is_secret = (
            auth_header
            or bool(_KNOWN_SECRET_TOKEN.search(core) and _valid_known_secret_match(core))
            or bool(_PROSE_SECRET_INNER.search(core))
            or (
                scheme == "bearer"
                and (not core.isalpha() or core != core.lower() or len(core) >= 16)
                and core.lower() not in _PROSE_COLON_STOPWORDS
                and not _is_safe_prose_snake_identifier(core)
            )
            or (
                len(core) >= 8
                and not _preserve_non_secret_token(out, match.start("value"), match.end("value"), core)
                and not _is_safe_prose_snake_identifier(core)
                and (
                    (any(c.isdigit() for c in core) and any(c.isalpha() for c in core))
                    or (any(c.isupper() for c in core) and any(c.islower() for c in core) and len(core) >= 12)
                    or any(c in "+/=" for c in core)
                )
            )
        )
        return f"{head}{placeholder(len(core))}{trailing}" if is_secret else match.group(0)

    out = _PROSE_BEARER.sub(prose_bearer, out)

    out = _redact_assigned(out, rules)

    def prose_quoted(match: re.Match[str]) -> str:
        if match.group("dq") is not None:
            quote = '"'
            inner = match.group("dbody")
        else:
            quote = "'"
            inner = match.group("sbody")
        if _already(inner) or _is_non_secret_protocol_or_alg(inner):
            return match.group(0)
        if _is_quoted_lookup_or_key_context(out, match.start(), match.end(), inner):
            return match.group(0)
        if _is_plain_source_path(inner):
            return match.group(0)
        if _PROSE_SECRET_INNER.search(inner) or (_KNOWN_SECRET_TOKEN.search(inner) and _valid_known_secret_match(inner)):
            if " " not in inner and not _is_safe_code_identifier(inner):
                return f"{quote}{placeholder(len(inner))}{quote}"
            if _PRIVATE_KEY_BEGIN.search(inner) or (_KNOWN_SECRET_TOKEN.search(inner) and _valid_known_secret_match(inner)):
                return f"{quote}{placeholder(len(inner))}{quote}"
        if len(inner) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", inner):
            has_digit = any(c.isdigit() for c in inner)
            has_alpha = any(c.isalpha() for c in inner)
            if (
                has_digit
                and has_alpha
                and not _is_charset_table(inner)
                and not _preserve_non_secret_token(inner, 0, len(inner), inner)
                and (
                    not _is_safe_prose_snake_identifier(inner)
                    or _is_snake_passphrase(inner, *around.place(match.string, match.start() + 1))
                )
                and not _is_readable_symbol(inner, *around.place(match.string, match.start() + 1))
                and not _is_readable_path_at(inner, *around.place(match.string, match.start() + 1))
            ):
                return f"{quote}{placeholder(len(inner))}{quote}"
        return match.group(0)

    out = _replace_prose_quoted(out, prose_quoted)
    out = _redact_known_tokens(out)

    def prose_bare_token(match: re.Match[str], line: str, offset: int) -> str:
        value = match.group(0)
        if _already(value):
            return value
        core = value.rstrip(".")
        trailing = value[len(core):]
        if not (any(c.isdigit() for c in core) and any(c.isalpha() for c in core)):
            return value
        if _is_charset_table(core) or _preserve_non_secret_token(
            line, offset + match.start(), offset + match.end(), value
        ):
            return value
        if _is_snake_passphrase(core, *around.place(line, offset + match.start())):
            return placeholder(len(core)) + trailing
        if _is_safe_prose_snake_identifier(core) or _is_readable_symbol(
            core, *around.place(line, offset + match.start())
        ):
            return value
        return placeholder(len(core)) + trailing

    return _hide_tokens(out, prose_bare_token, around)


def _redact_prose(text: str, *, secret_context: bool, rules: _ProseRules) -> str:
    if not text:
        return text
    raw_lines = _redact_command_options(text).splitlines(keepends=True)
    out_lines: list[str] = []
    in_private_key = False
    for index, raw_line in enumerate(raw_lines):
        indent, body, suffix = _split_line_parts(raw_line)
        if not body:
            out_lines.append(raw_line)
            continue
        if _PRIVATE_KEY_BEGIN.search(body):
            in_private_key = True
        if in_private_key or ("PRIVATE KEY-----" in body.upper()):
            out_lines.append(f"{indent}{placeholder(len(body))}{suffix}")
            if _PRIVATE_KEY_END.search(body):
                in_private_key = False
            continue
        if secret_context:
            out_lines.append(redact_source_line(raw_line, assignments=True, backticks=False))
            continue
        parts: list[str] = []
        cursor = 0
        above = _previous(raw_lines, index)
        for match in _INLINE_BACKTICK.finditer(body):
            parts.append(_redact_prose_segment(
                body[cursor:match.start()], _around(above, body, cursor, match.start()), rules
            ))
            code = match.group("code")
            around = _around(above, body, match.start("code"), match.end("code"))
            code_indent, code_body, code_suffix = _split_line_parts(code)
            if code_body and "PRIVATE KEY-----" not in code_body.upper():
                code = f"{code_indent}{_redact_single_code_line(code_body, secrets=(), around=around)}{code_suffix}"
            else:
                code = redact_code_secrets(code)
            if rules.inline_code is not None:
                code = rules.inline_code(code)
            parts.append(f"`{code}`")
            cursor = match.end()
        parts.append(_redact_prose_segment(body[cursor:], _around(above, body, cursor, len(body)), rules))
        out_lines.append(f"{indent}{''.join(parts)}{suffix}")
    return "".join(out_lines)


def redact_prose_for_request(text: str, *, secret_context: bool = False) -> str:
    """Narrative text that can reach a model request, without credential literals.

    The same input must keep giving the same bytes: a paid answer is stored under the bytes of its request. Text that
    only people read goes through :func:`redact_prose_for_people`, which hides more.
    """
    return _redact_prose(text, secret_context=secret_context, rules=_REQUEST_RULES)


def redact_arguments_for_people(text: str, *, prose: bool = False) -> str:
    """``text`` without the literal passwords, keys and tokens that code in it passes to a call or gives to a macro.

    Give it the whole excerpt: a call can go over several lines. The number of lines stays the same. Not for text that
    can reach a model request. ``prose`` is for sentences that quote code between backticks.
    """
    return redact_with_arguments(text, lambda unchanged: unchanged, prose=prose)


def redact_with_arguments(text: str, redact: Callable[[str], str], *, prose: bool = False) -> str:
    """``redact(text)``, also without what :func:`redact_arguments_for_people` hides.

    Both read the original. In a row, the first would take away what the second needs: a name that says what a literal
    is, or a part of a literal that the second hides as a whole. So everything that ``redact`` hides stays hidden.
    """
    shown = redact(text)
    found = _by_line(text, _argument_spans(text, prose))
    if not found:
        return shown
    lines, shown_lines = text.split("\n"), shown.split("\n")
    if len(lines) != len(shown_lines):
        return "\n".join(_hide_spans(line, [(0, len(line.rstrip("\r")))]) if line.strip() else line for line in lines)
    for number, spans in found.items():
        line = lines[number]
        shown_lines[number] = _hide_spans(line, [*_hidden_spans(line, shown_lines[number]), *spans])
    return "\n".join(shown_lines)


def _by_line(text: str, spans: list[tuple[int, int]]) -> dict[int, list[tuple[int, int]]]:
    """The spans as places in each line that they touch, without the line ends."""
    found: dict[int, list[tuple[int, int]]] = {}
    number = first = 0
    line_end = text.find("\n")
    for start, end in spans:
        while -1 < line_end < start:
            number, first = number + 1, line_end + 1
            line_end = text.find("\n", first)
        for offset, piece in enumerate(text[start:end].split("\n")):
            column = start - first if offset == 0 else 0
            if piece.strip():
                found.setdefault(number + offset, []).append((column, column + len(piece.rstrip("\r"))))
    return found


def _argument_spans(text: str, prose: bool) -> list[tuple[int, int]]:
    spans = list(credential_arguments(text, prose=prose))
    if "efine" in text or "-D" in text:
        first = 0
        for line in text.splitlines(keepends=True):
            spans += ((first + found.start, first + found.end) for found in defined_credential_values(line)
                      if not is_shown_literal(line[found.start:found.end], found.name))
            first += len(line)
        spans.sort()
    return spans


def _hidden_spans(line: str, shown: str) -> list[tuple[int, int]]:
    """The parts of ``line`` that ``shown`` has a placeholder for; more than those when the two do not fit together."""
    spans: list[tuple[int, int]] = []
    position = cursor = 0
    marks = list(_PLACEHOLDER.finditer(shown))
    for mark in marks:
        before = shown[cursor:mark.start()]
        if not line.startswith(before, position):
            break
        position += len(before)
        cursor = mark.end()
        if line.startswith(mark[0], position):
            position += len(mark[0])
        else:
            spans.append((position, position + int(mark["length"])))
            position = spans[-1][1]
    else:
        if line[position:] == shown[cursor:] and position <= len(line):
            return spans
    head = shown[:marks[0].start()] if marks else ""
    tail = shown[marks[-1].end():] if marks else ""
    if len(head) + len(tail) <= len(line) and line.startswith(head) and line.endswith(tail):
        return [(len(head), len(line) - len(tail))]
    return [(0, len(line))]


def _hide_spans(line: str, spans: list[tuple[int, int]]) -> str:
    pieces: list[str] = []
    cursor = 0
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    for start, end in merged:
        pieces += (line[cursor:start], placeholder(end - start), "\n" * line.count("\n", start, end))
        cursor = end
    return "".join((*pieces, line[cursor:]))


_HUNK = re.compile(r"@@ -[0-9]{1,9}(?:,(?P<old>[0-9]{1,9}))? \+[0-9]{1,9}(?:,(?P<new>[0-9]{1,9}))? @@")


def redact_diff_for_people(diff: str) -> str:
    """A unified diff in a report, as :func:`redact_source_for_people`, with the old and the new side read on their own.

    Between the lines of one side stand the lines of the other, so a call over several lines is only whole per side.
    """
    lines = diff.split("\n")
    headers: set[int] = set()
    starts: list[int] = []
    old = new = 0  # lines of each side that the hunk still has to give
    for index, line in enumerate(lines):
        if line.startswith("@@"):
            starts.append(index)
            counts = _HUNK.match(line)
            old, new = (int(counts["old"] or 1), int(counts["new"] or 1)) if counts is not None else (0, 0)
        elif old > 0 or new > 0:
            old -= not line.startswith(("+", "\\"))
            new -= not line.startswith(("-", "\\"))
        elif line.startswith("--- ") and index + 1 < len(lines) and lines[index + 1].startswith("+++ "):
            headers |= {index, index + 1}
    for first, last in zip([0, *starts], [*starts, len(lines)]):
        for other in "+-":
            side = [index for index in range(first, last)
                    if index not in headers and not lines[index].startswith((other, "@@", "\\"))]
            shown = redact_source_for_people("\n".join(lines[index][1:] for index in side)).split("\n")
            for index, line in zip(side, shown):
                lines[index] = lines[index][:1] + line
    return "\n".join(lines)


def redact_prose_for_people(text: str, *, secret_context: bool = False) -> str:
    """Narrative text for a log, report, dossier or export: also without short or plain passwords in code or prose."""
    return redact_with_arguments(
        text, lambda whole: _redact_prose(whole, secret_context=secret_context, rules=_PEOPLE_RULES), prose=True)


def redact_code_for_people(text: str) -> str:
    """Code or a configuration line in a report: literals are hidden, expressions and plain identifiers stay."""
    def redact(whole: str) -> str:
        shown = _redact_prose(redact_code_secrets(whole), secret_context=False, rules=_REQUEST_RULES)
        return "".join(_hide_literals_in_code(line) for line in shown.splitlines(keepends=True))

    return redact_with_arguments(text, redact)


def redact_source_for_people(text: str, *, secret_context: bool = False) -> str:
    """Target source or a patch in a report: the shared code rule, and literals that are a credential by name."""
    return redact_with_arguments(text, lambda whole: _redact_source_by_line(whole, secret_context))


def _redact_source_by_line(text: str, secret_context: bool = False) -> str:
    shown = redact_code_secrets(text, secret_context=secret_context)
    return "".join(_hide_literals_in_code(line) for line in shown.splitlines(keepends=True))


_SHOWN_LINE = 2_000
_READ_AHEAD = 300  # characters after the shown part that can still tell what a value in it is
_CLOSED_STRING = re.compile(r"\"(?:[^\"\\]|\\.)*+\"|'(?:[^'\\]|\\.)*+'|`[^`]*+`")


def redact_source_for_display(text: str) -> str:
    """:func:`redact_source_for_people` for a page that shows source: a very long line is cut and says so.

    The rules that read single lines take long for many thousand characters, so they get the line cut; calls are read
    in the whole text. The number of lines stays the same. A string or word that the cut goes through is left out, so
    no part of a secret shows.
    """
    lines = text.split("\n")
    cut = [_readable_head(line) if len(line) > _SHOWN_LINE else line for line in lines]
    if all(len(line) <= _SHOWN_LINE for line in lines):
        return redact_source_for_people(text)
    shown = _redact_source_by_line("\n".join(cut)).split("\n")
    if len(shown) != len(cut):
        return redact_source_for_people("\n".join(cut))
    found = _by_line(text, _argument_spans(text, prose=False))
    for index, line in enumerate(cut):
        spans = [(start, min(end, len(line))) for start, end in found.get(index, ()) if start < len(line)]
        if len(lines[index]) > _SHOWN_LINE:
            spans += _hidden_spans(line, shown[index])
            end = max([min(len(line), _SHOWN_LINE), *(stop for start, stop in spans if start < _SHOWN_LINE)])
            shown[index] = (_hide_spans(line[:end], [(start, min(stop, end)) for start, stop in spans if start < end])
                            + f" ... [line cut: {len(lines[index]) - end} more characters]")
        elif spans:
            shown[index] = _hide_spans(line, [*spans, *_hidden_spans(line, shown[index])])
    return "\n".join(shown)


def _readable_head(line: str) -> str:
    head = line[:_SHOWN_LINE + _READ_AHEAD]
    rest = _CLOSED_STRING.sub(lambda closed: " " * len(closed[0]), head)
    opened = min((place for quote in "\"'`" if (place := rest.find(quote)) >= 0), default=len(head))
    return head[:_last_token(rest[:opened])]


def _last_token(text: str) -> int:
    end = len(text)
    while end and text[end - 1] not in " \t,;(){}":
        end -= 1
    return end


def redact_assignments_for_people(text: str) -> str:
    """A log text with only the values that are a credential by name hidden, so hashes and identities stay whole."""
    def redact(whole: str) -> str:
        if ("=" not in whole and ":" not in whole) or not _CREDENTIAL_NAME.search(whole):
            return whole
        return "".join(_redact_assigned(line, _PEOPLE_RULES) for line in whole.splitlines(keepends=True))

    return redact_with_arguments(text, redact, prose=True)


def redact_path_field(path: str) -> str:
    """A field that is a repository-relative path by contract, with only a secret-looking segment hidden.

    The prose rules do not apply: they look for credentials between words, and a path field has no words around it.
    Only a known key pattern or a long segment that reads as random is hidden, so the file stays identifiable. An
    optional line suffix is kept.
    """
    lines = _LINE_SUFFIX.search(path).group(0)
    pieces = _PATH_SEPARATORS.split(_redact_known_tokens(path[:len(path) - len(lines)]))
    return "".join(
        piece
        if index % 2 or _already(piece) or len(split_known_suffix(piece)[0]) < 20 or _is_readable_segment(piece)
        else _hide_segment(piece)
        for index, piece in enumerate(pieces)
    ) + lines


def redact_keeping_technology_names(text: str, redact: Callable[[str], str]) -> str:
    """``redact(text)`` for a report, with names such as ``AudioMixer_Win32.cpp`` judged without their technology word.

    Applies to the segments of a path to a known kind of file. A segment whose rest is made of words goes through
    ``redact`` as a plain name without digits, so every rule about its surroundings still applies: when the plain name
    is hidden, so is the real one. A long segment whose rest is not made of words goes through as a random one and is
    hidden, technology word or not.
    The prose functions do not do this themselves, because their core also writes text for model requests.
    """
    base = "report_file_name"
    while base in text:
        base += "_x"
    shown: dict[str, str] = {}
    plain_names: dict[str, str] = {}

    def plain_name(segment: str) -> str:
        stem, suffix = split_known_suffix(segment)
        if _PATH_SEGMENT.fullmatch(segment) is None or _KNOWN_SECRET_TOKEN.search(segment):
            return segment
        words = technology_name(stem)
        if words is None or (not words and len(stem) < _LONG_TECHNOLOGY_NAME):
            return segment
        if segment not in plain_names:
            found = _SECRET_KEY_TERM.search(stem)
            term = found.group(0) if found else ""
            if words:
                index = "".join(chr(ord("a") + int(digit)) for digit in str(len(plain_names)))
                plain = "_".join((base, index, term or "part", "end"))
            else:
                plain = (term + "x7Q" * len(stem))[:len(stem)]
            plain_names[segment] = plain + suffix
            shown[plain] = stem if words else placeholder(len(stem))
        return plain_names[segment]

    def run(match: re.Match[str]) -> str:
        path = match.group(0).rstrip(".")
        pieces = _PATH_SEPARATORS.split(path)
        if not split_known_suffix(pieces[-1])[1]:
            return match.group(0)
        if len(pieces) == 1 and presented_as_credential(text, match.start(), match.start() + len(path)):
            return match.group(0)
        return "".join(
            piece if index % 2 or not piece else plain_name(piece) for index, piece in enumerate(pieces)
        ) + match.group(0)[len(path):]

    redacted = redact(_PATH_RUN.sub(run, text))
    for plain in sorted(shown, key=len, reverse=True):
        redacted = redacted.replace(plain, shown[plain])
    return redacted


def redact_message_for_request(text: str | None, *, bound: int = 240) -> str | None:
    """A scanner message on one line, bounded, through :func:`redact_prose_for_request`."""
    return None if text is None else redact_prose_for_request(text).replace("\n", " ")[:bound]


def redact_message_for_people(text: str | None, *, bound: int = 240) -> str | None:
    """A diagnostic or audit message on one line, bounded, through :func:`redact_prose_for_people`."""
    return None if text is None else redact_prose_for_people(text).replace("\n", " ")[:bound]


__all__ = [
    "REDACTION_RULE",
    "assignments_safe_prose_token",
    "holds_hidden_part",
    "placeholder",
    "redact_arguments_for_people",
    "redact_assignments_for_people",
    "redact_code_for_people",
    "redact_code_secrets",
    "redact_diff_for_people",
    "redact_keeping_technology_names",
    "redact_message_for_people",
    "redact_message_for_request",
    "redact_path_field",
    "redact_prose_for_people",
    "redact_prose_for_request",
    "redact_source_for_display",
    "redact_source_for_people",
    "redact_source_line",
    "redact_source_text",
    "redact_with_arguments",
]
