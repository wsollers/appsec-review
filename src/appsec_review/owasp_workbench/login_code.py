"""Which C/C++ functions decide who somebody is, judged from their own text.

``session_code.sign_in_sites`` finds the code that signs somebody in, and the questions about sessions and logging are
asked there. The controls on authentication ask narrower things: whether a password can be guessed, whether an account
is built in, whether there is a way around the sign-in, whether two identity providers can name the same user, and
whether the signature of a ticket is checked. Only a function that shows the thing the control is about is asked.
"""
from __future__ import annotations

from functools import lru_cache
import re
from typing import Mapping

from .session_code import sign_in_sites, words

GUESSED, BUILT_IN, WAY_AROUND, PROVIDER, ASSERTION = "guessed", "built_in", "way_around", "provider", "assertion"
PHASES = frozenset({GUESSED, BUILT_IN, WAY_AROUND, PROVIDER, ASSERTION})
CONTROL_PHASE = {"V6.3.1": GUESSED, "V6.3.2": BUILT_IN, "V6.3.4": WAY_AROUND, "V6.8.1": PROVIDER, "V6.8.2": ASSERTION}
PHASE_LABELS = {GUESSED: "deciding whether a password or a code is right",
                BUILT_IN: "using a fixed user name in a sign-in",
                WAY_AROUND: "signing somebody in with a way around the normal check",
                PROVIDER: "naming a user by an identity provider and a user id",
                ASSERTION: "reading or checking a ticket, a token or another proof of identity"}

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_IDENTIFIER = re.compile(_IDENT)
_ANY = re.compile(r"(?i)log_?[oi]n|sign_?[oi]n|passw|passc|passphrase|pwd|_pin|pin_?code|otp|ticket|jwt|token|assertion|saml"
                  r"|auth|credential|identity|provider|issuer|platform")

_PASSWORDS = frozenset({"password", "passwords", "passwd", "pwd", "passcode", "passphrase", "otp", "totp"})
_PROVES = frozenset({"validate", "verify", "check", "compare", "match", "matches", "authenticate", "is"})
_NOT_A_CHECK = frozenset({"strength", "policy", "length", "error", "err", "field", "text", "input", "view", "dialog",
                          "menu", "widget", "screen", "button", "ui", "log", "print", "dump", "test", "tests", "mock",
                          "telemetry", "event", "events", "message", "string"})
_BUILT_IN = re.compile(r"\"(admin|administrator|root|sa|guest|test|user|default|debug|operator|superuser|sysadmin)\"",
                       re.IGNORECASE)
_USER = frozenset({"user", "username", "login", "account", "uid", "password", "passwd"})
_AROUND = frozenset({"bypass", "skip", "guest", "anonymous", "offline", "insecure", "unauthenticated", "backdoor",
                     "impersonate", "impersonation"})
_SWITCHES = frozenset({"no", "disable", "disabled", "fake", "allow", "ignore", "debug", "dev", "require", "requires",
                       "enforce"})
_AUTH = frozenset({"auth", "authentication", "authenticate", "login", "logon", "signin", "token", "ticket", "credential",
                   "credentials", "password"})
_PROVIDERS = frozenset({"provider", "platform", "issuer", "idp", "realm"})
_ACCOUNTS = frozenset({"user", "account", "player", "external", "identity", "persona", "subject"})
_MAPS = frozenset({"find", "lookup", "resolve", "map", "link", "create", "register", "make", "build", "login",
                   "logon", "signin", "authenticate", "verify", "validate", "convert"})
_NAMES_SOMEBODY = frozenset({"login", "logon", "signin", "account", "user", "identity", "auth", "authenticate",
                             "authentication", "player", "credentials"})
_READS = frozenset({"decode", "parse", "verify", "validate", "check", "decrypt", "unmarshal", "deserialize", "extract",
                    "introspect", "authenticate", "consume", "redeem"})
_CREDENTIAL = frozenset({"token", "ticket"})
_CREDENTIAL_KIND = frozenset({"auth", "authentication", "login", "logon", "session", "access", "refresh", "identity", "id",
                              "bearer", "oauth", "oidc", "sso", "user", "account", "platform"})
_TEXT = frozenset({"tokenize", "tokenizer", "lexer", "parser", "season", "cancellation", "script", "text"})
_ASSERTION_CALL = re.compile(r"\b(?:jwt\s*::\s*(?:decode|verify)|(?:jwt|saml)_\w*(?:decode|verify|parse)\w*"
                             r"|\w*(?:Decode|Verify|Parse|Validate)(?:Jwt|JWT|Saml|SAML|Assertion)\w*)\s*\(")
_COMPARE = re.compile(r"\b\w*(?:cmp|compare|equal)\w*\s*\(([^;{}]*)", re.IGNORECASE)
_EQUALS = re.compile(r"(" + _IDENT + r")(?:\s*\(\s*\))?\s*[!=]=\s*(?:" + _IDENT + r"\s*(?:\.|->|::)\s*)*(" + _IDENT + r")")


def _said(identifier: str, wanted: frozenset[str]) -> bool:
    return bool(wanted.intersection(words(identifier)))


def _is_assertion(value: tuple[str, ...]) -> bool:
    if _TEXT.intersection(value):
        return False
    return bool({"jwt", "saml", "assertion"}.intersection(value)
                or _CREDENTIAL.intersection(value) and _CREDENTIAL_KIND.intersection(value))


@lru_cache(maxsize=1024)
def login_sites(raw: str, body: str, name: str) -> Mapping[int, frozenset[str]]:
    """Offsets in one function definition where it decides who somebody is, each with its phases.

    ``body`` is ``raw`` with comments and literal contents blanked, ``name`` the name as this text writes it.
    """
    if _ANY.search(raw) is None:
        return {}
    opening = body.find("{")
    if opening < 0:
        return {}
    *scopes, own_name = name.replace("~", "").split("::")
    own, around = words(own_name), tuple(word for item in scopes for word in words(item))
    if not own or _NOT_A_CHECK.intersection((*own, *words(scopes[-1] if scopes else ""))):
        return {}
    sites: dict[int, set[str]] = {}

    def mark(offset: int, phase: str) -> None:
        sites.setdefault(offset, set()).add(phase)

    everything = (*around, *own)
    code = {"pin", "code"} <= set(own) or own[-1] == "pin"
    if _PROVES.intersection(own) and (_PASSWORDS.intersection(own) or code) and own[0] != "is":
        mark(0, GUESSED)
    for match in _COMPARE.finditer(body, opening + 1):
        if sum(_said(item, _PASSWORDS) for item in set(_IDENTIFIER.findall(match.group(1)))) >= 1:
            mark(match.start(), GUESSED)
    for match in _EQUALS.finditer(body, opening + 1):
        if all(words(item) and words(item)[-1] in _PASSWORDS for item in match.groups()):
            mark(match.start(), GUESSED)
    signs = sign_in_sites(raw, body, name)
    names = [(match.group(), match.start()) for match in _IDENTIFIER.finditer(body, opening + 1)]
    if signs or _AUTH.intersection(everything):
        for match in _BUILT_IN.finditer(raw, opening + 1):
            if body[match.start()] != "\"":
                continue
            start = max(body.rfind(char, 0, match.start()) for char in ";{}") + 1
            if any(_said(item, _USER) for item in _IDENTIFIER.findall(body[start:match.start()])):
                mark(match.start(), BUILT_IN)
    if 0 in signs:
        for item, offset in names:
            value = set(words(item))
            if value & _AROUND or value & _SWITCHES and value & _AUTH:
                mark(offset, WAY_AROUND)
                break
    if _MAPS.intersection(own) and _NAMES_SOMEBODY.intersection(own):
        in_text = [(words(item), offset) for item, offset in ((match.group(), match.start())
                                                              for match in _IDENTIFIER.finditer(body))]
        user = any(_ACCOUNTS.intersection(value) and value[-1] in {"id", "identifier", "sub"} for value, _ in in_text if value)
        provider = next((offset for value, offset in in_text if value and value[-1] in _PROVIDERS), None)
        if user and provider is not None:
            mark(provider, PROVIDER)
    if _READS.intersection(own) and _is_assertion(everything) and (
            _CREDENTIAL.intersection(own) or {"jwt", "saml", "assertion"}.intersection(own)):
        mark(0, ASSERTION)
    for match in _ASSERTION_CALL.finditer(body, opening + 1):
        mark(match.start(), ASSERTION)
    return {offset: frozenset(phases) for offset, phases in sorted(sites.items())}