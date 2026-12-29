"""Which C/C++ code handles an authenticated session, judged from its names and the state it touches.

A word such as ``session`` or ``token`` alone says little: a getter of a session id, a telemetry session, a text
tokenizer and the tickets of an issue tracker all carry one. A definition counts only when it creates, refreshes,
validates, expires or destroys a session: by its own name, by a call it makes, or by reading or writing the lifetime
state of a session. Only the text of the definition itself is read, because a citation is resolved from that text.

Each place also has its phases: a session is created, kept (renewed, validated, checked for its age) or ended. A
control asks about one phase only.

Code that signs somebody in, checks a credential or puts one in a request often names no session at all, so it has its
own recogniser, ``sign_in_sites``.
"""
from __future__ import annotations

from functools import lru_cache
import re
from typing import Callable, Collection, Sequence


CREATED, KEPT, ENDED = "created", "kept", "ended"
PHASES = frozenset({CREATED, KEPT, ENDED})
# The phase each reviewed session control asks about.
CONTROL_PHASE = {"V7.2.2": CREATED, "V7.2.3": CREATED, "V7.3.1": KEPT, "V7.3.2": KEPT, "V7.4.1": ENDED}
PHASE_LABELS = {CREATED: "creating", KEPT: "refreshing, validating or expiring", ENDED: "ending"}

# What code does with the credential of a sign-in, and what each reviewed control asks about.
SIGNED_IN, CHECKED = "signed_in", "checked"
SIGN_IN_PHASES = {"V7.2.1": frozenset({CHECKED}), "V7.2.4": frozenset({SIGNED_IN}),
                  "V16.3.1": frozenset({SIGNED_IN, CHECKED})}
SIGN_IN_LABELS = {"V7.2.1": "checking a session token or credential",
                  "V7.2.4": "signing a user in", "V16.3.1": "signing a user in or checking a credential"}

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_IDENTIFIER = re.compile(_IDENT)
_ANY = re.compile(r"(?i)sess|token|ticket|cookie|jwt|log_?o(?:ut|ff)|sign_?o(?:ut|ff)")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_JOINED = re.compile(r"(?<!pos)(?<!ob)(sessions?)|(?<=auth)(tokens?|cookies?|tickets?)|(?<=access)(tokens?)"
                     r"|(?<=refresh)(tokens?)|(?<=login)(tokens?|cookies?|tickets?)|(?<=bearer)(tokens?)")
_PAIRS = {(first, second): first + second for first in ("log", "sign") for second in ("in", "out", "on", "off")}
_SINGULAR = {"sessions": "session", "sess": "session", "tokens": "token", "tickets": "ticket",
             "cookies": "cookie", "jwts": "jwt"}

_CREDENTIALS = frozenset({"token", "ticket", "cookie"})
# Words that make a token, ticket or cookie one of an authenticated session: anywhere, or right before it.
_AUTH = frozenset({"auth", "authn", "authentication", "oauth", "oidc", "sso", "saml", "bearer", "jwt", "kerberos",
                   "session"})
_AUTH_BEFORE = frozenset({"access", "refresh", "login", "logon", "signin", "user", "id", "identity", "api", "account",
                          "credential", "remember"})
# Sessions that authenticate nobody, and the vocabulary of text scanners and task cancellation.
_OTHER_SESSION = frozenset({"telemetry", "analytics", "metric", "metrics", "stat", "stats", "statistics", "crash",
                            "profiler", "profiling", "tracing", "tls", "ssl", "dtls", "audio", "video", "media",
                            "capture", "camera", "db", "database", "sql", "bi", "monitor"})
# The same, but only right before the word: ``net::SessionStore`` may still hold the sessions of users.
_OTHER_KIND = frozenset({"network", "net", "lobby", "world", "match", "matchmaking", "game", "gameplay", "voice", "chat",
                         "party", "visit", "editor", "replay", "render"})
_REPORTING = frozenset({"event", "events", "log", "logs", "logging", "logger", "audit", "report", "reporting", "record",
                        "trace", "debug"})
_OTHER_TOKEN = frozenset({"tokenize", "tokenizer", "tokenizers", "lex", "lexer", "parser", "parse", "preprocessor",
                          "scanner", "grammar", "syntax", "keyword", "cancellation", "cancel", "stop"})
_USER_INTERFACE = frozenset({"view", "dialog", "widget", "panel", "window", "button", "menu", "screen", "toolbar",
                             "tooltip", "popup", "ui", "hud"})

_CREATE = frozenset({"create", "new", "make", "start", "begin", "open", "establish", "init", "initialize", "register",
                     "add", "insert", "emplace", "allocate", "alloc", "generate", "issue", "mint", "grant"})
_KEEP = frozenset({"refresh", "renew", "extend", "touch", "keepalive", "rotate", "regenerate", "reset", "resume",
                   "restore", "validate", "verify", "authenticate", "authorize", "check"})
_END = frozenset({"expire", "expires", "expired", "timeout", "invalidate", "revoke", "destroy", "terminate", "end",
                  "close", "kill", "delete", "del", "remove", "erase", "free", "release", "clear", "drop", "evict",
                  "purge", "reap", "prune", "cleanup", "logout", "logoff", "signout", "signoff"})
_ACTIONS = _CREATE | _KEEP | _END
# These say it only of the function that does it: every request handler may call ``ensure_session``.
_OWN_ACTIONS = frozenset({"ensure", "rekey", "reauthenticate", "reauth", "sign", "decode", "decrypt", "seal"})
# Words whose phase is not that of their set above.
_NEW_SECRET = frozenset({"rotate", "regenerate", "rekey", "ensure", "sign", "seal"})
_CHECKS = (_KEEP - {"reset"}) | frozenset({"expire", "expires", "expired", "timeout", "evict", "purge", "reap", "prune",
                                           "ensure", "reauthenticate", "reauth", "decode", "decrypt"})
_LEAVE = frozenset({"logout", "logoff", "signout", "signoff"})
# Beside one of those, these say that something is written to a log or that no user leaves.
_NO_USER = frozenset({"thread", "job", "worker", "task", "setting", "value", "message", "line", "data", "info", "error"})
# Actions that on their own say that a token or ticket is a credential; the others also fit a text scanner's token.
_CREDENTIAL_ACTIONS = frozenset({"issue", "mint", "revoke", "validate", "verify", "renew", "expire", "expired",
                                 "invalidate", "authenticate", "rotate", "regenerate", "refresh"})
_CONDITIONS = frozenset({"expired", "valid", "active", "alive", "authenticated", "revoked", "invalid"})
# Actions of the holder of the sessions itself, not of one session (``SessionManager::Start``).
_HOLDER_ACTIONS = frozenset({"start", "begin", "open", "init", "initialize", "register", "check", "reset"})
_LOOKUPS = frozenset({"get", "fetch", "find", "lookup", "load", "resolve", "acquire", "read", "update", "set", "save",
                      "store", "write"})
_DISPLAYS = frozenset({"print", "format", "dump", "describe", "to", "count", "num", "list", "enum", "enumerate", "show",
                       "display", "render", "draw", "parse", "serialize", "size"})
_ATTRIBUTES = frozenset({"id", "ids", "name", "key", "count", "time", "type", "info", "status", "state", "size", "path",
                         "length", "url", "label", "text", "string", "index", "number", "title", "list"})
# Members of a session that are not the session itself: clearing one of them ends nothing.
_PARTS = _ATTRIBUTES | frozenset({"buffer", "mutex", "lock", "timer", "socket", "queue", "log"})
# What may stand beside the action in a method of a session class (``SessionStore::RemoveExpiredById``).
_FILLERS = frozenset({"by", "id", "ids", "all", "expired", "old", "stale", "idle", "inactive", "dead", "user", "for",
                      "from", "with", "if", "and", "or", "one", "current", "entry", "entries", "now", "async",
                      "internal", "impl", "locked", "is", "has"})
_LAST_USE = frozenset({"seen", "active", "activity", "access", "accessed", "used", "use"})
_PRINCIPALS = frozenset({"user", "principal", "account", "authenticated", "identity", "uid", "username",
                         "userid", "subject", "role", "roles"})
_SECRETS = frozenset({"id", "token", "key", "secret", "jwt", "cookie"})
_AUTH_BODY = re.compile(
    r"(?i)expir|time_?to_?live|(?<![a-z])ttl|life_?time|bearer|(?<![a-z])jwt|hmac|rand_bytes|urandom|csprng|credential"
    r"|password|authenticat|session|user_?(?:id|name)")

_CALL = re.compile(r"\b(" + _IDENT + r")\s*\(")
_CONSTRUCTED = re.compile(r"\b(?:new\s|make_(?:unique|shared)\s*<)\s*((?:\w+\s*::\s*)*" + _IDENT + r")")
# What is set on the session object of an HTTP client library, which is a connection and not a user's session.
_SENDS_REQUEST = re.compile(r"(?i)\s*(?:->|\.)\s*(?:set_?)?(?:url|headers?|payload|body|proxy|proxies|verb)\s*[(={]")
_ASSIGNED = re.compile(r"\b(" + _IDENT + r") ?=(?!=)([^;=]{0,200});")
_LOOP = re.compile(r"\bfor ?\([^;()]{0,200}?\b(" + _IDENT + r") ?\]? ?:(?!:) ?([\w.>-]+) ?\)")
_DECLARED = re.compile(r"\b(" + _IDENT + r")(?: ?>)? ?[*&]* ?(?:const )?\b(" + _IDENT + r") ?[,;=){]")
_MEMBER = re.compile(r"\b(" + _IDENT + r")(?:\s*\[[^\]\n;]*\])?((?:\s*(?:->|\.)\s*" + _IDENT + r")+)")
_RELEASED = re.compile(r"\b(?:free\s*\(|delete\b(?:\s*\[\s*\])?)\s*([\w.>-]+)\s*[);]")
_WRITTEN_OR_COMPARED = re.compile(r"\s*(?:[-+]?=|!=|<(?!<)|>(?!>))")
_TESTED = re.compile(r"(?:(?<![-<>])[<>]=?|[!=]=|!|&&|\|\||\bif\s*\()\s*$")
# A function that looks a session up by what the client sent, unlike one that returns the session it already has.
_SEARCHES = re.compile(r"(?i)\b(?:for|while)\s*\(|\b\w*(?:find|lookup|cmp|select|query|hget)\w*\s*\(|\w\s*\[\s*\w")
_COMPARING_CALL = re.compile(r"(?i)\b\w*(?:cmp|compare|equal)\w*\s*\([^;{}]*$")
_GIVEN = re.compile(r"\s*=(?!=)")
_EMPTY = re.compile(r"\s*=\s*(?:0[uUlL]*|false|FALSE|NULL|nullptr|\"\s*\"|'\s*'|\{\s*\})\s*[;,)]")
_ENDED_COOKIE = re.compile(r"(?i)max-age\s*=\s*0(?!\d)|1970")
_COMPARED = re.compile(r"\s*[!=]=(?!\s*(?:nullptr\b|NULL\b|[\"'0-9]))")
# A statement that gives a value to a member of the function's own class.
_OWN_MEMBER = re.compile(r"(?:[;{})]|\bthis\s*->)\s*(" + _IDENT + r")\s*=(?!=)")
_COMPARED_BEFORE = re.compile(r"[\w)\]]\s*[!=]=\s*$")
_SESSION_COOKIE = re.compile(r"(?i)sess|\bsid\b|auth|token")


@lru_cache(maxsize=65536)
def words(identifier: str) -> tuple[str, ...]:
    """The lower-case words of an identifier: ``GetSessionId``, ``get_session_id`` and ``getsessionid`` alike."""
    found: list[str] = []
    for word in _WORD.findall(identifier):
        found.extend(_JOINED.sub(lambda match: f" {match.group()} ", word.lower()).split())
    result: list[str] = []
    for word in found:
        word = _SINGULAR.get(word, word)
        joined = _PAIRS.get((result[-1], word)) if result else None
        if joined:
            result[-1] = joined
        else:
            result.append(word)
    return tuple(result)


def _all_words(identifiers: Sequence[str]) -> tuple[str, ...]:
    return tuple(word for item in identifiers for word in words(item))


def _names_session(value: Sequence[str]) -> bool:
    """These words name an authenticated session or a credential that carries one."""
    if _OTHER_SESSION.intersection(value):
        return False
    if "jwt" in value or any(word == "session" and not (number and value[number - 1] in _OTHER_KIND)
                             for number, word in enumerate(value)):
        return True
    return any(word in _CREDENTIALS and (_AUTH.intersection(value) or number and value[number - 1] in _AUTH_BEFORE)
               for number, word in enumerate(value))


def _names_credential(value: Sequence[str]) -> bool:
    """These words name a token, ticket or cookie of a kind they do not say."""
    return bool(_CREDENTIALS.intersection(value)) and not (_OTHER_SESSION | _OTHER_TOKEN).intersection(value)


def _is_session(identifier: str) -> bool:
    value = words(identifier)
    return bool(value) and value[-1] in {"session", "jwt", *_CREDENTIALS} and _names_session(value)


def _lifetime(identifier: str) -> bool:
    value = words(identifier)
    return (any(word.startswith("expir") or word in {"ttl", "lifetime", "timeout", "revoked"} for word in value)
            or "last" in value and bool(_LAST_USE.intersection(value)) or "max" in value and "age" in value)


def _session_state(identifier: str) -> bool:
    value = words(identifier)
    return _lifetime(identifier) or bool(value) and value[-1] in _CONDITIONS or value[:2] == ("logged", "in")


def _acts(name: str, scopes: Sequence[str], body: str | None) -> bool:
    """The name says that it acts on a session. ``scopes`` are its classes, namespaces and objects.

    ``body`` is the text of the function when ``name`` is its own name, and None for a call.
    """
    own, around = words(name), _all_words(scopes)
    if not own or (_OTHER_SESSION.intersection((*own, *around)) or _REPORTING.intersection(own)):
        return False
    first, known = own[0], _ACTIONS if body is None else _ACTIONS | _OWN_ACTIONS
    if scopes and {"event", "events"}.intersection(words(scopes[-1])):
        return False
    if scopes and name == scopes[-1]:
        return _is_session(name)  # A constructor or destructor of the session itself.
    if first in _DISPLAYS:
        return False
    everything = (*around, *own)
    if body is not None and _LEAVE.intersection(own):
        return not _NO_USER.intersection(word.removesuffix("s") for word in own)
    if _names_session(own) or _CREDENTIALS.intersection(own) and _names_session(everything):
        if first in {"is", "has", "check"} and _CONDITIONS.intersection(own):
            return True
        if first in _LOOKUPS:
            if "or" in own and known.intersection(own) or first in {"set", "update"} and _lifetime(name):
                return True
            noun = max(number for number, word in enumerate(own) if word in {"session", "jwt", *_CREDENTIALS})
            whole = noun == len(own) - 1 or own[noun + 1] in {"by", "for", "from"}
            return body is not None and whole and (_SEARCHES.search(body) is not None or _has_lifetime(body))
        return bool(known.intersection(own)) and (first in known or own[-1] not in _ATTRIBUTES)
    if _CREDENTIALS.intersection(own) and _names_credential(everything):
        actions = known.intersection(own)
        if first in _LOOKUPS or not actions or first not in known and own[-1] in _ATTRIBUTES:
            return False
        if actions & _CREDENTIAL_ACTIONS and not ("ticket" in own and actions == {"refresh"}):
            return True
        return body is not None and _AUTH_BODY.search(body) is not None
    if not scopes:
        return False
    holder = words(scopes[-1])
    actions = known.intersection(own)
    if holder[-1:] and holder[-1] in _PARTS or set(own) - known - _CONDITIONS - _FILLERS:
        return False
    if not _names_session(holder):
        # ``TokenService::Revoke``: a ticket's holder may be a tracker, so its own code has to say more.
        return (_names_credential(holder) and bool(actions & _CREDENTIAL_ACTIONS)
                and ("ticket" not in holder if body is None else _AUTH_BODY.search(body) is not None))
    if first in {"is", "has"}:
        return bool(_CONDITIONS.intersection(own))
    if body is None and len(own) == 1 and first in {"begin", "end"}:
        return False  # The iterators of a container of sessions.
    return bool(actions) and (_is_session(scopes[-1]) or not actions <= _HOLDER_ACTIONS)


def _phases(name: str, scopes: Sequence[str] = ()) -> frozenset[str]:
    """What a name that acts on a session does to it; every phase when the name leaves that open."""
    own = words(name)
    if scopes and name.lstrip("~") == scopes[-1]:
        return frozenset({ENDED if name.startswith("~") else CREATED})
    # ``validate_refresh_token``: there "refresh" is the kind of the token, not what is done to it.
    kind = any(pair[0] == "refresh" and pair[1] in _CREDENTIALS for pair in zip(own, own[1:]))
    said = set(own) - {"refresh"} if kind and (_ACTIONS - {"refresh"}).intersection(own) else set(own)
    if _lifetime(name) and own[0] in {"is", "has", "check", "set", "update", "reset", "extend", "refresh"}:
        return frozenset({KEPT})
    found = set()
    if (said & (_CREATE | _NEW_SECRET) or own[0] in {"set", "save", "store", "write"}
            or said & {"refresh", "renew"} and said & {"jwt", *_CREDENTIALS}):
        found.add(CREATED)
    if said & (_CHECKS | _CONDITIONS) or own[0] in _LOOKUPS and not said & (_CREATE | _END):
        found.add(KEPT)
    if said & (_END | {"reset"}):
        found.add(ENDED)
    return frozenset(found) or PHASES


def _has_lifetime(body: str) -> bool:
    return any(_lifetime(item) for item in set(_IDENTIFIER.findall(body)))


def _own_secrets(body: str) -> list[tuple[int, frozenset[str]]]:
    """Where the code gives a value to a session token of its own class: ``sessionToken = answer.at("token")``."""
    declared = {name for _, name in _DECLARED.findall(re.sub(r"\s+", " ", body))}
    return [(match.start(1), frozenset({ENDED if _EMPTY.match(body, match.end(1)) else CREATED}))
            for match in _OWN_MEMBER.finditer(body)
            if match.group(1) not in declared and words(match.group(1))[-1:] != ("session",)
            and _is_session(match.group(1))]


def _state_uses(body: str) -> list[tuple[int, frozenset[str]]]:
    """Where the code writes or tests the lifetime state of a session, sets or compares its secret, or frees it."""
    compact = re.sub(r"\s+", " ", body)
    declared = {name for kind, name in _DECLARED.findall(compact) if _is_session(kind)}
    # A variable taken from a session or from a collection of them; it may also be one member of it.
    taken = {name for pattern in (_ASSIGNED, _LOOP) for name, source in pattern.findall(compact)
             if any(_is_session(item) for item in _IDENTIFIER.findall(source))}

    found = []
    for match in _MEMBER.finditer(body):
        parts = [match.group(1), *_IDENTIFIER.findall(match.group(2))]
        if not any(item in declared or item in taken or _is_session(item) for item in parts[:-1]):
            continue
        before, last = body[max(0, match.start() - 80):match.start()], words(parts[-1])
        given, emptied = _GIVEN.match(body, match.end()), _EMPTY.match(body, match.end())
        if _session_state(parts[-1]):
            used = (_WRITTEN_OR_COMPARED.match(body, match.end())
                    or _TESTED.search(before) and not body[match.end():match.end() + 40].lstrip().startswith("("))
            phase = {KEPT}
            if given and (emptied is not None) != bool({"revoked", "invalid", "expired"}.intersection(last)):
                phase.add(ENDED)
            elif given and not _lifetime(parts[-1]):
                phase.add(CREATED)  # ``session->authenticated = true``
        else:  # The id or secret of a session: given to it, or held against what the client sent.
            used = last and last[-1] in _SECRETS and (
                given or _COMPARING_CALL.search(before) or _COMPARED.match(body, match.end())
                or _COMPARED_BEFORE.search(before))
            phase = {KEPT} if not given else {ENDED} if emptied else {CREATED}
        if used:
            found.append((match.start(), frozenset(phase)))
    for match in _RELEASED.finditer(body):
        parts = _IDENTIFIER.findall(match.group(1))
        if parts and (parts[-1] in declared or _is_session(parts[-1])):
            found.append((match.start(), frozenset({ENDED})))
    return found


def _is_http_client(body: str, constructed: re.Match[str]) -> bool:
    """The session just constructed is given a URL, headers or a body: it is the connection of a client library."""
    before = body[max(0, constructed.start() - 120):constructed.start()]
    given = re.search(r"\b(" + _IDENT + r")\s*(?:=|\()[^;{}(]*$", before)
    return given is not None and any(
        _SENDS_REQUEST.match(body, use.end())
        for use in re.compile(r"\b" + given.group(1) + r"\b").finditer(body, constructed.end()))


def _is_interface(names: Sequence[str]) -> bool:
    value = _all_words(names)
    return bool(_USER_INTERFACE.intersection(value)) or any(
        pair in {("data", "model"), ("view", "model")} for pair in zip(value, value[1:]))


def function_sites(raw: str, body: str, name: str, *, callee: Callable[[str, int], str],
                   keywords: Collection[str]) -> dict[int, frozenset[str]]:
    """Offsets in one function definition where it acts on an authenticated session, each with its phases.

    ``body`` is ``raw`` with comments and literal contents blanked, ``name`` the name as this text writes it and
    ``callee`` returns the objects and scopes of the call at an offset.
    """
    if _ANY.search(raw) is None:
        return {}
    *scopes, own = name.replace("~", "").split("::")
    if _OTHER_SESSION.intersection(_all_words((*scopes, own))):
        return {}
    opening = body.find("{") + 1
    inside = body[opening:]
    found = [(0, _phases(name.split("::")[-1], scopes))] if _acts(own, scopes, inside) else []
    if _is_interface((*scopes, own)):
        return dict(found) if _LEAVE.intersection(words(own)) and not _USER_INTERFACE.intersection(words(own)) else {}
    for match in _CALL.finditer(body, opening):
        short = match.group(1)
        if short in keywords or short == own or not (_ACTIONS | _CONDITIONS).intersection(words(short)):
            continue
        parts = _IDENTIFIER.findall(callee(body, match.start(1)))
        if _acts(short, parts[:-1], None):
            found.append((match.start(1), _phases(short, parts[:-1])))
    found.extend((match.start(), frozenset({CREATED})) for match in _CONSTRUCTED.finditer(body, opening)
                 if _is_session(match.group(1).rsplit("::", 1)[-1].strip()) and not _is_http_client(body, match))
    found.extend(_state_uses(body))
    found.extend((offset + opening - 1, phases) for offset, phases in _own_secrets(body[opening - 1:]))
    for match in re.finditer(r"\"Set-Cookie\b", raw, re.IGNORECASE):
        end = body.find(";", match.end())
        end = end if end > 0 else len(raw)
        if body[match.start()] == "\"" and _SESSION_COOKIE.search(raw, match.end(), end):
            ended = _ENDED_COOKIE.search(raw, match.end(), end)
            found.append((match.start(), frozenset({ENDED if ended else CREATED})))
    sites: dict[int, frozenset[str]] = {}
    for offset, phases in sorted(found, key=lambda item: item[0]):
        sites[offset] = sites.get(offset, frozenset()) | phases
    return sites


def type_phases(name: str, body: str) -> frozenset[str]:
    """What a named type shows about a session: it holds its lifetime, ties it to a user or acts on it."""
    value = words(name)
    if (_USER_INTERFACE | _REPORTING).intersection(value) or not (_names_session(value) or _names_credential(value)):
        return frozenset()
    inside = set(_IDENTIFIER.findall(body[body.find("{") + 1:])) - {name, "new", "delete"}
    found = {KEPT} if any(_lifetime(item) for item in inside) else set()
    if not _names_session(value):
        return frozenset(found)
    for item in inside:
        if _acts(item, (name,), None):
            found.update(_phases(item, (name,)))
    fields = [words(item) for item in inside]
    if (any(_PRINCIPALS.intersection(item) for item in fields)
            and any(item and item[-1] in _SECRETS and not _PRINCIPALS.intersection(item) for item in fields)):
        found.update({CREATED, KEPT})  # Such a type without any lifetime is what the timeout controls look for.
    return frozenset(found)


_ANY_CREDENTIAL = re.compile(r"(?i)token|sess\w*_?header|ticket|cookie|jwt|passw|pwd|credential|secret")
_SIGN_INS = frozenset({"login", "logon", "signin", "signon"})
_PROVES = frozenset({"authenticate", "reauthenticate", "reauth"})
_PASSWORDS = frozenset({"password", "passwords", "passwd", "pwd", "credential", "credentials"})
_ASKS = frozenset({"request", "acquire", "obtain", "exchange", "redeem", "claim", "fetch", "renew", "refresh", "issue",
                   "mint", "grant"})
_PROOFS = frozenset({"validate", "verify", "check", "consume", "redeem", "introspect", "decode", "decrypt", "compare",
                     "match", "matches"}) | _PROVES
_NO_SIGN_IN = _REPORTING | _DISPLAYS | frozenset({"err", "error", "errors", "mock", "test", "strength", "policy"})
_ARRIVES = frozenset({"handle", "accept", "admit", "new", "incoming", "authorize", "approve", "request"})
_CREDENTIALS_COMPARED = re.compile(r"(" + _IDENT + r")\s*(?:\(\s*\)\s*)?[!=]=\s*([\w.:>\s()-]*?" + _IDENT + r")\s*(?:\(\s*\)\s*)?[);&|?]")


def _carries_credential(identifier: str) -> bool:
    value = set(words(identifier))
    return bool(value & (_CREDENTIALS | _PASSWORDS | {"jwt"}) or {"session", "header"} <= value) and not value & (_OTHER_TOKEN | _OTHER_SESSION)


def _is_credential(identifier: str) -> bool:
    value = words(identifier)
    return bool(value) and (value[-1] in _PASSWORDS or _is_session(identifier) and value[-1] != "session")


def sign_in_sites(raw: str, body: str, name: str) -> dict[int, frozenset[str]]:
    """Offsets in one function definition where it signs somebody in or checks a credential.

    A function that only uses a token it was given (hands it on, puts it in a header, joins a service with an
    existing session token) is not such a place, nor is the interface around a sign-in.
    """
    if _ANY_CREDENTIAL.search(raw) is None:
        return {}
    *scopes, own_name = name.replace("~", "").split("::")
    own, around = words(own_name), _all_words(scopes)
    everything = (*around, *own)
    if (not own or _is_interface((*scopes, own_name)) or _OTHER_SESSION.intersection(everything)
            or not any(_carries_credential(item) for item in set(_IDENTIFIER.findall(body)))):
        return {}
    sites: dict[int, frozenset[str]] = {}
    signs = bool((_SIGN_INS | _AUTH - {"session"} | {"authed", "authenticator"}).intersection(everything))
    credential = _CREDENTIALS.intersection(own) or "jwt" in own
    first = own[0]
    given_session = any({"session", "token"} <= set(words(item))
                        for item in _IDENTIFIER.findall(body[:max(0, body.find("{"))]))
    if not (_NO_SIGN_IN.intersection(own) or "queue" in everything) and own[-1] not in _ATTRIBUTES and first not in {"is", "has"}:
        found = set()
        if _PROVES.intersection(own):
            found |= {SIGNED_IN, CHECKED}
        elif _SIGN_INS.intersection(own) and first not in _LOOKUPS and not given_session:
            found.add(SIGNED_IN)
        if credential and (signs or _names_session(everything)):
            found |= {SIGNED_IN} if _ASKS.intersection(own) else set()
            found |= {CHECKED} if _PROOFS.intersection(own) else set()
        if _PASSWORDS.intersection(own) and _PROOFS.intersection(own):
            found.add(CHECKED)
        if scopes and signs and _PROOFS.intersection(own) and not set(own) - _PROOFS - _FILLERS:
            found.add(CHECKED)
        if ({"connection", "connect", "join"}.intersection(own) and _ARRIVES.intersection(own)
                and "client" not in around):
            found.add(CHECKED)
        if found:
            sites[0] = frozenset(found)
    opening = body.find("{")
    if _SIGN_INS.intersection(everything):
        for offset, phases in _own_secrets(body[opening:]):
            if CREATED in phases:
                sites[opening + offset] = frozenset({SIGNED_IN})
    for match in _CREDENTIALS_COMPARED.finditer(body, opening + 1):
        if all(_is_credential(item) for item in (match.group(1), _IDENTIFIER.findall(match.group(2))[-1])):
            sites[match.start()] = sites.get(match.start(), frozenset()) | {CHECKED}
    return sites
