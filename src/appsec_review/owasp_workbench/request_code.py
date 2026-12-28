"""Which C/C++ functions act on a request or message that another machine sent, judged from their own text.

Access control is decided where such a message arrives: does the code check that this sender may do this, to this
object, before it changes anything? The transport does not matter. A handler of a web request, a remote procedure and
the method that carries out a game or device message all qualify, and all look alike in one respect: they are given
who sent the message, and they change something or pass the message on.

A definition counts when all of this holds:

* one of its parameters says who sent the message (a connection, peer, client, session, request or call context);
* it receives something: by its name, by the name of its class, or by a parameter that is the message;
* it changes state or passes the message on, by a call it makes;
* it uses that parameter, or its name says that somebody asked for it. A request that is carried out without a look
  at who sent it is the case the question is for, so it must not drop out.

The code of the transport itself, senders, event listeners of the user interface and reports are not such code.
"""
from __future__ import annotations

from functools import lru_cache
import re

from .session_code import words

# What each reviewed control asks about.
OPERATION, OBJECT, CLAIMED = "operation", "object", "claimed"
PHASES = frozenset({OPERATION, OBJECT, CLAIMED})
CONTROL_PHASE = {"V8.2.1": OPERATION, "V8.2.2": OBJECT, "V8.3.1": CLAIMED}
PHASE_LABELS = {OPERATION: "carrying out an operation for a remote sender",
                OBJECT: "acting for a remote sender on an object that the sender names",
                CLAIMED: "acting for a remote sender on a value that the sender claims"}

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_IDENTIFIER = re.compile(_IDENT)
_ANY = re.compile(r"(?i)conn|peer|client|session|sender|request|caller|context")

_SENDERS = frozenset({"connection", "conn", "peer", "client", "session", "sender", "requestor", "requester", "caller"})
_REQUESTS = frozenset({"request", "req", "message", "msg", "packet", "command", "cmd", "rpc"})
# ``HttpClient`` and ``DbConnection`` are what this program uses, not who uses it.
_OWN_SIDE = frozenset({"http", "https", "rest", "api", "web", "sql", "db", "database", "odbc", "redis", "mongo", "curl",
                       "ftp", "smtp", "telemetry", "render", "ui", "audio", "device", "service"})
_CONTEXTS = frozenset({"server", "call", "request", "rpc", "http", "connection", "client"})
_HANDLES = frozenset({"handle", "handler", "process", "on", "receive", "received", "recv", "execute", "exec", "dispatch",
                      "serve", "run", "do", "perform", "apply", "invoke"})
_MESSAGES = frozenset({"msg", "message", "packet", "request", "req", "rpc", "command", "cmd"})
# What the other side sends back: the receiver of an answer decides nothing about the rights of its sender.
_ANSWERS = frozenset({"response", "responses", "reply", "answer", "ack", "result", "results", "notification",
                      "notifications", "notify"})
# Something that happened to a request of this program, not the request of somebody else.
_EVENTS = frozenset({"callback", "complete", "completed", "done", "finished", "failed", "timeout", "changed", "change",
                     "disconnect", "disconnected", "error"})
# The type of a parameter that is told the outcome: this program made the request itself.
_CALLBACKS = frozenset({"callback", "handler", "fn", "functor"})
_MANAGES = frozenset({"impl", "manager", "queue", "cache", "helper", "base", "factory", "pool", "builder"})
_ASKED = frozenset({"request", "req", "command", "cmd", "rpc"})
_SENDS = frozenset({"send", "build", "create", "make", "serialize", "deserialize", "get", "is", "has", "log", "write",
                    "read", "encode", "decode", "marshal", "unmarshal", "print", "format", "init", "register", "queue",
                    "enqueue", "post", "broadcast", "notify", "sync", "replicate", "find", "to", "from", "report", "can",
                    "should", "validate", "verify", "check", "parse", "resend", "new"})
_TRANSPORT = frozenset({"connection", "conn", "socket", "peer", "channel", "transport", "stream", "listener", "tcp",
                        "udp", "tls", "ssl", "dtls", "proxy"})
_OTHER = frozenset({"telemetry", "analytics", "metrics", "profiler", "test", "tests", "mock", "stub", "event", "events",
                    "ui", "menu", "widget", "dialog", "view", "log", "logger"})
_CHANGES = frozenset({"add", "remove", "set", "delete", "erase", "update", "transfer", "drop", "give", "take", "grant",
                      "revoke", "spend", "consume", "modify", "equip", "unequip", "place", "create", "destroy", "save",
                      "store", "insert", "buy", "sell", "trade", "purchase", "activate", "deactivate", "enable",
                      "disable", "move", "pickup", "pick", "attach", "detach", "use", "unlock", "lock", "assign",
                      "change", "apply", "start", "stop", "cancel", "complete", "craft", "build", "repair", "scrap",
                      "kill", "damage", "teleport", "spawn", "despawn", "join", "leave", "invite", "kick", "ban", "mute",
                      "promote", "demote", "claim", "award", "reset", "clear", "increment", "decrement", "increase",
                      "decrease", "write", "commit", "execute", "run", "rename", "open", "close", "respec", "loot",
                      "learn", "accept", "reject", "swap", "sort", "stash", "deposit", "withdraw", "pay", "charge",
                      "redeem", "confirm", "queue", "enqueue", "toggle", "begin", "end", "exit", "enter",
                      "submit", "register", "unregister", "refund", "bet", "vote", "disconnect", "terminate", "finish",
                      "refresh", "tag", "mark", "report", "revive", "respawn", "skip", "handle", "process", "dispatch"})
_PASSES_ON = frozenset({"perform", "do", "try", "request", "on"})
# Giving the sender something of an object it named is access to that object too.
_HANDS_OUT = frozenset({"send", "reply", "respond", "download", "stream"})
_NO_CHANGE = frozenset({"log", "infraction", "warning", "warn", "trace", "assert", "telemetry", "metric", "metrics",
                        "debug", "print", "error", "string", "format", "timer", "lock", "unlock"})
_PRIVILEGED = frozenset({"admin", "administrator", "moderator", "operator", "debug", "console", "cheat", "cheats",
                         "command", "cmd", "script", "grant", "kick", "ban", "unban", "mute", "role", "roles",
                         "permission", "permissions", "privilege", "promote", "demote", "shutdown", "restart", "config",
                         "configuration", "teleport", "spawn", "developer", "dev", "gm", "god", "owner", "invite"})
_IDENTITIES = frozenset({"id", "ids", "handle", "guid", "uuid", "uid", "index", "idx", "key", "ref", "serial", "slot",
                         "username"})
_CLAIMS = frozenset({"amount", "count", "quantity", "qty", "price", "cost", "damage", "position", "location", "owner",
                     "level", "score", "rank", "role", "user", "account", "currency", "gold", "credits", "balance",
                     "reward", "experience", "xp", "health", "money", "value", "stack", "permission", "admin", "cooldown",
                     "charge", "discount"})

_CHECKS = frozenset({"validate", "verify", "check", "can", "is", "has", "may", "should", "allow", "allowed", "require",
                     "ensure", "authorize", "authorise", "authenticate", "owns", "valid"})
_RIGHTS = frozenset({"permission", "permissions", "authorized", "authorised", "authorization", "owner", "ownership",
                     "owned", "access", "privilege", "privileges", "allowed", "entitlement", "entitled"})

_CALL = re.compile(r"\b(" + _IDENT + r")\s*(?:<[^<>(){};]*>\s*)?\(")
# A body of one statement that hands everything to another handler: that one is the function to ask about.
_HANDS_OVER = re.compile(r"\{\s*(?:return\s+)?(?:[\w:]+(?:\(\s*\))?(?:\.|->))*(?:\w+::)*(?:[Hh]andle|[Pp]rocess|[Dd]ispatch)\w*"
                         r"\s*\([^;{}]*\)\s*;\s*\}\s*$")
_VALUE = re.compile(r"(?<![\w.>:])(" + _IDENT + r")((?:\s*(?:\.|->)\s*" + _IDENT + r")*)\s*(\(\s*\))?")
_DECLARED = re.compile(r"(?:\b" + _IDENT + r"(?:\s*<[^<>;(){}]*>)?|[>*&])\s*[*&]*\s*\b(" + _IDENT + r")\s*(?:=(?!=)|[;{(:])")
# The name of a type, not of a value: ``static_cast<EntityId>(...)``, ``EntityId other``, ``EntityId::None``.
_IS_TYPE = re.compile(r"\s*(?:>\s*[({]|::|(?!and\b|or\b)[A-Za-z_])")
# ``UNUSED(connection)`` and ``(void)connection`` say that the function does not look at it.
_UNUSED = re.compile(r"(?i)\b\w*(?:unused|unreferenced|ignore)\w*\s*\([^()]*\)|\(\s*void\s*\)\s*" + _IDENT)
_SCOPE = re.compile(_IDENT + r"\s*::\s*")
_KEYWORDS = frozenset({"if", "else", "for", "while", "switch", "return", "sizeof", "catch", "new", "delete", "case",
                       "this", "const", "auto", "true", "false", "nullptr", "static_cast", "reinterpret_cast"})


def _parameters(head: str) -> list[tuple[str, str]]:
    """``(type, name)`` of each parameter in the text before the body of a function."""
    opening = _parameter_list(head)
    if opening is None:
        return []
    start, end = opening
    parts, depth, begin = [], 0, start
    for number in range(start, end):
        depth += (head[number] in "(<[{") - (head[number] in ")>]}")
        if head[number] == "," and depth == 0:
            parts.append(head[begin:number])
            begin = number + 1
    parts.append(head[begin:end])
    found = []
    for part in parts:
        part = part.split("=", 1)[0].strip()
        names = _IDENTIFIER.findall(part)
        if not names or names == ["void"]:
            continue
        # A parameter without a name is one the function cannot use.
        named = len([item for item in names if item not in {"const", "struct", "class", "unsigned"}]) > 1 \
            and re.search(r"(?:[\s*&>])" + _IDENT + r"\s*(?:\[[^\]]*\])?$", part) is not None \
            and re.search(r"::\s*" + _IDENT + r"$", part) is None
        name = re.search("(" + _IDENT + r")\s*(?:\[[^\]]*\])?$", part) if named else None
        found.append((part[:name.start(1)] if name else part, name.group(1) if name else ""))
    return found


def _parameter_list(head: str) -> tuple[int, int] | None:
    """The first top-level parenthesis that is followed by the end of the head, its qualifiers or an initialiser."""
    depth, start = 0, -1
    for number, char in enumerate(head):
        if char == "(":
            if depth == 0:
                start = number + 1
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return start, number
    return None


def _is_sender(kind: str, name: str, answered: bool) -> bool:
    last = [words(item) for item in _IDENTIFIER.findall(_SCOPE.sub("", kind))]
    named = set(words(name))
    for value in last:
        if not value or _OWN_SIDE.intersection(value) and not _REQUESTS.intersection(value):
            continue
        if value[-1] in _SENDERS:
            return True
        # A request alone is as often a job of this program itself: one from outside is answered, or names its transport.
        if value[-1] in {"request", "req"} and (answered or {"http", "rpc", "web", "incoming"}.intersection(value)):
            return True
        if value[-1] in {"context", "ctx"} and _CONTEXTS.intersection(value):
            return True
        if _SENDERS.intersection(value) and value[-1] in {"id", "handle", "ptr", "ref"}:
            return True
    return bool(named & {"sender", "requester", "requestor", "caller"}
                or named & {"connection", "client", "peer"} and named & {"id", "handle", "index"})


def _directed(name: tuple[str, ...], side: str) -> bool:
    """The name says which side runs it: ``...OnServer``, ``...ToClient``."""
    return any(before in {"on", "to", "from"} and word == side for before, word in zip(name, name[1:]))


def _client_value(parts: tuple[str, ...], called: bool, *, member: bool, given: frozenset[str],
                  messages: frozenset[str]) -> str | None:
    """The identifier that names a value the sender supplied, if this expression is one."""
    if parts[0] in messages and len(parts) > 1:
        return parts[-1]
    if called:
        return None
    if parts[0] in given:
        return parts[-1] if len(parts) == 1 else None
    if member and (len(parts) == 1 or parts[0] == "this" and len(parts) == 2):
        return parts[-1]
    return None


def called_function(name: str) -> int | None:
    """0 if a function of this name decides or checks something, 1 if it changes something, None if neither."""
    said = words(name.rsplit("::", 1)[-1])
    if not said or _NO_CHANGE.intersection(said):
        return None
    if said[0] in _CHECKS or _RIGHTS.intersection(said) and said[0] not in {"set", "add"}:
        return 0
    return 1 if said[0] in _CHANGES or said[0] in _PASSES_ON and len(said) > 1 else None


@lru_cache(maxsize=1024)
def request_sites(body: str, name: str) -> dict[int, frozenset[str]]:
    """Offsets in one function definition where it acts for a remote sender, with what it shows there.

    ``body`` is the definition with comments and literal contents blanked, ``name`` its name as written there.
    """
    if _ANY.search(body) is None:
        return {}
    opening = body.find("{")
    if opening < 0:
        return {}
    *scopes, own_name = name.split("::")
    own, holder = words(own_name), words(scopes[-1]) if scopes else ()
    if not own or "~" in name or scopes and own_name == scopes[-1]:
        return {}
    around = tuple(word for item in scopes for word in words(item))
    if (own[0] in _SENDS or own[0] in {"do", "try"} and _SENDS.intersection(own[1:2])
            or _OTHER.intersection((*own, *holder)) and not _directed((*holder, *own), "server")
            or holder and holder[-1] in _TRANSPORT
            or _ANSWERS.intersection((*own, *holder)) and not _ASKED.intersection(own)
            or own[-1] in _EVENTS or _HANDS_OVER.match(body, opening) or _directed((*holder, *own), "client")):
        return {}
    parameters = _parameters(body[:opening])
    kinds = [words(item) for kind, _ in parameters for item in _IDENTIFIER.findall(_SCOPE.sub("", kind))]
    answered = any(kind and kind[-1] in {"response", "reply"} for kind in kinds)
    senders = [item for item in parameters if _is_sender(*item, answered)]
    if not senders:
        return {}
    others = [item for item in parameters if item not in senders]
    messages = frozenset(name for kind, name in parameters if name and any(
        _REQUESTS.intersection(words(item)) for item in _IDENTIFIER.findall(kind)))
    of_message = bool(holder and _MESSAGES.intersection(holder) and holder[-1] not in _MANAGES)
    own_request = (any(kind and kind[-1] in _CALLBACKS or own[0] == "request" and "callback" in kind for kind in kinds)
                   or any(_CALLBACKS.intersection(words(item)[-1:]) for _, item in parameters if item))
    if own_request or not (own[0] in _HANDLES or own[0] == "request" or messages):
        return {}
    inside = body[opening + 1:]
    asked = _ASKED.intersection((own[0], *holder[:1], *holder[-1:])) or _directed((*around, *own), "server")
    used = set(_IDENTIFIER.findall(_UNUSED.sub(" ", inside)))
    if not asked and not any(item[1] and item[1] in used for item in senders):
        return {}
    changes, handed = [], []
    for match in _CALL.finditer(body, opening + 1):
        called = words(match.group(1))
        if match.group(1) in _KEYWORDS or not called or _NO_CHANGE.intersection(called):
            continue
        if called[0] in _CHANGES or called[0] in _PASSES_ON and len(called) > 1:
            changes.append(match.start(1))
        elif called[0] in _HANDS_OUT:
            handed.append(match.start(1))
    if not changes and not handed:
        return {}
    phases = set()
    declared = {item for item in _DECLARED.findall(inside)}
    given = frozenset(item[1] for item in others if item[1])
    sites: dict[int, frozenset[str]] = {}
    for match in _VALUE.finditer(body, opening + 1):
        parts = (match.group(1), *_IDENTIFIER.findall(match.group(2)))
        called = match.group(3) is not None or body[match.end():match.end() + 1] == "("
        if parts[0] in _KEYWORDS - {"this"} or parts[0] in declared or _IS_TYPE.match(body, match.end()):
            continue
        value = _client_value(parts, called, member=of_message, given=given, messages=messages)
        if value is None or value.isupper() or re.match(r"[ksg][A-Z]|k[A-Z]", value):
            continue
        said = words(value.replace("IDs", "Ids"))
        if not said:
            continue
        found = ({OBJECT} if said[-1] in _IDENTITIES else set()) | ({CLAIMED} if _CLAIMS.intersection(said)
                                                                   and said[-1] not in _IDENTITIES else set())
        if found:
            phases |= found
            sites[match.start()] = frozenset(found)
    if not changes and OBJECT not in phases:
        return {}
    if not phases or changes and _PRIVILEGED.intersection((*own, *holder)):
        phases.add(OPERATION)
    changes = changes or handed
    result = {0: frozenset(phases)}
    for offset in (*sorted(sites)[:8], *changes[:8]):
        result.setdefault(offset, frozenset())
    return result
