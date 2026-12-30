"""What the body of a declared message handler shows, and so which controls have a question about it.

The words and the way to tell a received value are those of ``request_code``. A body only decides which questions are
worth asking: nothing here says that a check is missing. Each question names the lines that raised it.
"""
from __future__ import annotations

from collections.abc import Callable, Collection
from functools import lru_cache
import re

from . import c_subjects
from .request_code import (
    _CALL, _CHANGES, _DECLARED, _HANDS_OUT, _IDENTIFIER, _IDENTITIES, _IS_TYPE, _KEYWORDS, _NO_CHANGE, _PASSES_ON,
    _REQUESTS, _VALUE, _client_value, _is_sender, _parameters,
)
from .session_code import words

AMOUNT, RELATED, ORDER, LIMIT, TRANSACTION, ONCE = "V2.2.1", "V2.2.3", "V2.3.1", "V2.3.2", "V2.3.3", "V2.3.4"
FIELDS, OPERATION, OBJECT, RULE_BREAK = "V8.2.3", "V8.2.1", "V8.2.2", "V16.5.3"

_MAX_LINES_NAMED = 12
_QUANTITIES = frozenset({"amount", "count", "quantity", "qty", "num", "number", "total", "price", "cost", "stack", "value",
                         "balance", "money", "gold", "currency", "credits", "bid", "bet", "fee", "payment", "discount",
                         "charge", "points", "score", "xp", "experience", "size", "weight", "duration"})
_LIMITS = frozenset({"limit", "limits", "max", "maximum", "budget", "cooldown", "quota", "remaining", "capacity"})
_GIVES = frozenset({"add", "give", "grant", "award", "deposit", "refund", "credit", "reward", "create", "spawn"})
_TAKES = frozenset({"remove", "take", "spend", "consume", "withdraw", "deduct", "charge", "pay", "destroy", "subtract",
                    "debit"})
_BOTH = frozenset({"trade", "exchange", "purchase", "buy", "sell", "swap", "transfer", "craft", "scrap"})
_ONCE = frozenset({"claim", "reserve", "purchase", "redeem", "accept", "buy", "collect", "reward", "loot", "pickup"})
_ASSIGNED = re.compile(r"(?:\b[A-Za-z_]\w*(?:\([^();]*\))?\s*(?:\.|->)\s*)+[A-Za-z_]\w*\s*[-+|&]?=(?!=)\s*([^;{}]*);")
_LOGS_BADLY = frozenset({"error", "err", "warn", "warning", "infraction", "critical", "fatal", "severe", "alert", "violation",
                         "cheat", "suspicious", "security"})
_REMARKS = frozenset({"trace", "debug", "verbose", "dbg"})
_BAD_TEXT = re.compile(r"(?i)\b(?:invalid|illegal|cheat\w*|unexpected|fail(?:ed|ure)?|denied|exceed\w*|mismatch"
                       r"|out of range|tamper\w*|bogus|bad|wrong|missing|must|should(?:n't)?|cannot|can't|not)\b")
_ENDS = re.compile(r"\b(?:return|break|continue|goto|throw|co_return|abort|exit)\b")
_BRANCH = re.compile(r"\bif\s*(?:constexpr\s*)?\(|\belse\b(?!\s*if\b)")
_ELSE = re.compile(r"\s*else\b")
_ELSE_HEAD = re.compile(r"\s*else\b(?:\s*if\s*(?:constexpr\s*)?\()?")
_LOG_CALL = re.compile(r"(?:[A-Za-z_]\w*(?:\(\s*\))?\s*(?:::|\.|->)\s*)*([A-Za-z_]\w*)\s*\(")
_FLOW = re.compile(r"[{}]|\b(?:return|break|continue|goto|throw)\b|\b([A-Za-z_]\w*)\s*(?:<[^<>(){};]*>\s*)?\(")
_TYPE_BEFORE = re.compile(r"([A-Za-z_]\w*)(?:\s*<[^<>;{}]*>)?(?:\s*[*&]+\s*|\s+)$")
_QUEUE_WORDS = frozenset({"queue", "enqueue", "queued", "post", "push", "schedule", "submit", "defer", "deferred", "async",
                          "task", "job", "pending", "dispatch"})
_ENUM_VALUE = re.compile(r"(?<![\w:])((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*)\b(?!\s*[(<:&*])")
_COMPARED = re.compile(r"(?:\bcase\s+|([A-Za-z_]\w*)(?:\s*\(\s*\))?\s*[!=]=\s*)((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*)")
_KINDS = frozenset({"type", "kind", "command", "cmd", "action", "operation", "op", "event", "request", "mode", "opcode",
                    "message", "msg", "job", "task"})
_RETURNED = re.compile(r"\breturn\s*$")
# A call that only looks something up or answers a question.
_LOOKS_UP = frozenset({"get", "q", "is", "has", "find", "can", "should", "was", "are", "to", "as", "size", "count", "empty",
                       "begin", "end", "at", "contains", "min", "max", "length", "name", "data", "ptr", "getptr"})
_NAMED_CALL = re.compile(r"(?:([A-Za-z_]\w*)\s*::\s*)?([A-Za-z_]\w*)\s*\(")


def _calls(body: str, start: int) -> list[tuple[int, str, tuple[str, ...]]]:
    return [(match.start(1), match.group(1), said) for match in _CALL.finditer(body, start)
            if match.group(1) not in _KEYWORDS and (said := words(match.group(1)))]


def _changes(said: tuple[str, ...]) -> bool:
    return not _NO_CHANGE.intersection(said) and (said[0] in _CHANGES or said[0] in _PASSES_ON and len(said) > 1)


@lru_cache(maxsize=1024)
def acts(body: str) -> bool:
    """Whether a handler does anything besides logging: calls something or writes a value of something else."""
    start = body.find("{") + 1
    return any(not _NO_CHANGE.intersection(said) and not c_subjects.logging_name(name)
               and not {"unused", "unreferenced"}.intersection(said) for _, name, said in _calls(body, start)) \
        or _ASSIGNED.search(body, start) is not None


def _received(body: str, start: int, *, member: bool) -> list[tuple[int, str, tuple[str, ...]]]:
    """Offset, name and words of each value that the sender supplied, wherever the body uses one."""
    parameters = _parameters(body[:start - 1])
    given = frozenset(name for kind, name in parameters if name and not _is_sender(kind, name, False))
    messages = frozenset(name for kind, name in parameters if name and any(
        _REQUESTS.intersection(words(item)) for item in _IDENTIFIER.findall(kind)))
    declared = set(_DECLARED.findall(body[start:]))
    found = []
    for match in _VALUE.finditer(body, start):
        parts = (match.group(1), *_IDENTIFIER.findall(match.group(2)))
        if parts[0] in _KEYWORDS - {"this"} or parts[0] in declared or _IS_TYPE.match(body, match.end()):
            continue
        called = match.group(3) is not None or body[match.end():match.end() + 1] == "("
        value = _client_value(parts, called, member=member, given=given, messages=messages)
        if value is None or value.isupper() or re.match(r"[ksg][A-Z]|k[A-Z]", value) or not (
                said := words(value.replace("IDs", "Ids"))):
            continue
        found.append((match.start(), value, said))
    return found


def questions(body: str, name: str, *, message_class: bool, in_sequence: bool,
              asked: Collection[str] = ()) -> dict[str, list[int]]:
    """The controls that have a question about this handler, each with the offsets that raise it.

    ``body`` is the definition with comments and literals blanked. ``message_class`` says that the class of the method
    is the message, so its members are what the sender sent. ``asked`` are the access controls already asked about it.
    """
    start = body.find("{") + 1
    if not start or not acts(body):
        return {}
    received = _received(body, start, member=message_class)
    calls = _calls(body, start)
    changing = [offset for offset, _, said in calls if _changes(said)]
    amounts: dict[str, int] = {}
    objects: dict[str, int] = {}
    for offset, value, said in received:
        if said[-1] in _IDENTITIES:
            objects.setdefault(value, offset)
        elif _QUANTITIES.intersection(said) and said[0] not in {"is", "has"}:
            amounts.setdefault(value, offset)
    found: dict[str, list[int]] = {}
    if amounts:
        found[AMOUNT] = sorted(amounts.values())
    if len(amounts) > 1 or changing and len(objects) > 1:
        found[RELATED] = sorted((*amounts.values(), *objects.values()))
    if in_sequence:
        found[ORDER] = changing or [offset for offset, _, _ in calls] or [0]
    limits = [match.start() for match in _IDENTIFIER.finditer(body, start)
              if len(said := words(match.group())) > 1 and _LIMITS.intersection(said)
              and not {"numeric", "path"}.intersection(said)]
    if limits and changing:
        found[LIMIT] = limits
    own = frozenset(words(name.replace("::", "_")))
    gives = [offset for offset, _, said in calls if said[0] in _GIVES and not _NO_CHANGE.intersection(said)]
    takes = [offset for offset, _, said in calls if said[0] in _TAKES and not _NO_CHANGE.intersection(said)]
    both = [offset for offset, _, said in calls if _BOTH.intersection(said[:2]) and _changes(said)]
    if gives and takes or both and _BOTH.intersection(own):
        found[TRANSACTION] = sorted({*gives, *takes, *both})
    once = [offset for offset, _, said in calls if said[0] in _ONCE]
    if changing and (once or _ONCE.intersection(own)):
        found[ONCE] = once or changing
    fields = _fields_set(body, start, calls, {offset for offset, _, _ in received})
    if len(fields) > 1:
        found[FIELDS] = fields
    if objects and OBJECT not in asked:
        found[OBJECT] = sorted(objects.values())
    elif not objects and not asked:
        found[OPERATION] = changing or [offset for offset, _, said in calls if said[0] in _HANDS_OUT] or [0]
    return {control: offsets[:_MAX_LINES_NAMED] for control, offsets in found.items()}


def _fields_set(body: str, start: int, calls: list[tuple[int, str, tuple[str, ...]]], places: set[int]) -> list[int]:
    """Where a received value is written into something, by an assignment or a setting call."""
    found = [match.start() for match in _ASSIGNED.finditer(body, start)
             if any(match.start(1) <= offset < match.end(1) for offset in places)]
    for offset, called, said in calls:
        if said[0] in {"set", "assign", "write"} and len(said) > 1:
            opening = body.find("(", offset + len(called))
            closing = _closing(body, opening)
            if any(opening < place < closing for place in places):
                found.append(offset)
    return sorted(found)


def _closing(body: str, opening: int, pair: str = "()") -> int:
    depth = 0
    for offset in range(opening, len(body)):
        depth += (body[offset] == pair[0]) - (body[offset] == pair[1])
        if depth == 0:
            return offset
    return len(body)


def rule_breaks(raw: str, body: str) -> list[int]:
    """Offsets of the branches in which the function only logs a problem and after which it goes on changing something.

    ``raw`` is the text of the definition and ``body`` the same text with comments and literals blanked.
    """
    found = []
    for match in _BRANCH.finditer(body, body.find("{") + 1):
        at = _closing(body, match.end() - 1) + 1 if match.group().endswith("(") else match.end()
        while at < len(body) and body[at].isspace():
            at += 1
        if at >= len(body):
            break
        if body[at] == "{":
            begin, end = at + 1, _closing(body, at, "{}")
        else:
            begin, end = at, body.find(";", at)
            if end < 0:
                break
        if (_only_logs(body[begin:end], raw[begin:end]) and _ELSE.match(body, end + 1) is None
                and _goes_on(body, end + 1)):
            found.append(match.start())
    return found


def _only_logs(inside: str, raw: str) -> bool:
    if "{" in inside or _ENDS.search(inside):
        return False
    serious, at = False, 0
    while at < len(inside):
        if inside[at].isspace() or inside[at] == ";":
            at += 1
            continue
        match = _LOG_CALL.match(inside, at)
        if match is None:
            return False
        said = frozenset(words(match.group(1)))
        if not (c_subjects.logging_name(match.group(1)) or {"log", "infraction", "warning", "warn"}.intersection(said)
                or "assert" in match.group(1).lower()):  # A released program goes on after an assertion.
            return False
        end = _closing(inside, match.end() - 1)
        level = said | frozenset(words(re.split(r"[,)]", inside[match.end():end + 1], maxsplit=1)[0]))
        if level & _REMARKS:
            return False
        serious = serious or bool(level & _LOGS_BADLY) or _BAD_TEXT.search(raw, match.end(), end) is not None
        at = end + 1
    return serious


def _does_something(body: str, call: re.Match[str]) -> bool:
    """Whether this call is more than a question, a log entry or the declaration of a variable."""
    name = call.group(1)
    if name in _KEYWORDS or c_subjects.logging_name(name) or "assert" in name.lower() or not (said := words(name)):
        return False
    declares = _TYPE_BEFORE.search(body, max(0, call.start() - 80), call.start())
    return (said[0] not in _LOOKS_UP and not _NO_CHANGE.intersection(said)
            and (declares is None or declares.group(1) in _KEYWORDS | {"co_await", "throw", "and", "or", "not"}))


def _goes_on(body: str, at: int) -> bool:
    """Whether a call that does something can run after this place, before the code leaves the block, loop or function."""
    depth = 0
    while (match := _FLOW.search(body, at)) is not None:
        at = match.end()
        text = match.group()
        if text == "{":
            depth += 1
        elif text == "}":
            # Behind the branch this place is in, the other branches do not run.
            at, depth = (_behind_else(body, at), 0) if depth == 0 else (at, depth - 1)
        elif match.group(1):
            if _does_something(body, match):
                return True
        elif depth == 0:
            return False
    return False


def _behind_else(body: str, at: int) -> int:
    while (match := _ELSE_HEAD.match(body, at)) is not None:
        at = _closing(body, match.end() - 1) + 1 if match.group().endswith("(") else match.end()
        opening = len(body) - len(body[at:].lstrip())
        if opening >= len(body):
            return len(body)
        end = _closing(body, opening, "{}") if body[opening] == "{" else body.find(";", opening)
        at = len(body) if end < 0 else end + 1
    return at


def queued_values(body: str) -> frozenset[str]:
    """The enumeration values that a handler names, if it queues work: what handles them there is part of the handler."""
    start = body.find("{") + 1
    if not start or not any(_QUEUE_WORDS.intersection(said) for _, _, said in _calls(body, start)):
        return frozenset()
    compared = {match.start(2) for match in _COMPARED.finditer(body, start)}
    return frozenset(re.sub(r"\s+", "", match.group(1)) for match in _ENUM_VALUE.finditer(body, start)
                     if match.start(1) not in compared and not _RETURNED.search(body, start, match.start(1)))


def handled_values(body: str, keys: Collection[str], key_of: Callable[[str], str]) -> set[str]:
    """Which of these enumeration values a function has a ``case`` for, or compares the kind of something with."""
    return {key for match in _COMPARED.finditer(body) if (key := key_of(match.group(2))) in keys
            and (match.group(1) is None or _KINDS.intersection(words(match.group(1))[-1:]))}


def called_functions(body: str) -> list[tuple[str, str]]:
    """Scope and name of each function that the body calls."""
    return sorted({(match.group(1) or "", match.group(2)) for match in _NAMED_CALL.finditer(body, body.find("{") + 1)
                   if match.group(2) not in _KEYWORDS})
