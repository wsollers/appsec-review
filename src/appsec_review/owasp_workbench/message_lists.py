"""Which functions handle the messages that a C/C++ program says it receives, read from what the program declares.

``request_code`` judges one function by its own words, so a handler that is written differently is not noticed. A
program that receives messages also names them somewhere, and that place is recognised by its form:

* a list: several lines ``MACRO(Name)`` whose macro says that the entries are messages or which side they go to, where
  ``Name`` is a class with a handling method somewhere in the program. The last argument names the class, the ones
  before it may name its scope. In each list the method that most of its classes have is the handler;
* a registration: a function handed to a call that registers handlers;
* a ``switch`` whose cases name messages and call a handling function.

A registered or dispatched function counts only if a parameter of it says who sent the message, or the registration
itself says that the message comes over a network: many programs register handlers of their own internal messages.
Entries that go to a client are counted and not returned, because the service sends them.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
import re

from .request_code import _HANDLES, _is_sender, _parameters
from .session_code import words

SERVICE, CLIENT, UNSAID = "service", "client", "unsaid"
_MESSAGE_WORDS = frozenset({"rmi", "rpc", "msg", "message", "messages", "packet", "packets", "netmsg", "net", "network",
                            "remote", "opcode"})
_NETWORK_WORDS = frozenset({"packet", "rpc", "rmi", "net", "network", "remote", "netmsg", "opcode", "socket"})
_REGISTERS = frozenset({"register", "subscribe", "bind", "add", "set", "map", "route", "handler", "on"})
_SERVICE_SIDE, _CLIENT_SIDE = frozenset({"server", "host", "service"}), frozenset({"client", "clients", "peer", "player"})
_LEAST_ENTRIES = 3
_LOOK_BACK = 400

_LIST_LINE = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*\([ \t]*([A-Za-z_][\w:]*(?:[ \t]*,[ \t]*[\w:]+)*)[ \t]*\)[ \t]*[;,\\]*"
                        r"[ \t]*(?://[^\n]*|/\*[^\n]*)?\r?$", re.MULTILINE)
_FUNCTION_VALUE = re.compile(r"&\s*((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*)\s*[,)]")
_REGISTER_CALL = re.compile(r"\b(\w*(?:[Rr]egister|REGISTER|[Ss]ubscribe)\w*)\s*(?:<[^<>;(){}]*>\s*)?\(([^;{}()]*)\)")
_BARE_NAME = re.compile(r"(?<![\w:&.>])[A-Za-z_]\w*(?![\w:(.])")
_CASE = re.compile(r"\bcase\s+([\w:]+)\s*:\s*(?:\{\s*)?(?:return\s+|\w+\s*=\s*)?(?:\w+\s*(?:\.|->|::)\s*)*([A-Za-z_]\w*)\s*\(")
_CALLED = re.compile(r"([A-Za-z_]\w*)\s*(?:<[^;(){}]*>\s*)?\(")
_USED_VALUE = re.compile(r"(?:\bcase\s+|[!=]=\s*)((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*)\b(?!\s*\()")


@dataclass(frozen=True, slots=True)
class Definition:
    """One function definition, by the number of its file in the caller's list."""

    file: int
    name: str
    first: int
    last: int


@dataclass(slots=True)
class Handler:
    definition: Definition
    messages: list[str] = field(default_factory=list)
    declared: list[tuple[str, int]] = field(default_factory=list)  # Where the program names it: path and line.
    of_list: bool = False


@dataclass(frozen=True, slots=True)
class _Entry:
    name: str
    scope: str
    path: str
    line: int
    side: str
    macro: str


@dataclass(frozen=True, slots=True)
class _Handed:
    name: str
    path: str
    line: int
    network: bool
    file: int
    message: str


@lru_cache(maxsize=4096)
def _parts(name: str) -> tuple[str, ...]:
    return tuple(item for item in name.lower().split("_") if item) if name.isupper() else words(name)


@lru_cache(maxsize=4096)
def side_of(name: str) -> str | None:
    """Which side the entries of a list go to, by the name of its macro; None if it does not speak of messages."""
    said = _parts(name)
    for before, word in zip(said, said[1:]):
        if before in {"to", "2"} and word in _SERVICE_SIDE or before == "from" and word in _CLIENT_SIDE:
            return SERVICE
        if before in {"to", "2"} and word in _CLIENT_SIDE | {"all", "everyone"} or before == "from" and word in _SERVICE_SIDE:
            return CLIENT
    if {"c2s", "serverbound"}.intersection(said):
        return SERVICE
    if {"s2c", "clientbound"}.intersection(said):
        return CLIENT
    if not _MESSAGE_WORDS.intersection(said):
        return None
    return SERVICE if _SERVICE_SIDE.intersection(said) and not _CLIENT_SIDE.intersection(said) else UNSAID


def value_key(value: str) -> str:
    """An enumeration value by its last two names: code may write more or fewer of the scopes before them."""
    return "::".join(re.sub(r"\s+", "", value).split("::")[-2:])


class MessageLists:
    """Collects what the files of one program declare; ``handlers`` then joins it with the definitions."""

    def __init__(self) -> None:
        self._entries: list[_Entry] = []
        self._handed: list[_Handed] = []
        self._definitions: dict[str, list[Definition]] = {}
        self._users: dict[str, set[int]] = {}
        self.to_client = 0
        self.undefined: list[tuple[str, str, int]] = []  # Declared messages without a handler definition.

    def read(self, number: int, path: str, text: str) -> None:
        """Collect the declarations of one file."""
        found = [(match, side) for match in _LIST_LINE.finditer(text) if not match.group(1).islower()
                 and (side := side_of(match.group(1))) is not None]
        if len(found) >= _LEAST_ENTRIES:
            for match, side in found:
                *before, last = [item.strip() for item in match.group(2).split(",")]
                scope = "::".join(item for item in (*before, *last.split("::")[:-1]) if not item[:1].isdigit())
                self._entries.append(_Entry(last.rsplit("::", 1)[-1], scope, path,
                                            text.count("\n", 0, match.start(1)) + 1, side, match.group(1)))
        for match in _FUNCTION_VALUE.finditer(text):
            begin = max(0, match.start() - _LOOK_BACK)
            begin = max(begin, *(text.rfind(mark, begin, match.start()) + 1 for mark in ";{}"))
            calls = [_parts(item) for item in _CALLED.findall(text[begin:match.start()])]
            if any(_REGISTERS.intersection(item) for item in calls):
                self._hand(match.group(1), path, text, match.start(1), number,
                           any(_NETWORK_WORDS.intersection(item) for item in calls))
        for match in _REGISTER_CALL.finditer(text):
            network = bool(_NETWORK_WORDS.intersection(_parts(match.group(1))))
            for name in _BARE_NAME.findall(match.group(2)):
                if (said := words(name)) and said[0] in _HANDLES and len(said) > 1:
                    self._hand(name, path, text, match.start(1), number, network)
        for match in _CASE.finditer(text):
            said = words(match.group(2))
            message = [word for item in match.group(1).split("::")[-2:] for word in _parts(item)]
            if said and said[0] in _HANDLES and len(said) > 1 and _MESSAGE_WORDS.intersection(message):
                self._hand(match.group(2), path, text, match.start(1), number,
                           bool(_NETWORK_WORDS.intersection(message)), match.group(1))
        for match in _USED_VALUE.finditer(text):
            self._users.setdefault(value_key(match.group(1)), set()).add(number)

    def _hand(self, name: str, path: str, text: str, offset: int, number: int, network: bool, message: str = "") -> None:
        if "//" not in text[text.rfind("\n", 0, offset) + 1:offset]:
            self._handed.append(_Handed(re.sub(r"\s+", "", name), path, text.count("\n", 0, offset) + 1, network, number,
                                        message))

    def define(self, number: int, name: str, first: int, last: int) -> None:
        self._definitions.setdefault(name.rsplit("::", 1)[-1], []).append(Definition(number, name, first, last))

    def users(self, value: str) -> set[int]:
        """The files that compare something with this enumeration value."""
        return self._users.get(value_key(value), set())

    def called(self, scope: str, name: str) -> Definition | None:
        """The function that a call ``scope::name(`` means, if the program defines only one that fits."""
        found = self._definitions.get(name, [])
        if scope:
            # The definition may leave out a namespace that the call writes, but not the other way round.
            found = [item for item in found if item.name.split("::")[-2:-1] in ([scope], [])]
        return found[0] if len(found) == 1 else None

    def handlers(self, head_of: Callable[[Definition], str]) -> list[Handler]:
        """Every handler the program declares. ``head_of`` gives the text of a definition before its body."""
        found: dict[Definition, Handler] = {}

        def add(definition: Definition, message: str, path: str, line: int, of_list: bool) -> None:
            handler = found.setdefault(definition, Handler(definition))
            handler.of_list = handler.of_list or of_list
            if message and message not in handler.messages:
                handler.messages.append(message)
            if (path, line) not in handler.declared:
                handler.declared.append((path, line))

        of_class = self._handling_methods() if self._entries else {}
        by_list: dict[str, list[_Entry]] = {}
        for entry in self._list_entries(of_class):
            by_list.setdefault(entry.path, []).append(entry)
        undefined: dict[str, _Entry] = {}
        to_client = set()
        for entries in by_list.values():
            known = {item.name for item in entries if item.name in of_class}
            if len(known) < _LEAST_ENTRIES:
                continue
            counts = Counter(method for name in sorted(known) for method in of_class[name])
            to_client.update((item.scope, item.name) for item in entries if item.side == CLIENT)
            for entry in entries:
                if entry.side == CLIENT:
                    continue
                methods = of_class.get(entry.name)
                if not methods:
                    if entry.name not in undefined or undefined[entry.name].side == UNSAID != entry.side:
                        undefined[entry.name] = entry
                    continue
                for item in _of_scope(methods[min(methods, key=lambda name: (-counts[name], name))], entry.scope):
                    add(item, entry.name, entry.path, entry.line, True)
        for item in self._handed:
            *scopes, own = item.name.split("::")
            definitions = self._definitions.get(own, [])
            if scopes:
                definitions = [other for other in definitions if other.name.split("::")[-2:-1] == scopes[-1:]]
            else:
                definitions = [other for other in definitions if other.file == item.file] or definitions
            if len({other.file for other in definitions}) > 2:
                continue  # The name alone does not say which one is meant.
            for other in definitions:
                if item.network or any(_is_sender(*parameter, False) for parameter in _parameters(head_of(other))):
                    add(other, item.message, item.path, item.line, False)
        self.to_client = len(to_client)
        self.undefined = sorted((item.name, item.path, item.line) for item in undefined.values())
        return sorted(found.values(), key=lambda item: (item.definition.file, item.definition.first, item.definition.last))

    def _list_entries(self, of_class: Mapping[str, object]) -> list[_Entry]:
        """The entries that really are messages of a list, without those that another list sends to a client."""
        # ``Member(argument),`` in a constructor looks like an entry, but no such name has a handling method.
        macros = {item.macro for item in self._entries if item.name in of_class}
        stated = {side: {item.name for item in self._entries if item.side == side} for side in (SERVICE, CLIENT)}
        only_client = stated[CLIENT] - stated[SERVICE]
        return [item for item in self._entries if (item.macro in macros or item.macro.isupper())
                and not (item.side == UNSAID and item.name in only_client)]

    def _handling_methods(self) -> dict[str, dict[str, list[Definition]]]:
        """Class -> method -> definitions, for the methods whose name says that they handle something."""
        found: dict[str, dict[str, list[Definition]]] = {}
        for method, definitions in self._definitions.items():
            if (said := words(method)) and said[0] in _HANDLES:
                for item in definitions:
                    if "::" in item.name:
                        found.setdefault(item.name.split("::")[-2], {}).setdefault(method, []).append(item)
        return found


def _of_scope(definitions: Sequence[Definition], scope: str) -> Sequence[Definition]:
    wanted = [item for item in scope.split("::") if item]
    return [item for item in definitions if wanted and wanted[-1] in item.name.split("::")[:-2]] or definitions


# What the name of a message says about its place in a sequence.
_FIRST_STEPS = frozenset({"begin", "start", "open", "enter", "create", "reserve", "lock", "join", "activate", "enable", "add",
                          "place", "offer", "invite", "propose", "prepare", "initiate", "acquire", "attach"})
_LATER_STEPS = frozenset({"end", "stop", "finish", "close", "exit", "leave", "delete", "remove", "release", "unlock",
                          "deactivate", "disable", "cancel", "confirm", "accept", "decline", "reject", "complete", "commit",
                          "continue", "resume", "abort", "detach", "revoke"})
# These need an earlier step even if the list does not name it.
_NEEDS_EARLIER = frozenset({"end", "stop", "finish", "cancel", "confirm", "accept", "decline", "reject", "complete",
                            "commit", "continue", "resume", "abort"})
_NOISE = frozenset({"request", "req", "msg", "message", "packet", "rpc", "client", "server", "send", "net", "to", "the",
                    "handle", "on", "process", "receive", "recv"})


def _steps(name: str) -> tuple[tuple[str, ...], frozenset[str]]:
    said = [item for item in words(name) if item not in _NOISE]
    steps = _FIRST_STEPS | _LATER_STEPS
    return tuple(item for item in said if item not in steps), frozenset(steps.intersection(said))


def partners(names: Iterable[str]) -> dict[str, list[str]]:
    """For each message that is a step of a sequence, the messages of the same subject that are its other steps.

    A message whose name needs an earlier step has an entry even if no partner is declared.
    """
    groups: dict[tuple[str, ...], dict[str, frozenset[str]]] = {}
    for name in sorted(set(names)):
        stem, steps = _steps(name)
        if stem and steps:
            groups.setdefault(stem, {})[name] = steps
    found: dict[str, list[str]] = {}
    for group in groups.values():
        for name, steps in group.items():
            others = [other for other, taken in group.items() if other != name and taken != steps
                      and _FIRST_STEPS.intersection(steps | taken) and _LATER_STEPS.intersection(steps | taken)]
            if others or _NEEDS_EARLIER.intersection(steps):
                found[name] = others
    return found
