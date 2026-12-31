"""Which functions handle the messages that a C/C++ program says it receives, read from what the program declares.

``request_code`` judges one function by its own words, so a handler that is written differently is not noticed. A
program that receives messages also names them somewhere, and that place is recognised by its form:

* a list: several lines ``MACRO(Name)`` whose macro says that the entries are messages or which side they go to, where
  ``Name`` is a class with a handling method somewhere in the program. The last argument names the class, the ones
  before it may name its scope. In each list the method that most of its classes have is the handler. A
  class without that method has the one of its declared base class, if the declarations leave only one;
* a registration: a function handed to a call that registers handlers, or stored in a table under the name of a message;
* a ``switch`` whose cases name messages and call a handling function;
* a function that takes the server context of a remote procedure call.

A registered or dispatched function counts only if a parameter of it says who sent the message, or the registration
itself says that the message comes over a network: many programs register handlers of their own internal messages.
Entries that go to a client are counted and not returned, because the service sends them. A place that speaks of
messages but does not say for certain what handles them is returned by name in ``unsure``, never passed over.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
import re

from .c_subjects import _blanked, _LineNumbers
from .request_code import _HANDLES, _is_sender, _parameters
from .session_code import words

SERVICE, CLIENT, UNSAID = "service", "client", "unsaid"
_MESSAGE_WORDS = frozenset({"rmi", "rpc", "msg", "message", "messages", "packet", "packets", "netmsg", "net", "network",
                            "remote", "opcode"})
_NETWORK_WORDS = frozenset({"packet", "rpc", "rmi", "net", "network", "remote", "netmsg", "opcode", "socket"})
# What the names in a dispatch table or a ``switch`` say; an interpreter has an ``OP_ADD`` too.
_REMOTE_KEYS = _NETWORK_WORDS | {"cmsg", "c2s"}
_KEYS = _MESSAGE_WORDS | _REMOTE_KEYS | {"op"}
_CASE_KEYS = _REMOTE_KEYS - {"opcode", "net", "network", "remote", "socket"}
_DECLARES = frozenset({"declare", "define", "def", "register", "implement", "handler", "handle", "add"})
_REGISTERS = frozenset({"register", "subscribe", "bind", "add", "set", "map", "route", "handler", "on"})
_SERVICE_SIDE, _CLIENT_SIDE = frozenset({"server", "host", "service"}), frozenset({"client", "clients", "peer", "player"})
_LEAST_ENTRIES = 3
_LOOK_BACK = 400
_MOST_BASES = 32  # How many base classes are followed for one message.

_LIST_LINE = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*\([ \t]*([A-Za-z_][\w:]*(?:[ \t]*,[ \t]*[\w:]+)*)[ \t]*\)[ \t]*[;,\\]*"
                        r"[ \t]*(?://[^\n]*|/\*[^\n]*)?\r?$", re.MULTILINE)
_FUNCTION_VALUE = re.compile(r"&\s*((?:[A-Za-z_]\w*\s*::\s*)+[A-Za-z_]\w*)\s*[,)]")
_REGISTER_CALL = re.compile(r"\b(?=\w*(?:[Rr]egister|REGISTER|[Ss]ubscribe))(\w+)\s*(?:<[^<>;(){}]*>\s*)?\(([^;{}()]*)\)")
_BARE_NAME = re.compile(r"(?<![\w:&.>])[A-Za-z_]\w*(?![\w:(.])")
_CASE = re.compile(r"\bcase\s+([\w:]+)(?<!:)\s*:(?!:)\s*(?:\{\s*)?(?:return\s+|\w+\s*=\s*)?(?:\w+\s*(?:\.|->|::)\s*)*([A-Za-z_]\w*)\s*\(")
_ANY_CASE = re.compile(r"\bcase\s+([\w:]+)\s*:(?!:|\s*return\s*\")")
_VALUE = r"(&?)\s*((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)\s*"
_IN_TABLE = re.compile(r"(\{)\s*([A-Za-z_][\w:]*)\s*,\s*\{?\s*" + _VALUE + r"[,}]")
_STORED = re.compile(r"((?:\b[A-Za-z_]\w*\s*)?\[)\s*([^\[\]\n]{1,120})\]\s*=\s*" + _VALUE + r"[;,}]")
_LAMBDA = re.compile(r"\[[^\[\]]{0,200}\]\s*\(([^(){};]{0,400})\)")
_LAMBDA_TAKER = re.compile(r"(?:\b([A-Za-z_]\w*)\s*(?:<[^<>;(){}]{0,200}>\s*)?\(([^;{}()]*)|\b([A-Za-z_]\w*)\s*\[([^\[\]]*)\]\s*=\s*"
                           r"|(\{)\s*([A-Za-z_][\w:]*)\s*,\s*)$")
_REMOTE_CALL = re.compile(r"(?<![\w:])(?:::)?((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)\s*\(\s*(?:::\s*)?(?:grpc(?:_impl)?\s*::\s*)?"
                          r"(?:Callback|Generic)?ServerContext(?:Base)?\s*\*")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_CLASS = re.compile(r"\b(enum\s+)?(?:class|struct)\s([^;{}=]{1,600})\{")
_BRACE_OR_CALL = re.compile(r"[{}]|\b([A-Za-z_]\w*)\s*\(")
_WRITTEN_BY_MACRO = re.compile(r"\b([A-Z][A-Z0-9_]*)\s*\((?:\s*\w+\s*,)?\s*([A-Za-z_]\w*)\s*[,)]")
_ARGUMENTS = re.compile(r"<[^<>]*>")
_ACCESS = re.compile(r"\b(?:public|protected|private|virtual|typename)\b")
_BASE = re.compile(r"[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*")
_CALLED = re.compile(r"\b([A-Za-z_]\w*)\s*(?:<[^;(){}]*>\s*)?\(")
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
    message: str = ""
    form: str = "call"
    speaks: bool = False  # The place itself speaks of messages.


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
        self._bases: dict[str, set[tuple[str, ...]]] = {}  # Class -> the base classes that each declaration of it names.
        self._own: dict[str, set[str]] = {}  # Class -> the handling methods that its body names.
        self._by_macro: dict[str, tuple[str, int, str]] = {}  # Class -> where which macro seems to write its handler.
        self._unread: list[tuple[str, str, int, str]] = []
        self.to_client = 0
        self.own_events = 0  # Registered functions that nothing says a remote sender reaches.
        self.undefined: list[tuple[str, str, int]] = []  # Declared messages without a handler definition.
        self.instead: dict[str, str] = {}  # What the program shows for some of them.
        # Places that speak of messages and don't say for certain what handles them: why, path, line, name.
        self.unsure: list[tuple[str, str, int, str]] = []

    def read(self, number: int, path: str, text: str) -> None:
        """Collect the declarations of one file."""
        lines = _LineNumbers(text)
        found = [(match, side) for match in _LIST_LINE.finditer(text) if not match.group(1).islower()
                 and (side := side_of(match.group(1))) is not None]
        if len(found) >= _LEAST_ENTRIES:
            for match, side in found:
                *before, last = [item.strip() for item in match.group(2).split(",")]
                scope = "::".join(item for item in (*before, *last.split("::")[:-1]) if not item[:1].isdigit())
                self._entries.append(_Entry(last.rsplit("::", 1)[-1], scope, path,
                                            lines.at(match.start(1)), side, match.group(1)))
        for match in _FUNCTION_VALUE.finditer(text):
            begin = max(0, match.start() - _LOOK_BACK)
            begin = max(begin, *(text.rfind(mark, begin, match.start()) + 1 for mark in ";{}"))
            calls = [_parts(item) for item in _CALLED.findall(text[begin:match.start()])]
            if any(_REGISTERS.intersection(item) for item in calls):
                self._hand(match.group(1), path, text, match.start(1), number, lines,
                           any(_NETWORK_WORDS.intersection(item) for item in calls),
                           speaks=any(_MESSAGE_WORDS.intersection(item) for item in calls))
        for match in _REGISTER_CALL.finditer(text):
            network = bool(_NETWORK_WORDS.intersection(_parts(match.group(1))))
            for name in _BARE_NAME.findall(match.group(2)):
                if (said := words(name)) and said[0] in _HANDLES and len(said) > 1:
                    self._hand(name, path, text, match.start(1), number, lines, network, speaks=network)
        self._read_tables(number, path, text, lines)
        dispatched = set()
        for match in _CASE.finditer(text):
            said = words(match.group(2))
            message = [word for item in match.group(1).split("::")[-2:] for word in _parts(item)]
            if said and said[0] in _HANDLES and len(said) > 1 and _KEYS.intersection(message):
                dispatched.add(match.group(1))
                self._hand(match.group(2), path, text, match.start(1), number, lines,
                           bool(_REMOTE_KEYS.intersection(message)), match.group(1), "case", True)
        cases = {match.group(1): lines.at(match.start()) for match in _ANY_CASE.finditer(text)
                 if match.group(1) not in dispatched and _CASE_KEYS.intersection(_parts(match.group(1).rsplit("::", 1)[-1]))
                 and not _commented(text, match.start())}
        if dispatched or len(cases) >= _LEAST_ENTRIES:
            self._unread.extend(("cases of a switch name them, and no handling function is recognised there", path, line, name)
                                for name, line in cases.items())
        for match in _USED_VALUE.finditer(text):
            self._users.setdefault(value_key(match.group(1)), set()).add(number)

        self._read_classes(text, lines, path)

    def _read_classes(self, text: str, lines: _LineNumbers, path: str) -> None:
        blanked = _blanked(text)
        derived: dict[int, str] = {}
        for match in _CLASS.finditer(blanked):
            if match.group(1) or (declared := _bases(match.group(2))) is None:
                continue
            self._bases.setdefault(declared[0], set()).add(declared[1])
            if declared[1]:
                derived[match.end() - 1] = declared[0]
        if derived:
            within: list[str | None] = []
            for match in _BRACE_OR_CALL.finditer(blanked):
                if match.group() == "{":
                    within.append(derived.get(match.start(), within[-1] if within else None))
                elif match.group() == "}":
                    del within[-1:]
                elif within and within[-1] and (said := words(match.group(1))) and said[0] in _HANDLES:
                    self._own.setdefault(within[-1], set()).add(match.group(1))
        for match in _WRITTEN_BY_MACRO.finditer(blanked):
            if _HANDLES.intersection(_parts(match.group(1))):
                self._by_macro.setdefault(match.group(2), (path, lines.at(match.start()), match.group(1)))

    def _read_tables(self, number: int, path: str, text: str, lines: _LineNumbers) -> None:
        """Functions stored under the name of a message, handlers without a name, and remote procedure calls."""
        for match in (*_IN_TABLE.finditer(text), *_STORED.finditer(text)):
            named, key, address, function = match.groups()
            said = _said(key, named)
            handles = (words(function.rsplit("::", 1)[-1]) or ("",))[0] in _HANDLES
            if (address or handles) and not _ANSWERING.intersection(said):
                self._hand(function, path, text, match.start(4), number, lines,
                           handles and bool(_REMOTE_KEYS.intersection(said)), key.strip(), "table",
                           bool(_KEYS.intersection(said)))
        for match in _LAMBDA.finditer(text):
            begin = max(0, match.start() - _LOOK_BACK)
            taker = _LAMBDA_TAKER.search(text[begin:match.start()])
            if taker is None or _commented(text, match.start()):
                continue
            call, arguments, array, index, _, key = taker.groups()
            if call and not _REGISTERS.intersection(_parts(call)):
                continue
            said = _said(call or "", arguments or "", array or "", index or "", key or "")
            if _KEYS.intersection(said) or any(_is_sender(*item, False) for item in _parameters(f"f({match.group(1)})")):
                self._unread.append(("the handler is a function without a name", path, lines.at(match.start()),
                                     (key or index or (arguments or "").split(",")[0]).strip() or call))
        if not path.casefold().endswith((".pb.cc", ".pb.h")):
            for match in _REMOTE_CALL.finditer(text):
                name = re.sub(r"\s+", "", match.group(1))
                self._hand(name, path, text, match.start(1), number, lines, True, name.rsplit("::", 1)[-1], "remote", True)

    def _hand(self, name: str, path: str, text: str, offset: int, number: int, lines: _LineNumbers, network: bool,
              message: str = "", form: str = "call", speaks: bool = False) -> None:
        if not _commented(text, offset):
            self._handed.append(_Handed(re.sub(r"\s+", "", name), path, lines.at(offset), network, number, message, form,
                                        speaks or network))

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
        self.unsure, self.own_events = list(self._unread), 0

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
        self.instead = {}
        to_client = set()
        rest: list[_Entry] = []
        answered: dict[str, set[str]] = {}  # Message -> the scopes in which a list says what handles it, or that nothing does.
        for entries in by_list.values():
            known = {item.name for item in entries if item.name in of_class}
            if len(known) < _LEAST_ENTRIES:
                entries, unclear = self._short_list(entries, of_class)
                rest.extend(unclear)
            counts = Counter(method for name in sorted(known) for method in of_class[name])
            to_client.update((item.scope, item.name) for item in entries if item.side == CLIENT)
            for entry in entries:
                if entry.side == CLIENT:
                    continue
                answered.setdefault(entry.name, set()).add(entry.scope)
                methods = of_class.get(entry.name)
                if not methods:
                    inherited = self._inherited(entry, counts, of_class)
                    for item in inherited:
                        add(item, entry.name, entry.path, entry.line, True)
                    if inherited:
                        self.instead.pop(entry.name, None)
                        continue
                    if entry.name not in undefined or undefined[entry.name].side == UNSAID != entry.side:
                        undefined[entry.name] = entry
                    continue
                for item in _of_scope(methods[min(methods, key=lambda name: (-counts[name], name))], entry.scope):
                    add(item, entry.name, entry.path, entry.line, True)
        # A class often names its message a second time in its own header; the list that declares it has said the rest.
        self.unsure.extend(
            ("a list names them, and too few of its handlers are recognised", item.path, item.line, item.name)
            for item in rest if not any(not scope or not item.scope or scope == item.scope
                                        for scope in answered.get(item.name, ())))
        for item in self._handed:
            *scopes, own = item.name.split("::")
            definitions = self._definitions.get(own, [])
            if scopes:
                definitions = [other for other in definitions if other.name.split("::")[-2:-1] == scopes[-1:]]
            else:
                definitions = [other for other in definitions if other.file == item.file] or definitions
            if item.form == "remote":
                # A declaration has the same form; the definition is found where it is written.
                definitions = [other for other in definitions if other.file == item.file
                               and other.first <= item.line <= other.last and "ServerContext" in head_of(other)]
            problem = ("no function of that name was found in the reviewed source" if not definitions else
                       "the name fits functions in several files" if len({other.file for other in definitions}) > 2 else None)
            if problem is None:
                remote = [other for other in definitions if item.network
                          or any(_is_sender(*parameter, False) for parameter in _parameters(head_of(other)))]
                for other in remote:
                    add(other, item.message, item.path, item.line, False)
                if remote:
                    continue
                problem = "nothing says whether they come from a remote sender"
            if item.speaks and item.form != "remote":
                self.unsure.append((problem, item.path, item.line, item.name))
            elif item.form == "call":
                self.own_events += 1
        self.unsure = sorted(set(self.unsure))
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

    def _short_list(self, entries: Sequence[_Entry], of_class: Mapping[str, object]) -> tuple[list[_Entry], list[_Entry]]:
        """What a list with few known handlers still says for certain, and the rest of a list that clearly is one."""
        known = {item.macro for item in entries if item.name in of_class}
        kept = [item for item in entries if item.side == SERVICE and item.macro in known and item.macro.isupper()]
        count = Counter(item.macro for item in entries)
        return kept, [
            item for item in entries if item.side != CLIENT and item not in kept and item.macro.isupper()
            and (item.macro in known or count[item.macro] >= _LEAST_ENTRIES and _DECLARES.intersection(_parts(item.macro)))]

    def _inherited(self, entry: _Entry, counts: Counter[str],
                   of_class: Mapping[str, Mapping[str, Sequence[Definition]]]) -> Sequence[Definition]:
        """The handler that a message has from its base classes, if the declarations leave only one."""
        usual = min(counts, key=lambda name: (-counts[name], name), default="")
        found: dict[str, Sequence[Definition]] = {}
        path, line, macro = self._by_macro.get(entry.name, ("", 0, entry.macro))
        if macro != entry.macro:
            self.instead[entry.name] = f"the macro {macro} seems to write its handler at {path}:{line}"
            return ()
        certain, seen, waiting = True, {entry.name}, [(entry.name, entry.scope)]
        while waiting:
            name, scope = waiting.pop()
            if own := of_class.get(name, {}).get(usual):
                found[name] = _of_scope(own, scope)
                continue
            declared = self._bases.get(name, set())
            if name == entry.name and any(declared):
                self.instead[name] = "it has no handler of its own in the reviewed source; it may be inherited from " + (
                    ", ".join(sorted({base for bases in declared for base in bases} - {"..."})) or "a base class")
            # A class that isn't declared here, or not always with the same bases, may hold the handler itself.
            certain = certain and len(declared) == 1 and usual not in self._own.get(name, ()) and len(seen) <= _MOST_BASES
            for base in next(iter(declared), ()) if certain else ():
                *scopes, last = base.split("::")
                if last not in seen and scopes[:1] != ["std"]:
                    seen.add(last)
                    waiting.append((last, "::".join(scopes) or scope))
        definitions = next(iter(found.values()), ())
        return definitions if certain and len(found) == 1 and len({item.name for item in definitions}) == 1 else ()

    def _handling_methods(self) -> dict[str, dict[str, list[Definition]]]:
        """Class -> method -> definitions, for the methods whose name says that they handle something."""
        found: dict[str, dict[str, list[Definition]]] = {}
        for method, definitions in self._definitions.items():
            if (said := words(method)) and said[0] in _HANDLES:
                for item in definitions:
                    if "::" in item.name:
                        found.setdefault(item.name.split("::")[-2], {}).setdefault(method, []).append(item)
        return found


_ANSWERING = frozenset({"smsg", "s2c"})  # What the service sends.


def _said(*texts: str) -> set[str]:
    return {word for text in texts for name in _IDENTIFIER.findall(text) for word in _parts(name)}


def _commented(text: str, offset: int) -> bool:
    return "//" in text[text.rfind("\n", 0, offset) + 1:offset]


def _bases(head: str) -> tuple[str, tuple[str, ...]] | None:
    """The class that ``head`` declares, and its base classes; ``...`` stands for what can't be read."""
    head = re.split(r"\b(?:class|struct)\b", head)[-1]  # The ones before are template parameters.
    if head.count("<") != head.count(">"):
        return None
    while (shorter := _ARGUMENTS.sub(" ", head)) != head:
        head = shorter
    declared, colon, listed = re.sub(r"\s*::\s*", "::", head).replace("::", "\0").partition(":")
    names = [name for name in _BASE.findall(declared.replace("\0", "::")) if name != "final"]
    if not names:
        return None
    bases = [_ACCESS.sub(" ", item.replace("\0", "::")).strip().removeprefix("::") for item in listed.split(",")] if colon else []
    return names[-1].rsplit("::", 1)[-1], tuple(item if _BASE.fullmatch(item) else "..." for item in bases)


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
