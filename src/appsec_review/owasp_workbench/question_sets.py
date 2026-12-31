"""Evidence for the question sets that stand beside the normal questions of a component.

``messages``: every handler of a remote message that the program declares or registers (``message_lists``), with the
controls that have a question about it (``handler_code``). The functions that a handler calls and those that later
handle what it queued are searched for rule breaks that are only logged.
``late-read``: the functions with a recognised form that only the second reading of a file finds (``c_heads``).

These records have rows, batches and packages of their own, so what is asked without them stays the same. Whatever is
found here and can't be asked about is named, with its file and lines; nothing is left out in silence.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING, Any

from ..machine_faults import raise_machine_fault
from . import c_subjects, handler_code, request_code
from .message_lists import Definition, Handler, MessageLists, partners, value_key
from .obligations import LATE_READ, MESSAGES
from .preprocessor import Range, without_lines
from .session_code import words
from .subject_selection import C_CPP, SourceSubject, subject_language

if TYPE_CHECKING:
    from .build_files import BuildFiles
    from .evidence import EvidenceResolver

NOT_CHECKED = "not checked"
_MAX_NAMED = 20


@dataclass(frozen=True, slots=True)
class _File:
    source: Any
    owners: tuple[str, ...]
    membership: str | None
    late: tuple[SourceSubject, ...]


@dataclass(frozen=True, slots=True)
class _Text:
    """One file, read for its functions."""

    lines: tuple[str, ...]
    off: tuple[Range, ...]
    subjects: Mapping[tuple[int, int], SourceSubject]

    def raw(self, item: Definition) -> str:
        return "\n".join(self.lines[item.first - 1:item.last])


@dataclass(slots=True)
class QuestionSets:
    """The records, and what is known to stay unchecked."""

    evidence: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    # Each declared handler: ``path``, ``lines``, ``function``, ``messages``, and ``reason`` if it can't be asked about.
    handlers: list[dict[str, Any]] = field(default_factory=list)
    unread: list[dict[str, Any]] = field(default_factory=list)
    unsure: int = 0  # Places that speak of remote messages and don't say for certain what handles them.
    undefined: int = 0  # Declared messages for which no handler was found.


def question_sets(resolver: EvidenceResolver, sources: Iterable[Any], builds: BuildFiles | None,
                  evidence: Sequence[Mapping[str, Any]]) -> QuestionSets:
    """Read every C/C++ file of the reviewed source for declared handlers and for functions found late.

    ``evidence`` are the records of the normal questions: a handler they already ask an access question about isn't
    asked the same again.
    """
    return _Reader(resolver, sources, builds, evidence).read()


class _Reader:
    def __init__(self, resolver: EvidenceResolver, sources: Iterable[Any], builds: BuildFiles | None,
                 evidence: Sequence[Mapping[str, Any]]) -> None:
        self.resolver, self.builds = resolver, builds
        self.sources = sorted((item for item in sources if subject_language(item.path, item.language) == C_CPP
                               and not (builds is not None and builds.leaves_out(item.path))), key=lambda item: item.path)
        self.lists, self.files = MessageLists(), {}
        self.found = QuestionSets()
        self.text = lru_cache(maxsize=8)(self._text)
        self.asked: dict[tuple[str, int, int], set[str]] = {}
        for record in evidence:
            subject = record.get("source_subject") or {}
            if c_subjects.REMOTE_REQUEST in (subject.get("recognisers") or ()):
                self._note_asked(record["reference"]["locator"]["path"], *subject["lines"], subject["name"],
                                 record["excerpt"])

    def _note_asked(self, path: str, first: int, last: int, name: str, text: str) -> None:
        phases = {phase for item in request_code.request_sites(c_subjects.blank_excerpt(text), name).values() for phase in item}
        self.asked.setdefault((path, first, last), set()).update(
            control for control, phase in request_code.CONTROL_PHASE.items() if phase in phases)

    def _open(self, number: int) -> tuple[str, Mapping[str, Any], str, tuple[Range, ...], tuple[SourceSubject, ...],
                                          tuple[SourceSubject, ...], tuple[tuple[int, int], ...]]:
        from .evidence import workbench_text
        source = self.sources[number]
        entity = self.resolver._entity(source.identity)
        location = entity["location"]
        data = self.resolver._source(entity)
        text = workbench_text(data)
        off = self.builds.off_lines(source.path, text) if self.builds is not None else ()
        sha = location["file_sha256"]
        subjects = self.resolver._subjects(data, sha, C_CPP, off)
        late, unread = self.resolver._late_subjects(data, sha, off)
        return source.path, location, without_lines(text, off), off, subjects, late, unread

    def _text(self, number: int) -> _Text:
        _, _, text, off, subjects, late, _ = self._open(number)
        return _Text(tuple(text.splitlines()), off, {(item.first, item.last): item for item in (*subjects, *late)})

    def read(self) -> QuestionSets:
        for number, source in enumerate(self.sources):
            try:
                path, _, text, _, subjects, late, unread = self._open(number)
            except (ValueError, RecursionError) as exc:
                raise_machine_fault(exc)  # A lookup that failed through the disk is such an error too.
                self.found.gaps.append(f"{NOT_CHECKED} for declared message handlers: {source.path} can't be read "
                                       f"({type(exc).__name__})")
                continue
            self.lists.read(number, path, text)
            for item in (*subjects, *late):
                if item.kind == "type":
                    continue
                self.lists.define(number, item.name, item.first, item.last)
            self.files[number] = _File(source, tuple(self.resolver.path_owners(path).owners),
                                       self.builds.membership(path) if self.builds is not None else None,
                                       tuple(item for item in late if item.families or item.apart))
            if unread:
                self.found.unread.append({"path": path, "lines": [list(item) for item in unread]})
                places = ", ".join(f"{first}-{last}" for first, last in unread[:_MAX_NAMED])
                more = f" and {len(unread) - _MAX_NAMED} more" if len(unread) > _MAX_NAMED else ""
                self.found.gaps.append(f"{NOT_CHECKED}: {path} lines {places}{more}: the C/C++ reader can't tell what "
                                       "these blocks belong to, so nobody is asked about them")
        self._read_late()
        self._read_messages()
        self.found.evidence.sort(key=lambda item: (
            item["component_id"], item["question_set"]["name"], item["reference"]["locator"]["path"],
            item["reference"]["locator"]["lines"]))
        return self.found

    def _read_late(self) -> None:
        for number, file in self.files.items():
            for subject in file.late:
                definition = Definition(number, subject.name, subject.first, subject.last)
                if problem := self._problem(definition):
                    self.found.gaps.append(f"{NOT_CHECKED}: {self._place(definition)}: {problem}")
                    continue
                if c_subjects.REMOTE_REQUEST in subject.families:
                    self._note_asked(file.source.path, subject.first, subject.last, subject.name,
                                     self.text(number).raw(definition))
                self._add(definition, {"name": LATE_READ})

    def _problem(self, item: Definition) -> str | None:
        """Why a function can't be put into a question."""
        length = item.last - item.first + 1
        if length > self.resolver.max_source_lines:
            return f"the function has {length} lines, more than the {self.resolver.max_source_lines} of max_source_lines"
        return None if self.files[item.file].owners else "its file belongs to no component"

    def _place(self, item: Definition) -> str:
        return f"{item.name} ({self.files[item.file].source.path}:{item.first}-{item.last})"

    def _read_messages(self) -> None:
        handlers = self.lists.handlers(self._head)
        for name, path, line in self.lists.undefined:
            why = self.lists.instead.get(name, "no function that handles it was found in the reviewed source")
            self.found.gaps.append(f"{NOT_CHECKED}: message {name}, declared at {path}:{line}: {why}")
        unsure: dict[tuple[str, str], list[tuple[int, str]]] = {}
        for why, path, line, name in self.lists.unsure:
            unsure.setdefault((path, why), []).append((line, name))
        for (path, why), places in sorted(unsure.items()):
            named = ", ".join(f"{name} (line {line})" for line, name in places[:_MAX_NAMED])
            more = f" and {len(places) - _MAX_NAMED} more" if len(places) > _MAX_NAMED else ""
            self.found.gaps.append(f"{NOT_CHECKED}: handlers of possible remote messages in {path}: {named}{more}: {why}")
        self.found.undefined = len(self.lists.undefined)
        self.found.unsure = len(self.lists.unsure)
        if self.lists.own_events:
            self.found.limitations.append(f"{self.lists.own_events} places register a function for an event, and nothing "
                                          "there says that it comes from a remote sender; they get no questions of their own")
        if self.lists.to_client:
            self.found.limitations.append(f"{self.lists.to_client} declared remote messages go to a client; their handlers "
                                          "run there and get no questions of their own")
        names = {id(item): item.messages or [item.definition.name.replace("::", "_")] for item in handlers}
        steps = partners([*(name for item in names.values() for name in item), *(item[0] for item in self.lists.undefined)])
        records: dict[Definition, dict[str, Any]] = {}
        queued: dict[str, list[Handler]] = {}
        called: dict[Definition, list[Handler]] = {}
        for item in handlers:
            asks, body = self._asks(item, any(name in steps for name in names[id(item)]))
            entry = {"path": self.files[item.definition.file].source.path,
                     "lines": [item.definition.first, item.definition.last], "function": item.definition.name,
                     "messages": item.messages}
            if problem := self._problem(item.definition) or (None if asks else self._idle(item.definition, body)):
                entry["reason"] = problem
            elif asks:
                records[item.definition] = {
                    "name": MESSAGES, "asks": asks, "function": item.definition.name, "messages": names[id(item)],
                    "partner_messages": sorted({other for name in names[id(item)] for other in steps.get(name, ())}),
                    "list": {"path": item.declared[0][0], "line": item.declared[0][1]}}
            self.found.handlers.append(entry)
            for value in handler_code.queued_values(body):
                queued.setdefault(value_key(value), []).append(item)
            for scope, name in handler_code.called_functions(body):
                if (definition := self.lists.called(scope, name)) is not None:
                    called.setdefault(definition, []).append(item)
        for definition in sorted(called.keys() - {item.definition for item in handlers},
                                 key=lambda item: (item.file, item.first, item.last)):
            self._ask_rule_breaks(definition, called[definition], records, names)
        self._read_queues(queued, records, names)
        for definition, marker in sorted(records.items(), key=lambda pair: (pair[0].file, pair[0].first, pair[0].last)):
            self._add(definition, marker)

    def _head(self, item: Definition) -> str:
        return c_subjects.blank_excerpt(self.text(item.file).raw(item)).split("{", 1)[0]

    def _idle(self, item: Definition, body: str) -> str | None:
        """Why there is no question about a handler; None if the normal questions ask about it."""
        if self.asked.get((self.files[item.file].source.path, item.first, item.last)):
            return None
        return "no question fits its code" if handler_code.acts(body) else (
            "in the reviewed builds it changes and calls nothing but a log")

    def _asks(self, item: Handler, in_sequence: bool) -> tuple[dict[str, list[int]], str]:
        definition = item.definition
        raw = self.text(definition.file).raw(definition)
        body = c_subjects.blank_excerpt(raw)
        scopes = definition.name.split("::")[:-1]
        holder = words(scopes[-1]) if scopes else ()
        found = handler_code.questions(
            body, definition.name, in_sequence=in_sequence,
            message_class=item.of_list or bool(request_code._MESSAGES.intersection(holder)
                                               and holder[-1] not in request_code._MANAGES),
            asked=self.asked.get((self.files[definition.file].source.path, definition.first, definition.last), ()))
        if breaks := handler_code.rule_breaks(raw, body):
            found[handler_code.RULE_BREAK] = breaks
        return {control: _lines(raw, definition.first, offsets) for control, offsets in sorted(found.items())}, body

    def _read_queues(self, queued: Mapping[str, Sequence[Handler]], records: dict[Definition, dict[str, Any]],
                     names: Mapping[int, Sequence[str]]) -> None:
        """Ask about ignored rule breaks where the values that a handler queues are handled."""
        keys = frozenset(queued)
        for number in sorted({number for key in keys for number in self.lists.users(key)}):
            text = self.text(number)
            for first, last in sorted(text.subjects):
                if text.subjects[first, last].kind == "type":
                    continue
                definition = Definition(number, text.subjects[first, last].name, first, last)
                values = handler_code.handled_values(c_subjects.blank_excerpt(text.raw(definition)), keys, value_key)
                if values:
                    self._ask_rule_breaks(definition, [item for value in sorted(values) for item in queued[value]],
                                          records, names, values)

    def _ask_rule_breaks(self, definition: Definition, handlers: Iterable[Handler],
                         records: dict[Definition, dict[str, Any]], names: Mapping[int, Sequence[str]],
                         values: Iterable[str] = ()) -> None:
        """Ask about the ignored rule breaks of a function that does part of the work of these handlers."""
        raw = self.text(definition.file).raw(definition)
        breaks = handler_code.rule_breaks(raw, c_subjects.blank_excerpt(raw))
        if not breaks:
            return
        if definition not in records:
            if problem := self._problem(definition):
                self.found.gaps.append(f"{NOT_CHECKED} for ignored rule breaks: {self._place(definition)}, which does part "
                                       f"of the work of message handlers: {problem}")
                return
            records[definition] = {"name": MESSAGES, "asks": {}, "function": definition.name}
        marker = records[definition]
        marker["asks"][handler_code.RULE_BREAK] = _lines(raw, definition.first, breaks)
        if values:
            marker["queued_values"] = sorted(values)
        marker["messages"] = sorted({*marker.get("messages", ()), *(name for item in handlers for name in names[id(item)])})

    def _add(self, item: Definition, marker: Mapping[str, Any]) -> None:
        """One record for each component that owns the file."""
        from .evidence import _marked
        file, text = self.files[item.file], self.text(item.file)
        subject = text.subjects[item.first, item.last]
        location = self.resolver._entity(file.source.identity)["location"]
        locator = {"kind": "source", "path": file.source.path, "file_sha256": location["file_sha256"],
                   "lines": [item.first, item.last], "source_custody": location.get("producer_location")}
        for owner in file.owners:
            record = self.resolver.materialize_each(file.source.identity, component_id=owner, locators=[locator])[0]
            if record["truncated"] or (record.get("source_subject") or {}).get("complete") is not True:
                self.found.gaps.append(f"{NOT_CHECKED}: {self._place(item)}: its text can't be shown whole")
                return
            value = _marked(record, subject, text.off)
            if subject.apart:
                value["source_subject"] = {**value["source_subject"], "recognisers": {
                    **value["source_subject"]["recognisers"],
                    **{family: list(lines) for family, lines in sorted(subject.apart.items())}}}
            self.found.evidence.append({"component_id": owner, **value, "question_set": dict(marker),
                                        **({"build_membership": file.membership} if file.membership else {})})


def _lines(raw: str, first: int, offsets: Iterable[int]) -> list[int]:
    return sorted({first + raw.count("\n", 0, offset) for offset in offsets})


def _asked_places(packages: Iterable[Mapping[str, Any]]) -> Iterator[tuple[str, int, int]]:
    from .repeats import is_repeat
    for package in packages:
        for item in package["proof_obligations"]:
            if item.get("supported") or is_repeat(item):
                locator = (item.get("subject") or {}).get("locator") or {}
                if locator.get("path") and locator.get("lines"):
                    yield locator["path"], *locator["lines"]


def uncovered_handlers(handlers: Sequence[Mapping[str, Any]], packages: Iterable[Mapping[str, Any]],
                       ) -> list[dict[str, Any]]:
    """The declared handlers that no question of these packages is about, each with a reason."""
    places = set(_asked_places(packages))
    return [{**item, "reason": item.get("reason") or "the questions that fit it are not asked in this run"}
            for item in handlers if (item["path"], *item["lines"]) not in places]


def handler_gap(item: Mapping[str, Any]) -> str:
    first, last = item["lines"]
    of = f", handler of {', '.join(item['messages'])}" if item.get("messages") else ""
    return f"{NOT_CHECKED}: {item['function']} ({item['path']}:{first}-{last}){of}: {item['reason']}"
