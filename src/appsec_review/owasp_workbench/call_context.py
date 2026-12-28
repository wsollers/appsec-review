"""Direct callers of the asked functions, taken from the accepted code graph as bounded context.

Some controls cannot be answered from the asked function alone: whether an error stops an operation is decided by
the function that called it. The code graph knows that caller by symbol identity, also for methods and overloads
whose name in the text says nothing. A caller found here is context for its question and never its subject: the
answer still needs evidence of the asked function itself, and a link the graph only calls possible is labelled so.
Callers that exist but are not sent, and questions the graph cannot answer, are counted as gaps.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
import json
import re
import sqlite3
from typing import Any

from appsec_review.graph.contract import Dispatch, Family
from appsec_review.retrieval._query_work import read_packed
from appsec_review.retrieval.graph import _short_name
from appsec_review.storage import canonical_json

from . import c_subjects
from .build_files import NOT_COMPILED

# Controls whose reviewed procedure asks for the callers of the asked function.
CALLER_CONTROLS = frozenset({"V16.3.4", "V16.5.1", "V16.5.3"})
MAX_FUNCTIONS = 3  # per question
MAX_BYTES = 16_000  # of their evidence records, per question
_MAX_CALLS = 400  # calls of one function read from one index part
_MAX_READ = 12  # callers opened for one question before the rest is only counted
RULE = ("The linked functions call the function a question asks about. They are context for its prerequisites and "
        "never the assessed subject: an answer needs evidence of the asked function itself. A link marked `possible` "
        "is not an established call.")

_LISTED = "IN (SELECT value FROM json_each(?))"
_UNNAMED = re.compile(r"\((?:unnamed|anonymous)[^()]*\)(?:::)?")
_RESOLVED_INDIRECT = frozenset({Dispatch.VIRTUAL_RESOLVED.value, Dispatch.FUNCTION_POINTER_RESOLVED.value})


@dataclass
class _Cause:
    text: str
    functions: set[str] = field(default_factory=set)
    callers: set[Any] = field(default_factory=set)
    places: set[tuple[str, str]] = field(default_factory=set)


_CAUSES = {
    "no_graph": "the accepted code graph holds no call facts; {functions} asked function(s) were sent without their "
                "callers",
    "no_symbol": "the accepted code graph has no function at the place of {functions} asked function(s); they were "
                 "sent without their callers",
    "no_caller": "the accepted code graph records no direct caller of {functions} asked function(s); indirect calls "
                 "and callers outside the recorded builds are not excluded",
    "unfinished": "the lookup of the callers of {functions} asked function(s) did not finish; they were sent without "
                  "their callers",
    "bound": "{callers} caller(s) of {functions} asked function(s) are over the bound of "
             f"{MAX_FUNCTIONS} functions and {MAX_BYTES} bytes per question and were not sent",
    "calls": f"the accepted code graph records more than {_MAX_CALLS} calls of {{functions}} asked function(s); the "
             "rest of these calls were not looked at",
    "component": "{callers} caller(s) of {functions} asked function(s) belong to another component and were not sent",
    "source": "{callers} caller(s) of {functions} asked function(s) have no readable, complete function in accepted "
              "first-party source within the line limit and were not sent",
}


class CallContext:
    """Adds the callers of a package's questions. Opens the code graph only when a question needs it."""

    def __init__(self, open_resolver: Callable[[], Any], evidence: Iterable[Mapping[str, Any]], *,
                 not_in_builds: Iterable[str] = ()):
        self._open, self._evidence, self._resolver = open_resolver, evidence, None
        self._not_in_builds = tuple(not_in_builds)
        self._databases: list[sqlite3.Connection] = []
        self._deadline = 0.0
        self._found: dict[tuple[str, str], tuple[list[tuple[dict[str, Any], dict[str, Any]]], list[Any]]] = {}
        self._causes = {name: _Cause(text) for name, text in _CAUSES.items()}

    def attach(self, package: dict[str, Any]) -> None:
        """Add ``call_context`` and the linked records to a package that needs them; leave any other as it is."""
        control = package["control"]["id"]
        if control not in CALLER_CONTROLS:
            return
        component_id = str(package["component"]["component_id"])
        records = {record.get("evidence_id"): record for record in package["evidence_references"]}
        links: dict[str, dict[str, Any]] = {}
        added: dict[str, dict[str, Any]] = {}
        for item in package["proof_obligations"]:
            if not item.get("supported"):
                continue
            primary = next((records[identity] for identity in item["evidence_ids"]
                            if _function(records.get(identity))), None)
            if primary is None:
                continue
            found, missing = self._callers(primary, component_id)
            for name, callers in missing:
                cause = self._causes[name]
                cause.functions.add(primary["evidence_id"])
                cause.callers.update(callers)
                cause.places.add((component_id, control))
            for record, link in found:
                links.setdefault(canonical_json(link).decode(), link)
                if record["evidence_id"] not in records:
                    added[record["evidence_id"]] = record
        if not links:
            return
        package["call_context"] = {"rule": RULE, "links": list(links.values())}
        package["evidence_references"] = [*package["evidence_references"], *added.values()]
        package["expansion_identities"] = sorted({
            *package.get("expansion_identities", ()),
            *(record["reference"]["source_identity"] for record in added.values())})

    def gaps(self) -> dict[str, set[tuple[str, str]]]:
        """One counted gap per cause, with the components and controls it concerns."""
        return {"caller context: " + cause.text.format(
                    functions=len(cause.functions), callers=len(cause.callers)): cause.places
                for cause in self._causes.values() if cause.functions}

    def close(self) -> None:
        for database in self._databases:
            database.close()
        self._databases = []
        core = getattr(self._resolver, "core", None)
        if callable(getattr(core, "close", None)):
            core.close()
        self._resolver = None

    def _start(self) -> None:
        if self._resolver is not None:
            return
        self._resolver = self._open()
        core = self._resolver.core
        for shard in core.indexes.get("graph", ()):
            if (shard.get("producer") or {}).get("family") == Family.CALL_SITE.value:
                database = core._database(shard, core.clock() + core.limits.timeout_ms / 1000)
                # One connection serves every question; each lookup gets its own deadline.
                database.set_progress_handler(lambda: int(core.clock() > self._deadline), 10_000)
                self._databases.append(database)
        self._files = {_spelling(item.path): item for item in self._resolver.scope.source_files}
        self._records = {(item.get("component_id"), item["evidence_id"]): item for item in self._evidence
                         if item.get("evidence_id")}
        # Files left out of the evidence can still hold callers; those keep their label.
        self._membership = {**dict.fromkeys(self._not_in_builds, NOT_COMPILED),
                            **{item["reference"]["locator"]["path"]: item["build_membership"]
                               for item in self._records.values() if item.get("build_membership")
                               and "path" in item["reference"]["locator"]}}

    def _callers(self, primary: Mapping[str, Any], component_id: str):
        key = (component_id, primary["evidence_id"])
        if key not in self._found:
            self._start()
            core = self._resolver.core
            self._deadline = core.clock() + core.limits.timeout_ms / 1000
            try:
                self._found[key] = self._look_up(primary, component_id)
            except sqlite3.OperationalError as exc:
                if "interrupted" not in str(exc):
                    raise
                self._found[key] = [], [("unfinished", ())]
        return self._found[key]

    def _look_up(self, primary: Mapping[str, Any], component_id: str):
        if not self._databases:
            return [], [("no_graph", ())]
        symbols = self._symbols(primary)
        if not symbols:
            return [], [("no_symbol", ())]
        calls, complete = self._calls(symbols)
        own = primary["reference"]["locator"]
        links, missing, used, opened = [], {}, 0, set()
        # Established calls come first, and one of each caller before its second.
        for call in sorted(calls, key=lambda item: (bool(item["reason"]), item["path"] or "", item["line"] or 0,
                                                    item["caller"])):
            named = (call["path"], call["caller"])
            function = None
            if len(opened) < _MAX_READ or named in {item[3] for item in opened}:
                cause, record, function = self._record(call, component_id)
                if function is not None:
                    path, first, last = function
                    if path == own["path"] and [first, last] == own["lines"]:
                        continue  # The function calls itself.
                    if (*function, named) in opened:
                        continue
                    opened.add((*function, named))
                if record is None and not cause:
                    continue
                if record is None:
                    missing.setdefault(cause, set()).add(function or named)
                    continue
                size = len(canonical_json(record))
                if len(links) < MAX_FUNCTIONS and used + size <= MAX_BYTES:
                    used += size
                    links.append((record, {
                        "evidence_id": record["evidence_id"], "primary_evidence_id": primary["evidence_id"],
                        "relation": "caller", "match": "possible" if call["reason"] else "exact",
                        **({"reason": call["reason"]} if call["reason"] else {}),
                        **({"call_line": call["line"]} if call["sited"] else {})}))
                    continue
            missing.setdefault("bound", set()).add(function or named)
        gaps: list[Any] = [(cause, tuple((component_id, item) for item in callers))
                           for cause, callers in sorted(missing.items())]
        if not complete:
            gaps.append(("calls", ()))
        if not links and not gaps:
            gaps.append(("no_caller", ()))
        return links, gaps

    def _symbols(self, primary: Mapping[str, Any]) -> dict[str, str | None]:
        """The graph identities of the asked function, each with the reason it is only a possible match, if any."""
        locator = primary["reference"]["locator"]
        first, last = locator["lines"]
        name = primary["source_subject"]["name"]
        short = _short(name)
        columns = "e.identity, e.name, l.path"
        found = []
        for database in self._databases:
            found += read_packed(database, columns,
                                 "locations l CROSS JOIN entities e ON e.identity=l.entity_id WHERE l.path=? AND "
                                 "e.kind='symbol' AND l.file_sha256=? AND l.start_line BETWEEN ? AND ?",
                                 (locator["path"], locator["file_sha256"], first, last))
        if not found:
            # Windows debug information does not keep the case or the slashes of a path.
            names = json.dumps(sorted({short, name, f"(unnamed namespace)::{short}"}))
            for database in self._databases:
                found += [row for row in read_packed(
                    database, columns, f"entities e JOIN locations l ON l.entity_id=e.identity WHERE e.name {_LISTED} "
                    "AND +e.kind='symbol' AND l.file_sha256=? AND l.start_line BETWEEN ? AND ?",
                    (names, locator["file_sha256"], first, last)) if _spelling(row[2]) == _spelling(locator["path"])]
        symbols: dict[str, str | None] = {row[0]: None for row in found if _short(row[1]) == short}
        return {**self._partners(symbols), **symbols}

    def _partners(self, symbols: Iterable[str]) -> dict[str, str | None]:
        listed, joined = json.dumps(sorted(symbols)), {}
        for database in self._databases:
            for source, target, exact in read_packed(
                    database, "source_id, target_id, exact",
                    f"relations WHERE kind='SAME_AS' AND (source_id {_LISTED} OR target_id {_LISTED})",
                    (listed, listed)):
                for identity in (source, target):
                    if exact or identity not in joined:
                        joined[identity] = None if exact else "the called function was matched by name"
        return joined

    def _calls(self, symbols: Mapping[str, str | None]) -> tuple[list[dict[str, Any]], bool]:
        listed, complete = json.dumps(sorted(symbols)), True
        calls: dict[str, dict[str, Any]] = {}
        for database in self._databases:
            rows = read_packed(
                database, "r.source_id, r.target_id, r.exact, r.ambiguity, l.path, l.file_sha256, l.start_line, "
                "l.ambiguous, json_extract(e.payload_json, '$.result.callee.dispatch') || '', "
                "json_extract(e.payload_json, '$.result.callee.candidate_count')",
                f"(SELECT source_id, target_id, exact, ambiguity FROM relations WHERE kind='CALLS' AND target_id "
                f"{_LISTED} ORDER BY exact DESC, source_id, target_id LIMIT ?) r "
                "LEFT JOIN locations l ON l.entity_id=r.source_id LEFT JOIN entities e ON e.identity=r.source_id",
                (listed, _MAX_CALLS + 1))
            complete &= len(rows) <= _MAX_CALLS
            for site, target, exact, ambiguity, path, sha256, line, ambiguous, dispatch, candidates in rows:
                reason = symbols[target]
                if not exact:
                    reason = ambiguity or "the code graph does not establish this call"
                elif dispatch in _RESOLVED_INDIRECT and (candidates or 0) > 1:
                    reason = f"an indirect call with {candidates} possible targets"
                elif ambiguous:
                    reason = "the code graph knows the place of this call only approximately"
                known = calls.get(site)
                if known is None or known["reason"] and not reason:
                    calls[site] = {"reason": reason, "path": path, "sha256": sha256, "line": line, "caller": "",
                                   "sited": path is not None, "approximate": bool(ambiguous)}
        self._name_callers(calls)
        return list(calls.values()), complete

    def _name_callers(self, calls: Mapping[str, dict[str, Any]]) -> None:
        """The name of each caller; its own place stands in for a call that has none."""
        owners: dict[str, list[str]] = {}
        for database in self._databases:
            for site, caller in read_packed(database, "target_id, source_id",
                                            f"relations WHERE kind='CONTAINS' AND target_id {_LISTED}",
                                            (json.dumps(sorted(calls)),)):
                owners.setdefault(site, []).append(caller)
        wanted = {caller for values in owners.values() for caller in values}
        partners: dict[str, set[str]] = {}
        unplaced = {caller for site, values in owners.items() if not calls[site]["sited"] for caller in values}
        listed = json.dumps(sorted(unplaced))
        for database in self._databases if unplaced else ():
            for source, target in read_packed(
                    database, "source_id, target_id",
                    f"relations WHERE kind='SAME_AS' AND (source_id {_LISTED} OR target_id {_LISTED})",
                    (listed, listed)):
                partners.setdefault(source, set()).add(target)
                partners.setdefault(target, set()).add(source)
        entities: dict[str, list[Any]] = {}
        for database in self._databases:
            for identity, *row in read_packed(
                    database, "e.identity, e.name, l.path, l.file_sha256, l.start_line",
                    f"entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE e.identity {_LISTED}",
                    (json.dumps(sorted(wanted.union(*partners.values()))),)):
                if identity not in entities or row[1]:
                    entities[identity] = row
        for site, values in owners.items():
            call = calls[site]
            caller = min(values)
            if caller in entities:
                call["caller"] = _short(entities[caller][0])
            if not call["sited"]:
                place = next((entities[item] for item in (caller, *sorted(partners.get(caller, ())))
                              if item in entities and entities[item][1]), None)
                if place is not None:
                    _, call["path"], call["sha256"], call["line"] = place

    def _record(self, call: Mapping[str, Any], component_id: str):
        """``(cause, record, function)`` of a call: the accepted source of the smallest function around it."""
        resolver = self._resolver
        file = self._files.get(_spelling(call["path"])) if call["path"] and call["line"] else None
        if file is None or not resolver._is_first_party(file.path):
            return "source", None, None
        entity = resolver._entity(file.identity)
        location = entity["location"]
        if location["file_sha256"] != call["sha256"]:
            return "source", None, None
        try:
            if resolver._component(entity, component_id) != component_id:
                return "component", None, None
        except ValueError:
            return "component", None, None
        try:
            subjects = resolver._subjects(resolver._source(entity), location["file_sha256"], c_subjects.LANGUAGE)
        except (SyntaxError, ValueError, RecursionError):
            return "source", None, None
        around = [item for item in subjects if item.kind == "function" and item.first <= call["line"] <= item.last
                  and (call["sited"] or _short(item.name) == call["caller"])]
        if not around:
            # An approximate place outside every function is a declaration or another mention, not a caller.
            return "" if call["approximate"] else "source", None, None
        subject = min(around, key=lambda item: (item.last - item.first, item.first))
        function = (file.path, subject.first, subject.last)
        if subject.last - subject.first >= resolver.max_source_lines:
            return "source", None, function
        record = resolver.materialize(file.identity, component_id=component_id, locator={
            "kind": "source", "path": location["path"], "file_sha256": location["file_sha256"],
            "lines": [subject.first, subject.last], "source_custody": location.get("producer_location")})
        if not _function(record) or record["truncated"]:
            return "source", None, function
        known = self._records.get((component_id, record["evidence_id"]))
        if known is None:
            membership = self._membership.get(file.path)
            known = {**record, "component_id": component_id,
                     **({"build_membership": membership} if membership else {})}
        return "", dict(known), function


def exact_link(context: Mapping[str, Any] | None, primary: Mapping[str, Any],
               resolved: Mapping[str, Any]) -> dict[str, Any] | None:
    """The prerequisite binding of a cited record the graph links to the asked function; None for a possible link."""
    for link in (context or {}).get("links", ()):
        if (link["match"] == "exact" and link["evidence_id"] == resolved.get("evidence_id")
                and link["primary_evidence_id"] == primary.get("evidence_id")):
            return {"kind": link["relation"], "basis": "code_graph_call; the prerequisite remains analyst_assessed",
                    "primary": dict(primary["reference"]), "context": dict(resolved["reference"]),
                    **({"call_line": link["call_line"]} if "call_line" in link else {})}
    return None


def keep_links(value: Mapping[str, Any], *, primaries: Iterable[str], records: Iterable[str]) -> dict[str, Any]:
    """``value`` with only the links between these questions' own evidence and these records."""
    context = value.get("call_context")
    if context is None:
        return dict(value)
    primaries, records = set(primaries), set(records)
    links = [link for link in context["links"]
             if link["primary_evidence_id"] in primaries and link["evidence_id"] in records]
    kept = {key: item for key, item in value.items() if key != "call_context"}
    return {**kept, "call_context": {**context, "links": links}} if links else kept


def _function(record: Mapping[str, Any] | None) -> bool:
    subject = (record or {}).get("source_subject") or {}
    return (subject.get("kind") == "function" and subject.get("language") == c_subjects.LANGUAGE
            and subject.get("complete") is True)


def _short(name: str) -> str:
    return _short_name(_UNNAMED.sub("", name))


def _spelling(path: str) -> str:
    return path.replace("\\", "/").casefold()
