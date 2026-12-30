"""What a blind verifier is given beside the claim: source lines, the calls around the claimed functions and the route
from untrusted input, all from the accepted data of the run.

A verifier that has to look for these first uses up its turns, and one that never finds them can only say "cannot tell".
Nothing here says how sure anyone is of the claim, who made it or who else checks it.
"""
from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from appsec_review.reachability.callers import BINARY_ONLY, DIRECT, HOW, REFERENCE, THREAD, Called, Known
from appsec_review.reachability.store import short_name
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.retrieval.cpg_callers import functions_at, incoming_calls, outgoing_calls
from appsec_review.retrieval.cpg_index import alternate_cpg_shards
from appsec_review.review.asked_source import SOURCE_LINES, Lines, NextSource, facing, wants_in
from appsec_review.review.source_reads import DEFAULT_ROOM, SourceReads
from appsec_review.review.source_windows import never_shown

SOURCE_NOTES = "source_notes"
CALLS = "calls_around_the_claim"
ROUTE = "route_from_untrusted_input"
EXACT, POSSIBLE = "exact", "possible"

KnownCallers = Callable[[str, int, int, str], "Known | None"]
KnownCallees = Callable[[str, int, int, str], "Called | None"]
Place = tuple[str, int, int]

HANDED_SOURCE = 64 * 1024       # bytes of source in a request, for a verifier without a budget of its own


def handed_source_room(max_input_tokens: int) -> int:
    """Bytes of source a request may bring, so that a verifier still has room to read more.

    Code takes about two bytes per token: this is a fifth of the window. The rest of a request takes about
    two fifths of a 200,000-token window, and the last 15 percent is never filled.
    """
    return int(max_input_tokens) * 2 // 5


_CALLS_ROOM = 16 * 1024         # of all lists of callers and callees
_MAX_CALLS = 200                # read from the code graph for one function
_ESTABLISHED = frozenset((DIRECT, THREAD, BINARY_ONLY))     # a known virtual or pointer call can have more targets
_MAX_NAMES = 200                # called names of one function that are looked up
_COMMON = 40                    # a name in more files than this is not searched for callers
_AROUND = 40                    # lines before and after a claimed place that is in no function
_NOT_CALLED = frozenset("if for while switch return sizeof catch alignof decltype typeof noexcept static_assert defined "
                        "new delete throw and or not assert".split())
_NO_CODE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', re.DOTALL)
_CALLED = re.compile(r"(?<![\w$])([A-Za-z_]\w*)\s*(?:<[^<>;(){}]*>)?\s*\(")
_NONE_RECORDED = "none recorded; that does not mean that there are none"
_ROUTE_LIMIT = ("The route shows how outside input can get to this function. It does not show that the value in the claim "
                "comes from outside.")
_NO_ROUTE = "The analysis has no route from untrusted input to this place. This does not rule one out."


@dataclass(frozen=True, slots=True)
class VerifierContext:
    claimed: tuple[Mapping[str, Any], ...] = ()     # the claimed functions
    asked: tuple[Mapping[str, Any], ...] = ()       # what was named as missing in the round before
    notes: tuple[str, ...] = ()
    calls: tuple[Mapping[str, Any], ...] = ()
    route: Mapping[str, Any] | None = None

    @property
    def rows(self) -> tuple[Mapping[str, Any], ...]:
        return (*self.claimed, *self.asked)

    @property
    def identities(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(str(row["identity"]) for row in self.rows if row.get("identity")))

    @property
    def source_bytes(self) -> int:
        return _bytes(self.rows) if self.rows else 0

    @property
    def claimed_bytes(self) -> int:
        return _bytes(self.claimed) if self.claimed else 0

    def with_source(self, source: NextSource | None) -> VerifierContext:
        """For the next round: beside the claimed functions, the source that was asked for."""
        return self if source is None else replace(self, asked=source.rows, notes=source.notes)

    def task_input(self, labels: Mapping[str, str]) -> dict[str, Any]:
        """The parts of a request that have something to say. ``labels`` are what the verifier can cite, by entity."""
        return {**({SOURCE_LINES: facing(self.rows, labels)} if self.rows else {}),
                **({SOURCE_NOTES: list(self.notes)} if self.notes else {}),
                **({CALLS: [dict(item) for item in self.calls]} if self.calls else {}),
                **({ROUTE: dict(self.route)} if self.route else {})}


def claim_context(reader: SourceReads | None, core: Any, *, places: Sequence[Place], texts: Sequence[str] = (),
                  known_callers: KnownCallers | None = None, known_callees: KnownCallees | None = None,
                  reachability: Any = None, given: Lines | None = None, indexes: Sequence[str] = (),
                  room: int = DEFAULT_ROOM) -> VerifierContext:
    """The context of a claim's first round.

    ``places`` are the claimed source ranges, the most important first. ``given`` are the lines that the request holds
    already: a claimed function that is in it as a whole is not repeated.
    """
    route = _route(reachability)
    if reader is None:
        return VerifierContext(route=route)
    functions, bare = _claimed(reader, places, texts)
    held = given or {}
    rows: list[Mapping[str, Any]] = []
    notes: list[str] = []
    left = room
    wanted = [(file, first, last, focus) for file, first, last, _name, focus in functions]
    wanted += [(file, max(1, first - _AROUND), min(len(file.lines), last + _AROUND), first) for file, first, last in bare]
    for file, first, last, focus in wanted:
        needed = {line for line in range(first, last + 1) if file.lines[line - 1].strip()}
        if needed <= set(held.get(file.path, ())):
            continue
        if left < 2_000:
            notes.append(f"no room for {file.path}:{first}-{last}; read_source gives it")
            continue
        row = reader.window(file, first, last, indexes=indexes, room=min(left, DEFAULT_ROOM), focus=focus)
        rows.append(row)
        left -= _bytes(row)
    graph = _Graph(core)
    calls: list[Mapping[str, Any]] = []
    left = _CALLS_ROOM
    for file, first, last, name, _focus in functions:
        if not name:
            continue
        if left < 1_500:
            notes.append(f"no room for the callers and callees of {name}; read_source with its name gives its uses")
            continue
        entry = _calls_of(reader, graph, known_callers, known_callees, file, first, last, name, left)
        calls.append(entry)
        left -= _bytes(entry)
    return VerifierContext(tuple(rows), (), tuple(notes), tuple(calls), route)


def _claimed(reader: SourceReads, places: Sequence[Place], texts: Sequence[str]) -> tuple[list[Any], list[Any]]:
    """The functions of the claimed places and those the claim names in the same files, and the places in no function."""
    functions: dict[tuple[str, int], tuple[Any, ...]] = {}
    bare = []
    for path, first, last in places:
        file, _problem = reader.file(path)
        if file is None or not 1 <= first <= len(file.lines):
            continue
        last = min(max(first, last), len(file.lines))
        if first == 1 and last == len(file.lines):
            continue                                    # the whole file is no place
        inner = reader.enclosing(file, first)
        found = [inner] if inner is not None and inner[1] >= last else [
            item for item in reader.functions(file) if item[0] <= last and item[1] >= first]
        for item in found:
            functions.setdefault((file.path, item[0]), (file, *item, first if item[0] <= first <= item[1] else None))
        if not found:
            bare.append((file, first, last))
    near = sorted({path for path, _first, _last in places})
    for text in texts:
        for want in wants_in(text, reader, near):
            if want.kind == "function" and want.path in near and want.last is not None:
                file, _problem = reader.file(want.path)
                if file is not None:
                    functions.setdefault((file.path, want.first), (file, want.first, want.last, want.name, None))
    return list(functions.values()), bare


# -- calls ---------------------------------------------------------------------------------------------


def _calls_of(reader: SourceReads, graph: _Graph, known_callers: KnownCallers | None, known_callees: KnownCallees | None,
              file: Any, first: int, last: int, name: str, room: int) -> dict[str, Any]:
    word = short_name(name)
    callers, more = _callers(reader, graph, known_callers, file, first, last, word)
    callees, unfinished = _callees(reader, graph, known_callees, file, first, last, word)
    entry: dict[str, Any] = {"function": name, "path": file.path, "first_line": first, "last_line": last}
    for key, found, extra, share in (("callers", callers, more, room * 2 // 3), ("callees", callees, unfinished, room)):
        kept: list[dict[str, Any]] = []
        for item in found:
            if _bytes(entry) + _bytes([*kept, item]) > share - 300:
                break
            kept.append(item)
        entry[key] = kept
        said = [_NONE_RECORDED] if not found else []
        if len(kept) < len(found) or extra:
            said.append(f"{len(found) - len(kept) + extra} more are not listed" if len(found) - len(kept) + extra > 0
                        else "the list may be incomplete")
        if said:
            entry[f"{key}_note"] = "; ".join(said)
    return entry


def _callers(reader: SourceReads, graph: _Graph, known_callers: KnownCallers | None, file: Any, first: int, last: int,
             word: str) -> tuple[list[dict[str, Any]], int]:
    """The known callers, the established ones first, and how many more are known (-1: there may be more)."""
    known = known_callers(file.path, first, last, word) if known_callers is not None else None
    if known is not None and known.calls:
        found = [{"caller": call.caller, "path": call.path, "line": call.line,
                  # Whoever shows a virtual or pointer call has to say that its known target is not the only possible one.
                  "certainty": EXACT if call.certain and call.how in _ESTABLISHED else POSSIBLE,
                  "how": "its address is taken here" if call.how == REFERENCE else call.how,
                  **({"through": list(call.toward)} if call.toward else {}),
                  **({"outside_input_reaches_the_caller": True} if call.from_input else {})}
                 for call in known.calls if not never_shown(call.path)]
        return _with_text(reader, found, word), known.left_out
    calls, whole = graph.callers(file.path, file.sha256, first, last, word)
    if calls:
        return _with_text(reader, [
            {"caller": short_name(call.caller) or call.caller, "path": call.path, "line": call.line,
             "certainty": EXACT if call.rank == 0 else POSSIBLE, **({"how": call.reason} if call.reason else {})}
            for call in calls if call.path and not never_shown(call.path)], word), 0 if whole else -1
    paths = reader.named_in(word)
    if len(paths) > _COMMON:
        return [], -1
    used = re.compile(rf"(?<![\w$]){re.escape(word)}\s*\(")
    found = []
    for path in paths:
        at, _problem = reader.file(path)
        for number, text in enumerate(at.lines if at is not None else (), 1):
            if word not in text or not used.search(_NO_CODE.sub(" ", text)):
                continue
            around = reader.enclosing(at, number)
            if around is None or number == around[0] or short_name(around[2] or "") == word and _heads(at, around[0], number):
                continue                                # a declaration, or the head of a definition
            found.append({"caller": around[2] or "a function without a name", "path": path, "line": number,
                          "certainty": POSSIBLE, "how": "found by name in the source text"})
    return _with_text(reader, found, word), -1 if found or not whole else 0


def _callees(reader: SourceReads, graph: _Graph, known_callees: KnownCallees | None, file: Any, first: int, last: int,
             word: str) -> tuple[list[dict[str, Any]], int]:
    known = known_callees(file.path, first, last, word) if known_callees is not None else None
    if known is not None and (known.callees or known.open):
        named = [{"name": call.name, "path": call.path, "line": call.extent[0],
                  "certainty": EXACT if call.certain and call.how in _ESTABLISHED else POSSIBLE,
                  "how": "its address is taken here" if call.how == REFERENCE else call.how,
                  **({"called_at": call.line} if call.line is not None else {})}
                 for call in known.callees if call.path and not never_shown(call.path)]
        # A call with very many possible targets is one row, so that nobody takes its first names for all of them.
        named += [{"name": ", ".join(call.names), "certainty": POSSIBLE,
                   "how": f"{call.how}; any of {call.targets} known functions can run",
                   **({"called_at": call.line} if call.line is not None else {})} for call in known.open]
        return sorted(named, key=lambda item: item["certainty"] != EXACT), -1 if known.unresolved else 0
    found, whole = graph.callees(file.path, file.sha256, first, last, word)
    listed = [{"name": short_name(item.name) or item.name, "path": item.path, "line": item.line,
               "certainty": EXACT if item.rank == 0 else POSSIBLE, **({"how": item.reason} if item.reason else {})}
              for item in found if item.path and item.rank < 3 and not never_shown(item.path)]
    if listed:
        return listed, 0 if whole else -1
    body = _NO_CODE.sub(" ", "\n".join(file.lines[first - 1:last]))
    names = [name for name in dict.fromkeys(match[1] for match in _CALLED.finditer(body))
             if name not in _NOT_CALLED and name != word]
    for name in names[:_MAX_NAMES]:
        places = [item for item in reader.indexed(name) if item[0].path != file.path or item[1] != first]
        same = [item for item in places if item[0].path == file.path]
        same = same or (places if len(places) < 3 else [])
        if not same:
            continue                                    # the name alone does not tell which of them is called
        listed += [{"name": name, "path": at.path, "line": start, "certainty": POSSIBLE,
                    "how": "found by name in the source text"} for at, start, _last, _called in same]
    return listed, -1 if names else 0


def _heads(file: Any, first: int, line: int) -> bool:
    """Whether the line is still before the body of the function that starts at ``first``."""
    return not any("{" in text for text in file.lines[first - 1:line - 1])


def _with_text(reader: SourceReads, calls: list[dict[str, Any]], word: str) -> list[dict[str, Any]]:
    for call in calls:
        file, _problem = reader.file(call["path"])
        if file is not None and type(call["line"]) is int and 1 <= call["line"] <= len(file.lines):
            call["text"] = reader.line_text(file, call["line"], word, 240)
    return sorted(calls, key=lambda call: (call["certainty"] != EXACT, not call.get("outside_input_reaches_the_caller"),
                                           call["path"], call["line"] or 0, call["caller"]))


class _Graph:
    """The calls in the merged code graph. A lookup that can't be finished leaves its list incomplete."""

    def __init__(self, core: Any) -> None:
        self.core = core if callable(getattr(core, "run_read", None)) and hasattr(core, "indexes") else None

    def callers(self, *function: Any) -> tuple[list[Any], bool]:
        return self._read("callers", *function)

    def callees(self, *function: Any) -> tuple[list[Any], bool]:
        return self._read("callees", *function)

    def _read(self, direction: str, *function: Any) -> tuple[list[Any], bool]:
        if self.core is None or not alternate_cpg_shards(self.core):
            return [], True
        try:
            return self.core.run_read(f"{__name__}:recorded_calls", direction, *function)
        except RetrievalGap as gap:
            if getattr(gap, "outcome", "overrun") != "overrun":    # lost or stopped: that says nothing about the code
                raise
            return [], False


def recorded_calls(core: Any, direction: str, path: str, sha256: str, first: int, last: int, word: str
                   ) -> tuple[list[Any], bool]:
    """The calls of the function in the merged code graph, and whether these are all. Runs where the connections are."""
    calls: Callable[..., tuple[list[Any], bool]] = incoming_calls if direction == "callers" else outgoing_calls
    found, whole = [], True
    deadline = core.clock() + core.limits.timeout_ms / 1000
    for shard in alternate_cpg_shards(core):
        try:
            database = core._database(shard, deadline)
            database.set_progress_handler(lambda: int(core.clock() > deadline), 10_000)
            try:
                here = functions_at(database, path, sha256, first, last)
                asked = [item.identity for item in here if short_name(item.name) == word]
                if asked:
                    some, complete = calls(database, asked, _MAX_CALLS)
                    found += some
                    whole &= complete
            finally:
                database.set_progress_handler(None, 0)
        except sqlite3.OperationalError as error:
            if "interrupted" not in str(error).lower():             # only its time limit ends a lookup that way
                raise
            whole = False
        except RetrievalGap:
            whole = False
    return found, whole


# -- route ---------------------------------------------------------------------------------------------


def _route(reachability: Any) -> dict[str, Any] | None:
    """What the analysis of the builds knows about the way of outside input to the claimed place.

    ``None`` when nobody asked it. A model may have judged a step; that is only said to be possible here.
    """
    if reachability is None:
        return None
    steps = [{"function": short_name(str(step.get("name") or "")) or None, "path": step.get("path"), "line": step.get("line"),
              **({"called_at": f"{step['call_path']}:{step['call_line']}"}
                 if step.get("call_path") and step.get("call_line") else {}),
              **({"certainty": EXACT if step.get("certain") and not step.get("judged") else POSSIBLE,
                  "how": HOW.get(step["edge"], str(step["edge"]).replace("_", " "))} if step.get("edge") else {})}
             for step in reachability.path if not never_shown(str(step.get("path") or ""))]
    if not reachability.path:
        return {"known": "no", "note": _NO_ROUTE}
    hidden = len(reachability.path) - len(steps)
    root = reachability.root if isinstance(reachability.root, Mapping) else {}
    starts = root.get("source") or str(root.get("kind") or "").replace("_", " ")
    sure = not hidden and reachability.state == "reachable" and all(step.get("certainty") != POSSIBLE for step in steps)
    notes = [f"{hidden} step(s) of this route are left out here, because their files are not shown to reviewers."] if hidden else []
    notes += [] if sure else ["Not every step is established."]
    return {"known": EXACT if sure else POSSIBLE, **({"input_comes_in_at": starts} if starts else {}), "steps": steps,
            "note": " ".join([*notes, _ROUTE_LIMIT])}


def _bytes(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, default=str))


__all__ = ["CALLS", "HANDED_SOURCE", "ROUTE", "SOURCE_NOTES", "VerifierContext", "claim_context", "handed_source_room"]
