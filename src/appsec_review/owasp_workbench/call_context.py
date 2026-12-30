"""Direct callers of the asked functions, taken from the accepted code graph as bounded context.

Some controls cannot be answered from the asked function alone: whether an error stops an operation is decided by
the function that called it. The code graph knows that caller by symbol identity, also for methods and overloads
whose name in the text says nothing. A caller found here is context for its question and never its subject: the
answer still needs evidence of the asked function itself, and a link the graph only calls possible is labelled so.
Compiler facts cover only part of a large build, so the calls come from both the compiler's call-site facts and the
merged graph, which also holds what was read from the source text. A question whose callers are not known says so
and why. Callers that exist but are not sent, and questions the graph cannot answer, are also counted as gaps.

Questions about access control get the functions that the asked one calls as well: first those that check something, by
their name or because a condition or the returned value rests on them, then those that change something, then others.
The check is often further away than one call. A short function that only passes its work on is followed to the function
that does it, and a check to the checks it calls itself.

Every other C/C++ question gets a few near functions within smaller bounds: what the asked function calls, checks
first, and its callers when the answer depends on them. That spares the model a round to ask for them. Called
functions that are not sent this way are not a gap: the asked function shows the call and the source can be requested.

A caller or called function of another component cannot be evidence of the request, and one that is too long or over a
bound does not fit as a whole. While there is room it goes along as plain lines (``side_context``): the whole function
if it is short, otherwise its head and the lines around the call.

The calls of the asked function that no linked caller shows are listed with their statement only (``call_sites``): what
they pass and what they do with the result often settles the question without the whole caller. A calling function that
hands on its own parameter, or returns the result, decides nothing itself, so its calls are listed too.

What a function calls comes from the program stores as well. The compiler says there which overload and which class a
direct call means, so that call is established where the code graph can only guess by name. A call that can run many
functions names some of them and their number (``open_calls``) and sends none.

Calls through a base class or a pointer, and those only the linked program shows, come from the program stores of
``job_program_reachability``. Which function such a call runs is only a possibility, also when a single one is known, so
its link is never an established one, and neither is that of a function further up which reaches the asked one through it.
Callers that outside input is known to reach come first. A question whose answer depends on its callers also gets one
known way from the outside input to the asked function, with the statements that make its calls, and the code of the
functions further up: whether a permission was checked is often decided there.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
import json
from pathlib import PurePosixPath
import re
import sqlite3
from typing import Any

from appsec_review.graph.contract import Dispatch, Family
from appsec_review.reachability import callers as program
from appsec_review.retrieval._query_work import read_packed
from appsec_review.retrieval.cpg_callers import functions_at, incoming_calls, indirect_call, outgoing_calls, says_indirect
from appsec_review.retrieval.cpg_index import alternate_cpg_shards
from appsec_review.retrieval.graph import _short_name
from appsec_review.storage import canonical_json

from . import c_subjects, macros as macro_code, request_code, side_context
from .evidence import redact
from .build_files import HEADER_SUFFIXES, NOT_COMPILED
from .known_callers import KNOWN_CALLERS, of_calls
from .obligations import CALLERS

# Controls whose reviewed procedure asks for the callers of the asked function.
CALLER_CONTROLS = frozenset({"V16.3.4", "V16.5.1", "V16.5.3", "V11.3.2", "V11.5.1"})
# Controls whose reviewed procedure asks for the checks around the asked function, in its callers and in what it calls.
CALLEE_CONTROLS = frozenset({*request_code.CONTROL_PHASE, "V6.3.1", "V6.3.4", "V6.8.2"})
MAX_FUNCTIONS = 3  # per question
MAX_CALLEES = 8  # per question
CALLEE_BYTES = 28_000  # of their evidence records, per question
NEAR_CALLERS, NEAR_CALLEES = 2, 3  # per question of any other control
NEAR_BYTES = 6_000  # of each of the two, per question of any other control
MACRO_BYTES = 6_000  # per question: what its log macros stand for, and the functions they call
MAX_PARTS = 2  # per question and direction: functions sent as plain lines, within the same bytes
MAX_NEAR_FILES = 8  # per question, listed as readable without their source
_NAME_ONLY = 3  # rank of a link that rests on the name alone
MAX_BYTES = 16_000  # of their evidence records, per question
_WORK_STEP, _MAX_WORK = 10_000, 6_000  # SQLite steps per count, and counts per lookup: the same end on every machine
_MAX_CALLS = 400  # calls of one function read from one index part
_MAX_READ = 12  # callers opened for one question before the rest is only counted
_MAX_FOLLOWED = 8  # called functions of one question whose own calls are looked up
_MAX_PASSED_ON = 3  # calls from the asked function to the end of a chain of functions that only pass work on
_FEW_STATEMENTS = 3  # a function with no more than this, and no loop, only passes its work on
_MAX_UNFOUND = 6  # checks said to be unknown by name, per question; the rest is counted
MAX_SITES = 8  # per question: calls of the asked function listed with their statement
_MAX_PASSING, _MAX_SITES_PASSING = 3, 4  # callers that only hand a value on, and the calls listed of each
SITE_BYTES = 3_000  # of these lists, per question
_MAX_STATEMENT = 240  # characters of one listed call
SITES = "call_sites"
_NO_SOURCE = "[source not shown]"
_ONE_LINE = "[only this line is readable]"
side_context.register(SITES, (
    " A `call_sites` entry lists calls of the function `name`, one a line: place, calling function, the statement with what "
    "it passes and does with the result. With `toward`, `name` is itself a caller that hands its own parameter or the "
    "result on, in the direction of the asked function. A line with `possible` in its brackets is not an established call; "
    "with `toward` it can also be the call from `name` that is not. "
    "`recorded` counts the calls that are known, those in linked functions included, and `not_listed` those of them that "
    "are neither listed nor in a linked function; there can be others. Of a line that ends in `" + _NO_SOURCE + "` only the "
    "place is known, not what it passes. One that ends in `" + _ONE_LINE + "` is no written function, mostly an entry of a "
    "macro list: what the macro makes of it, such as a check, is not shown. What the calling function does before the call "
    "is not shown and can hold a check."), possible=lambda entry: listed_possible(entry["text"]))
ROUTE = "input_route"
_MAX_STEPS, _FIRST_STEPS = 8, 3  # functions of a route that are listed, and how many of them from its start
_MAX_ABOVE, ROUTE_BYTES = 2, 6_000  # functions further up a route that are sent as plain lines, and their bytes
side_context.register(ROUTE, (
    " An `input_route` entry is one known way of outside input (`from`) to the function `name`, one function a line from "
    "where the input comes in: place, function, the statement that calls the next one. A line with `possible` in its brackets "
    "is not an established step. A check before one of these calls holds for this way only: there can be other ways, and "
    "a question without such an entry says nothing about whether input gets there. What a function does before the "
    "call is not shown here and can hold a check. A `caller` with `toward` is further up this way: it calls the function "
    "named first, which calls the next, and the last of them calls the asked function. It is `possible` if any of these "
    "calls is."), possible=lambda entry: listed_possible(entry["text"]))
HIDDEN_POSSIBLE = "[{count} function(s) not shown, with a possible step]"
OPEN = "open_calls"
_MAX_OPEN = 4  # per question
side_context.register(OPEN, (
    " An `open_calls` entry lists calls in the function `name` that can run many functions: line, how it is made, how many "
    "functions are known that it can run, and some of their names. None of them is sent, and which one runs is not known."))
MAX_REACHED, _MAX_LEVELS = 80, 3  # functions behind established calls that a question can name, and calls to them
REACHED = "called_functions"
MAX_KNOWN, MAX_ABOVE = 40, 4  # calls kept unsent per function, and callers whose own callers are kept too
_IN_PART = "in_part"  # a function sent as plain lines; its file can still be read
RULE = ("The linked functions call the function a question asks about. They are context for its prerequisites and "
        "never the assessed subject: an answer needs evidence of the asked function itself. A link marked `possible` "
        "is not an established call. There can be callers that are not linked. `unknown` lists the questions whose "
        "callers are not known, and why: that is missing information and never shows that nothing calls the function.")

CHECK_RULE = ("The linked functions call the function a question asks about (`caller`) or are called by it (`callee`). They "
              "are context for its prerequisites and never the assessed subject: an answer needs evidence of the asked "
              "function itself. A link marked `possible` is not an established call. There can be callers and called "
              "functions that are not linked, so a check that is not shown can still exist. `unknown` lists the questions "
              "with callers or called functions that are not known, and why: that is missing information and never shows "
              "that there is no check.")
THROUGH = (" A link or entry with `through` is one or more calls further away: the asked function calls the function named "
           "first, which calls the next, and the last of them calls the linked one.")

HOW_CALLED = (" `call`, or a word in the brackets of a listed call, says that a call isn't made by name: `virtual` goes through "
              "a base class or interface and `pointer` through a function pointer, so other functions than the known one can "
              "run; `binary only` is seen in the linked program and not in the source facts; `thread start` and `reference` "
              "hand the function over there, for a new thread or to be called later. `builds`, or `in` and names in the "
              "brackets, says that the call was seen in these builds only; that shows nothing about the others.")
BEYOND = (" A link or entry of a caller with `toward`, or a listed call with `by way of`, doesn't call the asked function "
          "itself: it calls the function named first, which calls the next, and the last of them calls the asked function.")
# Said wherever a caller is only possible; ``relied_on`` applies it to the answer.
POSSIBLE_CALLER = (" A check in a caller marked `possible`, or above a `possible` step, settles nothing: the asked function can "
                   "run without it. If `satisfied` or `not_applicable` would depend on such a caller, answer `cannot_verify` and "
                   "name the caller in `assumptions`. Those two answers are not accepted when their rationale names one, or "
                   "speaks of callers at all while no established one is given: "
                   "mention a caller that the conclusion does not depend on in `limitations` only. For `not_satisfied`, "
                   "call a way through it possible, not established.")
POSSIBLE_CALLED = (" The same holds for a called function marked `possible` and for one named in `open_calls`: another one can run "
                   "in its place. `satisfied` and `not_applicable` are not accepted when their rationale names one: if the "
                   "conclusion depends on what it does, answer `cannot_verify` and name it in `assumptions`, else mention it in "
                   "`limitations` only.")
_WEAKER_BELOW = "a later call on the way to the asked function is only possible: {reason}"
_BY_WAY = "the call goes through functions whose source can't be shown, such as library code that runs a stored function; {known}"
# Why a call from the program stores is only possible.
_NOT_BY_NAME = {
    program.DIRECT: "the program store does not establish this call for every instance of a template",
    program.VIRTUAL: "a call through a base class or interface; {known}, and the class of the object decides which one runs",
    program.POINTER: "a call through a function pointer; {known}, and there can be others",
    program.BINARY_ONLY: "that this call can run it is seen only in the linked program; {known}",
    program.THREAD: "the function is handed to a new thread here",
    program.REFERENCE: "the address of the function is taken or registered here; the call itself is somewhere else",
}
_FEW_TARGETS = program.FEW_TARGETS  # as in ``cpg_callers``
# A listed call or a step of a way that is only possible: ``_marks``, ``HIDDEN_POSSIBLE``.
POSSIBLE_LINE = re.compile(r"(?: \[|, )possible(?:, (?:by way of|in|there can be) [^\n]*)?\]"
                           rf"(?: {re.escape(_NO_SOURCE)}| {re.escape(_ONE_LINE)})?$|, with a possible step\]$", re.MULTILINE)


def listed_possible(text: str) -> bool:
    """If a list of calls or a way of the input, or a line of one, has something only possible."""
    return POSSIBLE_LINE.search(text) is not None


_MARKED = re.compile(r" \[(?:virtual|pointer|binary only|thread start|reference|possible, by way of|(?:possible, )?in )[^\]\n]*\]$", re.MULTILINE)

NEAR_RULE = ("The linked functions call the function a question asks about (`caller`) or are called by it (`callee`). They "
             "are context for its prerequisites and never the assessed subject: an answer needs evidence of the asked "
             "function itself. A link marked `possible` is not an established call. There can be callers and called "
             "functions that are not linked. `unknown` lists the questions whose callers are not known, and why: that "
             "is missing information and never shows that nothing calls the function.")

_KIND_ORDER = {0: 0, 1: 1, None: 2}  # checks, changes, the rest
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
    "no_caller": "the accepted code graph records no direct caller of {functions} asked function(s); it leaves out "
                 "calls that can mean too many functions, links a call through a base class only to that class, and "
                 "does not follow every pointer or macro, so callers are not excluded",
    "no_known_caller": "neither the accepted code graph nor the program stores have a call of {functions} asked "
                       "function(s); both leave out calls that they can't resolve, so callers are not excluded",
    "unfinished": "the lookup of the callers of {functions} asked function(s) did not finish; they were sent without "
                  "their callers",
    "bound": "{callers} caller(s) of {functions} asked function(s) are over the bound of "
             f"{MAX_FUNCTIONS} functions and {MAX_BYTES} bytes per question ({NEAR_CALLERS} and {NEAR_BYTES} for a "
             "control whose procedure does not ask for the callers) and were not sent",
    "calls": f"the accepted code graph records more than {_MAX_CALLS} calls of {{functions}} asked function(s); the "
             "rest of these calls were not looked at",
    "component": "{callers} caller(s) of {functions} asked function(s) belong to another component and were not sent",
    "source": "{callers} caller(s) of {functions} asked function(s) have no readable, complete function in accepted "
              "first-party source within the line limit and were not sent",
}
_CALLEE_CAUSES = {
    "no_graph": "the accepted code graph holds no call facts; {functions} asked function(s) were sent without the "
                "functions they call",
    "no_symbol": "the accepted code graph has no function at the place of {functions} asked function(s); they were "
                 "sent without the functions they call",
    "no_callee": "the accepted code graph records no checking or changing function that {functions} asked function(s) "
                 "call and that is matched by more than its name; such calls are not excluded",
    "no_known_callee": "neither the accepted code graph nor the program stores have a call of {functions} asked function(s) "
                       "to a checking or changing function; both leave out calls that they can't resolve",
    "unfinished": "the lookup of what {functions} asked function(s) call did not finish; they were sent without it",
    "bound": "{callers} checking or changing function(s) that {functions} asked function(s) call are over the bound of "
             f"{MAX_CALLEES} functions and {CALLEE_BYTES} bytes per question and were not sent",
    "calls": f"the accepted code graph records more than {_MAX_CALLS} calls in {{functions}} asked function(s); the "
             "rest of these calls were not looked at",
    "component": "{callers} checking or changing function(s) that {functions} asked function(s) call belong to another "
                 "component and were not sent",
    "source": "{callers} checking or changing function(s) that {functions} asked function(s) call have no readable, "
              "complete function in accepted first-party source within the line limit and were not sent",
    "unfound": "{callers} function(s) that by their name check something are called by {functions} asked function(s), but "
               "the accepted code graph does not say which function is meant; they were not sent",
}

# What a question without a linked caller says about it.
_UNKNOWN = {
    "no_graph": "the code graph holds no call facts",
    "no_symbol": "the code graph has no function at this place",
    "no_caller": "the code graph has this function but no call to it from another function; it leaves out calls that can "
                 "mean too many functions, links a call through a base class only to that class, and does not follow "
                 "every pointer or macro",
    "no_known_caller": "neither the code graph nor the program stores have a call to it from another function; both "
                       "leave out calls that they can't resolve",
    "unfinished": "the lookup did not finish",
    "calls": "the code graph has more calls of this function than were looked at",
    "component": "a caller is known but belongs to another component",
    "source": "a caller is known but has no readable, complete function in accepted first-party source",
    "bound": "a caller is known but is over the limit of functions or bytes per question",
}
_UNKNOWN_CALLEE = {
    "no_graph": "the code graph holds no call facts",
    "no_symbol": "the code graph has no function at this place",
    "no_callee": "the code graph has no call from this function to a checking or changing function that is matched by "
                 "more than its name",
    "no_known_callee": "neither the code graph nor the program stores have a call from this function to a checking or "
                       "changing function; both leave out calls that they can't resolve",
    "unfinished": "the lookup did not finish",
    "calls": "the code graph has more calls in this function than were looked at",
    "component": "one is known but belongs to another component",
    "source": "one is known but has no readable, complete function in accepted first-party source",
    "bound": "one is known but is over the limit of functions or bytes per question",
}
_UNFOUND = ("the code graph does not say which function is meant by {names}; each can be a macro or a function whose "
            "definition is not in the reviewed source")
_TESTED = re.compile(r"\b(?:if|while|switch)\s*(?:constexpr\s*)?(?=\()|\breturn\b")
_CALLED = re.compile(r"([A-Za-z_]\w*)\s*\(")
# A call that is a statement of its own and hands something over: `store.put(item);`
_ACTED = re.compile(r"[;{}]\s*(?:\w+(?:<[^<>;(){}]*>)?(?:\(\s*\))?\s*(?:\.|->|::)\s*)*([A-Za-z_]\w*)\s*\((?!\s*\))")
_LOOP = re.compile(r"\b(?:for|while|do)\b")
_NOT_SENT = "a caller is known but did not fit into this request"
_NONE_SENT = "a caller or called function is known but did not fit into this request"


class CallContext:
    """Adds the callers of a package's questions. Opens the code graph only when a question needs it."""

    def __init__(self, open_resolver: Callable[[], Any], evidence: Iterable[Mapping[str, Any]], *,
                 not_in_builds: Iterable[str] = (), macros: Mapping[str, Any] | None = None,
                 left_out: Mapping[str, Mapping[str, Any]] | None = None, stores: program.ProgramCallers | None = None):
        self._left_out = left_out or {}
        self._stores = stores
        self._stored: dict[Any, program.Known | None] = {}  # what the program stores know about a function
        self._hashes: dict[str, str | None] = {}
        self._store_places: set[tuple[str, str]] = set()  # components and controls that asked them
        self._open, self._evidence, self._resolver = open_resolver, evidence, None
        self._not_in_builds, self._macros = tuple(not_in_builds), macros
        self._databases: list[sqlite3.Connection] = []  # call-site facts of the builds
        self._graphs: list[sqlite3.Connection] = []  # the merged graph
        self._work = 0
        self._calling: dict[Any, tuple[list[dict[str, Any]] | None, bool, tuple[program.Open, ...]]] = {}
        # Per question and direction: the linked records, what is left out by cause, and what is sent as plain lines.
        self._found: dict[tuple[Any, ...], tuple[list[tuple[dict[str, Any], dict[str, Any]]], list[Any], list[Any]]] = {}
        self._bodies: dict[Any, dict[str, Any] | None] = {}
        self._clean: dict[str, list[str]] = {}  # files of single lines, without credentials
        self._incoming: dict[Any, tuple[bool, list[dict[str, Any]], bool]] = {}
        self._causes = {name: _Cause(text) for name, text in _CAUSES.items()}
        self._callee_causes = {name: _Cause(text) for name, text in _CALLEE_CAUSES.items()}

    def attach(self, package: dict[str, Any]) -> None:
        """Add ``call_context`` and the linked records to a package that needs them; leave any other as it is."""
        control = package["control"]["id"]
        checks = control in CALLEE_CONTROLS
        near = control not in CALLER_CONTROLS | CALLEE_CONTROLS
        component_id = str(package["component"]["component_id"])
        records = {record.get("evidence_id"): record for record in package["evidence_references"]}
        links: dict[str, dict[str, Any]] = {}
        unknown: dict[str, str] = {}
        added: dict[str, dict[str, Any]] = {}
        near_files: dict[str, list[str]] = {}
        reached: dict[str, list[dict[str, Any]]] = {}
        known: dict[str, list[dict[str, Any]]] = {}
        paths: dict[str, str] = {}
        beside: list[dict[str, Any]] = []
        for item in package["proof_obligations"]:
            if not item.get("supported"):
                continue
            primary = next((records[identity] for identity in item["evidence_ids"]
                            if _function(records.get(identity))), None)
            if primary is None:
                continue
            found: list[Any] = []
            absent: list[Any] = []
            missing: list[Any] = []
            parts: list[Any] = []
            sites: list[Any] = []
            routes: list[Any] = []
            if self._stores is not None and (
                    not near or item.get("caller_dependence") == CALLERS or _decided_by_callers(primary, item)):
                self._store_places.add((component_id, control))
            if not near or item.get("caller_dependence") == CALLERS:
                found, missing, parts = self._linked("caller", primary, component_id, near=near)
                self._count(self._causes, missing, primary, (component_id, control))
                if not found and not parts:
                    unknown[primary["evidence_id"]] = "; ".join(_UNKNOWN[name] for name, _ in missing)
                sites = self._call_sites(primary, found, parts)
                routes = self._route(primary, [*found, *parts])
            elif _decided_by_callers(primary, item):
                found, _, parts = self._linked("caller", primary, component_id, near=True)
                sites = self._call_sites(primary, found, parts)
            logs = (item.get("procedure") or {}).get("recognizer") == c_subjects.LOG_SINK
            if not checks:
                called, absent, more = self._linked("callee", primary, component_id, near=True, logs=logs)
            else:
                called, absent, more = self._linked("callee", primary, component_id)
                self._count(self._callee_causes, absent, primary, (component_id, control))
                reasons = [f"callers: {unknown[primary['evidence_id']]}"] if not found and not parts else []
                causes = [name for name, _ in absent if name not in {_IN_PART, "unfound"}]
                said = [_UNKNOWN_CALLEE[name] for name in causes] if {"no_callee", "no_known_callee"} & {*causes} or not called and not more else []
                said += [_UNFOUND.format(names=", ".join(f"`{name}`" for _, (_, name) in functions[:_MAX_UNFOUND]) + (
                    f" and {len(functions) - _MAX_UNFOUND} more" if len(functions) > _MAX_UNFOUND else ""))
                         for cause, functions in absent if cause == "unfound"]
                if said:
                    reasons.append("called functions: " + "; ".join(said))
                if reasons:
                    unknown[primary["evidence_id"]] = ". ".join(reasons)
            if primary["evidence_id"] not in reached and (behind := self._reached(primary, component_id)):
                reached[primary["evidence_id"]] = behind
            if primary["evidence_id"] not in known and (around := self._known_callers(primary, component_id)):
                known[primary["evidence_id"]] = around
            if files := self._near_files(primary, component_id, [*missing, *absent]):
                near_files[primary["evidence_id"]] = list(files)
                paths.update(files)
            sent = [(place["path"], place["lines"]) for record, _ in (*called, *found)
                    for place in (record["reference"]["locator"],)]
            sent += [(entry["path"], entry["lines"]) for entry in (*more, *parts)]
            beside += [{**entry, "primary_evidence_ids": [primary["evidence_id"]]} for entry in (
                *([self._left_out[primary["evidence_id"]]] if primary["evidence_id"] in self._left_out else ()),
                *more, *parts, *sites, *routes, *self._open_calls(primary, checks), *(entry for entry in self._log_macros(primary, logs)
                                 if (entry.get("path"), entry.get("lines")) not in sent))]
            for record, link in [*called, *found]:
                links.setdefault(canonical_json(link).decode(), link)
                if record["evidence_id"] not in records:
                    added[record["evidence_id"]] = record
        if reached:
            package[REACHED] = reached
        if known:
            package[KNOWN_CALLERS] = known
        if near_files:
            package["near_files"] = near_files
            package["expansion_paths"] = {**package.get("expansion_paths", {}), **paths}
            package["expansion_identities"] = sorted({*package.get("expansion_identities", ()), *paths})
        if not links and not unknown and not beside:
            return
        rule = CHECK_RULE if checks else NEAR_RULE if any(
            link["relation"] == "callee" for link in links.values()) else RULE
        if any("through" in item for item in (*links.values(), *beside)):
            rule += THROUGH
        if any("toward" in item for item in (*links.values(), *(entry for entry in beside if entry["kind"] == side_context.CALL))) \
                or any(", by way of " in (entry.get("text") or "") for entry in beside if entry["kind"] == SITES):
            rule += BEYOND
        if any("call" in item or "builds" in item or _MARKED.search(item.get("text") or "")
               for item in (*links.values(), *(entry for entry in beside if entry["kind"] in {
                   SITES, ROUTE, side_context.CALL}))):
            rule += HOW_CALLED
        if any(link["relation"] == "caller" and link["match"] == "possible" for link in links.values()) or any(
                map(side_context.is_possible, beside)):
            rule += POSSIBLE_CALLER
        if any(link["relation"] == "callee" and link["match"] == "possible" for link in links.values()) or any(
                entry["kind"] == OPEN or entry["kind"] == side_context.CALL and entry["relation"] == "callee"
                and entry["match"] == "possible" for entry in beside):
            rule += POSSIBLE_CALLED
        package["call_context"] = _context(rule, list(links.values()), unknown, side_context.once(beside))
        if not added:
            return
        package["evidence_references"] = [*package["evidence_references"], *added.values()]
        package["expansion_identities"] = sorted({
            *package.get("expansion_identities", ()),
            *(record["reference"]["source_identity"] for record in added.values())})

    def _log_macros(self, primary: Mapping[str, Any], logs: bool) -> list[dict[str, Any]]:
        """What the log macros of the asked function stand for, when the question is about log entries."""
        return macro_code.of_log_lines(self._macros, primary, most=MACRO_BYTES) if self._macros and logs else []

    def _reached(self, primary: Mapping[str, Any], component_id: str) -> list[dict[str, Any]]:
        """The written functions that established calls lead to from the asked one, the nearest first.

        They are not sent. An answer that names one as missing gets it, and a citation of one is linked by it.
        ``readable`` says that it can be read as evidence of this component.
        """
        self._start()
        self._work = 0
        locator = primary["reference"]["locator"]
        seen = {(locator["path"], *locator["lines"])}
        found: list[dict[str, Any]] = []
        level: list[tuple[Mapping[str, Any], Mapping[str, Any], tuple[str, ...]]] = [(primary, {}, ())]
        try:
            for _ in range(_MAX_LEVELS):
                behind = []
                for function, way, through in level:
                    for call in self._called(function)[0] or ():
                        if call["rank"] or call["reason"]:
                            continue
                        builds = _in_both(way, call)
                        if builds is None or (body := self._body(call)) is None:
                            continue
                        place = body["reference"]["locator"]
                        if (key := (place["path"], *place["lines"])) in seen:
                            continue
                        seen.add(key)
                        file = self._files[_spelling(place["path"])]
                        found.append({"name": body["source_subject"]["name"], "identity": file.identity, **place,
                                      "readable": self._readable(file, component_id),
                                      **({"through": list(through)} if through else {}),
                                      **({"builds": list(builds)} if builds else {})})
                        if len(found) >= MAX_REACHED:
                            return found
                        behind.append((body, {"builds": builds}, (*through, call["caller"])))
                level = behind
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
        return found

    def _known_callers(self, primary: Mapping[str, Any], component_id: str) -> list[dict[str, Any]]:
        """Who calls the asked function, then who calls each of its established callers, and if these are all.

        They are not sent. An answer that names callers as missing gets them, and a citation of one is linked by them.
        """
        self._start()
        self._work = 0
        found: list[dict[str, Any]] = []
        try:
            asked, bodies = self._callers_of(primary, component_id)
            found.append(asked)
            for body in bodies[:MAX_ABOVE]:
                above, _ = self._callers_of(body, component_id)
                if above["callers"]:
                    found.append({**above, "above": True})
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
        return found or [of_calls(primary["source_subject"]["name"], [], because=["the lookup ended early"], limits=(), builds=())]

    def _callers_of(self, function: Mapping[str, Any], component_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """The known calls of a function, and the functions around those that are established."""
        locator, name = function["reference"]["locator"], function["source_subject"]["name"]
        _, calls, whole = self._recorded(function)
        place = locator["path"], *locator["lines"], _short(name)
        lacks = self._stores.unrecorded(*place) if self._stores is not None else None
        because = [*([] if whole else ["the records don't hold all calls"]),
                   *(["no program store has this function"] if lacks is None else lacks.here),
                   *(self._stores.missing if self._stores is not None else ())]

        def of_more_lines(call: Mapping[str, Any]) -> bool:
            body = self._body(call)
            return body is not None and body["reference"]["locator"]["lines"][0] < body["reference"]["locator"]["lines"][1]

        # A lambda of one line that only hands on says nothing: what is behind it runs the function.
        if self._stores is not None and any(self._body(call) is not None and not of_more_lines(call) for call in calls):
            places = {(call["path"], call["line"]) for call in calls}
            calls = [*calls, *(call for call in map(self._from_store, self._stores.beyond(
                *place, lambda call: of_more_lines(self._from_store(call)))[0])
                if call.get("toward") and (call["path"], call["line"]) not in places)]
        callers, bodies = [], {}
        for call in calls[:MAX_KNOWN]:
            caller = {"name": call["caller"], "path": call["path"], "line": call["line"],
                      "match": "possible" if call["reason"] or call["rank"] else "exact", **_call_kind(call),
                      **{key: call[key] for key in ("reason", "toward") if call.get(key)}}
            if (body := self._body(call)) is not None:
                file = self._files[_spelling(call["path"])]
                caller |= {"name": body["source_subject"]["name"], **body["reference"]["locator"], "identity": file.identity,
                           "readable": self._readable(file, component_id)}
                if caller["match"] == "exact" and "toward" not in caller:
                    bodies.setdefault((caller["path"], *caller["lines"]), body)
            callers.append(caller)
        if len(calls) > MAX_KNOWN:
            because.append(f"{len(calls) - MAX_KNOWN} more calls are recorded")
        return (of_calls(name, callers, because=because, limits=lacks.anywhere if lacks else (),
                         builds=lacks.builds if lacks else ()), list(bodies.values()))

    def _near_files(self, primary: Mapping[str, Any], component_id: str, missing: Iterable[Any]) -> dict[str, str]:
        """Readable files around the asked function whose source is not sent: the header or source file that goes with
        its own, then those of callers and called functions that were left out."""
        self._start()
        own = PurePosixPath(primary["reference"]["locator"]["path"])
        header = own.suffix.lower() in HEADER_SUFFIXES
        partners = [path for path in self._stems.get(own.stem.casefold(), ())
                    if (path.suffix.lower() in HEADER_SUFFIXES) != header]
        beside = [path for path in partners if path.parent == own.parent]
        # The same name in another folder can be another unit, so it counts only while it is nearly unique.
        apart = [path for path in partners if path.parent != own.parent]
        named = sorted({item[0] for cause, functions in missing if cause in {"bound", "source", _IN_PART}
                        for _, item in functions if item[0]})
        files: dict[str, str] = {}
        for path in (*beside, *(apart if len(apart) <= 2 else ()), *named):
            file = self._files.get(_spelling(str(path)))
            if file is not None and file.path != str(own) and len(files) < MAX_NEAR_FILES \
                    and self._readable(file, component_id):
                files[file.identity] = file.path
        return files

    def _readable(self, file: Any, component_id: str) -> bool:
        resolver = self._resolver
        try:
            return bool(resolver._is_first_party(file.path)
                        and resolver._component(resolver._entity(file.identity), component_id) == component_id)
        except ValueError:
            return False

    @property
    def stores(self) -> program.ProgramCallers | None:
        return self._stores

    def gaps(self) -> dict[str, set[tuple[str, str]]]:
        """One counted gap per cause, with the components and controls it concerns."""
        return {label + cause.text.format(functions=len(cause.functions), callers=len(cause.callers)): cause.places
                for label, causes in (("caller context: ", self._causes), ("callee context: ", self._callee_causes))
                for cause in causes.values() if cause.functions} | ({
                    "caller context: calls through a base class or a pointer, and calls only the linked program shows, are "
                    f"missing or incomplete: {gap}": self._store_places
                    for gap in self._stores.gaps} if self._stores is not None and self._store_places else {})

    @staticmethod
    def _count(causes: Mapping[str, _Cause], missing: Iterable[Any], primary: Mapping[str, Any],
               place: tuple[str, str]) -> None:
        for name, functions in missing:
            if name == _IN_PART:
                continue
            cause = causes[name]
            cause.functions.add(primary["evidence_id"])
            cause.callers.update(functions)
            cause.places.add(place)

    def close(self) -> None:
        for database in (*self._databases, *self._graphs):
            database.close()
        self._databases, self._graphs = [], []
        if self._stores is not None:
            self._stores.close()
        core = getattr(self._resolver, "core", None)
        if callable(getattr(core, "close", None)):
            core.close()
        self._resolver = None

    def _start(self) -> None:
        if self._resolver is not None:
            return
        self._resolver = self._open()
        core = self._resolver.core
        facts = [shard for shard in core.indexes.get("graph", ())
                 if (shard.get("producer") or {}).get("family") == Family.CALL_SITE.value]
        for shards, opened in ((facts, self._databases), (alternate_cpg_shards(core), self._graphs)):
            for shard in shards:
                database = core._database(shard, core.clock() + core.limits.timeout_ms / 1000)
                # One connection serves every question; the work of each lookup is counted on its own.
                database.set_progress_handler(self._too_much, _WORK_STEP)
                opened.append(database)
        self._files = {_spelling(item.path): item for item in self._resolver.scope.source_files}
        self._stems: dict[str, list[PurePosixPath]] = {}
        for path in sorted(item.path for item in self._resolver.scope.source_files):
            if (path := PurePosixPath(path)).suffix.lower() in c_subjects.SUFFIXES | HEADER_SUFFIXES:
                self._stems.setdefault(path.stem.casefold(), []).append(path)
        self._records = {(item.get("component_id"), item["evidence_id"]): item for item in self._evidence
                         if item.get("evidence_id") and not c_subjects.only_apart(item)
                         and not item.get("question_set")}
        # Files left out of the evidence can still hold callers; those keep their label.
        self._membership = {**dict.fromkeys(self._not_in_builds, NOT_COMPILED),
                            **{item["reference"]["locator"]["path"]: item["build_membership"]
                               for item in self._records.values() if item.get("build_membership")
                               and "path" in item["reference"]["locator"]}}

    def _too_much(self) -> int:
        self._work += 1
        return int(self._work > _MAX_WORK)

    def _linked(self, relation: str, primary: Mapping[str, Any], component_id: str, *, near: bool = False,
                logs: bool = False):
        key = (relation, component_id, primary["evidence_id"], near, logs)
        if key not in self._found:
            self._start()
            self._work = 0
            try:
                look_up = self._look_up if relation == "caller" else self._look_up_callees
                self._found[key] = look_up(primary, component_id, near=near, logs=logs)
            except sqlite3.OperationalError as exc:
                if "interrupted" not in str(exc):
                    raise
                self._found[key] = [], [("unfinished", ())], []
        return self._found[key]

    def _look_up(self, primary: Mapping[str, Any], component_id: str, *, near: bool, logs: bool):
        stored = self._known_to_stores(primary)
        if not self._databases and not self._graphs and stored is None:
            return [], [("no_graph", ())], []
        known, ordered, complete = self._recorded(primary)
        if not known:
            return [], [("no_symbol", ())], []
        links, gaps, parts = self._links("caller", ordered, NEAR_CALLERS if near else MAX_FUNCTIONS, primary,
                                         component_id, most_bytes=NEAR_BYTES if near else MAX_BYTES)
        if not complete:
            gaps.append(("calls", ()))
        if not links and not gaps:
            gaps.append(("no_caller" if stored is None else "no_known_caller", ()))
        return links, gaps, parts

    def _recorded(self, function: Mapping[str, Any]) -> tuple[bool, list[dict[str, Any]], bool]:
        """If this function is known, its calls in the order in which they are worth reading, and if these are all: those on
        a way of outside input first, then those in functions such input reaches, then the established ones."""
        locator = function["reference"]["locator"]
        key = locator["path"], locator["file_sha256"], *locator["lines"], function["source_subject"]["name"]
        if key not in self._incoming:
            symbols = self._symbols(function)
            known, calls, complete = self._graph_calls(function)
            if symbols:
                found, whole = self._calls(symbols)
                calls, complete = _merged([*found, *calls]), complete and whole
            stored = self._known_to_stores(function)
            if stored is not None:
                calls = self._beyond(function, self._with_stored(calls, stored))
            self._incoming[key] = bool(known or symbols or stored), sorted(calls, key=lambda item: (
                item["rank"] >= _NAME_ONLY, not item.get("on_route"), not item.get("from_input"), item["rank"],
                item.get("targets", 0), item["path"] or "", item["line"] or 0, item["caller"])), complete
        return self._incoming[key]

    def _known_to_stores(self, function: Mapping[str, Any]) -> program.Known | None:
        if self._stores is None:
            return None
        locator = function["reference"]["locator"]
        key = locator["path"], *locator["lines"], _short(function["source_subject"]["name"])
        if key not in self._stored:
            self._stored[key] = self._stores.look_up(*key)
        return self._stored[key]

    def _beyond(self, function: Mapping[str, Any], calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The calls, with those from the nearest readable functions behind callers without readable source."""
        if all(self._body(call) is not None for call in calls if "extent" in call):
            return calls
        locator = function["reference"]["locator"]
        found, many = self._stores.beyond(locator["path"], *locator["lines"], _short(function["source_subject"]["name"]),
                                          lambda call: self._body(self._from_store(call)) is not None)
        places = {(call["path"], call["line"]) for call in calls}
        further = [call for call in map(self._from_store, found) if (call["path"], call["line"]) not in places]
        return [*({**call, "many_beyond": True} if many and "extent" in call and self._body(call) is None else call
                  for call in calls), *further]

    def _with_stored(self, calls: Iterable[dict[str, Any]], stored: program.Known) -> list[dict[str, Any]]:
        """The calls of the code graph and of the program stores, each place once. The better established word about a call
        counts, except that a call through a base class or a pointer stays a possible one."""
        found = [self._from_store(call) for call in stored.calls]
        places: dict[Any, dict[str, Any]] = {}
        for call in found:
            if call["sited"]:
                place = _spelling(call["path"]), call["line"]
                places[place] = _same_place(places[place], call) if place in places else call
        named = {(_spelling(call["path"]), call["caller"]) for call in found}
        merged = []
        for call in calls:
            place = _spelling(call["path"] or ""), call["line"]
            if not call["sited"]:
                if place[0] and (place[0], call["caller"]) not in named:
                    merged.append(call)
                continue
            other = places.pop(place, None)
            if other is None:
                merged.append(call)
            elif other["rank"] < call["rank"] or other["call"] in {program.VIRTUAL, program.POINTER}:
                merged.append({**other, "sha256": call["sha256"]})
            else:
                merged.append({**call, **{key: other[key] for key in ("call", "builds", "on_route", "from_input")}})
        return [*merged, *places.values(), *(call for call in found if not call["sited"])]

    def _from_store(self, call: program.Call) -> dict[str, Any]:
        """A call as the program stores know it, in the form of those from the code graph."""
        known = ("other functions can run too" if not call.targets else "one function is known that it can run"
                 if call.targets == 1 else f"{call.targets} functions are known that it can run")
        by_name = call.certain and call.how in {program.DIRECT, program.BINARY_ONLY}
        file = self._files.get(_spelling(call.path))
        return {"reason": None if by_name else (_BY_WAY if call.toward else _NOT_BY_NAME[call.how]).format(known=known),
                "rank": 0 if by_name else 1 if call.targets <= _FEW_TARGETS and call.how != program.REFERENCE else 2,
                "path": file.path if file else call.path, "sha256": self._sha256(file),
                "line": call.line or call.extent[0], "caller": call.caller, "sited": call.line is not None,
                "approximate": False, "extent": call.extent, "call": call.how, "targets": call.targets,
                "builds": () if set(call.builds) == set(self._stores.builds) else call.builds,
                "on_route": call.on_route, "from_input": call.from_input, "within": call.within,
                **({"toward": list(call.toward)} if call.toward else {})}

    def _sha256(self, file: Any | None) -> str | None:
        """The accepted content of a file. The stores were made from the same source but don't record its hash, so the
        function at the place of a call has to be the one they name."""
        if file is None:
            return None
        if file.identity not in self._hashes:
            self._hashes[file.identity] = (self._resolver._entity(file.identity).get("location") or {}).get("file_sha256")
        return self._hashes[file.identity]

    def _route(self, primary: Mapping[str, Any], linked: Iterable[Any]) -> list[dict[str, Any]]:
        """One known way of outside input to the asked function, and the functions on it above the direct caller."""
        stored = self._known_to_stores(primary)
        if stored is None or stored.route is None:
            return []
        steps = stored.route.steps
        made = [self._from_store(step.call) if step.call else None for step in steps[:-1]]
        if not any(made):
            return []  # Without a single call it would only name functions.
        lines = []
        for step, call in zip(steps, made):
            if call is None:
                lines.append(f"{step.name}: hands the input back to the next one" + ("" if step.certain else " [possible]"))
            else:
                call = {**call, "builds": ()}  # The entry names the build.
                lines.append(self._statement(call)
                             or f"{step.name}: calls the next one; its source can't be shown" + _marks(call))
        if len(lines) > _MAX_STEPS:
            hidden = slice(_FIRST_STEPS, len(lines) - (_MAX_STEPS - _FIRST_STEPS))
            weak = any(call["reason"] if call else not step.certain for step, call in list(zip(steps, made))[hidden])
            lines[hidden] = [HIDDEN_POSSIBLE.format(count=len(lines) - _MAX_STEPS) if weak else
                             f"[{len(lines) - _MAX_STEPS} function(s) not shown]"]
        entries = [{"kind": ROUTE, "name": _short(primary["source_subject"]["name"]), "from": stored.route.source,
                    "build": stored.route.build, "text": "\n".join(lines)}]
        shown = {(place["path"], *place["lines"]) for item in linked for place in (
            item[0]["reference"]["locator"] if isinstance(item, tuple) else item,)}
        used = 0
        for at in range(len(made) - 2, max(-1, len(made) - 2 - _MAX_ABOVE), -1):
            if None in made[at:]:
                break
            entry = self._part("caller", {**_as_weak_as(made[at], made[at + 1:]), "toward": [step.name for step in steps[at + 1:-1]]})
            if entry is None or (entry["path"], *entry["lines"]) in shown:
                continue
            used += len(canonical_json(entry))
            if used > ROUTE_BYTES:
                break
            entries.append(entry)
        return entries

    def _call_sites(self, primary: Mapping[str, Any], found: Iterable[Any], parts: Iterable[Mapping[str, Any]]
                    ) -> list[dict[str, Any]]:
        """The calls of the asked function that the linked callers do not show, and those of callers that hand a value
        on, each with its statement or, without readable source, its place. A call that is matched by the name alone is
        only counted."""
        self._work = 0
        # A linked function is there as a whole; of one sent in part only the lines around one call are sure.
        shown = {(place["path"], line) for record, _ in found for place in (record["reference"]["locator"],)
                 for line in range(place["lines"][0], place["lines"][1] + 1)}
        shown |= {(part["path"], part.get("call_line")) for part in parts}
        name = _short(primary["source_subject"]["name"])
        entries: list[dict[str, Any]] = []
        used = 0

        def listed(function: Mapping[str, Any], most: int, toward: list[str],
                   after: Iterable[dict[str, Any]] = ()) -> list[dict[str, Any]]:
            nonlocal used
            _, calls, complete = self._recorded(function)
            own = function["reference"]["locator"]
            sure = [call for call in calls if call["rank"] < _NAME_ONLY and call["sited"] and not (
                call["path"] == own["path"] and own["lines"][0] <= call["line"] <= own["lines"][1])]
            lines: list[str] = []
            unread: list[str] = []
            left = 0
            for call in (_as_weak_as(item, after) for item in sure):
                elsewhere = (call["path"], call["line"]) in shown
                if elsewhere and not toward:
                    continue
                said = self._statement(call) if len(lines) < most else None
                if said is None and len(lines) < most and not elsewhere:
                    named = call["caller"] + (f" in {call['within']}" if call.get("within") else "")
                    line = self._line(call)
                    unread.append(f"{call['path']}:{call['line']}{named and ' '}{named}:{line and ' '}{line}"
                                  f"{_marks(call)} {_ONE_LINE if line else _NO_SOURCE}")
                elif said is not None and used + len(said) <= SITE_BYTES:
                    used += len(said)
                    lines.append(said)
                else:
                    left += not elsewhere
            for said in unread:
                if len(lines) < most and used + len(said) <= SITE_BYTES:
                    used += len(said)
                    lines.append(said)
                else:
                    left += 1
            if not toward and (stored := self._known_to_stores(function)):
                left += stored.left_out
            if lines or left:
                entries.append({"kind": SITES, "name": _short(function["source_subject"]["name"]),
                                **({"toward": toward} if toward else {}), "recorded": len(sure),
                                **({"not_listed": left} if left else {}),
                                **({} if complete else {"more_recorded": True}),
                                **({"by_name_only": weak} if (weak := sum(
                                    call["rank"] >= _NAME_ONLY for call in calls)) else {}),
                                "text": "\n".join(lines) or "[no call is listed]"})
            return sure

        try:
            passing: dict[Any, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
            for call in listed(primary, MAX_SITES, []):
                if len(passing) < _MAX_PASSING and "toward" not in call and (body := self._body(call)) is not None \
                        and _hands_on(body, call["line"]):
                    place = body["reference"]["locator"]
                    passing.setdefault((place["path"], *place["lines"]), (body, []))[1].append(call)
            for body, handed in passing.values():
                # One established call is enough to get from there to the asked function.
                listed(body, _MAX_SITES_PASSING, [name], [min(handed, key=_strength)])
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
        return entries

    def _line(self, call: Mapping[str, Any]) -> str:
        """The line of a call that no written function is around, such as an entry of a macro list; empty if there is one,
        because then the source isn't the one that the store knows."""
        file = self._files.get(_spelling(call["path"])) if call["path"] and call["line"] else None
        if file is None or not self._resolver._is_first_party(file.path):
            return ""
        try:
            source = self._resolver.source_text(file.identity)
        except (ValueError, OSError, UnicodeError):
            return ""
        if source.sha256 != call["sha256"] or call["line"] > len(source.lines) or any(
                item.kind == "function" and item.first <= call["line"] <= item.last for item in source.subjects):
            return ""
        if file.identity not in self._clean:
            self._clean[file.identity] = side_context.hidden(source.lines, lambda text: redact(text)[0])
        said = " ".join(self._clean[file.identity][call["line"] - 1].split())
        return said if len(said) <= _MAX_STATEMENT else said[:_MAX_STATEMENT] + " [cut]"

    def _statement(self, call: Mapping[str, Any]) -> str | None:
        """One recorded call as a line: its place, the calling function and the statement around it."""
        body = self._body(call)
        if body is None:
            return None
        place = body["reference"]["locator"]
        first = place["lines"][0]
        if "clean" not in body:
            source = self._resolver.source_text(self._files[_spelling(place["path"])].identity)
            body["clean"] = side_context.hidden(source.lines[first - 1:place["lines"][1]], lambda text: redact(text)[0])
        said = _around(body["text"].split("\n"), body["clean"], call["line"] - first)
        return (f"{place['path']}:{call['line']} {_short(body['source_subject']['name'])}: {said}"
                + _marks(call))

    def _look_up_callees(self, primary: Mapping[str, Any], component_id: str, *, near: bool, logs: bool):
        """What the asked function calls, best established first.

        With ``near`` everything it calls directly: the checks first, then what changes something, then the rest. With
        ``logs`` the logging functions come before all others: what they add to an entry decides every question about it.
        Otherwise see ``_toward_checks``.
        """
        if not self._graphs and self._stores is None:
            return [], [("no_graph", ())], []
        found, complete, _ = self._called(primary)
        nothing = "no_callee" if self._stored_callees(primary) is None else "no_known_callee"
        if found is None:
            return [], [("no_symbol", ())], []
        if near:
            links, gaps, parts = self._links("callee", sorted(
                sorted(found, key=lambda call: _KIND_ORDER[request_code.called_function(call["caller"])]),
                key=lambda call: not (logs and c_subjects.logging_name(call["caller"]))),
                NEAR_CALLEES, primary, component_id, most_bytes=NEAR_BYTES)
        else:
            text = c_subjects.blank_excerpt(str(primary.get("excerpt") or ""))
            calls = self._toward_checks(found, _tested(text), frozenset(_ACTED.findall(text)))
            links, gaps, parts = self._links("callee", calls, MAX_CALLEES, primary, component_id,
                                             most_bytes=CALLEE_BYTES, most_parts=2 * MAX_PARTS, most_read=2 * _MAX_READ)
            known = {call["caller"] for call in found}
            unfound = [name for name in dict.fromkeys(_CALLED.findall(text[text.find("{") + 1:]))
                       if name not in known and request_code.called_function(name) == 0]
            if unfound:
                gaps.append(("unfound", tuple((component_id, ("", name)) for name in unfound)))
            if all(call["passed_over"] for call in calls):
                gaps.append((nothing, ()))
        if not complete:
            gaps.append(("calls", ()))
        if not links and not gaps:
            gaps.append((nothing, ()))
        return links, gaps, parts

    def _called(self, primary: Mapping[str, Any]
                ) -> tuple[list[dict[str, Any]] | None, bool, tuple[program.Open, ...]]:
        """The functions this one calls that are matched by more than their name, if that is all of them, and the calls
        that can run too many to name one; None if neither the merged graph nor a store has the function."""
        locator = primary["reference"]["locator"]
        key = locator["path"], *locator["lines"], primary["source_subject"]["name"]
        if key not in self._calling:
            found, complete, wide = self._graph_callees(primary)
            stored = self._stored_callees(primary)
            if stored is not None:
                found, wide = self._with_stored_callees(primary, found or [], stored), stored.open
            self._calling[key] = None if found is None else sorted(found, key=lambda item: (
                item["rank"], item.get("unwritten", False), item.get("called_at", 0), item["path"] or "", item["line"] or 0,
                item["caller"])), complete, wide
        return self._calling[key]

    def _stored_callees(self, function: Mapping[str, Any]) -> program.Called | None:
        locator = function["reference"]["locator"]
        key = "callees", locator["path"], *locator["lines"], _short(function["source_subject"]["name"])
        if self._stores is not None and key not in self._stored:
            self._stored[key] = self._stores.callees(*key[1:])
        return self._stored.get(key)

    def _with_stored_callees(self, function: Mapping[str, Any], calls: Iterable[dict[str, Any]],
                             stored: program.Called) -> list[dict[str, Any]]:
        """The called functions of the code graph and of the program stores, each once, with the better established word,
        except that a call through a base class or a pointer stays a possible one. A guess of the graph for a name whose
        calls the stores all resolve to other functions is wrong."""
        text = function.get("text") or c_subjects.blank_excerpt(str(function.get("excerpt") or ""))
        written = {*_CALLED.findall(text[text.find("{") + 1:])}
        found = [item for callee in stored.callees if (item := self._callee(callee, written)) is not None]
        resolved = {_short(callee.name) for callee in stored.callees
                    if callee.certain and callee.how == program.DIRECT} - stored.unresolved
        merged, taken = [], set()
        for call in calls:
            same = [at for at, item in enumerate(found) if item["caller"] == call["caller"]
                    and _spelling(item["path"]) == _spelling(call["path"] or "") and call["line"]
                    and item["extent"][0] - 3 <= call["line"] <= max(item["extent"])]
            at = min(same, key=lambda at: abs(found[at]["line"] - call["line"]), default=None)
            if at is None:
                if not call["rank"] or call["caller"] not in resolved:
                    merged.append(call)
            elif at not in taken:
                taken.add(at)
                item = found[at]
                if call["rank"] or item["rank"] and item["call"] in {program.VIRTUAL, program.POINTER}:
                    merged.append(item)
                else:
                    merged.append({**item, "reason": None, "rank": 0, "call": program.DIRECT})
        return [*merged, *(item for at, item in enumerate(found) if at not in taken)]

    def _callee(self, callee: program.Callee, written: set[str]) -> dict[str, Any] | None:
        """A called function as the program stores know it, in the form of those from the code graph; None if it isn't
        written in the reviewed source, unless it is a check that the asked function names."""
        file, short = self._files.get(_spelling(callee.path)), _short(callee.name)
        if (file is None or not callee.body or not self._resolver._is_first_party(file.path)) and not (
                short in written and request_code.called_function(short) == 0):
            return None
        direct = callee.certain and callee.how in {program.DIRECT, program.BINARY_ONLY}
        known = ("one function is known that it can run" if callee.targets == 1 else
                 f"{callee.targets} functions are known that it can run")
        return {"reason": None if direct else _NOT_BY_NAME[callee.how].format(known=known),
                "rank": 0 if direct else 1 if callee.how != program.REFERENCE else 2,
                "path": file.path if file else callee.path, "sha256": self._sha256(file), "line": callee.extent[0],
                "caller": short, "sited": False, "approximate": False, "extent": callee.extent, "call": callee.how,
                "builds": () if set(callee.builds) == set(self._stores.builds) else callee.builds,
                "unwritten": short not in written, "called_at": callee.line or 0}

    def _open_calls(self, primary: Mapping[str, Any], all_of_them: bool) -> list[dict[str, Any]]:
        """The calls of the asked function that can run too many functions to send one, by name and number."""
        try:
            calls = self._called(primary)[2]
        except sqlite3.OperationalError:
            return []  # Said to be unfinished where the called functions are looked up.
        if not calls:
            return []
        lines = [f"line {call.line}: " if call.line else "" for call in calls[:_MAX_OPEN]]
        lines = [f"{line}[{call.how}] {call.targets} functions, such as {', '.join(call.names)}"
                 for line, call in zip(lines, calls)]
        return [{"kind": OPEN, "name": _short(primary["source_subject"]["name"]), "recorded": len(calls),
                 "text": "\n".join(lines)}]

    def _graph_callees(self, primary: Mapping[str, Any]
                       ) -> tuple[list[dict[str, Any]] | None, bool, tuple[program.Open, ...]]:
        known, complete, found, wide = False, True, [], {}
        for database, asked, unnamed in self._asked(primary):
            known = True
            called, whole = outgoing_calls(database, asked, _MAX_CALLS)
            complete &= whole
            found += [{"reason": item.reason or unnamed, "rank": max(item.rank, 2 if unnamed else 0),
                       "path": item.path, "sha256": item.sha256, "line": item.line, "caller": _short(item.name),
                       "sited": False, "approximate": False} for item in called if item.rank < _NAME_ONLY]
            for item in called:
                if item.rank >= _NAME_ONLY and says_indirect(item.reason):
                    wide.setdefault(item.reason, set()).add(item.name)
        # The graph doesn't say which of these functions belong to one call.
        opened = tuple(program.Open("virtual or pointer", None, len(names), tuple(sorted(names)[:program.MAX_NAMED]))
                       for _, names in sorted(wide.items()))
        return _merged(found) if known else None, complete, opened

    def _toward_checks(self, found: Iterable[dict[str, Any]], tested: frozenset[str],
                       acted: frozenset[str]) -> list[dict[str, Any]]:
        """The calls that can hold the check, in the order in which they are worth reading.

        Checks and changes take turns, then come the others, first those called for what they do (``acted``). A function
        that only passes its work on is followed at once, a check to the checks it calls after all of these.
        ``passed_over`` marks what neither checks nor changes anything: it is sent while there is room, and is no gap
        when there is none.
        """
        kinds: tuple[list[Any], ...] = ([], [], [])
        for call in found:
            kind = request_code.called_function(call["caller"])
            kinds[0 if call["caller"] in tested else 2 if kind is None else kind].append(call)
        kinds[0].sort(key=lambda call: request_code.called_function(call["caller"]) != 0)
        kinds[2].sort(key=lambda call: (c_subjects.logging_name(call["caller"]), call["caller"] not in acted))
        first = [call for _, _, call in sorted(
            ((turn, kind, call) for kind, calls in enumerate(kinds[:2]) for turn, call in enumerate(calls)),
            key=lambda item: item[:2])]
        followed, ordered, checks = 0, [], []

        def inside(call: Mapping[str, Any]) -> list[dict[str, Any]]:
            nonlocal followed
            body = self._body(call) if followed < _MAX_FOLLOWED else None
            if body is None:
                return []
            followed += 1
            return [{**item, "through": [*call.get("through", ()), call["caller"]], "rank": max(item["rank"], call["rank"]),
                     "reason": call["reason"] or item["reason"], **({"builds": builds} if builds else {}),
                     # How the weaker of the two calls is made: the later one is only reached by way of the first.
                     **({"call": call["call"]} if call.get("call", program.DIRECT) != program.DIRECT else {})}
                    for item in self._called(body)[0] or ()
                    if (item["path"], item["line"]) != (call["path"], call["line"])
                    and (builds := _in_both(call, item)) is not None]

        def take(call: dict[str, Any], passed_over: bool) -> None:
            ordered.append({**call, "passed_over": passed_over})
            if not passed_over:
                checks.append(call)
            if len(call.get("through", ())) + 1 >= _MAX_PASSED_ON or not self._passes_on(call):
                return
            for item in inside(call):
                kind = request_code.called_function(item["caller"])
                if not c_subjects.logging_name(item["caller"]):
                    take(item, kind is None and item["caller"] != call["caller"])

        for call in first:
            take(call, False)
        for call in kinds[2][:NEAR_CALLEES]:
            take(call, True)
        for call in [item for item in checks if request_code.called_function(item["caller"]) == 0]:
            if self._passes_on(call):
                continue
            ordered += [{**item, "passed_over": False} for item in inside(call)
                        if request_code.called_function(item["caller"]) == 0]
        return sorted(ordered, key=lambda call: call["passed_over"])

    def _body(self, call: Mapping[str, Any]) -> dict[str, Any] | None:
        """The function at the other end of a call, as far as it is needed to look up what it calls itself."""
        key = call["path"], call["sha256"], call["line"], call["caller"]
        if key not in self._bodies:
            self._bodies[key] = self._read_body(call)
        return self._bodies[key]

    def _read_body(self, call: Mapping[str, Any]) -> dict[str, Any] | None:
        file = self._files.get(_spelling(call["path"])) if call["path"] and call["line"] else None
        if file is None or not self._resolver._is_first_party(file.path):
            return None
        try:
            source = self._resolver.source_text(file.identity)
        except (ValueError, OSError, UnicodeError):
            return None
        subject = _enclosing(call, source.subjects)
        if source.sha256 != call["sha256"] or subject is None:
            return None
        return {"reference": {"locator": {"path": file.path, "file_sha256": source.sha256,
                                          "lines": [subject.first, subject.last]}},
                "source_subject": {"name": subject.name},
                "text": c_subjects.blank_excerpt("\n".join(source.lines[subject.first - 1:subject.last]))}

    def _passes_on(self, call: Mapping[str, Any]) -> bool:
        body = self._body(call)
        text = body["text"][body["text"].find("{") + 1:] if body else ""
        return bool(text) and text.count(";") <= _FEW_STATEMENTS and _LOOP.search(text) is None

    def _links(self, relation: str, calls: Iterable[Mapping[str, Any]], most: int, primary: Mapping[str, Any],
               component_id: str, *, most_bytes: int, most_parts: int | None = None, most_read: int = _MAX_READ):
        """The records of these calls' other ends within the bounds, and what was left out, by cause."""
        own = primary["reference"]["locator"]
        most_parts = MAX_PARTS if most_parts is None else most_parts
        links, missing, used, opened = [], {}, 0, set()
        aside: dict[Any, tuple[str, Mapping[str, Any]]] = {}
        for call in calls:
            named = (call["path"], call["caller"])
            function = None
            # A function that neither checks nor changes anything is not missed.
            left_out = {} if call.get("passed_over") else missing
            read = {item[:3] for item in opened}
            if len(read) < most_read or named in {item[3] for item in opened}:
                cause, record, function = self._record(call, component_id)
                if function is not None:
                    path, first, last = function
                    if path == own["path"] and [first, last] == own["lines"]:
                        continue  # The function calls itself.
                    opened.add((*function, named))
                    if function in read:
                        continue
                if record is None and not cause:
                    continue
                if record is None:
                    left_out.setdefault(cause, set()).add(function or named)
                    aside.setdefault(function or named, (cause, call))
                    continue
                size = len(canonical_json(record))
                if len(links) < most and used + size <= most_bytes:
                    used += size
                    links.append((record, {
                        "evidence_id": record["evidence_id"], "primary_evidence_id": primary["evidence_id"],
                        "relation": relation, "match": "possible" if call["reason"] else "exact",
                        **({"reason": call["reason"]} if call["reason"] else {}),
                        **({"through": call["through"]} if call.get("through") else {}),
                        **({"toward": call["toward"]} if call.get("toward") else {}),
                        **_call_kind(call),
                        **({"call_line": call["line"]} if call["sited"] else {})}))
                    continue
                aside.setdefault(function or named, ("bound", call))
            left_out.setdefault("bound", set()).add(function or named)
        parts: list[dict[str, Any]] = []
        shown: set[Any] = set()
        for one, (cause, call) in list(aside.items())[:2 * most_parts]:
            entry = self._part(relation, call) if len(parts) < most_parts else None
            if entry is None or used + len(canonical_json(entry)) > most_bytes:
                continue
            missing.get(cause, set()).discard(one)
            shown.add(one)
            if (entry["path"], entry["lines"]) not in [(part["path"], part["lines"]) for part in parts]:
                used += len(canonical_json(entry))
                parts.append(entry)
        missing = {cause: left for cause, left in missing.items() if left} | ({_IN_PART: shown} if shown else {})
        gaps: list[Any] = [(cause, tuple((component_id, item) for item in callers))
                           for cause, callers in sorted(missing.items())]
        return links, gaps, parts

    def _part(self, relation: str, call: Mapping[str, Any]) -> dict[str, Any] | None:
        """The function at the other end of a call as plain lines, whatever component it belongs to."""
        resolver = self._resolver
        file = self._files.get(_spelling(call["path"])) if call["path"] and call["line"] else None
        if file is None or not resolver._is_first_party(file.path):
            return None
        try:
            source = resolver.source_text(file.identity)
        except (ValueError, OSError, UnicodeError):
            return None
        subject = _enclosing(call, source.subjects)
        if source.sha256 != call["sha256"] or subject is None:
            return None
        membership = self._membership.get(file.path)
        return {"kind": side_context.CALL, "relation": relation, "name": subject.name, "path": file.path,
                "lines": [subject.first, subject.last], "match": "possible" if call["reason"] else "exact",
                **({"reason": call["reason"]} if call["reason"] else {}),
                **({"through": call["through"]} if call.get("through") else {}),
                **({"toward": call["toward"]} if call.get("toward") else {}),
                **_call_kind(call),
                **({"call_line": call["line"]} if call["sited"] else {}),
                **({"build_membership": membership} if membership else {}),
                "text": side_context.excerpt(source.lines, subject.first, subject.last,
                                             call["line"] if call["sited"] else None, hide=lambda text: redact(text)[0])}

    def _graph_calls(self, primary: Mapping[str, Any]) -> tuple[bool, list[dict[str, Any]], bool]:
        """If the merged graph has the asked function, the calls that lead to it, and if these are all of them."""
        known, complete, calls = False, True, []
        for database, asked, unnamed in self._asked(primary):
            known = True
            found, whole = incoming_calls(database, asked, _MAX_CALLS)
            complete &= whole
            calls += [{"reason": call.reason or unnamed, "rank": max(call.rank, 2 if unnamed else 0),
                       "path": call.path, "sha256": call.sha256, "line": call.line, "caller": _short(call.caller),
                       "sited": call.sited, "approximate": False} for call in found]
        return known, _merged(calls), complete

    def _asked(self, primary: Mapping[str, Any]) -> Iterable[tuple[sqlite3.Connection, list[str], str | None]]:
        """The asked function in each part of the merged graph, with the reason if only its place matches."""
        locator = primary["reference"]["locator"]
        first, last = locator["lines"]
        short = _short(primary["source_subject"]["name"])
        for database in self._graphs:
            here = functions_at(database, locator["path"], locator["file_sha256"], first, last)
            asked, unnamed = [item for item in here if short and _short(item.name) == short], None
            if not asked:
                # The parser gives some functions, mostly operators, no name. A lambda inside one is shorter.
                asked = [item for item in here if item.name.startswith("<anonymous@") and item.start <= first + 1
                         and item.end == last]
                unnamed = "the called function was matched only by its place; the code graph has no name for it"
            if asked:
                yield database, [item.identity for item in asked], unnamed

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
                rank = 1 if reason else 0
                if not exact:
                    rank, reason = 2, ambiguity or "the code graph does not establish this call"
                elif dispatch in _RESOLVED_INDIRECT:
                    rank, reason = indirect_call(candidates or 0)
                elif ambiguous:
                    rank, reason = 1, "the code graph knows the place of this call only approximately"
                known = calls.get(site)
                if known is None or rank < known["rank"]:
                    calls[site] = {"reason": reason, "rank": rank, "path": path, "sha256": sha256, "line": line,
                                   "caller": "", "sited": path is not None, "approximate": bool(ambiguous)}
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
        subject = _enclosing(call, subjects)
        if subject is None:
            # An approximate place outside every function is a declaration or another mention, not a caller.
            return "" if call["approximate"] else "source", None, None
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


def _enclosing(call: Mapping[str, Any], subjects: Iterable[Any]) -> Any | None:
    """The smallest function around the place of a call; one without a place of its own is matched by name.

    One from the program stores has to be in the function that they name, or in a lambda or local class of it."""
    around = [item for item in subjects if item.kind == "function" and item.first <= call["line"] <= item.last
              and (call["sited"] or _short(item.name) == call["caller"])]
    found = min(around, key=lambda item: (item.last - item.first, item.first), default=None)
    if found is None or "extent" not in call or _short(found.name) == call["caller"]:
        return found
    first, last = call["extent"]
    return found if found.first <= first <= last <= found.last and last - first < found.last - found.first else None


def _in_both(one: Mapping[str, Any], other: Mapping[str, Any]) -> tuple[str, ...] | None:
    """The builds that have two calls, empty for all of them; None if no build has both."""
    first, second = one.get("builds") or (), other.get("builds") or ()
    if not first or not second:
        return tuple(first or second)
    return tuple(sorted({*first} & {*second})) or None


def _strength(call: Mapping[str, Any]) -> tuple[bool, int]:
    return call["reason"] is not None, call["rank"]


def _as_weak_as(call: dict[str, Any], after: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The call, not better established than any of those after it on the way to the asked function."""
    weakest = max(after, key=_strength, default=call)
    if call["reason"] or not weakest["reason"]:
        return call
    return {**call, "rank": max(call["rank"], weakest["rank"]), "reason": _WEAKER_BELOW.format(reason=weakest["reason"])}


def _same_place(one: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    """Two callers for one line, such as a function and a lambda in it: the inner one, with the weaker word."""
    inner, weaker = (min(one, other, key=lambda call: call["extent"][1] - call["extent"][0]),
                     max(one, other, key=lambda call: call["rank"]))
    return {**inner, **{key: weaker[key] for key in ("reason", "rank", "call", "targets")},
            **{key: one[key] or other[key] for key in ("on_route", "from_input")}}


def _call_kind(call: Mapping[str, Any]) -> dict[str, Any]:
    """How a call from the program stores is made, unless by name, and its builds, unless all."""
    return {**({"call": call["call"]} if call.get("call", program.DIRECT) != program.DIRECT else {}),
            **({"builds": list(call["builds"])} if call.get("builds") else {})}


def _marks(call: Mapping[str, Any]) -> str:
    said = _call_kind(call)
    words = [*([said["call"]] if "call" in said else []), *(["possible"] if call["reason"] else []),
             *([f"by way of {', '.join(call['toward'])}"] if call.get("toward") else []),
             *([f"in {' and '.join(said['builds'])}"] if "builds" in said else []),
             *(["there can be more functions behind it than are named"] if call.get("many_beyond") else [])]
    return f" [{', '.join(words)}]" if words else ""


def _hands_on(body: Mapping[str, Any], line: int) -> bool:
    """If the call on this line passes a parameter of its own function, or its result is returned as it is."""
    at = line - body["reference"]["locator"]["lines"][0]
    rows = body["text"].split("\n")
    return c_subjects.uses_parameter(body["text"], [at + 1]) or re.match(r"\s*return\b", rows[at]) is not None


def _around(plain: list[str], shown: list[str], at: int) -> str:
    """The statement on row ``at``, with the condition it stands under or the first thing done with its result."""
    start = end = at
    while start > max(1, at - 2) and plain[start - 1].strip() and plain[start - 1].rstrip()[-1] not in ";{}:":
        start -= 1
    while end < min(len(plain) - 1, at + 4) and ";" not in "".join(plain[at:end + 1]):
        end += 1
    said = " ".join(" ".join(shown[start:end + 1]).split())
    return said if len(said) <= _MAX_STATEMENT else said[:_MAX_STATEMENT] + " [cut]"


def _decided_by_callers(primary: Mapping[str, Any], item: Mapping[str, Any]) -> bool:
    """If a question its own code can settle turns on a value that the callers pass in."""
    family = (item.get("procedure") or {}).get("recognizer")
    if family == c_subjects.LOG_SINK or primary.get("truncated"):
        return False
    first = primary["reference"]["locator"]["lines"][0]
    lines = (primary["source_subject"].get("recognisers") or {}).get(family) or ()
    return c_subjects.uses_parameter(str(primary.get("excerpt") or ""), [line - first + 1 for line in lines])


def exact_link(context: Mapping[str, Any] | None, primary: Mapping[str, Any],
               resolved: Mapping[str, Any]) -> dict[str, Any] | None:
    """The prerequisite binding of a cited record the graph links to the asked function; None for a possible link."""
    for link in (context or {}).get("links", ()):
        if (link["match"] == "exact" and link["evidence_id"] == resolved.get("evidence_id")
                and link["primary_evidence_id"] == primary.get("evidence_id")):
            return {"kind": link["relation"], "basis": "code_graph_call; the prerequisite remains analyst_assessed",
                    "primary": dict(primary["reference"]), "context": dict(resolved["reference"]),
                    **({"through": link["through"]} if "through" in link else {}),
                    **({"call_line": link["call_line"]} if "call_line" in link else {})}
    return None


def reached_link(package: Mapping[str, Any], primary: Mapping[str, Any],
                 resolved: Mapping[str, Any]) -> dict[str, Any] | None:
    """The prerequisite binding of a cited function that was looked up and that established calls lead to."""
    locator, subject = resolved["reference"]["locator"], resolved.get("source_subject") or {}
    if subject.get("kind") != "function" or not subject.get("complete") or not locator.get("lines"):
        return None
    for entry in package.get(REACHED, {}).get(primary.get("evidence_id"), ()):
        if (entry["path"], entry["file_sha256"]) == (locator.get("path"), locator.get("file_sha256")) \
                and locator["lines"][0] <= entry["lines"][0] and entry["lines"][1] <= locator["lines"][1] \
                and _short(entry["name"]) == _short(str(subject.get("name") or "")):
            return {"kind": "callee", "basis": "code_graph_call; the prerequisite remains analyst_assessed",
                    "primary": dict(primary["reference"]), "context": dict(resolved["reference"]),
                    **({"through": entry["through"]} if "through" in entry else {})}
    return None


def known_link(package: Mapping[str, Any], primary: Mapping[str, Any],
               resolved: Mapping[str, Any]) -> tuple[Mapping[str, Any], dict[str, Any]] | None:
    """The known caller that a cited function is, and the prerequisite binding of its citation."""
    locator, subject = resolved["reference"]["locator"], resolved.get("source_subject") or {}
    if subject.get("kind") != "function" or not subject.get("complete") or not locator.get("lines"):
        return None
    found = [(caller, known) for known in package.get(KNOWN_CALLERS, {}).get(primary.get("evidence_id"), ())
             for caller in known["callers"] if "lines" in caller
             and (caller["path"], caller["file_sha256"]) == (locator.get("path"), locator.get("file_sha256"))
             and locator["lines"][0] <= caller["lines"][0] and caller["lines"][1] <= locator["lines"][1]
             and _short(caller["name"]) == _short(str(subject.get("name") or ""))]
    if not found:
        return None
    caller, known = min(found, key=lambda item: item[0]["match"] != "exact")
    return caller, {"kind": "caller", "basis": "code_graph_call; the prerequisite remains analyst_assessed",
                    "primary": dict(primary["reference"]), "context": dict(resolved["reference"]),
                    "call_line": caller["line"], **({"toward": [known["name"]]} if known.get("above") else {})}


def possible_links(context: Mapping[str, Any] | None, primary: Mapping[str, Any],
                   resolved: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The links between a cited record and the asked function, in either direction, that are only possible."""
    return [link for link in (context or {}).get("links", ())
            if link["match"] == "possible" and link["evidence_id"] == resolved.get("evidence_id")
            and link["primary_evidence_id"] == primary.get("evidence_id")]


def is_indirect(link: Mapping[str, Any]) -> bool:
    """If the call goes through a base class, a pointer or library code. Only the stores mark it with a key of its own."""
    return bool({"call", "toward"} & link.keys()) or says_indirect(link.get("reason"))


def keep_links(value: Mapping[str, Any], *, primaries: Iterable[str], records: Iterable[str]) -> dict[str, Any]:
    """``value`` with only the links between these questions' own evidence and these records."""
    context = value.get("call_context")
    if context is None:
        return dict(value)
    primaries, records = set(primaries), set(records)
    own = [link for link in context["links"] if link["primary_evidence_id"] in primaries]
    links = [link for link in own if link["evidence_id"] in records]
    unknown = {identity: item["reason"] for item in context.get("unknown", ())
               for identity in item["primary_evidence_ids"] if identity in primaries}
    unknown |= dict.fromkeys({link["primary_evidence_id"] for link in own}
                             - {link["primary_evidence_id"] for link in links},
                             _NONE_SENT if any(link["relation"] == "callee" for link in own) else _NOT_SENT)
    beside = side_context.of_questions(context.get("context", ()), primaries)
    kept = {key: item for key, item in value.items() if key != "call_context"}
    return ({**kept, "call_context": _context(context["rule"], links, unknown, beside)}
            if links or unknown or beside else kept)


def _context(rule: str, links: list[Any], unknown: Mapping[str, str],
             beside: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    reasons: dict[str, list[str]] = {}
    for identity, reason in sorted(unknown.items()):
        reasons.setdefault(reason, []).append(identity)
    return {"rule": rule, "links": links, **({"unknown": [
        {"primary_evidence_ids": identities, "reason": reason} for reason, identities in sorted(reasons.items())]}
        if reasons else {}), **({"context_rule": side_context.rule(beside), "context": beside} if beside else {})}


def with_context(package: Mapping[str, Any], entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The package with more code beside its evidence."""
    held = package.get("call_context") or {"rule": RULE, "links": []}
    beside = side_context.once([*held.get("context", ()), *entries])
    return {**package, "call_context": {**held, "context_rule": side_context.rule(beside), "context": beside}}


def _tested(text: str) -> frozenset[str]:
    """The functions whose result a condition or the returned value of this blanked definition rests on."""
    names: set[str] = set()
    for found in _TESTED.finditer(text):
        end, depth = found.end(), 0
        while end < len(text) and (depth or text[end] != ";"):
            depth += (text[end] == "(") - (text[end] == ")")
            end += 1
            if depth <= 0 and found.group() != "return":
                break
        names.update(_CALLED.findall(text, found.end(), end))
    return frozenset(names)


def _merged(calls: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """One call per place, the best established one: both sources of the calls can hold the same call."""
    best: dict[Any, dict[str, Any]] = {}
    for call in calls:
        key = (_spelling(call["path"] or ""), call["line"], call["sited"], "" if call["sited"] else call["caller"])
        if key not in best or call["rank"] < best[key]["rank"]:
            best[key] = call
    return list(best.values())


def _function(record: Mapping[str, Any] | None) -> bool:
    subject = (record or {}).get("source_subject") or {}
    return (subject.get("kind") == "function" and subject.get("language") == c_subjects.LANGUAGE
            and subject.get("complete") is True)


def _short(name: str) -> str:
    return _short_name(_UNNAMED.sub("", name))


def _spelling(path: str) -> str:
    return path.replace("\\", "/").casefold()
