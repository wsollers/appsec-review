"""``query_input_routes``: where outside input enters the C/C++ builds, and what it is known to reach.

The answers come from the files of ``job_input_route_index``. They hold no scanner result, no severity and no decision about an
issue. A route that is missing proves nothing, so a function without a known route never becomes a row that can be cited: it is
only named in the gaps.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any

from appsec_review.jobs.artifacts import INPUT_ROUTE_INDEXES, INPUT_ROUTE_SUMMARY
from appsec_review.jobs.job_input_route_index import job as producer
from appsec_review.reachability.declared import PROBLEMS, UNMATCHED
from appsec_review.reachability.input_routes import DECLARED, FAR, OTHER_WAYS, PASSED_ON, READ, SOURCES, WALK, Entry, Route, Routes, Step, rank
from appsec_review.reachability.query import NO_FILE, locate
from appsec_review.reachability.store import settled_state
from appsec_review.retrieval._query_work import RequestError
from appsec_review.retrieval.model import normalize_relative_path
from appsec_review.review.source_windows import never_shown
from appsec_review.review.verifier_context import EXACT, POSSIBLE
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import file_sha256

TOOL = "query_input_routes"
MODES = ("entries", "routes", "reaches")
LIMIT_S = 10.0                  # for the lookup itself; reading and checking the files the first time comes on top
_TARGETS = 20                   # functions of one name that are answered for
_NAMED = 3                      # declared entry points that a gap names
_STEPS = 40                     # steps of a route that are shown
_TEXT = 200
_BRIEF = 70                     # of a name or path in a gap: a review cell shows 200 characters of one

NO_ROUTE = "That does not show that outside input can't get there."
_ROUTE_NOTE = "Shows how outside input can get here, not that a given value comes from outside. Other routes can exist."
_REACH_NOTE = "Shows where this input can lead, not which values arrive. The list can lack functions."
_ENTRY_NOTE = {READ: "The function reads outside input here. Places that are not listed can exist.",
               DECLARED: "The operator declared that outside input arrives in this function.",
               PASSED_ON: "Data that has already come in from outside is passed to this function."}


# -- the files of the run ------------------------------------------------------------------------------


Watched = tuple[Path, tuple[int, ...] | None]           # a file and its state when it was read


@dataclass(frozen=True, slots=True)
class Opened:
    builds: tuple[Routes, ...] = ()
    gaps: tuple[str, ...] = ()
    watched: tuple[Watched, ...] = ()
    names: tuple[str, ...] = ()             # the index file of each build
    failed: bool = False                    # a build couldn't be read, so the next lookup tries again
    refused: tuple[Watched, ...] = ()       # files that are no good; reading them again makes sense only if they change


_LOCK = threading.RLock()       # a store is read by one thread at a time
_OPEN: dict[tuple[int, Path], Opened] = {}


def _unchanged(watched: Iterable[Watched]) -> bool:
    return all(state is not None and settled_state(file) == state for file, state in watched)


def summary(run_root: Path) -> tuple[Mapping[str, Any] | None, Path | None, str]:
    """What the run's ``job_input_route_index`` recorded and its file, or why there is nothing."""
    try:
        found = [item.path for item in resolve_artifact_inputs(run_root, INPUT_ROUTE_SUMMARY)
                 if item.path.name == producer.SUMMARY_FILENAME]
        if not found:
            return None, None, "job_input_route_index has not finished in this run"
        document = json.loads(found[0].read_text(encoding="utf-8"))
        if document["schema"] != producer.SCHEMA:
            return None, None, f"its summary has the schema {document['schema']}"
        if not document["builds"]:
            reason = "it is switched off" if document["enabled"] is False else "; ".join(map(str, document["gaps"]))
            return None, None, reason or "the run has no C or C++ build with a program store"
        return document, found[0], ""
    except FileNotFoundError:
        return None, None, "job_input_route_index has not finished in this run"
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, None, f"its summary can't be read ({type(exc).__name__})"


def _unavailable(reason: str) -> str:
    return f"the index of outside-input routes is unavailable, and nothing follows from that about any code: {reason}"


def opened(run_root: Path) -> Opened:
    """The routes of every build whose files are what the job recorded. Call it with ``_LOCK`` held."""
    run_root = Path(run_root).resolve()
    document, path, reason = summary(run_root)
    if document is None or path is None:
        return Opened(gaps=(_unavailable(reason),))
    key = os.getpid(), path.resolve()
    known = _OPEN.get(key)
    if known is not None and not known.failed and _unchanged((*known.watched, *known.refused)):
        return known
    # The files of the builds that could be opened are not read again only because another build failed.
    kept: dict[str, Routes] = {}
    if known is not None and _unchanged(known.watched):
        kept = dict(zip(known.names, known.builds, strict=True))
        del _OPEN[key]
    for old in [other for other in _OPEN if other == key or other[0] != key[0] or len(_OPEN) > 1]:
        for build in _OPEN.pop(old).builds:
            if old[0] == key[0]:
                build.close()
    folders = {item.path.name: item.path for item in resolve_artifact_inputs(run_root, INPUT_ROUTE_INDEXES)}
    builds: dict[str, Routes] = {}
    gaps: list[str] = []
    watched: list[Watched] = [(path, settled_state(path))]
    refused: list[Watched] = []
    failed = False
    for row in document["builds"]:
        read: list[Watched] = []
        try:
            index, store = folders[row["index"]["file"]], run_root / row["store"]["path"]
            for file, wanted in ((index, row["index"]["sha256"]), (store, row["store"]["sha256"])):
                read.append((file, settled_state(file)))
                if index.name not in kept and file_sha256(file) != wanted:
                    raise ValueError(f"{file.name} is not the file that was recorded")
            routes = kept.pop(index.name, None) or Routes(index, store)
            gaps += _not_read(row, routes)
            builds[index.name] = routes
            watched += read
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            gaps.append(_unavailable(f"build {row.get('build')}: {exc if isinstance(exc, ValueError) else type(exc).__name__}"))
            # What the files hold stays as it is, but a read error can pass.
            if read and not isinstance(exc, (OSError, sqlite3.OperationalError)):
                refused += read
            else:
                failed = True
            continue
    for build in kept.values():
        build.close()
    gaps += [str(text) for text in (*document["gaps"], *document["warnings"])]
    result = Opened(tuple(builds.values()), tuple(dict.fromkeys(gaps)), tuple(watched), tuple(builds), failed, tuple(refused))
    _OPEN[key] = result
    return result


def _not_read(row: Mapping[str, Any], routes: Routes) -> list[str]:
    """What the index lacks of a build. Entry points that the operator declared wrongly say nothing about how the build was read."""
    unread = f"build {row['build']} was not read completely, so entry places and routes can be missing"
    if not row["complete"]:
        return [unread]
    if not row["input_facts_missing"]:
        return []
    declared = {f"declared by the operator: {text}": reason for reason, text in PROBLEMS.items()}
    unmatched, unsure = [], []
    for name, detail in routes.program.store.execute(
            "SELECT DISTINCT name,detail FROM gaps WHERE kind='input_facts_missing' ORDER BY name,detail"):
        reason = declared.get(detail)
        if reason is None:
            return [unread]
        (unmatched if reason in UNMATCHED else unsure).append(name)
    return [f"build {row['build']}: {len(names)} entry point(s) that the operator declared {problem}: {', '.join(names[:_NAMED])}"
            + (f" and {len(names) - _NAMED} more" if len(names) > _NAMED else "")
            for names, problem in ((unmatched, "match no function of it, so the routes from there are missing"),
                                   (unsure, "can't be told apart from other functions, so the routes from there are only possible"))
            if names]


@contextmanager
def reading(run_root: Path) -> Iterator[tuple[tuple[Routes, ...], tuple[str, ...]]]:
    """The routes of the run's builds for a caller other than the lookup, and what is missing."""
    with _LOCK:
        files = opened(run_root)
        yield files.builds, files.gaps


def population(core: Any) -> dict[str, Any]:
    """What the index holds, for the list of available evidence."""
    document, path, reason = summary(core.run_root)
    if document is None or path is None:
        return {"count": 0, "builds": 0, "gaps": 1, "reason": reason, "sha256": None}
    return {"count": sum(row["entries"] for row in document["builds"]), "builds": len(document["builds"]),
            "gaps": len(document["gaps"]), "reason": None, "sha256": file_sha256(path)}


# -- the request ---------------------------------------------------------------------------------------


def request_error(parameters: Mapping[str, Any]) -> str | None:
    """Why a request can't be answered. The review cells ask before they send it."""
    given = {key for key, value in parameters.items() if value is not None and value is not False}
    mode = parameters.get("mode")
    if mode not in MODES:
        return f"mode must be one of {', '.join(MODES)}"
    if "line" in given and "path" not in given:
        return "line needs the path of its file"
    if mode != "entries" and not given & {"function_name", "path"}:
        return f"mode {mode} needs function_name or a file (with a line for one function)"
    if mode != "entries" and (wrong := sorted(given & {"input_kind", "include_passed_on"})):
        return f"{' and '.join(wrong)} can only be used with mode entries"
    if parameters.get("input_kind") not in (None, *SOURCES):
        return f"input_kind must be one of {', '.join(SOURCES)}"
    return None


@dataclass(frozen=True, slots=True)
class _Request:
    mode: str
    function_name: str | None
    path: str | None
    line: int | None
    folder: str | None
    input_kind: str | None
    include_passed_on: bool

    def in_folder(self, path: str) -> bool:
        if self.folder is None:
            return True
        folder, path = self.folder.lower(), path.lower()
        return path == folder or path.startswith(folder + "/")

    @property
    def place(self) -> str:
        return _brief(self.function_name or f"{self.path}{f':{self.line}' if self.line else ''}")


def query_input_routes(core: Any, *, mode: str, function_name: str | None = None, path: str | None = None, line: int | None = None,
                       folder: str | None = None, input_kind: str | None = None, include_passed_on: bool = False, limit: int = 20,
                       cursor: str | None = None) -> dict[str, Any]:
    parameters = {"mode": mode, "function_name": function_name, "path": path, "line": line, "folder": folder,
                  "input_kind": input_kind, "include_passed_on": bool(include_passed_on)}
    if error := request_error(parameters):
        raise RequestError(error)
    if type(limit) is not int or not 1 <= limit <= min(100, core.limits.max_results):
        raise RequestError("result limit exceeds bound")
    if line is not None and (type(line) is not int or line < 1):
        raise RequestError("invalid line")
    if function_name is not None and not 1 <= len(function_name) <= 4096:
        raise RequestError("invalid function name")
    for key in ("path", "folder"):
        if parameters[key] is not None:
            parameters[key] = normalize_relative_path(parameters[key].rstrip("/") or parameters[key])
    request = _Request(**parameters)
    parameters |= {"limit": limit, "cursor": cursor}
    offset = core._offset(cursor, core._request_hash(TOOL, parameters))
    with _LOCK:
        files = opened(core.run_root)       # before the clock of the lookup starts: the first one reads all of them

        def operation(deadline: float) -> tuple[Any, ...]:
            deadline += max(0.0, LIMIT_S - core.limits.timeout_ms / 1000)
            if not files.builds:
                return [], list(files.gaps), False, offset
            answer = {"entries": _entries, "routes": _routes, "reaches": _reaches}[mode]
            rows, gaps = answer(files.builds, request, offset + limit + 1, lambda: core._check_deadline(deadline))
            page = rows[offset:offset + limit]
            if not page and not gaps:
                gaps = ["nothing more is known. " + NO_ROUTE] if offset else [f"nothing is known about {request.place}. {NO_ROUTE}"]
            sources: dict[str, Mapping[str, Any] | None] = {}
            for row in page:
                _resolve(core, row, sources)
                core._check_deadline(deadline)
            return page, [*gaps, *files.gaps], len(rows) > offset + limit, offset

        return core._execute(TOOL, parameters, operation)


def _resolve(core: Any, row: dict[str, Any], sources: dict[str, Mapping[str, Any] | None]) -> None:
    """Gives the row the identity of its source file, by which it can be cited like other source evidence."""
    path = row["location"]["path"]
    if path not in sources:
        found = core.find(kind="source_file", path=path, indexes=("source",), limit=1)["results"] if "source" in core.indexes else []
        sources[path] = found[0] if found else None
    if (source := sources[path]) is not None:
        row["identity"] = source["identity"]


# -- the answers ---------------------------------------------------------------------------------------
# Each takes the builds, the request and how many rows are wanted, and returns at least so many if there are more.


Rows = tuple[list[dict[str, Any]], list[str]]


def _entries(builds: Sequence[Routes], request: _Request, _wanted: int, check: Callable[[], None]) -> Rows:
    found: dict[tuple[Any, ...], tuple[Entry, str, list[str]]] = {}
    passed_on = 0
    gaps: list[str] = []
    for build in builds:
        check()
        functions = None
        if request.function_name is not None or request.line is not None:
            functions = {number for number, _places in _targets(build, request, gaps)}
        for entry in build.entries(source=request.input_kind, path=request.path if functions is None else None):
            if functions is not None and entry.function not in functions or not request.in_folder(entry.path):
                continue
            if entry.arrival == PASSED_ON and not request.include_passed_on:
                passed_on += 1
                continue
            key = entry.path, entry.line, entry.arrival, entry.source, entry.detail
            if key in found:
                found[key][2].append(build.build)
            else:
                found[key] = entry, build.gate.function(entry.function)["name"], [build.build]
    rows, hidden = [], 0
    for entry, name, names in sorted(found.values(), key=lambda item: (rank(item[0])[:4], item[0].detail, item[1])):
        if never_shown(entry.path):
            hidden += 1
            continue
        rows.append(_row(name, entry.path, entry.line, names, _ENTRY_NOTE[entry.arrival], input=_input(entry, place=False)))
    if not rows and not hidden:
        # Reasons of single builds only matter where no build has the place.
        gaps = [*dict.fromkeys(gaps), "no entry place of outside input is known for this request. Others can exist: only what the "
                                      "analysis recognises or the operator declared is listed"]
    else:
        gaps = _more_names(gaps)
    if passed_on:
        gaps.append(f"{passed_on} function(s) that get data passed on that had already come in from outside are not listed; "
                    "include_passed_on lists them")
    return rows, [*gaps, *_hidden(hidden)]


def _routes(builds: Sequence[Routes], request: _Request, wanted: int, check: Callable[[], None]) -> Rows:
    whole_file = request.function_name is None and request.line is None
    gaps: list[str] = []
    ways: dict[tuple[str, int, str], list[tuple[int, int, int, int]]] = {}      # of each function: distances, build, number
    for at, build in enumerate(builds):
        check()
        for number, (name, path, line) in _targets(build, request, gaps):
            known = ways.setdefault((path, line, name), [])
            if build.distance[number] != FAR:
                known.append((build.near_distance[number], build.distance[number], at, number))
    hidden = [place for place in ways if never_shown(place[0])]
    shown = {place: sorted(known) for place, known in ways.items() if place not in hidden}
    rows: dict[str, dict[str, Any]] = {}
    open_ways = [(place, builds[at], builds[at].routes(number, from_arrival=True))
                 for place, known in sorted(shown.items(), key=lambda item: (item[1][:1], item[0])) for _near, _far, at, number in known]
    # First the best route of each function, then the second one of each, so that a longer list begins with the shorter one.
    while open_ways and len(rows) < wanted:
        following, before = [], None
        for place, build, routes in open_ways:
            check()
            if whole_file and place != before and len(rows) >= wanted:
                break
            before = place
            if (route := next(routes, None)) is None:
                continue
            row = _route_row(route)
            key = json.dumps(row, sort_keys=True)
            rows.setdefault(key, row).setdefault("builds", []).append(build.build)
            following.append((place, build, routes))
        open_ways = [] if whole_file else following
    for row in rows.values():
        row["builds"] = sorted(set(row["builds"]))
    unknown = sorted(place for place, known in shown.items() if not known)
    if whole_file and len(unknown) > 3:
        texts = [f"{len(unknown)} of {len(shown)} functions in {request.place} have no known route of outside input. " + NO_ROUTE]
    else:
        texts = [f"no route of outside input is known for {_brief(name)}. {NO_ROUTE} {path}:{line}" for path, line, name in unknown[:6]]
        texts += [f"{len(unknown) - 6} more function(s) of this name have no known route either"] if len(unknown) > 6 else []
    most = 0 if whole_file else max((builds[at].caller_count(number) for known in shown.values() for *_, at, number in known), default=0)
    if most > OTHER_WAYS:
        texts.insert(0, f"only {OTHER_WAYS} of the {most} recorded calls to this function were looked at for further routes, so others can exist")
    return list(rows.values()), [*texts, *(() if ways else dict.fromkeys(gaps)), *_more_names(gaps), *_hidden(len(hidden))]


def _reaches(builds: Sequence[Routes], request: _Request, _wanted: int, check: Callable[[], None]) -> Rows:
    gaps: list[str] = []
    found: dict[tuple[str, str, int], dict[str, Any]] = {}
    started = capped = False
    not_an_entry: set[str] = set()
    unnamed = 0
    for build in builds:
        check()
        starts = _starts(build, request, gaps)
        if not starts:
            continue
        started = True
        not_an_entry |= {step.name for number in starts if not build.entries_of(number)
                         and not never_shown((step := build.step(number)).path)}
        walk = build.reaches(starts)
        capped, unnamed = capped or walk.capped, max(unnamed, walk.unnamed_calls)
        unseen = {number for number in starts if never_shown(build.step(number).path)}     # after a file that is not shown
        for reached in walk.found:
            step = reached.step
            if reached.before in unseen or never_shown(step.path):
                unseen.add(step.function)
            if not request.in_folder(step.path):
                continue
            key = step.name, step.path, step.line
            order = reached.hops, not reached.established or step.function in unseen
            if key in found:
                known = found[key]
                known["builds"].append(build.build)
                if order >= known["order"]:
                    continue
            before = build.step(reached.before)
            found[key] = {"order": order, "step": step, "before": before,
                          "builds": found[key]["builds"] if key in found else [build.build]}
    rows, hidden = [], 0
    for (name, path, line), item in sorted(found.items(), key=lambda pair: (pair[1]["order"], pair[0][1], pair[0][2], pair[0][0])):
        if not path or never_shown(path):
            hidden += bool(path)
            continue
        step, before = item["step"], item["before"]
        rows.append(_row(name, path, line, item["builds"], _REACH_NOTE, distance=item["order"][0],
                         certainty=POSSIBLE if item["order"][1] else EXACT,
                         through=_call(step) | ({"note": "a function whose file is not shown to reviewers"} if never_shown(before.path)
                                                else {"function": _cut(before.name), **_place(before.path, before.line)})))
    texts = [] if started else list(dict.fromkeys(gaps)) or [f"nothing is known about {request.place}. {NO_ROUTE}"]
    if not_an_entry:
        texts.append("the rows show what is reached, not that outside input gets there, because this is not a known entry place of "
                     f"outside input: {', '.join(map(_brief, sorted(not_an_entry)[:3]))}")
    if started and not rows and not hidden:
        texts.append("no function is known to be reached from here" + (" in this folder" if request.folder else "") + ". " + NO_ROUTE)
    if capped:
        texts.append(f"the search ended after the {WALK} nearest functions of a build; more exist")
    if unnamed:
        texts.append(f"{unnamed} call(s) on the way have no known target, so what they lead to is missing here")
    return rows, [*texts, *_more_names(gaps), *_hidden(hidden)]


# -- places ----------------------------------------------------------------------------------------------


_MORE_NAMES = "more functions have this name; give the file and line of the one you mean"


def _more_names(gaps: Iterable[str]) -> list[str]:
    return [_MORE_NAMES] if _MORE_NAMES in gaps else []


def _targets(build: Routes, request: _Request, gaps: list[str]) -> Iterator[tuple[int, tuple[str, str, int]]]:
    """The functions of one build that the request names. ``gaps`` gets the reasons why there are none."""
    if request.path is None:
        numbers = build.named(request.function_name or "", _TARGETS + 1)
        if not numbers:
            gaps.append(f"no function named {request.place} is in the indexed C/C++ builds. {NO_ROUTE}")
        if len(numbers) > _TARGETS:
            gaps.append(_MORE_NAMES)
        numbers = numbers[:_TARGETS]
    else:
        if request.line is not None:
            found, reasons = locate(build.program, {"path": request.path, "line": request.line})
            numbers = [number for number, _short in found]
        else:
            numbers = build.inside(request.path)
            reasons = [] if numbers else [NO_FILE] if not build.program.in_build(request.path) else ["compiled_file_without_function"]
        if request.function_name is not None:
            named = set(build.named(request.function_name, 5_000))
            if numbers and not (both := [number for number in numbers if number in named]):
                gaps.append(f"{_brief(request.function_name)} is not in the indexed C/C++ builds at {request.path}"
                            + (f":{request.line}" if request.line else ""))
            numbers = [number for number in numbers if number in named]
        if reasons and not numbers:
            gaps.append(_REASONS.get(reasons[-1], f"no function is known there ({', '.join(reasons)})").format(place=request.place)
                        + f". {NO_ROUTE}")
    for number in numbers:
        step = build.step(number)
        if request.mode != "routes" or request.in_folder(step.path):
            yield number, (step.name, step.path, step.line)


_REASONS = {
    NO_FILE: "{place} is not in the indexed C/C++ builds; other languages are not covered",
    "line_not_in_a_function": "{place} is in no function that was compiled",
    "compiled_file_without_function": "{place}: the file was compiled, but no function of it is known",
    "path_ambiguous": "{place}: several files of the build match this path",
}


def _starts(build: Routes, request: _Request, gaps: list[str]) -> list[int]:
    if request.path is None or request.function_name is not None:
        return [number for number, _place in _targets(build, request, gaps)]
    here = build.entries(path=request.path)
    if request.line is not None:
        exact = [entry.function for entry in here if entry.line == request.line]
        return exact or [number for number, _place in _targets(build, request, gaps)]
    arrived = [entry.function for entry in here if entry.arrival != PASSED_ON] or [entry.function for entry in here]
    if not arrived:
        gaps += [f"no entry place of outside input is known in {request.place}. {NO_ROUTE}",
                 "to start from another function of the file, give its line or function_name"]
    return sorted(set(arrived))


# -- rows ------------------------------------------------------------------------------------------------


def _cut(text: str) -> str:
    return text if len(text) <= _TEXT else text[:_TEXT - 3] + "..."


def _brief(text: str) -> str:
    return text if len(text) <= _BRIEF else f"{text[:20]}...{text[23 - _BRIEF:]}"


def _place(path: str, line: int) -> dict[str, Any]:
    return {} if not path or never_shown(path) else {"path": path, **({"line": line} if line else {})}


def _call(step: Step) -> dict[str, Any]:
    called = {} if not step.call_path or not step.call_line or never_shown(step.call_path) else {
        "called_at": f"{step.call_path}:{step.call_line}"}
    return called | ({"how": step.how} if step.how else {})


def _input(entry: Entry, *, place: bool = True) -> dict[str, Any]:
    return {"kind": entry.source or "not known", "arrives": entry.arrival.replace("_", " "),
            **({"detail": _cut(entry.detail)} if entry.detail else {}), **(_place(entry.path, entry.line) if place else {})}


def _row(name: str, path: str, line: int, builds: Sequence[str], note: str, **facts: Any) -> dict[str, Any]:
    line = max(1, line)
    return {"kind": "input_route", "index": "source", "name": _cut(name),
            "location": {"path": path, "start_line": line, "end_line": line}, **facts,
            **({"builds": sorted(set(builds))} if builds else {}), "note": note}


def _route_row(route: Route) -> dict[str, Any]:
    shown = [step for step in route.steps if not never_shown(step.path)]
    hidden = len(route.steps) - len(shown)
    sure = route.established and not hidden
    steps = [{"function": _cut(step.name), **_place(step.path, step.line), **_call(step),
              **({"certainty": EXACT if step.established else POSSIBLE} if step.how else {})} for step in shown]
    if left_out := max(0, len(steps) - _STEPS):
        steps = [*steps[:_STEPS // 2], {"steps_left_out": left_out}, *steps[-(_STEPS // 2):]]
    target = route.steps[-1]
    return _row(target.name, target.path, target.line, (), " ".join([
        *([f"{hidden} step(s) are left out, because their files are not shown to reviewers."] if hidden else []),
        *([] if sure else ["Not every step is established."]), _ROUTE_NOTE]),
        certainty=EXACT if sure else POSSIBLE, distance=len(route.steps) - 1, input=_input(route.entry), steps=steps)


def _hidden(count: int) -> list[str]:
    return [f"{count} place(s) are left out, because their files are not shown to reviewers"] if count else []
