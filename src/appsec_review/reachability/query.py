"""Answers for batches of findings and of function pairs, across one or more builds."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from functools import cached_property, lru_cache
import json
import os
from pathlib import Path
from typing import Any

from .store import CORE_VERSION, Meter, Program, Progress, publish, short_name
from .sweep import (CERTAIN, CLOSED, DATA, GAP, HANDED_BACK, HOLDS, JUDGED, NOTHING, OPEN_ANYWHERE, OUTSIDE, POINTED, POSSIBLE,
                    PROGRAM, UNCOVERED, Graph, Judgments, Pass, Sweep, sweep)

ANSWER, PAIR = "appsec-review/reachability-answer/1", "appsec-review/reachability-pair/1"
RESULTS = ("reachable", "unknown", "not_reachable")
BASES = {DATA: "data_flow", CERTAIN: "call_path", JUDGED: "model_judged"}   # the strongest first
_RANK = [*BASES.values(), None].index
MEANING = {
    ANSWER: {
        "data_flow": "Untrusted data was shown to get into this function. This does not prove that the bytes arrive unchanged.",
        "call_path": "Control reaches this function from code that handles untrusted input. "
                     "This does not prove that the bytes arrive unchanged.",
        "model_judged": "A model confirmed the steps on this path that nobody proved. This is a judgment and not a proof.",
        "unknown": "Reachability from untrusted input was not shown and not ruled out. The reasons say why.",
        "not_reachable": "Nothing in the analysed builds leads to this function.",
    },
    PAIR: {
        "call_path": "Certain calls lead from the first function to the second. This says nothing about the data.",
        "unknown": "A call path was not shown and not ruled out. The reasons say why.",
        "not_reachable": "No call path leads from the first function to the second.",
    },
}
NO_FILE, PATH_UNKNOWN = "file_not_in_program", "path_unknown_to_every_build"
NOT_HERE = frozenset(("source_file_not_compiled", "function_without_body", NO_FILE, PATH_UNKNOWN))
# The build has the file, but no function at this place.
OUTSIDE_FUNCTIONS = frozenset(("line_not_in_a_function", "compiled_file_without_function"))
NOT_IN_ANY_BUILD = "No analysed build has the code of this place, so nothing was checked. This doesn't say that it is safe."
NOT_IN_A_FUNCTION = ("The file is in an analysed build, but the line isn't in a function there, so nothing was checked. "
                     "This doesn't say that it is safe.")
# The export is really incomplete: what may lead to a function isn't known, and there is nothing to show about it.
_INCOMPLETE = frozenset(("calls_incomplete", "caller_files_missing", "calls_cut_by_limit", "producer_gap", "open_calls_not_listed"))
_ROOT = """SELECT r.kind,r.basis,r.source,r.detail,p.path,r.line FROM roots r JOIN files p ON p.id=r.file WHERE r.function=?
ORDER BY r.kind<>'untrusted_input',r.basis<>'data_flow',
  CASE r.source WHEN 'network' THEN 0 WHEN 'ipc' THEN 1 WHEN 'file' THEN 2 ELSE 3 END,r.rowid LIMIT 1"""
FROM_BINARY = frozenset(("binary_call", "binary_direct_call"))
Item = Mapping[str, Any]
Answer = dict[str, Any]
Located = tuple[list[tuple[int, str]], list[str]]


def _handed_back(call: Answer) -> Answer:
    """The step from a function to its caller. If only a binary shows the call, the step says which one."""
    return {**call, "edge": "input_returned_assumed", "certain": False, "via": call["via"] if call["edge"] in FROM_BINARY else None}


class View:
    """What one pass says about the functions of one build."""

    def __init__(self, program: Program, order: bytes | bytearray, parent: Sequence[int], anywhere: Iterable[str],
                 open_calls: Iterable[str], not_shown: Iterable[str] = (), pair: bool = False,
                 judgments: Judgments | None = None, marks: bytes = b""):
        self.program, self.order, self.parent, self.pair = program, order, parent, pair
        self.anywhere, self.open_calls = sorted(anywhere), sorted(open_calls)
        self.not_shown = list(not_shown)
        self.judgments, self.marks = judgments, marks
        self.function = lru_cache(100_000)(program.function)
        self.step = lru_cache(100_000)(self._step)

    @cached_property
    def damaged(self) -> set[str]:
        """Files with a compile error. A gap that names a function is about its callers, and the file it gives may be whole."""
        return {row[0] for row in self.program.store.execute(
            "SELECT DISTINCT p.path FROM gaps g JOIN files p ON p.id=g.file WHERE g.kind='callers_not_recorded' AND p.path<>'' "
            "AND g.function<0 AND g.name=''")}

    def edge(self, source: int, target: int, calls_only: bool = False) -> Answer | None:
        """The strongest edge between two functions, else the unresolved call that has the target's name, else the call whose
        set of targets has it."""
        found = self.program.edge(source, target, calls_only)
        if found is not None:
            return found
        store = self.program.store
        short, = store.execute("SELECT short FROM functions WHERE id=?", (target,)).fetchone()
        row = store.execute(
            "SELECT p.path,u.line FROM unresolved u JOIN files p ON p.id=u.file WHERE u.function=? AND u.short<>'' AND "
            "(u.short=? OR (u.short GLOB '~*' AND ? GLOB '~*')) ORDER BY u.short<>?,p.path,u.line LIMIT 1",
            (source, short, short, short)).fetchone()
        return next(self.program.set_edges(source, target), None) if row is None else {
            "edge": "call_by_name", "certain": False, "via": None, "call_path": row[0] or None, "call_line": row[1] or None}

    def _step(self, source: int, target: int) -> Answer:
        if self.judgments is not None:
            return self._judged_step(source, target, self.judgments)
        found = self.edge(source, target, self.pair)
        if found is not None:
            return found
        call = self.edge(target, source, True)  # nothing is recorded: the core assumed that input is handed back
        assert call is not None
        return _handed_back(call)

    def _judged_step(self, source: int, target: int, judgments: Judgments) -> Answer:
        """The edge that the sweep followed: a certain one, else a confirmed one, else one without an answer."""
        a, b = self.function(source)["key"], self.function(target)["key"]
        returns, call = judgments.returns.get(a), judgments.calls.get((a, b))
        found = [{**edge, "judged": None if edge["certain"] else returns if edge["edge"].startswith("input_returned") else call}
                 for calls_only in (False, True) if (edge := self.edge(source, target, calls_only)) is not None]
        back = self.edge(target, source, True)
        if back is not None and (not found or self.marks[source] & HOLDS):
            runs = True if back["certain"] else judgments.calls.get((b, a))
            both = False if False in (returns, runs) else True if returns and runs else None
            found.append({**_handed_back(back), "judged": both})
        return min(found, key=lambda edge: 0 if edge["certain"] else (True, None, False).index(edge["judged"]) + 1)

    def chain(self, number: int) -> list[int]:
        """The functions from the root to this one."""
        found = [number]
        while self.parent[found[-1]] != found[-1]:
            found.append(self.parent[found[-1]])
        return found[::-1]

    def judge(self, number: int) -> Answer:
        order = self.order[number]
        path: list[Answer] = []
        root = None
        if order != NOTHING:
            chain = self.chain(number)
            before = None
            for at in chain:
                function = self.function(at)
                step = (dict.fromkeys(("edge", "certain", "via", "call_path", "call_line")) if before is None
                        else self.step(before, at))
                path.append({"key": function["key"], "name": function["name"], "path": function["path"],
                             "line": function["start_line"], **step})
                before = at
            root = self.root(chain[0], order)
        possible = [step["edge"] for step in path if step["certain"] is False]
        binary = sum(step["edge"] in FROM_BINARY or step["edge"] == "input_returned_assumed" and step["via"] is not None for step in path)
        if order in (POSSIBLE, HANDED_BACK):
            still = [step["edge"].startswith("input_returned") for step in path if step["certain"] is False and not step.get("judged")]
            reasons = ["only_through_possible_calls"] * (False in still) + ["input_return_not_proved"] * (True in still)
        else:
            reasons = self.reasons(number, order, root)
        result = "unknown" if reasons else "reachable" if order in BASES else "not_reachable"
        return {"result": result, "basis": None if reasons else BASES.get(order),
                "reasons": reasons, "function": self.function(number), "root": root, "path": path or None,
                "possible_edges": len(possible), "assumed_returns": possible.count("input_returned_assumed"),
                "binary_edges": binary, "callers_known_from": self.program.lifted_by(number)}

    def reasons(self, number: int, order: int, root: Answer | None) -> list[str]:
        if order == PROGRAM:
            return self.not_shown
        if order == UNCOVERED:
            assert root is not None
            own = root["detail"].split(", ") if self.parent[number] == number else ["caller_not_covered"]
            return sorted({*own, *self.anywhere})
        if order == CLOSED:
            return sorted({"ruled_out_by_model", *self.kept_open(number)})
        if order == NOTHING:
            has_body, = self.program.store.execute("SELECT has_body FROM functions WHERE id=?", (number,)).fetchone()
            return self.anywhere if has_body else sorted({*self.anywhere, "function_without_body"} - OPEN_ANYWHERE)
        return []

    def kept_open(self, number: int) -> set[str]:
        """Why judgments about single steps can't set this function aside (only with judgments). One about itself can.

        The marks tell where an open call can lead if a function was found. If not, nothing does, and it counts as a reason.
        """
        found = {*self.anywhere, *self.not_shown} - {"input_path_not_shown", *OPEN_ANYWHERE}
        if self.order[number] == UNCOVERED or self.marks[number] & (GAP | OUTSIDE | POINTED):
            found.add("caller_not_covered")
        if self.order[number] == NOTHING:
            found |= {*self.reasons(number, NOTHING, None)}
        return found

    def incomplete(self, number: int) -> set[str]:
        """Why nothing can be said about what leads to this function: no judgment at all can set it aside."""
        found = _INCOMPLETE.intersection(self.anywhere)
        return found | {"callers_not_recorded"} if self.function(number)["path"] in self.damaged else found

    def root(self, number: int, order: int) -> Answer:
        function = self.function(number)
        found = {"kind": "pair_source", "basis": "call_path", "source": "", "detail": "", "path": function["path"],
                 "line": function["start_line"]}
        if self.pair and order != UNCOVERED:
            return found
        row = None if order == UNCOVERED else self.program.store.execute(_ROOT, (number,)).fetchone()
        if row is None:
            return {**found, "kind": "coverage_gap", "detail": ", ".join(self.gaps(number, function))}
        kind, basis, source, detail, path, line = row
        return {"kind": kind, "basis": basis, "source": source, "detail": detail, "path": path or function["path"],
                "line": line or function["start_line"]}

    def gaps(self, number: int, function: Answer) -> list[str]:
        """Why callers of a function may be missing: its own gaps, or else a call that isn't resolved.

        In the pass over the program that is the call of a virtual function from a library that isn't in the program.
        """
        return sorted(self.recorded_gaps(number, function)) or (self.open_calls if self.pair else []) or ["unresolved_calls"]

    def recorded_gaps(self, number: int, function: Answer) -> set[str]:
        """The gaps that the store has for this function, its name or its file."""
        places = number, f"file {function['path']}", f"name {short_name(function['name'])}"
        found = {kind for place in places for kind in self.program.caller_gaps.get(place, ())}
        if number in self.program.lifted:
            found.discard("callers_not_recorded")
        return found - {"source_file_not_compiled"}


def _of_a_type(program: Program, number: int) -> bool:
    """Whether this is a constructor, destructor or assignment on a single line that the compiler may have written.

    The compiler writes such members for a type, and they carry the line of the type. What calls them says nothing about
    the type.
    """
    function = program.function(number)
    owner, separator, _ = function["name"].rpartition("::")
    short = short_name(function["name"])
    return function["start_line"] == function["end_line"] and bool(separator) and (
        short.startswith("~") or function["name"].endswith("::operator=") or short == short_name(owner)) and (
        not program.store.execute("SELECT generated=0 FROM functions WHERE id=?", (number,)).fetchone()[0])


def locate(program: Program, place: Item) -> Located:
    """The functions an item names, with their short names, or the reasons why there is none."""
    key, path, line = place.get("function"), place.get("path"), place.get("line")
    if key:
        number = program.by_key(key)
        if number is not None:
            return [(number, "")], []
    if not path or not isinstance(line, int) or line < 1:
        return [], ["function_not_in_program" if key else "item_has_no_location"]
    files = program.files(path)
    if len(files) > 1:
        return [], ["path_ambiguous"]
    incomplete = [] if program.meta["complete"] else ["calls_incomplete"]
    if not files:
        return [], [*incomplete, _no_function(program, path)]
    found = program.at_line(files[0], line)
    if not all(_of_a_type(program, number) for number, _ in found):
        return found, []
    reasons = list(program.file_gaps.get(files[0], ()))
    if program.store.execute("SELECT 1 FROM functions WHERE file=? AND start_line>0", files).fetchone():
        reasons.append("line_not_in_a_function")
    return [], sorted({*incomplete, *(reasons or [_no_function(program, path)])})


def _no_function(program: Program, path: str) -> str:
    return "compiled_file_without_function" if program.in_build(path) else NO_FILE


def _nothing(reasons: list[str]) -> Answer:
    return {"result": "unknown", "basis": None, "reasons": reasons, "function": None, "matched": dict.fromkeys(RESULTS, 0),
            "root": None, "path": None, "possible_edges": 0, "assumed_returns": 0, "binary_edges": 0, "callers_known_from": []}


def _judge_all(judge: Callable[[int], Answer], found: list[tuple[int, str]]) -> Answer:
    """The best answer of the functions at one place, unless different functions there disagree."""
    answers = [judge(number) for number, _ in found]
    matched = Counter(answer["result"] for answer in answers)
    best = min(answers, key=lambda answer: (
        RESULTS.index(answer["result"]), _RANK(answer["basis"]), "ruled_out_by_model" in answer["reasons"], answer["path"] is None, answer["assumed_returns"],
        answer["possible_edges"], len(answer["path"] or ())))
    if len(matched) > 1 and len({short for _, short in found}) > 1:
        best = {**best, "result": "unknown", "basis": None, "reasons": ["several_functions_match"]}
    return {**best, "matched": {result: matched[result] for result in RESULTS}}


def _combine(schema: str, item: Item, builds: list[Answer], listed: bool) -> Answer:
    """``listed``: every build knows all its files."""
    reachable = [build for build in builds if build["result"] == "reachable"]
    here = [build for build in builds if not not_here(build["reasons"])]
    counted = here or builds
    result = min((build["result"] for build in counted), key=RESULTS.index)
    basis = None
    if reachable:
        basis = min((build["basis"] for build in reachable), key=_RANK)
    reasons = sorted({reason for build in counted for reason in build["reasons"]}) if result == "unknown" else []
    in_no_build = not here and not any(OUTSIDE_FUNCTIONS & set(build["reasons"]) for build in builds)
    if listed and in_no_build and reasons == [NO_FILE]:
        reasons = [PATH_UNKNOWN]
    meaning = MEANING[schema][basis or result] if here else NOT_IN_ANY_BUILD if in_no_build else NOT_IN_A_FUNCTION
    return {"schema": schema, "core_version": CORE_VERSION, "item": item.get("item"), "result": result, "basis": basis,
            "reasons": reasons, "reachable_in": [build["build"] for build in reachable],
            "in_no_build": in_no_build, "meaning": meaning, "builds": builds}


def not_here(reasons: Iterable[str]) -> bool:
    """Whether a build has no function with this code, so that it says nothing against what other builds say."""
    reasons = set(reasons)
    return bool(reasons) and reasons <= NOT_HERE | OUTSIDE_FUNCTIONS


def open_programs(stores: Sequence[Path | str], stack: ExitStack) -> list[Program]:
    programs = [stack.enter_context(Program(path)) for path in stores]
    if not programs or len({program.build for program in programs}) < len(programs):
        raise ValueError("give at least one store, and each build once")
    return programs


def _write(answers: Iterable[Answer], output: Path | str, meter: Meter) -> dict[str, Any]:
    """Stream the answers to a JSON-lines file that appears when it is complete."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(f".{output.name}.{os.getpid()}.partial")
    results: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    nowhere = 0
    try:
        with partial.open("w", encoding="utf-8", newline="\n") as stream:
            for number, answer in enumerate(answers, 1):
                stream.write(json.dumps(answer) + "\n")
                results[answer["result"]] += 1
                reasons.update(answer["reasons"])
                nowhere += answer["in_no_build"]
                if number % 1000 == 0:
                    meter.report("answer", number)
        publish(partial, output)
    finally:
        partial.unlink(missing_ok=True)
    return {"items": results.total(), "results": {result: results[result] for result in RESULTS},
            "in_no_build": nowhere, "unknown_by_reason": dict(sorted(reasons.items()))}


def view_of(program: Program, found: Sweep, judgments: Judgments | None = None) -> View:
    not_shown = ["input_path_not_shown"]
    if found.no_input_roots:
        not_shown.append("no_untrusted_input_roots")
    if found.input_facts_missing:
        not_shown.append("input_facts_missing")
    return View(program, found.order, found.parent, found.anywhere, found.open_calls, not_shown, judgments=judgments,
                marks=found.marks or b"")


def answer_items(views: Sequence[View], items: Iterable[Item]) -> Iterator[Answer]:
    listed = all(view.program.has_build_files for view in views)
    for item in items:
        builds = []
        for view in views:
            functions, reasons = locate(view.program, item)
            builds.append({"build": view.program.build, "program_sha256": view.program.sha256,
                           **(_judge_all(view.judge, functions) if functions else _nothing(reasons))})
        yield _combine(ANSWER, item, builds, listed)


def query(stores: Sequence[Path | str], items: Iterable[Item], output: Path | str, *, cache: Path | str | None = None,
          progress: Progress | None = None, judgments: Mapping[str, Judgments] | None = None) -> dict[str, Any]:
    """Can untrusted input reach these places? One line per item, in the order of ``items``.

    ``judgments``: answers of a model about possible steps, by the content hash of the store they are about.
    """
    meter = Meter(progress)
    with ExitStack() as stack:
        views = []
        metrics = {}
        for program in open_programs(stores, stack):
            judged = None if judgments is None else judgments.get(program.sha256, Judgments())
            found = sweep(program, cache, progress, judgments=judged)
            metrics[program.build] = found.metrics
            views.append(view_of(program, found, judged))
        with meter.phase("answer"):
            counts = _write(answer_items(views, items), output, meter)
    return {"core_version": CORE_VERSION, **counts, "builds": metrics, "phases": meter.phases}


def query_pairs(stores: Sequence[Path | str], pairs: Iterable[Item], output: Path | str, *,
                progress: Progress | None = None) -> dict[str, Any]:
    """Does a call path lead from one function to another? Pairs with the same first function share a sweep."""
    meter = Meter(progress)
    pairs = list(pairs)
    builds: list[list[Answer]] = [[] for _ in pairs]
    sweeps = {}
    with ExitStack() as stack:
        programs = open_programs(stores, stack)
        listed = all(program.has_build_files for program in programs)
        for program in programs:
            with meter.phase(f"load {program.build}"):
                program.verify()
                places = [(locate(program, pair.get("from") or {}), locate(program, pair.get("to") or {})) for pair in pairs]
                graph = Graph(program, meter)
            with meter.phase(f"sweep {program.build}"):
                sweeps[program.build] = _sweep_pairs(graph, places, builds, meter)
            del graph
        with meter.phase("answer"):
            counts = _write((_combine(PAIR, pair, found, listed) for pair, found in zip(pairs, builds, strict=True)), output, meter)
    return {"core_version": CORE_VERSION, **counts, "sweeps": sweeps, "phases": meter.phases}


def _sweep_pairs(graph: Graph, places: list[tuple[Located, Located]], builds: list[list[Answer]], meter: Meter) -> int:
    program = graph.program
    groups: dict[tuple[int, ...], list[tuple[int, list[tuple[int, str]]]]] = {}
    for index, ((sources, from_reasons), (targets, to_reasons)) in enumerate(places):
        reasons = {*from_reasons, *to_reasons}
        if len({short for _, short in sources}) > 1:
            reasons.add("several_functions_match")
        elif sources and targets:
            groups.setdefault(tuple(number for number, _ in sources), []).append((index, targets))
        builds[index].append({"build": program.build, "program_sha256": program.sha256, **_nothing(sorted(reasons)),
                              "from": program.function(sources[0][0]) if sources else None,
                              "to": program.function(targets[0][0]) if targets else None})
    for done, (group, members) in enumerate(sorted(groups.items()), 1):
        found = Pass(graph, calls_only=True, wanted={number for _, targets in members for number, _ in targets})
        reached = found.certain(found.start(group, CERTAIN), CERTAIN)
        if not found.done():
            reached += found.spread(found.step(reached, True, POSSIBLE), POSSIBLE, reached)
        if not found.done():
            for number in group:
                if program.store.execute("SELECT 1 FROM functions WHERE id=? AND has_body=0", (number,)).fetchone():
                    found.anywhere.add("function_without_body")
            # Nobody knows all that these functions call. A target may be known by now, so without a gap the sweep can stop here.
            found.count_open_calls("unresolved_calls")
            found.cover(reached)
            found.count_open_calls("unresolved_calls")
        view = View(program, found.order, found.parent, found.anywhere, found.open_calls, pair=True)
        for index, targets in members:
            answer = _judge_all(view.judge, targets)
            builds[index][-1] |= {**answer, "to": answer["function"]}
        meter.report("pairs", done)
    return len(groups)
