"""Answers for batches of findings and of function pairs, across one or more builds."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from functools import lru_cache
import json
import os
from pathlib import Path
from typing import Any

from .store import CORE_VERSION, Meter, Program, Progress, publish, short_name
from .sweep import CERTAIN, DATA, HANDED_BACK, NOTHING, POSSIBLE, PROGRAM, UNCOVERED, Graph, Pass, sweep

ANSWER, PAIR = "appsec-review/reachability-answer/1", "appsec-review/reachability-pair/1"
RESULTS = ("reachable", "unknown", "not_reachable")
MEANING = {
    ANSWER: {
        "data_flow": "Untrusted data was shown to get into this function. This does not prove that the bytes arrive unchanged.",
        "call_path": "Control reaches this function from code that handles untrusted input. "
                     "This does not prove that the bytes arrive unchanged.",
        "unknown": "Reachability from untrusted input was not shown and not ruled out. The reasons say why.",
        "not_reachable": "Nothing in the analysed builds leads to this function.",
    },
    PAIR: {
        "call_path": "Certain calls lead from the first function to the second. This says nothing about the data.",
        "unknown": "A call path was not shown and not ruled out. The reasons say why.",
        "not_reachable": "No call path leads from the first function to the second.",
    },
}
_ROOT = """SELECT r.kind,r.basis,r.source,r.detail,p.path,r.line FROM roots r JOIN files p ON p.id=r.file WHERE r.function=?
ORDER BY r.kind<>'untrusted_input',r.basis<>'data_flow',
  CASE r.source WHEN 'network' THEN 0 WHEN 'ipc' THEN 1 WHEN 'file' THEN 2 ELSE 3 END,r.rowid LIMIT 1"""
Item = Mapping[str, Any]
Answer = dict[str, Any]


class View:
    """What one pass says about the functions of one build."""

    def __init__(self, program: Program, order: bytes | bytearray, parent: Sequence[int], anywhere: Iterable[str],
                 open_calls: Iterable[str], not_shown: Iterable[str] = (), pair: bool = False):
        self.program, self.order, self.parent, self.pair = program, order, parent, pair
        self.anywhere, self.open_calls = sorted(anywhere), sorted(open_calls)
        self.not_shown = list(not_shown)
        self.function = lru_cache(100_000)(program.function)
        self.step = lru_cache(100_000)(self._step)

    def _step(self, source: int, target: int) -> Answer:
        found = self.program.edge(source, target, self.pair)
        if found is not None:
            return found
        call = self.program.edge(target, source, True)  # nothing is recorded: the core assumed that input is handed back
        assert call is not None
        return {**call, "edge": "input_returned_assumed", "certain": False, "via": None}

    def judge(self, number: int) -> Answer:
        order = self.order[number]
        path: list[Answer] = []
        root = None
        if order != NOTHING:
            chain = [number]
            while self.parent[chain[-1]] != chain[-1]:
                chain.append(self.parent[chain[-1]])
            chain.reverse()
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
        handed = sum(edge.startswith("input_returned") for edge in possible)
        if order in (POSSIBLE, HANDED_BACK):
            reasons = ["only_through_possible_calls"] * (len(possible) > handed) + ["input_return_not_proved"] * (handed > 0)
        else:
            reasons = self.reasons(number, order, root)
        result = "unknown" if reasons else "reachable" if order in (DATA, CERTAIN) else "not_reachable"
        return {"result": result, "basis": None if reasons else {DATA: "data_flow", CERTAIN: "call_path"}.get(order),
                "reasons": reasons, "function": self.function(number), "root": root, "path": path or None,
                "possible_edges": len(possible), "assumed_returns": possible.count("input_returned_assumed")}

    def reasons(self, number: int, order: int, root: Answer | None) -> list[str]:
        if order == PROGRAM:
            return self.not_shown
        if order == UNCOVERED:
            assert root is not None
            own = root["detail"].split(", ") if self.parent[number] == number else ["caller_not_covered"]
            return sorted({*own, *self.anywhere})
        if order == NOTHING:
            has_body, = self.program.store.execute("SELECT has_body FROM functions WHERE id=?", (number,)).fetchone()
            return sorted({*self.anywhere, *([] if has_body else ["function_without_body"])})
        return []

    def root(self, number: int, order: int) -> Answer:
        function = self.function(number)
        found = {"kind": "pair_source", "basis": "call_path", "source": "", "detail": "", "path": function["path"],
                 "line": function["start_line"]}
        if order == UNCOVERED:
            return {**found, "kind": "coverage_gap", "detail": ", ".join(self.gaps(number, function))}
        if self.pair:
            return found
        kind, basis, source, detail, path, line = self.program.store.execute(_ROOT, (number,)).fetchone()
        return {"kind": kind, "basis": basis, "source": source, "detail": detail, "path": path or function["path"],
                "line": line or function["start_line"]}

    def gaps(self, number: int, function: Answer) -> list[str]:
        """Why callers of a function may be missing: its own gaps, or else a call that isn't resolved."""
        places = number, f"file {function['path']}", f"name {short_name(function['name'])}"
        found = {kind for place in places for kind in self.program.caller_gaps.get(place, ())}
        return sorted(found) or self.open_calls


def locate(program: Program, place: Item) -> tuple[list[tuple[int, str]], list[str]]:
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
    if not files:
        return [], ["file_not_in_program"]
    found = program.at_line(files[0], line)
    if found:
        return found, []
    store = program.store
    reasons = sorted({kind for kind, in store.execute("SELECT kind FROM gaps WHERE file=? AND function<0 AND name=''", files)})
    if store.execute("SELECT 1 FROM functions WHERE file=? AND start_line>0", files).fetchone():
        reasons.append("line_not_in_a_function")
    return [], reasons or ["file_not_in_program"]


def _nothing(reasons: list[str]) -> Answer:
    return {"result": "unknown", "basis": None, "reasons": reasons, "function": None, "matched": dict.fromkeys(RESULTS, 0),
            "root": None, "path": None, "possible_edges": 0, "assumed_returns": 0}


def _judge_all(judge: Callable[[int], Answer], found: list[tuple[int, str]]) -> Answer:
    """The best answer of the functions at one place, unless different functions there disagree."""
    answers = [judge(number) for number, _ in found]
    matched = Counter(answer["result"] for answer in answers)
    best = min(answers, key=lambda answer: (
        RESULTS.index(answer["result"]), answer["basis"] != "data_flow", answer["path"] is None, answer["assumed_returns"],
        answer["possible_edges"], len(answer["path"] or ())))
    if len(matched) > 1 and len({short for _, short in found}) > 1:
        best = {**best, "result": "unknown", "basis": None, "reasons": ["several_functions_match"]}
    return {**best, "matched": {result: matched[result] for result in RESULTS}}


def _combine(schema: str, item: Item, builds: list[Answer]) -> Answer:
    reachable = [build for build in builds if build["result"] == "reachable"]
    present = any(build["function"] for build in builds)
    counted = [build for build in builds if not present or build["function"] or build["reasons"] != ["source_file_not_compiled"]]
    result = min((build["result"] for build in counted), key=RESULTS.index)
    basis = None
    if reachable:
        basis = "data_flow" if any(build["basis"] == "data_flow" for build in reachable) else "call_path"
    reasons = sorted({reason for build in counted for reason in build["reasons"]}) if result == "unknown" else []
    return {"schema": schema, "core_version": CORE_VERSION, "item": item.get("item"), "result": result, "basis": basis,
            "reasons": reasons, "reachable_in": [build["build"] for build in reachable],
            "meaning": MEANING[schema][basis or result], "builds": builds}


def _open(stores: Sequence[Path | str], stack: ExitStack) -> list[Program]:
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
    try:
        with partial.open("w", encoding="utf-8", newline="\n") as stream:
            for number, answer in enumerate(answers, 1):
                stream.write(json.dumps(answer) + "\n")
                results[answer["result"]] += 1
                reasons.update(answer["reasons"])
                if number % 1000 == 0:
                    meter.report("answer", number)
        publish(partial, output)
    finally:
        partial.unlink(missing_ok=True)
    return {"items": results.total(), "results": {result: results[result] for result in RESULTS},
            "unknown_by_reason": dict(sorted(reasons.items()))}


def query(stores: Sequence[Path | str], items: Iterable[Item], output: Path | str, *, cache: Path | str | None = None,
          progress: Progress | None = None) -> dict[str, Any]:
    """Can untrusted input reach these places? One line per item, in the order of ``items``."""
    meter = Meter(progress)
    with ExitStack() as stack:
        views = []
        metrics = {}
        for program in _open(stores, stack):
            found = sweep(program, cache, progress)
            metrics[program.build] = found.metrics
            not_shown = ["input_path_not_shown"]
            if found.no_input_roots:
                not_shown.append("no_untrusted_input_roots")
            if found.input_facts_missing:
                not_shown.append("input_facts_missing")
            views.append(View(program, found.order, found.parent, found.anywhere, found.open_calls, not_shown))

        def answers() -> Iterator[Answer]:
            for item in items:
                builds = []
                for view in views:
                    functions, reasons = locate(view.program, item)
                    builds.append({"build": view.program.build, "program_sha256": view.program.sha256,
                                   **(_judge_all(view.judge, functions) if functions else _nothing(reasons))})
                yield _combine(ANSWER, item, builds)

        with meter.phase("answer"):
            counts = _write(answers(), output, meter)
    return {"core_version": CORE_VERSION, **counts, "builds": metrics, "phases": meter.phases}


def query_pairs(stores: Sequence[Path | str], pairs: Iterable[Item], output: Path | str, *,
                progress: Progress | None = None) -> dict[str, Any]:
    """Does a call path lead from one function to another? Pairs with the same first function share a sweep."""
    meter = Meter(progress)
    pairs = list(pairs)
    builds: list[list[Answer]] = [[] for _ in pairs]
    sweeps = {}
    with ExitStack() as stack:
        for program in _open(stores, stack):
            with meter.phase(f"load {program.build}"):
                program.verify()
                graph = Graph(program, meter)
            with meter.phase(f"sweep {program.build}"):
                sweeps[program.build] = _sweep_pairs(graph, pairs, builds, meter)
            del graph
        with meter.phase("answer"):
            counts = _write((_combine(PAIR, pair, found) for pair, found in zip(pairs, builds, strict=True)), output, meter)
    return {"core_version": CORE_VERSION, **counts, "sweeps": sweeps, "phases": meter.phases}


def _sweep_pairs(graph: Graph, pairs: list[Item], builds: list[list[Answer]], meter: Meter) -> int:
    program = graph.program
    groups: dict[tuple[int, ...], list[tuple[int, list[tuple[int, str]]]]] = {}
    for index, pair in enumerate(pairs):
        (sources, from_reasons), (targets, to_reasons) = (locate(program, pair.get(end) or {}) for end in ("from", "to"))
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
            reached += found.spread(found.step(reached, True, POSSIBLE), POSSIBLE)
        if not found.done():
            for number in group:
                if program.store.execute("SELECT 1 FROM functions WHERE id=? AND has_body=0", (number,)).fetchone():
                    found.anywhere.add("function_without_body")
            found.cover(reached)
        view = View(program, found.order, found.parent, found.anywhere, found.open_calls, pair=True)
        for index, targets in members:
            answer = _judge_all(view.judge, targets)
            builds[index][-1] |= {**answer, "to": answer["function"]}
        meter.report("pairs", done)
    return len(groups)
