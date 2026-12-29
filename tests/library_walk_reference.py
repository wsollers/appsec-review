"""The first, slow version of the walk back, which read every caller list from SQLite. Tests compare against it."""
from __future__ import annotations

from collections import Counter, deque

from appsec_review.library_reachability.analysis import Analyzer
from appsec_review.library_reachability.callgraph import INFERRED, INLINE
from appsec_review.library_reachability.ends import attacker_input
from appsec_review.library_reachability.packed import ROOTS
from appsec_review.library_reachability.reverse import BEST_FIRST, UNSURE, Program, grade

STRONG = frozenset(("direct", "import", "inline", "name", "code_graph"))


class Walk:
    def __init__(self) -> None:
        self.step, self.weak, self.ends, self.edges = {}, {}, [], Counter()

    def path(self, node):
        found = []
        while node is not None:
            following, kind = self.step[node]
            found.append((node, kind))
            node = following
        return found


def walk(program, seeds, folded=False) -> Walk:
    result = Walk()
    level = 0
    frontier = []
    for node, kind in seeds:
        if node not in result.step:
            result.step[node] = None, kind
            result.weak[node] = 0
            frontier.append(node)
    later = deque()
    called = set()
    while frontier:
        while frontier:
            following = []
            for callee, caller, kind in program.callers(frontier):
                called.add(callee)
                result.edges[kind] += 1
                if caller in result.step or kind == "folded" and not folded:
                    continue
                if kind in STRONG:
                    result.step[caller] = callee, kind
                    result.weak[caller] = level
                    following.append(caller)
                else:
                    later.append((callee, caller, kind))
            frontier = following
        level += 1
        for callee, caller, kind in later:
            if caller not in result.step:
                result.step[caller] = callee, kind
                result.weak[caller] = level
                frontier.append(caller)
        later.clear()
    result.ends = sorted((node for node in result.step if node not in called), key=lambda item: (result.weak[item], item))
    return result


class SlowAnalyzer(Analyzer):
    def _trace(self, lists, view, seeds, entries, entry_callers):
        program = self.binary if lists is self.binary_lists else self.source
        found = walk(program, seeds)
        certain = found
        answer = attacker_input(entries, entry_callers, found.step, lambda node: view.describe(node)["function"],
                                lambda node: self._slow_grade(certain, node) not in UNSURE)
        inside, first = self._slow_borders(found, view)
        shared = bool(found.edges["folded"]) and not first
        if shared:
            found = walk(program, seeds, folded=True)
            inside, first = self._slow_borders(found, view)
        first.sort(key=lambda item: (found.weak[item], item))
        best = min((self._slow_grade(found, node) for node in first), key=BEST_FIRST.index, default=None)
        outside = {node for node, value in inside.items() if not value}
        ends = [node for node in found.ends if node in outside and not view.data(node)]
        roots = [node for node in outside if not view.data(node) and view.short(node) in ROOTS]
        targets = []
        for nodes, kind in ((sorted(answer.nodes, key=lambda item: found.weak[item]), "input"),
                            (sorted(roots, key=lambda item: (found.weak[item], item)), "program_start"),
                            (ends, "no_known_caller"), (first, "first_caller")):
            targets += ((node, kind) for node in nodes if all(node != other for other, _kind in targets))
            if len(targets) > 2000:
                break
        total = len({*answer.nodes, *roots, *ends}) or len(first)
        limit = self.context.max_paths
        reaches = Counter(program.ids[node[0]] for node in outside if node[1] > 0) if isinstance(program, Program) else {}
        return {"functions_walked": sum(not view.data(node) for node in found.step), "edges": dict(sorted(found.edges.items())),
                "first_callers": [{**view.describe(node), "uncertain_steps": found.weak[node]} for node in first[:10]],
                "first_caller_count": len(first), "shared_address_only": bool(shared and first), "callers": sorted({view.short(node) for node in first}),
                "best_edge": best, "possible_callers": None if first else self._slow_possible(program, view, found),
                "program_starts": len(roots), "ends_without_caller": len(ends), "reached_in": dict(sorted(reaches.items())),
                "input": {"verdict": answer.verdict, "reason": answer.reason, "entries": answer.entries[:10], "entry_count": len(answer.entries),
                          "returned_to": answer.returned_to[:10], "local_entries": answer.local[:10], "possible_entries": answer.possible[:10]},
                "paths": [self._slow_path(view, found, node, kind) for node, kind in targets[:limit]],
                "paths_found": total, "paths_not_written": max(0, total - limit)}

    def _slow_possible(self, program, view, found):
        if program is not self.binary:
            return {"exported": [], "tables": []}
        exported = sorted((number, symbol) for number, graph in enumerate(program.graphs) for symbol, rva in
                          graph.store.execute("SELECT symbol,rva FROM export") if (number, rva) in found.step)
        tables = [node for node in found.ends if view.data(node)]
        return {"exported": [symbol for _number, symbol in exported[:10]], "tables": [view.describe(node) for node in tables[:10]],
                "exported_count": len(exported), "table_count": len(tables)}

    @staticmethod
    def _slow_grade(found, start):
        items = found.path(start)
        last = items[-1][1]
        return grade([*(edge for _node, edge in items[:-1]), *([last] if last in (INLINE, INFERRED, "import") else [])])

    @staticmethod
    def _slow_borders(found, view):
        inside = {}
        first = []
        for node, (following, kind) in found.step.items():
            before = inside[following] if following is not None else True
            if not before:
                inside[node] = False
            elif view.data(node):
                inside[node] = True
            else:
                inside[node] = view.library(node) or following is None and kind not in (INLINE, INFERRED, "import")
                if not inside[node]:
                    first.append(node)
        return inside, first

    @staticmethod
    def _slow_path(view, found, start, kind):
        items = found.path(start)
        steps = []
        for node, edge in items:
            steps.append({**view.describe(node), "to_next": edge, "library": view.library(node) if not view.data(node) else None,
                          **({"table": True} if view.data(node) else {})})
        last = items[-1][1]
        steps[-1]["to_next"] = {INLINE: "contains the vulnerable function", INFERRED: "may contain the vulnerable function",
                                "import": "imports the vulnerable function"}.get(last)
        return {"starts_at": kind, "weakest_edge": SlowAnalyzer._slow_grade(found, start), "steps": steps}
