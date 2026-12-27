"""Which way a data-flow step between two functions goes, and which steps a path may take after which.

A flow leaves a function in two ways: into a function it calls, or back to the one that called it. A path that
returns to a caller it did not come from describes no execution, so a path may take ``return`` steps only before
its first call. A return to the very caller it came from is never needed, because the path without both steps is
shorter.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
import re
from typing import Any

FLOW_KIND = "TAINT_STEP"
CALL, RETURN, BOTH, UNKNOWN = "call", "return", "both", "unknown"
FLOW_DIRECTIONS = (CALL, RETURN, BOTH, UNKNOWN)
# What a path is worth as a claim: only calls lead to the sink; data first returns to callers; or nothing says that
# the path can happen, because the direction of a step is not known or a step goes into a closure.
PATH_KINDS = ("calls", "returns_first", "unproven_flow")

# How a step changes what may follow. Steps to a sink or from an entry point record are no calls and keep the state.
STEP_CALL, STEP_RETURN, STEP_KEEP, STEP_UNKNOWN = range(4)
_STEPS = {CALL: STEP_CALL, RETURN: STEP_RETURN, BOTH: STEP_KEEP, UNKNOWN: STEP_UNKNOWN}
# The reference from a function to a closure that it defines. It may run the closure, keep it for later or drop it.
CLOSURE_KIND, CLOSURE_SUBTYPE = "REFERENCES", "lambda_defined_in"
_KEEPING_KINDS = frozenset({"ENTRYPOINT_TO_FN", "FN_TO_SINK"})
_IDENTIFIER = re.compile(r"[^\W\d]\w*")
_RESULT = re.compile(r"\bcall to \S|\boutput argument\b|\[post[ -]?update\]", re.IGNORECASE)


def step_class(edge: Mapping[str, Any]) -> int:
    """An edge's part in a path. A data-flow step without a direction and one into a closure are never calls."""
    kind = str(edge.get("edge_kind") or "CALLS")
    if kind == CLOSURE_KIND:
        return STEP_UNKNOWN
    if kind == FLOW_KIND:
        return _STEPS.get(str(edge.get("flow_direction")), STEP_UNKNOWN)
    return STEP_KEEP if kind in _KEEPING_KINDS else STEP_CALL


def closure_step(edge: Mapping[str, Any]) -> bool:
    return edge.get("edge_kind") == CLOSURE_KIND and edge.get("edge_subtype") == CLOSURE_SUBTYPE


def name_only_call(edge: Mapping[str, Any]) -> bool:
    """If only the name says that this call goes to its target.

    The call linking says so for each call it made. A graph from before it did so has the same doubt about every
    syntactic call that no other producer confirms.
    """
    if edge.get("edge_kind") != "CALLS":
        return False
    evidence = [item for item in edge.get("evidence") or () if isinstance(item, Mapping)]
    if any("call_resolution" in item or item.get("name_only") for item in evidence):
        return any(item.get("name_only") for item in evidence)
    return edge.get("edge_subtype") == "syntactic_call" and edge.get("resolution_tier") == "syntactic_fallback"


def path_kind(edges: Iterable[Mapping[str, Any]]) -> str:
    classes = {step_class(edge) for edge in edges}
    return PATH_KINDS[2 if STEP_UNKNOWN in classes else 1 if STEP_RETURN in classes else 0]


def reported_direction(step: Mapping[str, Any], *, source_name: str, parameters: Iterable[str], start_line: int,
                       line: int) -> str | None:
    """The direction that the producer states for a step into another function, or None if it states none.

    The CodeQL export names it as the step's role. It calls everything a return that does not arrive at a
    parameter, so a flow through a global is one too. A SARIF step has only a text: the parameter's name where the
    function begins, or the call whose result or output argument carries the data.
    """
    role = step.get("role")
    if role in (CALL, RETURN):
        return str(role)
    text = str(step.get("message") or step.get("display") or "").strip()
    if _RESULT.search(text) or (source_name and re.search(rf"(?<!\w){re.escape(source_name)}\s*\(", text)):
        return RETURN
    names = [set(_IDENTIFIER.findall(parameter.partition("=")[0])) for parameter in parameters]
    shown = text.partition(" : ")[0].strip("*& ")
    if any(shown in own for own in names) and start_line <= line <= start_line + len(names):
        return CALL
    return None


class FlowCalls:
    """The calls between the two functions of each data-flow step, whichever of their nodes carries them."""

    def __init__(self, steps: Iterable[tuple[str, str]], same: Callable[[str], Iterable[str]]) -> None:
        """``steps`` are the node IDs of each step. ``same`` gives all nodes of a node's function."""
        self._function: dict[str, str] = {}   # Each node with the one that stands for its function.
        steps = list(steps)
        for node_id in dict.fromkeys(end for step in steps for end in step):
            nodes = {node_id, *same(node_id)}
            function = min(self._function.get(node, node) for node in nodes)
            for node in nodes:
                self._function[node] = function
        self._pairs = {pair for source, target in steps
                       for pair in ((self._function[source], self._function[target]),
                                    (self._function[target], self._function[source]))}
        self._calls: dict[tuple[str, str], set[tuple[bool, int]]] = defaultdict(set)

    def __bool__(self) -> bool:
        return bool(self._pairs)

    def nodes(self) -> Iterable[str]:
        return self._function.keys()

    def between(self, source_id: str, target_id: str) -> bool:
        """If a step connects these functions, in either direction."""
        source, target = self._function.get(source_id), self._function.get(target_id)
        return source is not None and target is not None and (source, target) in self._pairs

    def add(self, edge: Mapping[str, Any]) -> None:
        """Take note of a ``CALLS`` edge."""
        if self.between(str(edge["source_id"]), str(edge["target_id"])):
            self._calls[self._function[str(edge["source_id"])], self._function[str(edge["target_id"])]].add(
                (str(edge.get("resolution_tier")) != "syntactic_fallback", int(edge.get("line") or 0)))

    def direction(self, source_id: str, target_id: str, *, line: int = 0, from_line: int = 0) -> str:
        """The direction of a step to ``line`` of the target. ``from_line`` is the step's line before it, if known.

        Calls known by name alone count only where no tool resolved one between the two functions.
        """
        source, target = self._function[source_id], self._function[target_id]
        if source == target:
            return BOTH   # One function under two nodes: nothing is called.
        there, back = self._calls.get((source, target), set()), self._calls.get((target, source), set())
        if any(confirmed for confirmed, _line in there | back):
            there, back = ({call for call in calls if call[0]} for calls in (there, back))
        if there and back:
            # Each calls the other: a returned value arrives at the call, an argument leaves from one.
            at_call = bool(from_line) and any(called == from_line for _confirmed, called in there)
            at_result = bool(line) and any(called == line for _confirmed, called in back)
            return BOTH if at_call == at_result else CALL if at_call else RETURN
        return CALL if there else RETURN if back else UNKNOWN


__all__ = ["BOTH", "CALL", "CLOSURE_KIND", "CLOSURE_SUBTYPE", "FLOW_DIRECTIONS", "FLOW_KIND", "PATH_KINDS", "RETURN",
           "STEP_CALL", "STEP_KEEP", "STEP_RETURN", "STEP_UNKNOWN", "UNKNOWN", "FlowCalls", "closure_step",
           "name_only_call", "path_kind", "reported_direction", "step_class"]
