"""Which judgments closed the ways to a function. This follows the rules of the sweep backwards, from the function."""
from __future__ import annotations

from array import array
from bisect import bisect_left
from collections.abc import Callable, Hashable, Iterable, Sequence
from itertools import chain
from typing import Any, NamedTuple

from .sweep import CLOSED, GAP, HOLDS, POINTED, UNCOVERED, WITH_INPUT, Facts, Graph, Judgments

_INPUT = WITH_INPUT - {UNCOVERED}


class Found(NamedTuple):
    """What a sweep says about each function."""

    order: bytes | bytearray
    marks: bytes


class _Behind:
    """What is found at a node or at any node behind it, as the bits of a number.

    Every node is looked at once, and nodes that lead to each other share one result. So asking about all functions of a
    program costs about as much as one pass over it.
    """

    def __init__(self, nodes: int, look: Callable[[int], tuple[Iterable[Hashable], list[int]]]):
        self.look = look                               # what is found at a node itself, and the nodes behind it
        self.things: list[Any] = []                    # what each bit stands for
        self.bit: dict[Hashable, int] = {}
        self.results = [0]
        self.numbers: dict[int, int] = {}              # equal results are kept once
        self.result = array("I", bytes(4 * nodes))     # the number of a node's result, 0 until it is known
        self.met = array("I", bytes(4 * nodes))        # when a node was met, 0 if it wasn't
        self.count = 0

    def bits(self, things: Iterable[Hashable]) -> int:
        found = 0
        for thing in things:
            if thing not in self.bit:
                self.bit[thing] = len(self.things)
                self.things.append(thing)
            found |= 1 << self.bit[thing]
        return found

    def named(self, bits: int) -> set[Any]:
        found, digits = set(), bin(bits)[:1:-1]
        at = digits.find("1")
        while at >= 0:
            found.add(self.things[at])
            at = digits.find("1", at + 1)
        return found

    def of(self, node: int) -> int:
        if not self.result[node]:
            self._follow(node)
        return self.results[self.result[node]]

    def _follow(self, start: int) -> None:
        """Tarjan's search for the groups of nodes that lead to each other, without recursion."""
        result, met = self.result, self.met
        open_nodes: list[int] = []
        path = [self._meet(start, open_nodes)]
        while path:
            place = path[-1]
            node, following, lowest, found = place
            for after in following:
                if result[after]:
                    found |= self.results[result[after]]
                elif met[after]:
                    lowest = min(lowest, met[after])
                else:
                    place[2:] = lowest, found
                    path.append(self._meet(after, open_nodes))
                    break
            else:
                path.pop()
                if lowest == met[node]:
                    number = self.numbers.setdefault(found, len(self.results))
                    if number == len(self.results):
                        self.results.append(found)
                    while not result[node]:
                        result[open_nodes.pop()] = number
                if path:
                    path[-1][2] = min(path[-1][2], lowest)
                    path[-1][3] |= found

    def _meet(self, node: int, open_nodes: list[int]) -> list[Any]:
        self.count += 1
        self.met[node] = self.count
        open_nodes.append(node)
        things, following = self.look(node)
        return [node, iter(following), self.count, self.bits(things)]


class Cuts:
    """``before`` is the sweep without any answer, ``after`` the one with ``judgments``.

    The callers of a name, and the functions that it may mean, are a node of their own. So a call by name costs one step for
    each of them, not one for each pair.
    """

    def __init__(self, graph: Graph, judgments: Judgments, before: Found, after: Found):
        self.graph, self.facts, self.before, self.after = graph, Facts(graph, judgments), before, after
        self.refused_by: dict[int, set[int]] = {}
        for caller, targets in self.facts.no_calls.items():
            for target in targets:
                self.refused_by.setdefault(target, set()).add(caller)
        self.proved = {source: set(graph.returned_to(source, proved=True)) for source in self.facts.no_returns}
        self.names = 2 * graph.count             # the nodes 2 * n and 2 * n + 1 are a function: see _called and _held
        names = len(graph.named_targets)
        self.steps = _Behind(self.names + 2 * names, self._step)
        self.gaps = _Behind(graph.count + names, lambda node: self._above(
            node, GAP, () if node not in self.facts.no_gaps else (node,)))
        self.pointed = _Behind(graph.count + names, lambda node: self._above(
            node, POINTED, () if (takes := graph.takes(node)) is None else (takes,)))
        self.by_pointer: dict[int, tuple[int, int]] = {}

    def of(self, function: int, closed: bool) -> tuple[set[tuple[int, ...]], set[int]]:
        """The steps that were ruled out, a return as ``(source,)`` and a call as ``(caller, target)``, and the functions whose
        gap was. Each way is followed back to its first no.

        If the function isn't ``closed``, a question about itself decides. That question doesn't show the function's own gap or
        a call through an unknown pointer once they are ruled out, so the answers behind that are found as well.
        """
        takes = self.graph.takes(function)
        steps, gaps = self._by_pointer(self.pointed.of(function) if closed else self.pointed.bits(() if takes is None else (takes,)))
        if closed:
            gaps |= self.gaps.of(function)
        return self.steps.named(steps | self.steps.of(2 * function)), self.gaps.named(gaps) | {function} & self.facts.no_gaps

    def _by_pointer(self, takes: int) -> tuple[int, int]:
        """The noes that took the input from every call through an unknown pointer that fits: about steps, and about gaps."""
        if takes not in self.by_pointer:
            kinds, steps, gaps = self.pointed.named(takes), 0, 0
            if len(kinds) == 1:
                for caller in self.graph.pointer_callers(*kinds, self.before.order):
                    if self.after.order[caller] not in WITH_INPUT:
                        steps |= self.steps.of(2 * caller)
                        if self.after.order[caller] == CLOSED:
                            gaps |= self.gaps.of(caller)
            else:
                for one in kinds:
                    more_steps, more_gaps = self._by_pointer(self.pointed.bits((one,)))
                    steps, gaps = steps | more_steps, gaps | more_gaps
            self.by_pointer[takes] = steps, gaps
        return self.by_pointer[takes]

    def _above(self, node: int, mark: int, things: Iterable[Hashable]) -> tuple[Iterable[Hashable], list[int]]:
        """The callers with the mark."""
        graph, order, marks = self.graph, self.before.order, self.before.marks
        if node >= graph.count:
            return (), [caller for caller in graph.named_callers[node - graph.count] if order[caller] and marks[caller] & mark]
        return things, [*(caller for caller in graph.direct_callers(node) if marks[caller] & mark),
                        *(graph.count + name for name in graph.names_of.get(node, ()))]

    # How input got to a function before any answer, each step with the noes about it. A step without a no is followed to
    # where it comes from, unless that still has input.

    def _step(self, node: int) -> tuple[list[tuple[int, ...]], list[int]]:
        number, by_target = divmod(node, 2)
        if node < self.names:
            return self._held(number) if by_target else self._called(number)
        members = self.graph.named_targets if by_target else self.graph.named_callers
        return (self._held_by if by_target else self._called_by)(members[number - self.graph.count], None)

    def _called(self, number: int) -> tuple[list[tuple[int, ...]], list[int]]:
        """Every way to the function: a caller has input, or the function gets to hold it."""
        graph, facts = self.graph, self.facts
        singly, following = self._by_name(graph.names_of.get(number, ()), graph.named_callers,
                                          self.refused_by.get(number, ()), self._lost, self.names)
        noes, more = self._called_by(chain(graph.direct_callers(number), singly), number)
        # A yes hands on whatever reaches the source.
        handed = [2 * source for source in chain(graph.sure_targets(number), facts.yes_calls.get(number, ()))
                  if facts.returns.get(source) and self._lost(source)]
        return noes, [2 * number + 1, *following, *more, *handed]

    def _held(self, number: int) -> tuple[list[tuple[int, ...]], list[int]]:
        """The ways that let the function hold input: something that it calls holds input and hands it back."""
        graph, facts = self.graph, self.facts
        singly, following = self._by_name(graph.by_name.get(number, ()), graph.named_targets,
                                          facts.no_calls.get(number, ()), self._let_go, self.names + 1)
        noes, more = self._held_by(chain(graph.direct_targets(number), singly), number)
        for source in graph.returned_from.get(number, ()):
            if source in facts.no_returns and number not in self.proved[source]:
                if self.before.order[source] in _INPUT:
                    noes.append((source,))
            elif self._lost(source):
                more.append(2 * source)
        return noes, following + more

    def _called_by(self, callers: Iterable[int], number: int | None) -> tuple[list[tuple[int, ...]], list[int]]:
        refused = () if number is None else self.refused_by.get(number, ())
        noes, following = [], []
        for caller in callers:
            if caller in refused:
                if self.before.order[caller] in _INPUT:
                    noes.append((caller, number))
            elif self._lost(caller):
                following.append(2 * caller)
        return noes, following

    def _held_by(self, targets: Iterable[int], number: int | None) -> tuple[list[tuple[int, ...]], list[int]]:
        refused = () if number is None else self.facts.no_calls.get(number, ())
        noes, following = [], []
        for target in targets:
            if self.before.marks[target] & HOLDS:
                if target in self.facts.no_returns:
                    noes.append((target,))
                if target in refused:
                    noes.append((number, target))
                elif self._let_go(target):
                    following.append(2 * target + 1)
        return noes, following

    def _lost(self, number: int) -> bool:
        """The function had input before the answers and has none after them."""
        return self.before.order[number] in _INPUT and self.after.order[number] not in _INPUT

    def _let_go(self, number: int) -> bool:
        """The same for holding input, if no answer says that it keeps the input to itself."""
        return bool(self.before.marks[number] & ~self.after.marks[number] & HOLDS) and number not in self.facts.no_returns

    @staticmethod
    def _by_name(names: Sequence[int], members: Sequence[array[int]], refused: Iterable[int], followed: Callable[[int], bool],
                 first: int) -> tuple[Iterable[int], list[int]]:
        """The functions behind the names to look at singly, and the nodes that stand for all of them. A refused one that would
        be followed from there is only shut for this function, so then all are looked at singly."""
        here = [number for number in refused if any(_has(members[name], number) for name in names)]
        if any(map(followed, here)):
            return chain.from_iterable(members[name] for name in names), []
        return here, [first + 2 * name for name in names]


def _has(numbers: array[int], number: int) -> bool:
    at = bisect_left(numbers, number)
    return at < len(numbers) and numbers[at] == number
