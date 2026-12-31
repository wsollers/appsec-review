"""Run the wrapper and allocator analyses to a stable answer.

Finding the allocators changes what their callers do: a function that calls a pool's operator new is a wrapper
of that pool, not a pool of its own. So the allocators found feed the next round until nothing changes.
"""

from __future__ import annotations

from dataclasses import dataclass

from .allocators import Classifier
from .effects import Effects, Written
from .program import Program

_ROUNDS = 4


@dataclass(slots=True)
class Analysis:
    program: Program
    effects: Effects
    classifier: Classifier
    rounds: int
    settled: bool


def analyse(program: Program, written: Written | None = None) -> Analysis:
    effects = Effects(program, written=written)
    effects.run()
    classifier = Classifier(program, effects)
    classifier.run()
    settled, rounds, seen = False, 1, _shape(classifier)
    while not settled and rounds < _ROUNDS:
        rounds += 1
        effects = Effects(program, classifier.seeds(), written)
        effects.run()
        classifier = Classifier(program, effects)
        classifier.run()
        settled, seen = _shape(classifier) == seen, _shape(classifier)
    return Analysis(program, effects, classifier, rounds, settled)


def _shape(classifier: Classifier) -> frozenset[tuple[object, ...]]:
    return frozenset((a.id, a.kind, a.status, *sorted(a.allocate), *sorted(a.release), *sorted(a.release_all))
                     for a in classifier.allocators)
