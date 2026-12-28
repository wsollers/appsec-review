"""Which captured builds compiled a range of source lines, from each build's own records.

A file several builds compile can hold code only one of them keeps: the preprocessor leaves out the
lines of a condition that build's settings make false. ``arms`` evaluates the conditions of one file
with what one build recorded (its command lines and the files they read), and ``state`` says what
that means for a range. A condition the records do not settle stays open; it is never guessed.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence

from appsec_review.owasp_workbench import preprocessor
from appsec_review.owasp_workbench.preprocessor import Build
from appsec_review.threat_model.view import BuildPresence

IN, OUT = "in", "out"  # the build compiled the range; the build did not
NO_RECORDS = "the build's compiler records cannot be used"
NOT_ACCEPTED_TEXT = "the source text the build kept is not the reviewed one"
LINE_ENDINGS = "the file mixes line endings, so its line numbers are not certain"
BROKEN_NESTING = "the file's preprocessor conditions do not nest"
STARTS_LEFT_OUT = "the range starts in lines the build left out and ends after them"
NOT_SETTLED = "the build's records do not settle a preprocessor condition around the code"
CONFLICT = "the build's CodeQL facts and its compiler settings disagree"

Arm = tuple[tuple[int, int], str]  # the lines of one branch, and ``IN``, ``OUT`` or ``NOT_SETTLED``


def arms(build: Build, path: str, text: str) -> tuple[Arm, ...] | str:
    """Each conditional branch of the file and whether the build keeps it, or why that is not known."""
    number = build._read.get(build._key(path))
    if number is None:
        return OUT  # complete records, and no compiler run read the file
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        return LINE_ENDINGS
    nested = preprocessor.branches(preprocessor.directives(text), text.count("\n") + 1)
    if nested is None:
        return BROKEN_NESTING
    build._learn(preprocessor._names(item for branch in nested[0] for item in (branch.condition, *branch.earlier)))
    reader = number if number in build._own else -1

    def values(condition: str) -> frozenset[int] | None:
        return preprocessor.evaluate(condition, lambda name: build._possible(name, reader))

    found: list[Arm] = []
    for branch in nested[0]:
        around = found[branch.parent][1] if branch.parent >= 0 else IN
        if around == OUT or build._off(branch, reader):
            verdict = OUT
        else:
            condition = values(branch.condition)
            holds = (condition is not None and 0 not in condition
                     and all(values(item) == {0} for item in branch.earlier))
            verdict = IN if around == IN and holds else NOT_SETTLED
        found.append((branch.lines, verdict))
    return tuple(found)


def state(found: tuple[Arm, ...] | str, first: int, last: int) -> str:
    """``IN``, ``OUT`` or the reason neither is certain, for the lines ``first`` to ``last``."""
    if isinstance(found, str):
        return found
    left_out = preprocessor._merged([lines for lines, verdict in found if verdict == OUT])
    if preprocessor.overlap([(first, last)], left_out) == [(first, last)]:
        return OUT
    around = {verdict for lines, verdict in found if lines[0] <= first <= lines[1]}
    return STARTS_LEFT_OUT if OUT in around else NOT_SETTLED if NOT_SETTLED in around else IN


def combined(states: Mapping[str, str], proven: Sequence[str]) -> BuildPresence:
    """One answer per scope. A fact CodeQL published for the range in a scope proves that scope has it."""
    contained, excluded, unknown = [], [], {}
    for scope, found in sorted(states.items()):
        if scope in proven:
            if found == OUT:
                unknown[scope] = CONFLICT
            else:
                contained.append(scope)
        elif found == IN:
            contained.append(scope)
        elif found == OUT:
            excluded.append(scope)
        else:
            unknown[scope] = found
    return BuildPresence(tuple(contained), tuple(excluded), unknown,
                         tuple(scope for scope in contained if scope in proven))
