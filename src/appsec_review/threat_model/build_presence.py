"""Which captured builds compiled a range of source lines, from each build's own records.

A file several builds compile can hold code only one of them keeps: the preprocessor leaves out the
lines of a condition that build's settings make false. ``arms`` evaluates the conditions of one file
with what one build recorded (its command lines and the files they read), and ``state`` says what
that means for a range. A condition the records do not settle stays open; it is never guessed.
An include guard is settled: it lets every build in the first time that build reads the file.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from appsec_review.owasp_workbench import preprocessor
from appsec_review.owasp_workbench.preprocessor import Branch, Build, Directive
from appsec_review.threat_model.view import BuildPresence

IN, OUT = "in", "out"  # the build compiled the range; the build did not
NO_RECORDS = "the build's compiler records cannot be used"
RECORDS_DISAGREE = "the build's records do not agree on whether it read the file"
NOT_ACCEPTED_TEXT = "the source text the build kept is not the reviewed one"
LINE_ENDINGS = "the file mixes line endings, so its line numbers are not certain"
BROKEN_NESTING = "the file's preprocessor conditions do not nest"
STARTS_LEFT_OUT = "the range starts in lines the build left out and ends after them"
NOT_SETTLED = "the build's records do not settle a preprocessor condition around the code"
CONFLICT = "the build's CodeQL facts and its compiler settings disagree"

_NOT_DEFINED = re.compile(r"!\s*defined\s*(?:\(\s*(\w+)\s*\)|(\w+))")
Arm = tuple[tuple[int, int], str]  # the lines of one branch, and ``IN``, ``OUT`` or ``NOT_SETTLED``


def arms(build: Build, path: str, text: str) -> tuple[Arm, ...] | str:
    """Each conditional branch of a file the build read and whether it keeps it, or why that is not known."""
    number = build._read.get(build._key(path))
    if number is None:
        return RECORDS_DISAGREE
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        return LINE_ENDINGS
    directives = preprocessor.directives(text)
    nested = preprocessor.branches(directives, text.count("\n") + 1)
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
            holds = ((condition is not None and 0 not in condition
                      or _holds_at_first_read(build, number, directives, branch))
                     and all(values(item) == {0} for item in branch.earlier))
            verdict = IN if around == IN and holds else NOT_SETTLED
        found.append((branch.lines, verdict))
    return tuple(found)


def _holds_at_first_read(build: Build, number: int, directives: Sequence[Directive], branch: Branch) -> bool:
    """Whether the branch asks for a macro to be undefined that only later lines of this same file define."""
    name = _NOT_DEFINED.fullmatch(branch.condition.strip())
    if name is None:
        return False
    macro = name[1] or name[2]
    here = build._files[number].path
    return (all(build._files[site].path == here for site in build._sites.get(macro, ()))
            and all(compilation.value(macro) == preprocessor._ABSENT for compilation in build._compilations)
            and not any(item.kind == "define" and item.line < branch.lines[0]
                        and re.match(rf"{macro}\b", item.text) for item in directives))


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
