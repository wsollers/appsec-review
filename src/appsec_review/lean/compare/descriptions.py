"""Checks each recorded call of a real function outside the model against what an assumption says about it.

``determination/outside.py`` reads the assumption and writes its conditions for Lean. Lean decides them,
on the memory that both sides had at the call and on what the real function then did.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Container, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from appsec_review.lean.determination.expressions import (
    ExpressionError,
    lean,
    lean_condition,
    show,
    value_types,
    variables_of,
)
from appsec_review.lean.determination.helper_module import NAMESPACE, shared_modules
from appsec_review.lean.determination.outside import Outside as Description

from .judge import (
    LIMITS,
    OUTSIDE_READ,
    Case,
    NotLinked,
    Run,
    Unclear,
    call_difference,
    ended_itself,
    forbids_null,
    native_kind,
)
from .outside_calls import NotRecorded, letters

LETTER = {"Ptr": "p", "Bool": "b", "BitVec 8": "c", "BitVec 16": "s", "BitVec 32": "i", "BitVec 64": "l"}
#: How the texts of ``outside.py`` name memory before and after a call, and its result.
BEFORE, AFTER, RESULT = "mem'", "after'", "result'"
#: Above this many parts Lean has to be led through a condition to find out that it is decidable.
LONG = 200
#: Contradictions kept with their input for each description and function.
KEPT = 20
OPTIONS = """set_option autoImplicit false
set_option linter.unusedVariables false
set_option maxRecDepth 10000
set_option synthInstance.maxSize 10000
set_option synthInstance.maxHeartbeats 200000"""


@dataclass(frozen=True)
class Contradiction:
    """A call that the description covers, and what it did although a clause rules that out."""

    case: str
    call: int
    clause: str
    seen: str


@dataclass
class CallChecks:
    """How the calls made by one function fit one description. ``checked`` counts the covered ones."""

    #: The function that the description is about, as the models name it.
    symbol: str = ""
    checked: int = 0
    not_covered: int = 0
    undecided: Counter[str] = field(default_factory=Counter)
    contradicted: int = 0
    contradictions: list[Contradiction] = field(default_factory=list)
    #: Why its calls say nothing about the description. Then every number is 0.
    not_run: str = ""

    def add(self, case: str, call: int, result: str, clause: str, seen: str) -> None:
        if result == "uncovered":
            self.not_covered += 1
        elif result == "undecided":
            self.undecided[seen] += 1
        else:
            self.checked += 1
            if result == "contradicted":
                self.contradicted += 1
                if len(self.contradictions) < KEPT:
                    self.contradictions.append(Contradiction(case, call, clause, seen))


def applying(descriptions: Sequence[Description], externals: Mapping[str, Sequence[str]]) -> list[int]:
    """The numbers of the descriptions about calls that a model leaves outside, given the types of each call."""
    found = set()
    for name, texts in externals.items():
        for text in texts:
            try:
                found.add((name, *letters(text)))
            except NotRecorded:
                continue
    return [n for n, d in enumerate(descriptions) if (d.symbol, argument_letters(d), result_letters(d)) in found]


def without_place(d: Description, known: Container[str]) -> str:
    """Why the calls of a function can't be checked against ``d``, if its model only has the variables ``known``.

    A clause about any other variable would look broken in every call."""
    if d.scan is not None:
        return "what the call stores depends on its result, which this check cannot use"
    strange = sorted({name for term in d.terms for name in variables_of(term) if name not in known})
    return f"it names {', '.join(strange)}, which the model of the function does not use" if strange else ""


def argument_letters(d: Description) -> str:
    """The letters of ``outside_calls.letters``. A type that no recorded call has gets one of its own."""
    return "".join(LETTER.get(kind, "?") for _, kind in d.signature.parameters)


def result_letters(d: Description) -> str:
    """The same for the result. The files of a program can declare one function with different results."""
    try:
        return "".join(LETTER.get(kind, "?") for kind in value_types(d.signature.result))
    except ExpressionError:
        return "?"


def untried(d: Description, pointers: Collection[str] = ()) -> tuple[str, ...]:
    """The clauses that chosen answers may never have used, although the outside function can do these things.

    ``CxxModel.Choose`` changes only places that it can name from the call: where an argument points, where a
    pointer stored there points, and the buffers of the input. It never ends a call by an exception. A new object
    is always what the call returns, never something it only stores a pointer to. Of a list it releases only the
    first entry. It leaves pointers in variables alone; ``pointers`` are the variables that have some."""
    rows = []
    for start, size, _ in d.changes:
        terms = [*start.walk()]
        if sum(t.op == "fact" and t.name == "ptr" for t in terms) > 1 or any(t.op == "variable" for t in terms):
            rows.append(f"changes {show(start)}, {show(size)}")
    own = {v.name for v in (*d.frame.own, *d.frame.kept)}
    named = {v.name for v in d.frame.changed}
    if kept := sorted(x for x in pointers if x not in own and (d.frame.others or x in named)):
        rows.append(f"changes variables (the pointers in {', '.join(kept)})")
    if d.release_list is not None:
        rows.append(f"releases {show(d.release_list)}")
    made = [t.args[0].op for t in d.ensures.walk() if t.op == "fact" and t.name == "created"] if d.ensures else []
    if d.creates and (LETTER["Ptr"] not in result_letters(d) or any(op != "result" for op in made)):
        rows.append("creates")
    return (*rows, "throws") if d.throws else tuple(rows)


def _pattern(kind: str, name: str) -> str:
    if kind == "Ptr":
        return f".ptr {name}"
    return f".int {1 if kind == 'Bool' else kind.split()[1]} {name}"


def module_name(number: int) -> str:
    return f"Described{number}"


def _result(d: Description) -> tuple[str, str]:
    """The pattern that takes a result apart, and the result as the texts of ``outside.py`` take it."""
    kinds = value_types(d.signature.result)
    names = [RESULT] if len(kinds) == 1 else [f"{RESULT}{n}" for n in range(1, len(kinds) + 1)]
    values = [f"({name} == 1#1)" if kind == "Bool" else name for name, kind in zip(names, kinds)]
    parts = [_pattern(kind, name) for name, kind in zip(names, kinds)]
    if len(kinds) < 2:
        return (parts[0], f" {values[0]}") if kinds else ("_", "")
    return f".pair ({parts[0]}) ({parts[1]})", f" ({', '.join(values)})"


def _rule(d: Description, taken: str, given: str) -> str:
    """What ``CxxModel.Choose`` needs to make up answers that fit the description."""
    ranges = [f"[(({lean(start)}), (({lean(size)} : Int)))]" if when is None else
              f"(if decide ({lean_condition(when)}) then [(({lean(start)}), (({lean(size)} : Int)))] else [])"
              for start, size, when in d.changes]
    numbers = sorted({term.value for term in d.ensures.walk() if term.op == "number"}) if d.ensures else []
    return f"""def rule : CxxModel.Choose.Rule where
  description := description
  results := "{result_letters(d)}"
  changes := fun
    | {taken}, {BEFORE} => {given}{' ++ '.join(ranges) or '[]'}
    | _, _ => []
  released := fun
    | {taken}, {BEFORE} => {given}{'none' if d.releases is None else f'some ({lean(d.releases)})'}
    | _, _ => none
  creates := {str(d.creates).lower()}
  numbers := [{', '.join(map(str, numbers))}]"""


def lean_module(number: int, d: Description, leaves_out_throws: bool = False) -> str:
    """A Lean module whose ``description`` is what ``Answers.Description.check`` needs to know, and whose
    ``rule`` is what ``Choose`` needs to make up an answer."""
    size = sum(1 for term in d.terms for _ in term.walk())
    bools = [name for name, kind in d.signature.parameters if kind == "Bool"]
    given = "".join(f"let {name} := {name} == 1#1; " for name in bools)
    taken = f"[{', '.join(_pattern(kind, name) for name, kind in d.signature.parameters)}]"
    names = " ".join([BEFORE, *(name for name, _ in d.signature.parameters)])
    back, shown = _result(d)
    returned = f"""
    | {taken}, {BEFORE}, {back}, {AFTER} => {given}decide (Returned0 {names}{shown} {AFTER})""" if d.returns else ""
    text = [
        "/-! Written by code from an assumption of the component contract. Do not edit. -/",
        OPTIONS,
        f"namespace {module_name(number)}\nopen {NAMESPACE}",
        *d.definitions(0, size > LONG)[:4 if d.returns else 2],
        f"""def description : CxxModel.Answers.Description where
  number := {number}
  symbol := "{d.symbol}"
  arguments := "{argument_letters(d)}"
  returns := {str(d.returns).lower()}
  throws := {str(d.throws).lower()}
  leavesOutThrows := {str(leaves_out_throws).lower()}
  ends := {str(d.ends).lower()}
  covered := fun
    | {taken}, {BEFORE} => {given}decide (Covered0 {names})
    | _, _ => false
  kept := fun
    | {taken}, true, {BEFORE}, {AFTER} => {given}({d.kept()})
    | {taken}, false, {BEFORE}, {AFTER} => {given}({d.kept(returned=False)})
    | _, _, {BEFORE}, _ => {BEFORE}
  returned := fun{returned}
    | _, _, _, _ => false""",
        _rule(d, taken, given),
        f"end {module_name(number)}",
    ]
    needed = ("CxxModel", "CxxModel.Choose", *(name for name, _ in shared_modules(*text)))
    return "\n".join(f"import {name}" for name in needed) + "\n\n" + "\n\n".join(text) + "\n"


def lean_modules(
    numbers: Iterable[int], descriptions: Sequence[Description], leaving_out_throws: Container[str]
) -> dict[str, str]:
    """The modules of these descriptions and the shared ones that they import."""
    own = {module_name(n): lean_module(n, descriptions[n], descriptions[n].assumption_id in leaving_out_throws)
           for n in numbers}
    return own | dict(shared_modules(*own.values())) if own else {}


def check_calls(native: Run, model: Run, case: Case) -> Iterator[tuple[int, int, str, str, str]]:
    """What each call says about each description: its number, the call, the result, the clause and a reason.

    The result is ``kept``, ``uncovered``, ``undecided`` or ``contradicted``. The two sides are only taken
    to make the same call while everything before it agrees."""
    for n, mine in enumerate(model.calls):
        name = mine.detail.split()[0]
        there = native.calls[n] if n < len(native.calls) else None
        if there is None:
            if not forbids_null(native.report, mine):
                return
        else:
            try:
                if call_difference(n, native, model, case):
                    return
            except (NotLinked, Unclear):
                return
        for text in mine.checks:
            number, result, *rest = text.split(" ", 2)
            why = rest[0] if rest else ""
            clause = ""
            if result == "contradicted":
                clause, _, why = why.partition(" ")
            elif result == "open":
                result, clause, why = _open(native, there, why)
            elif (
                result == "kept"
                and native.memory
                and any(f[0] == name for f in native.memory.report.get("frames", []))
            ):
                result, why = "undecided", OUTSIDE_READ
            yield int(number), n, result, clause, why


def _open(native: Run, there: Run | None, but: str) -> tuple[str, str, str]:
    """The result for a covered call that has no answer, from how the native run ended.

    ``but`` is ``ends`` if the description lets the call end the program, and ``throws`` if it says that the
    call always throws."""
    broken = "throws" if but == "throws" else "returns"
    if there is not None:
        if there.answer is not None:
            return "undecided", "", f"no answer can hold what it did: {there.answer.detail}"
        if native.status == "refused":
            return "undecided", "", f"it calls {native.detail}, which no run may do with made-up arguments"
        if native.status != "report" or native.report.get("tool") == "broken":
            return "undecided", "", "the record of the call failed"
        if native.report.get("code") in LIMITS:
            return "undecided", "", "the call did not finish within its time or memory limit"
        if ended_itself(native.report):
            if but == "ends":
                return (
                    "undecided",
                    "",
                    "what the call left in memory when it ended the program is not compared",
                )
            return "contradicted", broken, "ends the program"
    return "contradicted", broken, f"undefined behaviour: {native_kind(native)}"
