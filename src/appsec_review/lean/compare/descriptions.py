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
    Term,
    following,
    has_output,
    lean,
    lean_condition,
    show,
    value_types,
    variables_of,
)
from appsec_review.lean.determination.helper_module import NAMESPACE, shared_modules
from appsec_review.lean.determination.outside import Outside as Description

from .answers import Answer, At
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
#: The numbers that ``x.toNat`` and the like read from memory, with their sizes.
SIZES = {f"{sign}{8 * size}": size for sign in "ui" for size in (1, 2, 4, 8)}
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
    #: The clauses that no recorded call can contradict.
    unchecked: tuple[str, ...] = ()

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


def unwatched(d: Description, known: Container[str]) -> tuple[str, ...]:
    """The clauses of ``d`` about variables that a model with only the variables ``known`` does not have.

    A recorded call shows what became of the memory that the model has, so it cannot contradict them."""
    if d.frame.keeps_all:
        return ("keeps variables (those that the model does not have)",)
    return tuple(f"keeps variable({row.name})" for row in d.frame.kept if row.name not in known)


def argument_letters(d: Description) -> str:
    """The letters of ``outside_calls.letters``. A type that no recorded call has gets one of its own."""
    return "".join(LETTER.get(kind, "?") for _, kind in d.signature.parameters)


def result_letters(d: Description) -> str:
    """The same for the result. The files of a program can declare one function with different results."""
    try:
        return "".join(LETTER.get(kind, "?") for kind in value_types(d.signature.result))
    except ExpressionError:
        return "?"


#: A place in a call: an argument or variable by its name, any new object under ``OBJECT``, and an offset. With
#: ``RESULT`` it is no place but the returned address plus the offset.
Spot = tuple[str, int]
OBJECT = "a new object"


@dataclass
class Used:
    """What chosen answers did in the calls that one description is about."""

    #: Where a pointer to a new object went. ``OBJECT`` stands for another object of the same answer, and
    #: ``RESULT`` for an object that starts so far after the returned address.
    objects: set[Spot] = field(default_factory=set)
    #: The variables that got a pointer.
    variables: set[str] = field(default_factory=set)
    #: How many objects one answer released at most.
    released: int = 0

    def add(self, answer: Answer, before: int, variables: Mapping[int, str]) -> None:
        """``before`` counts the new objects of earlier answers. ``variables`` are those of the case by their buffer."""
        def new(value: object) -> bool:
            return isinstance(value, At) and value.space == "o" and value.number >= before

        self.released = max(self.released, len(answer.released))
        self.objects |= {(RESULT, -value.offset) for value in answer.values if new(value)}  # type: ignore[union-attr]
        for write in answer.writes:
            place = write.place
            if not isinstance(place, At) or place.space == "o":
                continue
            name = f"arg{place.number + 1}" if place.space == "a" else variables.get(place.number)
            if name is None:
                continue
            if place.space == "p" and write.links:
                self.variables.add(name)
            self.objects |= {(name, place.offset + at) for at, value in write.links if new(value)}
        for n, made in enumerate(answer.new, before):
            self.objects |= {(OBJECT, at) for at, value in made.links
                             if new(value) and value.number != n}  # type: ignore[union-attr]


def _spots(d: Description) -> set[Spot | None]:
    """Where the description says that a pointer to a new object can be. None stands for a place that ``Used``
    can't tell."""
    def spot(pointer: Term) -> Spot | None:
        base, offset = _apart(pointer)
        if base.op == "result":
            return RESULT, offset
        if pointer.op != "fact" or pointer.name != "ptr":
            return None
        base, offset = _apart(pointer.args[0])
        if base.op == "index":
            return OBJECT, offset
        return (base.name, offset) if base.op in ("parameter", "variable") else None

    out: set[Spot | None] = set()
    said = [*d.ensures.walk()] if d.ensures else []
    for row in said:
        if row.op == "fact" and row.name == "created" and row.args[0].op != "index":
            out.add(spot(row.args[0]))
        elif row.op == "linked" and _makes_entries(row):
            out |= {spot(place) for place in row.args[:2]}
    return out


def _makes_entries(linked: Term) -> bool:
    """Whether every entry of a list is a new object."""
    return any(t.op == "fact" and t.name == "created" and t.args[0].op == "index" and t.args[0].name == linked.name
               for t in linked.args[2].walk())


def _apart(pointer: Term) -> tuple[Term, int]:
    """A pointer without the number that is added to it, and the number."""
    offset = 0
    while pointer.op == "move+" and (n := _constant(pointer.args[1])) is not None:
        pointer, offset = pointer.args[0], offset + n
    return pointer, offset


def _constant(term: Term) -> int | None:
    if term.op == "number":
        return term.value
    if term.op not in ("+", "-", "*"):
        return None
    values = [_constant(x) for x in term.args]
    if len(values) != 2 or values[0] is None or values[1] is None:
        return None
    a, b = values
    return a + b if term.op == "+" else a - b if term.op == "-" else a * b


def untried(d: Description, pointers: Collection[str] = (), used: Used | None = None) -> tuple[str, ...]:
    """The clauses that chosen answers never used, or may not have, although the outside function can do these things.

    ``CxxModel.Choose`` changes only places that it can name from the call: where an argument points, where a
    pointer stored there points, and the buffers of the input. It never ends a call by an exception. It finds new
    objects, lists of them and other pointers for the variables ``pointers`` only by chance, so ``used`` has to say
    whether that happened. A call that asks for a very large object, for example, only ever gets null."""
    used = used or Used()
    rows = []
    for start, size, _ in d.changes:
        terms = [*start.walk()]
        if sum(t.op == "fact" and t.name == "ptr" for t in terms) > 1 or any(t.op == "variable" for t in terms):
            rows.append(f"changes {show(start)}, {show(size)}")
    own = {v.name for v in (*d.frame.own, *d.frame.kept)}
    named = {v.name for v in d.frame.changed}
    if kept := sorted(x for x in pointers if x not in own | used.variables and (d.frame.others or x in named)):
        rows.append(f"changes variables (the pointers in {', '.join(kept)})")
    if d.release_list is not None and used.released < 2:
        rows.append(f"releases {show(d.release_list)}")
    spots = _spots(d) if d.creates else set()
    if d.creates and not (spots <= used.objects if spots else used.objects):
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


@dataclass(frozen=True)
class _Said:
    """Something that the condition on the result can say about bytes: a ``CxxModel.Choose.Said`` in Lean, and the
    base and offset of the pointer to them. ``own`` is an address relative to the same base."""

    base: str
    offset: int
    text: str
    own: int = 0

    def shown(self, start: int = 0) -> str:
        """For bytes that start so far after the base."""
        return f"({self.offset - start}, {self.text.format(self.own - start)})"


def _said(d: Description) -> tuple[list[_Said], set[str], list[int], list[str]]:
    """What the condition on the result can say about bytes, the pointers to new objects in it, and their sizes: as
    numbers, and as texts for Lean if they depend on the call.

    A condition can have several cases, so not all of this has to hold together. It only helps to find answers that
    fit, and Lean checks each of them."""
    said: dict[_Said, None] = {}
    news = {"result"} if d.creates else set()
    known: dict[tuple[str, int], list[int]] = {}

    def add(place: Term, text: str, own: int = 0) -> None:
        base, offset = _apart(place)
        said[_Said(show(base), offset, text, own)] = None

    rows = [*d.ensures.walk()] if d.ensures else []
    for row in rows:
        if row.op == "fact" and row.name == "created":
            news.add(show(_apart(row.args[0])[0]))
            if row.args[0].op == "fact" and row.args[0].name == "ptr":
                add(row.args[0].args[0], ".object")
        elif row.op == "linked" and _makes_entries(row):
            for place in row.args[:2]:
                if place.op == "fact" and place.name == "ptr":
                    add(place.args[0], ".object")
                    add(place.args[0], ".null")
        elif row.op == "=":
            for read, other in (row.args, row.args[::-1]):
                if read.op != "fact" or not read.args:
                    continue
                if read.name in SIZES and (n := _constant(other)) is not None:
                    add(read.args[0], f".number {SIZES[read.name]} ({n})")
                    base, offset = _apart(read.args[0])
                    known.setdefault((show(base), offset), []).append(n)
                elif read.name == "ptr" and other.op == "null":
                    add(read.args[0], ".null")
                elif read.name == "ptr" and other.sort.name == "POINTER":
                    base, own = _apart(other)
                    if show(base) == show(_apart(read.args[0])[0]):
                        add(read.args[0], ".own ({})", own)
    sizes, asked = set(), {}
    for row in rows:
        if row.op == "fact" and row.name in ("readable", "writable", "initialized", "plain"):
            base, offset = _apart(row.args[0])
            size, n = row.args[1], _constant(row.args[1])
            if show(base) in news and n is not None:
                sizes.add(offset + n)
            elif show(base) in news and size.op == "fact" and size.name in SIZES:
                place, at = _apart(size.args[0])
                sizes |= {offset + n for n in known.get((show(place), at), ())}
            elif show(base) in news and not has_output(size) and not any(t.op == "index" for t in size.walk()):
                asked[f"({offset} + ({lean(size)} : Int))"] = None
    return list(said), news, sorted(n for n in sizes if n > 0), list(asked)


def _rule(d: Description, taken: str, given: str) -> str:
    """What ``CxxModel.Choose`` needs to make up answers that fit the description."""
    said, news, sizes, asked = _said(d)
    starts = [_apart(start) for start, _, _ in d.changes]
    about = [[x.shown(at) for x in said if x.base == show(base) and x.offset >= at] for base, at in starts]
    if d.creates and not _spots(d) and LETTER["Ptr"] not in result_letters(d):
        # It says nowhere what happens to the new object, so any range may get a pointer to it.
        about = [[*rows, "(0, .object)"] for rows in about]
    ranges = []
    for (start, size, when), rows in zip(d.changes, about):
        one = f"[(({lean(start)}), (({lean(size)} : Int)), [{', '.join(rows)}])]"
        ranges.append(one if when is None else f"(if decide ({lean_condition(when)}) then {one} else [])")
    numbers = sorted({term.value for term in d.ensures.walk() if term.op == "number"}) if d.ensures else []
    released = f"[{lean(d.releases)}]" if d.releases is not None else "[]"
    if d.releases is not None and d.release_list is not None:
        released = f"CxxModel.Choose.entries ({following(d.release_list)}) {BEFORE}.dyn.size ({lean(d.releases)})"
    return f"""def rule : CxxModel.Choose.Rule where
  description := description
  results := "{result_letters(d)}"
  changes := fun
    | {taken}, {BEFORE} => {given}{' ++ '.join(ranges) or '[]'}
    | _, _ => []
  released := fun
    | {taken}, {BEFORE} => {given}{released}
    | _, _ => []
  creates := {str(d.creates).lower()}
  numbers := [{', '.join(map(str, numbers))}]
  sizes := [{', '.join(map(str, sizes))}]
  asked := fun
    | {taken}, {BEFORE} => {given}[{', '.join(asked)}]
    | _, _ => []
  inside := [{', '.join(x.shown() for x in said if x.base in news and x.offset >= 0)}]"""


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
