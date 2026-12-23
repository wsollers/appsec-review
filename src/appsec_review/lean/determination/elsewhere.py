"""Memory that a call to outside code changes although none of its arguments leads there.

A line that a server writes to its log can also be sent to an administrator who is logged in. That changes the
connection it goes through, which can be the very object that the code under test is working on. The arguments of
the call are a text and some numbers, so its description can't name that memory. It says ``changes elsewhere``
instead, and one of its ``limits`` is an assumption with ``elsewhere``: a table that names the memory with the
parameters of the function that a statement is about. A row of it has this text::

    with NAME = ptr(P); changes P, N if C; changes every(i, n, P, N) if C

``changes P, N``       every such call below the function may overwrite the N bytes at P with anything. May be
                       repeated. All of them have to be writable for the call to be covered. ``if C`` is for a
                       pointer that may be null.
``changes every(i, n, P, N)``   the same for each whole number i from 0 to n - 1.
``with NAME = ptr(P)`` comes first and names a pointer that is stored in memory. No other clause can read memory.
``changes nothing``    alone, if the call changes nothing elsewhere that this function can reach.

When a stored pointer is read depends on where it is stored:

* Behind a parameter, as in ``ptr(this_ + 32)``, it is the one that is there when the function starts. The call is
  covered only if it still is there when the call is made. Otherwise the text would name an object that the function
  no longer uses.
* In a variable, as in ``ptr(variable(log))``, it is the one that is there when the call is made, because the outside
  code reads the variable itself.

The row only says where the call writes, never what. What is true of the memory afterwards comes from ``keeps``: facts
that the contract proves for the functions in ``runs``, through which the outside code gets there. If all of
them hold just before the call, all of them hold after it. If one of them doesn't, the call isn't covered and may
do anything, because a function that relies on a broken fact can also write where the row doesn't say.

A function without a row has no statement as soon as it can reach such a call. That its other memory stays the same
would be a guess. The tests of a description call the outside function alone, so they say nothing about
what happens to a function after a change elsewhere.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
import re

from ..extract.translate import RESERVED
from .expressions import (
    AFTER,
    BEFORE,
    ERRNO,
    KEYWORDS,
    MEM,
    POINTER,
    ExpressionError,
    Scope,
    Sort,
    Term,
    condition,
    each_region,
    implies,
    lean,
    lean_condition,
    parameters_of,
    place,
    reads_memory,
    region,
    say,
    show,
    truth,
    variables_of,
    writable,
)
from .outside import clause

EXAMPLE = "with c = ptr(this_ + 32); changes c + 8, 4; changes every(i, 4, this_ + 64 * i, 16)"
_NAMED = re.compile(r"with ([A-Za-z_][A-Za-z0-9_]*) ?= ?(.+)")
# The definitions of a statement that take the names of its parameters, and the arguments of a description.
TAKEN = re.compile(r"(?:arg|Allowed|Covered|Returned|Answer|Outside|Kept|Reached|Elsewhere)[0-9]*")


@dataclass(frozen=True, slots=True)
class Changed:
    """Bytes that the call may overwrite, for each value of ``index`` if there is one."""

    start: Term
    size: Term
    when: Term | None = None
    index: Term | None = None
    count: int = 0

    @property
    def needed(self) -> Term:
        """That they can be written."""
        row = writable(self.start, self.size)
        if self.index is not None:
            row = Term("every", Sort.CONDITION, (row,), name=self.index.name, value=self.count)
        return row if self.when is None else implies(self.when, row)

    def onto(self, memory: str) -> str:
        """This memory with the bytes as they are after the call, in Lean."""
        start, size = lean(self.start), lean(self.size)
        if self.index is None:
            what, may = ("taken'", "") if self.when is None else ("takenIf'", f" (decide ({lean_condition(self.when)}))")
            return f"({what} {memory} {AFTER}{may} {start} {size})"
        count = str(self.count) if self.when is None else f"(if {lean_condition(self.when)} then {self.count} else 0)"
        # Lean refuses a name that is not used.
        first, second = (f"{self.index.name}''" if self.index in row.walk() else "_" for row in (self.start, self.size))
        return f"(takenEach' {AFTER} (fun {first} => {start}) (fun {second} => {size}) {count} {memory})"

    def words(self) -> str:
        each = "" if self.index is None else f", for each whole number {self.index.name} from 0 to {self.count - 1}"
        only = "" if self.when is None else f" (only if {say(self.when)} when it is called)"
        return f"the {say(self.size)} bytes at {say(self.start)}{each}{only}"


@dataclass(frozen=True, slots=True)
class Context:
    """What the definitions of a description take from the table: Lean text over the inputs of the statement."""

    given: str
    passed: str
    covered: tuple[str, ...]
    returned: tuple[str, ...]
    start: str


@dataclass(frozen=True, slots=True)
class Elsewhere:
    """The row of a table for one function."""

    assumption_id: str
    entry: tuple[tuple[str, Term], ...] = ()
    """The stored pointers that are read when the function starts, by the name that the text gives them."""
    changes: tuple[Changed, ...] = ()
    keeps: tuple[tuple[str, Term], ...] = ()
    """The facts that hold after the call if all of them held before it, by their IDs."""
    described: tuple[str, ...] = ()
    """The descriptions of functions outside the model that name the table."""

    @classmethod
    def read(cls, assumption_id: str, text: str, scope: Scope, keeps: tuple[tuple[str, Term], ...] = ()) -> Elsewhere:
        """``scope`` has the parameters of the function. Raises ``ExpressionError`` if the text has no exact meaning."""
        rows = [" ".join(row.split()) for row in text.split(";")]
        if rows == ["changes nothing"]:
            if keeps:
                raise ExpressionError("'changes nothing' leaves every fact as it was, so the row can't have keeps")
            return cls(assumption_id)
        entry: list[tuple[str, Term]] = []
        later: dict[str, Term] = {}
        changes: list[Changed] = []
        used: set[str] = set()
        for row in rows:
            word, _, rest = row.partition(" ")
            if word == "with" and not changes and (found := _NAMED.fullmatch(row)) is not None:
                name = found[1]
                if (name in dict(scope.parameters) or name in RESERVED or name in KEYWORDS or TAKEN.fullmatch(name)
                        or name in scope.words or name in ("variable", "every", "if")):
                    raise ExpressionError(f"{name} already has a meaning here, so the pointer needs another name")
                term = clause(word, place, found[2], scope)
                if not (term.op == "fact" and term.name == "ptr"):
                    raise ExpressionError(f"with: {show(term)} is not a pointer that is stored in memory, as ptr(this_ + 32) is")
                _check_plain(word, term.args[0])
                used |= parameters_of(term)
                term = _filled(term, later)
                if variables_of(term):
                    later[name] = term
                else:
                    entry.append((name, term))
                scope = replace(scope, parameters=(*scope.parameters, (name, "Ptr")))
            elif word == "changes" and rest not in ("", "nothing", "variables", "elsewhere"):
                changed = _changed(rest, scope)
                for part in (changed.start, changed.size, changed.when):
                    if part is not None:
                        _check_plain(word, part)
                        used |= parameters_of(part)
                changes.append(replace(changed, start=_filled(changed.start, later), size=_filled(changed.size, later),
                                       when=None if changed.when is None else _filled(changed.when, later)))
            else:
                raise ExpressionError(
                    f"{row!r} is not a clause here; the clauses are 'with NAME = ptr(P)', which come first, 'changes P, N', "
                    "'changes P, N if C', 'changes every(i, n, P, N)', 'changes every(i, n, P, N) if C', and 'changes nothing' "
                    f"alone. An example is '{EXAMPLE}'. What is true of the memory afterwards is said with keeps")
        if not changes:
            raise ExpressionError("it does not say what the call changes. If that is nothing, write 'changes nothing'")
        if idle := [name for name in (*dict(entry), *later) if name not in used]:
            raise ExpressionError(f"{' and '.join(idle)} is never used")
        return cls(assumption_id, tuple(entry), tuple(changes), keeps)

    @property
    def terms(self) -> tuple[Term, ...]:
        return (*(term for _, term in self.entry), *(row.needed for row in self.changes), *(term for _, term in self.keeps))

    def context(self, number: int, libs: str, given_libs: str, args: str, values: str) -> Context:
        """What a description uses of these definitions. The four texts are the inputs of the statement but memory."""
        names = "".join(f" {name}" for name, _ in self.entry)
        kept = [f"Kept{number}{libs} {{}}{args}"] if self.keeps else []
        return Context(
            f"{given_libs}{values}{self._bound}", f"{libs}{args}{names}",
            (f"Reached{number}{libs} {BEFORE}{args}{names}", *(row.format(BEFORE) for row in kept)),
            tuple(row.format(AFTER) for row in kept), f"(Elsewhere{number}{libs} {BEFORE}{args} {AFTER}{names})")

    @property
    def _bound(self) -> str:
        return "".join(f" ({name} : {POINTER})" for name, _ in self.entry)

    def assumed(self, text: str) -> str:
        """``text`` for the pointers that are there when the function starts. If one is missing, nothing is assumed."""
        for name, term in reversed(self.entry):
            text = f"(∀ {name} : {POINTER}, {self._stored(name, term)} → {text})"
        return text

    @staticmethod
    def _stored(name: str, term: Term) -> str:
        return f"pointer' {BEFORE} {lean(term.args[0])} = some {name}"

    def definitions(self, number: int, given: str, on: str, write: Callable[[Term], str],
                    decidable: Callable[[str, str, str], str], written: Mapping[Term, str]) -> tuple[str, ...]:
        """The Lean definitions that all descriptions with this table share.

        ``given`` and ``on`` are all inputs of the statement, as binders and as arguments. ``written`` has the
        conditions that already have a definition.
        """
        names = "".join(f" {name}" for name, _ in self.entry)
        memory = BEFORE
        for row in self.changes:
            memory = row.onto(memory)
        reached = [*(self._stored(name, term) for name, term in self.entry),
                   *dict.fromkeys(write(row.needed) for row in self.changes)]
        return (
            *((f"/-- The facts that such a call keeps, if all of them hold before it. -/\n"
               f"def Kept{number}{given} : Prop :=\n  "
               + " ∧\n  ".join(dict.fromkeys(written.get(term) or write(term) for _, term in self.keeps)),
               decidable(f"Kept{number}", given, on)) if self.keeps else ()),
            f"/-- That the memory which such a call changes elsewhere is still where it was, and can be written. -/\n"
            f"def Reached{number}{given}{self._bound} : Prop :=\n  " + " ∧\n  ".join(reached),
            decidable(f"Reached{number}", given + self._bound, on + names),
            f"/-- Memory before such a call, with what it changes elsewhere as it is after the call. -/\n"
            f"def Elsewhere{number}{given} ({AFTER} : {MEM}){self._bound} : {MEM} :=\n  {memory}",
        )

    def reading(self, function: str, called: str, facts: str) -> Iterator[str]:
        """``called`` names the outside functions with this table, and ``facts`` those of ``keeps``."""
        if not self.changes:
            yield (f"While {function} runs, no call to {called} changes memory that it can reach, except as said about these "
                   "calls.")
            return
        yield (f"While {function} runs, a covered call to {called} may also change memory to which none of its arguments "
               f"leads, to anything: {'; '.join(row.words() for row in self.changes)}. It changes nothing else there. The call "
               "is covered only if all of these bytes can be written when it is made.")
        for name, term in self.entry:
            yield (f"There, {name} is the pointer that is stored at {say(term.args[0])} when {function} starts. The call is "
                   "covered only if the same pointer is still stored there.")
        for term in dict.fromkeys(item for row in self.changes for part in (row.start, row.size, row.when) if part is not None
                                  for item in part.walk() if item.op == "fact" and item.name == "ptr"):
            yield (f"There, {say(term)} is the one that is there when the call is made. The call is covered only if a whole "
                   "pointer can be read there.")
        if self.keeps:
            yield (f"Such a call is covered only if all of these facts hold just before it, and then all of them hold again "
                   f"once it has returned: {facts}.")
        else:
            yield "Nothing is assumed about what this memory holds afterwards."


def _check_plain(word: str, term: Term) -> None:
    if reads_memory(term):
        raise ExpressionError(f"{word}: {show(term)} reads memory. Name the pointer first, as in 'with c = ptr(this_ + 32)'")
    if ERRNO in variables_of(term):
        raise ExpressionError(f"{word}: every function outside the model may change errno, so it isn't named here")


def _changed(text: str, scope: Scope) -> Changed:
    span, _, only = text.partition(" if ")
    if re.match(r"every ?\(", span):
        index, count, start, size = clause("changes", each_region, span, scope)
    else:
        (start, size), index, count = clause("changes", region, span, scope), None, 0
    when = clause("changes", condition, only, scope) if only else None
    if when is not None and len(truth(when)) == 1:
        raise ExpressionError(f"changes: {show(when)} is {'always' if True in truth(when) else 'never'} true, so it is no "
                              "condition")
    return Changed(start, size, when, index, count)


def _filled(term: Term, names: Mapping[str, Term]) -> Term:
    """The term with what these names stand for."""
    if term.op == "parameter" and term.name in names:
        return names[term.name]
    args = tuple(_filled(row, names) for row in term.args)
    return term if args == term.args else replace(term, args=args)