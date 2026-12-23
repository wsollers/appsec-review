"""The exact Lean statement for a chosen property, and what that statement says in plain words.

Nothing here comes from a model as Lean text. The property and the contract's preconditions are
expressions in the language of ``expressions.py``. This file parses them, refuses those that say
nothing about the code, and writes the whole Lean file itself.

A rendered file defines, in its own namespace and in this order:

``Allowed mem' args``         the inputs the contract allows
``outcome fuel' mem' args``   what the model does on an input
``Claimed mem' args result' after'``   the property of a normal return
``Thrown mem' args after'``   the property of an exception, only if the property has ``may_throw``
``Holds fuel' mem' args``     a normal return with the property, or an exception with its own. False
                              on undefined behaviour of any kind, an abort, a model limit, too few
                              steps, and without ``may_throw`` on every exception
``Occurs n fuel' mem' args``  situation ``n`` of ``situations`` happens on this input
``satisfiable``               some input is allowed
``exercised``                 every situation happens for some allowed input
``statement``                 every allowed input holds. This is the one to prove or refute

``Allowed``, ``Claimed``, ``Holds`` and ``Occurs`` are decidable, so each can be run on an input. A
proof of ``statement`` says something only when ``satisfiable`` and ``exercised`` are true too.

With ``may_throw`` the last situation is a normal return, so code that always throws exercises
nothing. After an exception there is no result, so ``Thrown`` asks only what memory can answer.

A model that calls functions outside itself takes their behaviour as ``ext'``, which is then the
first argument of ``outcome`` and ``Holds`` and follows ``n`` in ``Occurs``. ``Outside ext'`` is
everything the contract assumes about them, and ``outside.py`` says how a contract does that. The
statement is about every ``ext'`` with ``Outside ext'``, and ``exercised`` asks for one of them.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
import hashlib
import re

from .claims import Claim
from .component import ComponentContract, ExternalAssumption, Precondition
from .expressions import (
    AFTER,
    BEFORE,
    BLOCK,
    MEM,
    POINTER,
    RESULT,
    ExpressionError,
    Scope,
    Term,
    amount,
    at_least_one,
    at_most,
    conclusions,
    condition,
    defined,
    glossary,
    has_input,
    has_output,
    helpers,
    implies,
    lean_condition,
    negated,
    openings,
    reads_memory_after,
    required,
    say,
    show,
    situations,
    truth,
    value_types,
    without_result,
)
from .identity import SourceLocation
from .model import ModelFunction, ModelManifest, ModelParameter, assumption_index
from .outside import EXAMPLE, EXT, PREFIX, Outside, Signature, ends_program
from .proposition import FrozenProposition, LeanStatement, Property
from .vocabulary import (
    AssumptionKind,
    DependencyKind,
    FormalRole,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    UndecidedReason,
)

# A precondition of its own: no memory request fails. It is about the machine, not about an input.
ALLOCATIONS_SUCCEED = "allocations_succeed"

# What this file relies on in the Lean support library, apart from the facts in ``expressions.py``.
_OUTCOME = "CxxModel.Outcome"
_NORMAL, _THREW = ".ok", ".threw"
_OTHERS = (".ub ..", ".aborted ..", ".stuck ..", ".outOfFuel")
_STRICT = f"{BEFORE}.strict = true"
_NO_FAILED_ALLOCATION = f"{{ {BEFORE} with oom := fun _ _ => false }}"
_CONSTANTS = f"""\
/-- Every constant the code uses is in memory with its compiled value. -/
def constants' (m : {MEM}) : Bool :=
  {{module}}.globals.all fun (name, block) => m.glob.lookup name == some block"""

_RETURNED = (f"""\
/-- The model returned normally and `q` holds of the result and the memory it left. -/
def returned' {{α : Type}} (o : {_OUTCOME} α) (q : α → {MEM} → Prop) : Prop :=
  match o with
  | {_NORMAL} r a => q r a
  | _ => False""", f"""\
instance {{α : Type}} (o : {_OUTCOME} α) (q : α → {MEM} → Prop) [∀ r a, Decidable (q r a)] :
    Decidable (returned' o q) :=
  match o with
  | {_NORMAL} r a => inferInstanceAs (Decidable (q r a))
""" + "\n".join(f"  | {row} => isFalse fun h => h" for row in (f"{_THREW} ..", *_OTHERS)))
_ENDED = (f"""\
/-- The model returned normally and `q` holds of the result and the memory it left, or an exception
left the function and `t` holds of the memory it left. -/
def ended' {{α : Type}} (o : {_OUTCOME} α) (q : α → {MEM} → Prop) (t : {MEM} → Prop) : Prop :=
  match o with
  | {_NORMAL} r a => q r a
  | {_THREW} _ a => t a
  | _ => False""", f"""\
instance {{α : Type}} (o : {_OUTCOME} α) (q : α → {MEM} → Prop) (t : {MEM} → Prop)
    [∀ r a, Decidable (q r a)] [∀ a, Decidable (t a)] : Decidable (ended' o q t) :=
  match o with
  | {_NORMAL} r a => inferInstanceAs (Decidable (q r a))
  | {_THREW} _ a => inferInstanceAs (Decidable (t a))
""" + "\n".join(f"  | {row} => isFalse fun h => h" for row in _OTHERS))

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FUEL, _EXT, _ALL = "fuel'", "ext'", "Outside"


class NotRendered(ValueError):
    """There is no honest statement. ``explanation`` is written so that a better choice can follow."""

    def __init__(self, reason: UndecidedReason, explanation: str, subject: str | None = None) -> None:
        super().__init__(explanation)
        self.reason, self.explanation, self.subject = reason, explanation, subject


@dataclass(frozen=True, slots=True)
class Question:
    """A property and its preconditions, parsed and checked against the function's model."""

    function: ModelFunction
    module: str
    parameters: tuple[tuple[str, str], ...]
    takes_fuel: bool
    result: str
    preconditions: tuple[tuple[Precondition, Term | None], ...]
    template: PropertyTemplate
    may_throw: bool
    terms: tuple[tuple[str, Term], ...]
    outside: tuple[Outside, ...]

    def term(self, name: str) -> Term:
        return dict(self.terms)[name]

    @property
    def inputs(self) -> tuple[ModelParameter, ...]:
        """The parameters the source has. The model's own come before them."""
        return self.function.parameters[len(self.function.parameters) - len(self.parameters):]

    @property
    def allowed(self) -> tuple[Term, ...]:
        return tuple(term for _, term in self.preconditions if term is not None)

    @property
    def allocations_succeed(self) -> bool:
        return any(term is None for _, term in self.preconditions)

    @property
    def claimed(self) -> Term | None:
        """What has to hold after a normal return, beyond the normal return itself."""
        if self.template is PropertyTemplate.POSTCONDITION:
            return self.term("ensures")
        if self.template is PropertyTemplate.GUARDED_EFFECT:
            return implies(self.term("effect"), self.term("guard"))
        if self.template is PropertyTemplate.BOUNDED_OUTPUT:
            return at_most(self.term("measure"), self.term("bound"))
        return None

    @property
    def thrown(self) -> Term | None:
        """What has to hold after an accepted exception, as far as that can be told without a result."""
        if not self.may_throw:
            return None
        if self.template is PropertyTemplate.GUARDED_EFFECT:
            effect = without_result(self.term("effect"))
            return None if effect is None else implies(effect, self.term("guard"))
        if self.template is PropertyTemplate.BOUNDED_OUTPUT:
            measure = without_result(self.term("measure"))
            return None if measure is None else at_most(measure, self.term("bound"))
        return None

    @property
    def rejects(self) -> Term | None:
        """The situation that an accepted exception can also show: an input that fails the guard."""
        return negated(self.term("guard")) if self.may_throw and (
            self.template is PropertyTemplate.GUARDED_EFFECT) else None

    @property
    def situations(self) -> tuple[Term, ...]:
        """What has to happen for some allowed input, or the claim is true for want of a case.

        With ``may_throw`` a normal return has to happen too. It comes after these.
        """
        if self.claimed is None:
            return ()
        rows = situations(self.claimed)
        if self.template is PropertyTemplate.GUARDED_EFFECT:
            rows = (*rows, negated(self.term("guard")))
        if self.template is PropertyTemplate.BOUNDED_OUTPUT:
            rows = (at_least_one(self.term("measure")), *rows)
        return tuple(dict.fromkeys(rows))

    @property
    def property(self) -> Property:
        """The property with each expression in its one spelling."""
        after = ("ensures", "effect", "measure")
        return Property(self.template, may_throw=self.may_throw,
                        **{name: show(term, name not in after) for name, term in self.terms})


def read_question(chosen: Property, function: ModelFunction, contract: ComponentContract,
                  manifest: ModelManifest) -> Question:
    """Parse and check everything a statement is made of. Raises ``NotRendered``."""
    module, parameters, takes_ext, takes_fuel, result = _signature(function, manifest)
    before, after = Scope(parameters), Scope(parameters, result)
    scoped = contract.function(function.function_id)
    if scoped is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE,
                          f"{function.qualified_name} is not in the component contract")
    preconditions = tuple((row, _precondition(row, before)) for row in scoped.preconditions)
    given = tuple(term for _, term in preconditions if term is not None)
    if given and not truth(given[0], given):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          "the preconditions contradict each other, so they allow no input at all")
    readers = {"ensures": (condition, after), "effect": (condition, after), "guard": (condition, before),
               "measure": (amount, after), "bound": (amount, before)}
    terms = []
    for name, (read, scope) in readers.items():
        text = getattr(chosen, name)
        if text is None:
            continue
        try:
            term = read(text, scope)
        except ExpressionError as error:
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"{name}: {error}") from error
        if scope is after and not has_output(term):
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                              f"{name}: {show(term, False)} mentions neither the result nor memory after the call")
        terms.append((name, term))
    question = Question(function, module, parameters, takes_fuel, result, preconditions, chosen.template,
                        chosen.may_throw, tuple(terms), _outside(function, contract, manifest) if takes_ext else ())
    try:
        question.thrown
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"may_throw: {error}, and an exception returns no result. Ask about them as separate "
                          "alternatives, ask only about memory, or leave may_throw out") from error
    if question.claimed is not None:
        can_be = truth(question.claimed, given)
        if len(can_be) == 1:
            what = ("always true whatever the code does, so proving it would say nothing" if True in can_be
                    else "never true whatever the code does, so refuting it would say nothing")
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                              f"the property {show(question.claimed, False)} is {what}")
    if any(not truth(row, given) - {False} for row in question.situations):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          "part of the property can never come into play for an allowed input: "
                          + "; ".join(show(row, False) for row in question.situations
                                      if not truth(row, given) - {False}))
    return question


def _signature(function: ModelFunction,
               manifest: ModelManifest) -> tuple[str, tuple[tuple[str, str], ...], bool, bool, str]:
    def broken(what: str) -> NotRendered:
        return NotRendered(UndecidedReason.TOOL_FAILURE,
                           f"the model manifest entry of {function.qualified_name} {what}")

    if not function.modeled or function.model_symbol is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_MODELED, f"{function.qualified_name} has no model")
    module = function.model_symbol.removesuffix(".run")
    if module not in {row.module for row in manifest.modules}:
        raise broken(f"names {function.model_symbol}, which is in none of its modules")
    parameters = [(row.name, row.lean_type.removeprefix("CxxModel.").strip()) for row in function.parameters]
    takes_ext = parameters[:1] == [("ext", "Ext")]
    parameters = parameters[1:] if takes_ext else parameters
    takes_fuel = parameters[:1] == [("fuel", "Nat")]
    parameters = parameters[1:] if takes_fuel else parameters
    names = [name for name, _ in parameters]
    if len(set(names)) != len(names) or any(_NAME.fullmatch(name) is None for name in names):
        raise broken("has parameter names that Lean cannot use")
    try:
        if any(len(value_types(kind)) != 1 for _, kind in parameters):
            raise ExpressionError("a parameter has no single value")
        value_types(function.result_type or "")
    except ExpressionError as error:
        raise broken(f"cannot be used: {error}") from error
    result = str(function.result_type).replace("CxxModel.", "").strip()
    return module, tuple(parameters), takes_ext, takes_fuel, result


def _outside(function: ModelFunction, contract: ComponentContract, manifest: ModelManifest) -> tuple[Outside, ...]:
    """What the contract assumes about every function outside the model that this one can reach."""
    generated = {row.assumption_id: row for row in manifest.generated_assumptions
                 if row.assumption_id.startswith(PREFIX) and not ends_program(row.statement)}
    covered, known = manifest.closure(function.function_id), assumption_index(contract, manifest)
    reached = sorted({item for row in covered for item in row.assumption_ids if item in generated})
    if not reached:
        raise NotRendered(UndecidedReason.TOOL_FAILURE,
                          f"the model of {function.qualified_name} depends on code outside it that its manifest does "
                          "not name")
    rows, silent = [], [item for item in reached if known[item].lean_expr is None]
    if silent:
        names = [item.removeprefix(PREFIX) for item in silent]
        raise NotRendered(
            UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
            f"{function.qualified_name} can call {', '.join(names)} outside the model, and no assumption says what "
            f"{'that function does' if len(names) == 1 else 'these functions do'}. Restate {', '.join(silent)} in the "
            f"contract as a hypothesis, with formal text such as '{EXAMPLE}'", silent[0])
    for item in reached:
        try:
            rows.append(_outside_function(known[item], generated[item], covered))
        except ExpressionError as error:
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"assumption {item}: {error}", item) from error
    if len({row.symbol for row in rows}) != len(rows):
        raise NotRendered(UndecidedReason.TOOL_FAILURE, "two assumptions of the model are about the same function")
    return tuple(rows)


def _outside_function(assumption: ExternalAssumption, generated: ExternalAssumption,
                      functions: Iterable[ModelFunction]) -> Outside:
    callers = tuple(sorted({row.qualified_name for row in functions if generated.assumption_id in row.assumption_ids}))
    return Outside.read(assumption.assumption_id, Signature.read(generated.statement), callers,
                        str(assumption.lean_expr))


def describe_outside(assumption: ExternalAssumption, manifest: ModelManifest) -> tuple[str, ...]:
    """What a statement takes from this assumption about a function outside the model, in words.

    Empty for every other assumption. Raises ``NotRendered`` if its formal text has no exact meaning.
    """
    generated = next((row for row in manifest.generated_assumptions if row.assumption_id == assumption.assumption_id
                      and row.assumption_id.startswith(PREFIX) and not ends_program(row.statement)), None)
    if generated is None or assumption.lean_expr is None:
        return ()
    try:
        found = _outside_function(assumption, generated, manifest.functions)
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"assumption {assumption.assumption_id}: {error}", assumption.assumption_id) from error
    return (*found.reading(), *found.warnings())


def _precondition(row: Precondition, scope: Scope) -> Term | None:
    """The condition, or None for ``allocations_succeed``."""
    def refused(what: str) -> NotRendered:
        return NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"precondition {row.precondition_id}: {what}")

    if row.lean_expr is None:
        raise refused("it has no formal expression")
    if row.lean_expr.strip() == ALLOCATIONS_SUCCEED:
        return None
    try:
        term = condition(row.lean_expr, scope)
    except ExpressionError as error:
        raise refused(str(error)) from error
    if truth(term) == {False}:
        raise refused("it can never hold, so it allows no input at all")
    return term


# The Lean file

def render_statement(question: Question) -> LeanStatement:
    """The same question always gives the same bytes, and the name is taken from those bytes."""
    text = _source(question, "@")
    last = re.sub(r"[^A-Za-z0-9_]", "_", question.function.qualified_name.split("::")[-1])[:40]
    name = f"Determination.of_{last}_{hashlib.sha256(text.encode()).hexdigest()[:16]}"
    try:
        return LeanStatement(name, f"{name}.statement", ("CxxModel", question.module), _source(question, name))
    except ValueError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"the statement cannot be written down; use a shorter property ({error})") from error


def _source(question: Question, name: str) -> str:
    names = [row for row, _ in question.parameters]
    args = "".join(f" {row}" for row in names)
    values = "".join(f" ({row} : {_ptr(kind)})" for row, kind in question.parameters)
    inputs, result = f" ({BEFORE} : {MEM}){values}", _lean_type(question.result)
    returned = f" ({RESULT} : {_ptr(question.result)}) ({AFTER} : {MEM})"
    memory = f"({_NO_FAILED_ALLOCATION})" if question.allocations_succeed else BEFORE
    ext, given_ext = (f" {_EXT}", f" ({_EXT} : {EXT})") if question.outside else ("", "")
    run = f"{question.module}.run{ext}{f' {_FUEL}' if question.takes_fuel else ''}{args} {memory}"
    claimed, cases = question.claimed, question.situations
    after, which, throws = f" ({AFTER} : {MEM})", " which'", question.may_throw
    situations = [*map(lean_condition, cases), *(["True"] if throws else [])]
    rejected = [(number, row) for number, row in enumerate(cases) if row == question.rejects]

    def use(what: str) -> str:
        """A definition of this file, also where a parameter has the same name."""
        return f"_root_.{name}.{what}" if what in names else what

    def decidable(what: str, binders: str, applied: str) -> str:
        return (f"instance{binders} : Decidable ({use(what)}{applied}) := by\n"
                f"  delta {use(what)}; infer_instance")

    def ends(what: str, thrown: str, first: str = "") -> str:
        """That the model ends as ``what`` says, or by an accepted exception as ``thrown`` says."""
        applied = f"{first} {BEFORE}{args}"
        return (f"{'ended' if throws else 'returned'}' ({use('outcome')}{ext} {_FUEL} {BEFORE}{args}) "
                f"({use(what)}{applied})"
                + (f" ({use(thrown)}{applied})" if throws else ""))

    def chosen(rows: Iterable[tuple[int, str]]) -> str:
        return " ∨\n  ".join(f"(which' = {number} ∧ {text})" for number, text in rows) or "False"

    counts = f"(which' : Nat){given_ext} ({_FUEL} : Nat){inputs}" if ext else f"(which' {_FUEL} : Nat){inputs}"
    allowed = [_STRICT, f"constants' {BEFORE} = true", *map(lean_condition, question.allowed)]
    terms = [*question.allowed, *([claimed] if claimed is not None else []), *cases,
             *(term for row in question.outside for term in row.terms)]
    assumed = " ∧ ".join(f"Outside{number}{ext}" for number, _ in enumerate(question.outside))
    blocks = [
        f"import CxxModel\nimport {question.module}",
        "/-! Written by code from a chosen property and the component contract. Do not edit. -/",
        "set_option autoImplicit false\nset_option linter.unusedVariables false\nset_option maxRecDepth 10000\n"
        "set_option synthInstance.maxSize 10000\nset_option synthInstance.maxHeartbeats 200000",
        f"namespace {name}",
        f"deriving instance DecidableEq for {BLOCK}",
        _CONSTANTS.format(module=question.module),
        *helpers(terms, (name for row in question.outside for name in row.helpers)),
        *(_ENDED if throws else _RETURNED),
        f"/-- The inputs the contract allows. -/\ndef Allowed{inputs} : Prop :=\n  " + " ∧\n  ".join(allowed),
        decidable("Allowed", inputs, f" {BEFORE}{args}"),
        *(block for number, row in enumerate(question.outside) for block in row.definitions(number)),
        *((f"/-- Everything assumed about functions outside the model. -/\ndef Outside{given_ext} : Prop :=\n"
           f"  {assumed}",) if question.outside else ()),
        f"/-- What the model does on an input. -/\ndef outcome{given_ext} ({_FUEL} : Nat){inputs} : "
        f"{_OUTCOME} {result} :=\n  {run}",
        f"/-- What has to hold after a normal return. -/\ndef Claimed{inputs}{returned} : Prop :=\n  "
        + (lean_condition(claimed) if claimed is not None else "True"),
        decidable("Claimed", inputs + returned, f" {BEFORE}{args} {RESULT} {AFTER}"),
        *((f"/-- What has to hold when an exception leaves the function. -/\ndef Thrown{inputs}{after} : Prop :=\n  "
           + (lean_condition(question.thrown) if question.thrown is not None else "True"),
           decidable("Thrown", inputs + after, f" {BEFORE}{args} {AFTER}")) if throws else ()),
        f"/-- The input is handled as claimed. -/\ndef Holds{given_ext} ({_FUEL} : Nat){inputs} : Prop :=\n"
        f"  {ends('Claimed', 'Thrown')}",
        decidable("Holds", f"{given_ext} ({_FUEL} : Nat){inputs}", f"{ext} {_FUEL} {BEFORE}{args}"),
        "/-- How many situations have to happen for the statement to say something. -/\n"
        f"def situations : Nat := {len(situations)}",
        f"def Situation (which' : Nat){inputs}{returned} : Prop :=\n  {chosen(enumerate(situations))}",
        decidable("Situation", f" (which' : Nat){inputs}{returned}", f" which' {BEFORE}{args} {RESULT} {AFTER}"),
        *((f"/-- The situations that an exception can show too. -/\ndef ThrownSituation (which' : Nat){inputs}{after} "
           f": Prop :=\n  {chosen((number, lean_condition(row)) for number, row in rejected)}",
           decidable("ThrownSituation", f" (which' : Nat){inputs}{after}", f" which' {BEFORE}{args} {AFTER}"))
          if throws else ()),
        f"def Occurs {counts} : Prop :=\n"
        f"  {ends('Situation', 'ThrownSituation', which)}",
        decidable("Occurs", f" {counts}", f" which'{ext} {_FUEL} {BEFORE}{args}"),
        f"def satisfiable : Prop :=\n  ∃{inputs}, {use('Allowed')} {BEFORE}{args}",
        f"def exercised : Prop :=\n  ∀ which' : Nat, which' < situations → ∃{given_ext} ({_FUEL} : Nat){inputs},\n"
        f"    {f'{use(_ALL)}{ext} ∧ ' if ext else ''}{use('Allowed')} {BEFORE}{args} ∧ "
        f"{use('Occurs')} which'{ext} {_FUEL} {BEFORE}{args}",
        "/-- The statement to decide. -/\ndef statement : Prop :=\n  "
        f"{f'∀{given_ext}, Outside{ext} → ' if ext else ''}∀{inputs}, {use('Allowed')} {BEFORE}{args} →\n"
        f"    ∃ {_FUEL} : Nat, {use('Holds')}{ext} {_FUEL} {BEFORE}{args}",
        f"end {name}",
    ]
    return "\n\n".join(blocks) + "\n"


def _ptr(kind: str) -> str:
    return re.sub(r"\bPtr\b", POINTER, kind)


def _lean_type(kind: str) -> str:
    text = _ptr(kind)
    return f"({text})" if " " in text and not text.startswith("(") else text


# What it says

_FAULTS = {
    ModelErrorKind.OUT_OF_BOUNDS_READ: "a read outside an object",
    ModelErrorKind.OUT_OF_BOUNDS_WRITE: "a write outside an object",
    ModelErrorKind.NULL_DEREFERENCE: "use of a null pointer",
    ModelErrorKind.DANGLING_POINTER: "use of memory that was already released",
    ModelErrorKind.INVALID_FREE: "release of memory that must not be released",
    ModelErrorKind.UNINITIALIZED_READ: "a read of memory that was never written",
    ModelErrorKind.MISALIGNED_ACCESS: "a misaligned memory access",
    ModelErrorKind.SIGNED_OVERFLOW: "signed integer overflow",
    ModelErrorKind.DIVISION_BY_ZERO: "a division by zero",
    ModelErrorKind.INVALID_SHIFT: "a shift by an invalid amount",
    ModelErrorKind.INVALID_CONVERSION: "a conversion that does not fit the target type",
    ModelErrorKind.INVALID_POINTER_ARITHMETIC: "a pointer moved outside its object",
    ModelErrorKind.UNREACHABLE_EXECUTED: "reaching code declared unreachable",
    ModelErrorKind.CALLEE_PRECONDITION: "a call that breaks the conditions of the called function",
}


@dataclass(frozen=True, slots=True)
class Reading:
    """A statement in plain words, written by code from the same terms as the Lean text.

    ``warnings`` point at places where a true statement could still say less than the finding.
    ``gaps`` are limits that the source is known to put on the input and the contract does not
    record. The statement covers more input than the source allows there, so only a refutation can
    be wrong because of one. The text names no ID and not who chose the statement or why.
    Assumptions are numbered in the order in which ``StatementCheckRequest.conditions`` lists them.
    """

    statement_sha256: str
    claimed: tuple[str, ...]
    assumed: tuple[str, ...]
    must_occur: tuple[str, ...]
    left_out: tuple[str, ...]
    warnings: tuple[str, ...]
    gaps: tuple[str, ...]
    meanings: tuple[str, ...]

    @property
    def lines(self) -> tuple[str, ...]:
        parts = (("What is claimed", self.claimed), ("What is assumed", self.assumed),
                 ("What has to happen for some allowed input, or the statement says nothing", self.must_occur),
                 ("What is left out", self.left_out), ("Where it could say less than the finding", self.warnings),
                 ("Limits on the input that the contract does not record. A counterexample may break them", self.gaps),
                 ("Exact meaning of the terms", self.meanings))
        return tuple(line for title, rows in parts if rows for line in (f"{title}:", *(f"- {row}" for row in rows)))


def describe(proposition: FrozenProposition, claim: Claim, contract: ComponentContract,
             manifest: ModelManifest) -> Reading:
    """Raises ``ValueError`` when the Lean text is not what these records render to."""
    function = manifest.function(proposition.function_id)
    if function is None:
        raise ValueError("the proposition is about a function that is not in the model")
    question = read_question(proposition.property, function, contract, manifest)
    if (question.property, render_statement(question)) != (proposition.property, proposition.statement):
        raise ValueError("the frozen Lean text is not what its property and contract render to")
    terms = [*question.allowed, *(term for _, term in question.terms),
             *(term for row in question.outside for term in row.terms)]
    return Reading(
        proposition.statement_sha256, tuple(_claimed(question, proposition, claim, manifest)),
        tuple(_assumed(question, proposition, contract, manifest)),
        ("At least one input is allowed. In the Lean text: satisfiable.", *_must_occur(question)),
        tuple(_left_out(question, proposition, claim, contract, manifest)), tuple(_warnings(question, proposition)),
        tuple(_gaps(question, proposition, contract, manifest)), glossary(terms))


def _and(names: Iterable[str]) -> str:
    *rest, last = names
    return f"{', '.join(rest)} and {last}" if rest else last


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:] + "."


def _must_occur(question: Question) -> Iterator[str]:
    rows = question.situations
    for number, row in enumerate(rows):
        when = "" if not question.may_throw else ("On a normal return or an exception: " if row == question.rejects
                                                  else "On a normal return: ")
        yield f"{when}{_sentence(say(row, False))} In the Lean text: Occurs {number}."
    if question.may_throw:
        yield f"The function returns normally, without an exception. In the Lean text: Occurs {len(rows)}."
    if question.outside and (rows or question.may_throw):
        yield "Each of these for some behaviour of the functions outside the model that meets the assumptions."


def _holding(place: SourceLocation, rows: Iterable[ModelFunction]) -> list[str]:
    return sorted({row.qualified_name for row in rows if row.source_path == place.path
                   and row.start_line is not None and row.end_line is not None and place.start_line is not None
                   and row.start_line <= place.start_line <= row.end_line})


def _claimed(question: Question, proposition: FrozenProposition, claim: Claim,
             manifest: ModelManifest) -> Iterator[str]:
    function, claimed = question.function, question.claimed
    lines = f":{function.start_line}-{function.end_line}" if function.start_line is not None else ""
    where = f"{function.qualified_name} ({function.source_path}{lines})"
    every = "For every allowed input" + (
        f", and whatever {_and(row.symbol for row in question.outside)} may do within the assumptions below"
        if question.outside else "")
    if question.may_throw:
        yield (f"{every}, {where} ends after finitely many steps, by returning normally or by throwing an exception, "
               "without any undefined behaviour before that, in itself or in anything it calls.")
        yield ("Any exception that leaves the function is accepted, whatever its type and whichever code throws it"
               f"{'' if question.allocations_succeed else ', including one for lack of memory'}.")
    else:
        yield (f"{every}, {where} returns normally after finitely many steps, without any undefined behaviour, in "
               "itself or in anything it calls.")
    if question.template is PropertyTemplate.GUARDED_EFFECT:
        when = "a normal return" if question.may_throw else "the call"
        yield f"If this is true after {when}: [{say(question.term('effect'), False)}]"
        yield f"then this was true when it was called: [{say(question.term('guard'))}]"
    elif claimed is not None:
        yield f"When it returns{' normally' if question.may_throw else ''}, this is true: {say(claimed, False)}."
    if claimed is not None:
        yield f"In the exact notation: {show(claimed, False)}"
        if question.may_throw:
            yield from _when_thrown(question)
        if defined(claimed) is not None:
            yield ("If a number or pointer this reads from memory is missing, uninitialized or partial, the claim "
                   "is false.")
    faults = " or ".join(_FAULTS[row] for row in proposition.claimed_error_kinds)
    missing = "the property above being false" if claimed is not None else ""
    yield f"The finding is taken to report: {' or '.join(filter(None, (missing, faults))) or 'undefined behaviour'}."
    for place in claim.locations:
        if names := _holding(place, manifest.closure(function.function_id)):
            yield f"The finding names {place.path}:{place.start_line}, which is in {', '.join(names)}."
    if proposition.mapping.derived_failure is not None:
        yield f"The finding names no failure. This one was chosen for it: {proposition.mapping.derived_failure}"
    for (name, kind), row in zip(question.parameters, question.inputs):
        yield f"Input {name}: any value of type {row.source_type} ({kind} in the model), unless restricted below."


def _when_thrown(question: Question) -> Iterator[str]:
    thrown = question.thrown
    if thrown is not None:
        yield (f"If it throws, this is true of the memory it leaves: {say(thrown, False)}. In the exact notation: "
               f"{show(thrown, False)}")
    elif question.template is PropertyTemplate.POSTCONDITION:
        yield "If it throws, nothing is claimed about the result or about memory."
    elif question.template is PropertyTemplate.GUARDED_EFFECT:
        yield "If it throws, nothing is returned, so the effect counts as not having happened."
    else:
        yield "If it throws, nothing is returned, so no amount is compared with the limit."


def _assumed(question: Question, proposition: FrozenProposition, contract: ComponentContract,
             manifest: ModelManifest) -> Iterator[str]:
    names = {item: f"assumption {number}" for number, item in enumerate(sorted(proposition.assumption_ids), 1)}
    if not question.preconditions:
        yield "Nothing about the input."
    for number, (row, term) in enumerate(question.preconditions, 1):
        exact = (f"{say(term)}. In the exact notation: {show(term)}" if term is not None else
                 "every request for memory made during the call succeeds")
        extra = " Inputs for which something it reads or measures in memory is not there are left out too." if (
            term is not None and defined(term) is not None) else ""
        yield (f"Precondition {number}, which its author describes as \"{row.statement}\", is used as: "
               f"{exact}.{extra} It rests on {', '.join(sorted(names[item] for item in row.assumption_ids))}.")
    failing = "" if question.allocations_succeed else " Any request for memory may fail."
    yield ("Nothing else about memory: pointers may be null, invalid, released, or overlap, and memory may be "
           f"uninitialized, wherever no precondition rules it out.{failing}")
    yield "Constants the code uses have their compiled values, and the model applies all of its checks."
    for outside in question.outside:
        yield from outside.reading()
    known, disputed = assumption_index(contract, manifest), proposition.disputed_assumption_ids
    calls = {row.assumption_id: f"enters the statement only as what is assumed about calls to {row.symbol}"
             for row in question.outside}
    for item, name in names.items():
        assumption = known[item]
        users = [str(number) for number, (need, _) in enumerate(question.preconditions, 1)
                 if item in need.assumption_ids]
        role = (f"enters the statement only as precondition {', '.join(users)}" if users else
                calls.get(item, "is not written in the statement, and a decision relies on it"))
        text = (f" Its own formal text is {assumption.lean_expr}."
                if assumption.formal_role is FormalRole.HYPOTHESIS else "")
        dispute = " THE FINDING DISPUTES IT." if item in disputed else ""
        yield (f"{name.capitalize()} ({assumption.kind.value.replace('_', ' ')}, guaranteed by "
               f"{assumption.guarantor_detail}): {assumption.statement} It {role}.{text}{dispute}")
    yield f"The model {question.module} does what the compiled code does. That is checked separately."


def _left_out(question: Question, proposition: FrozenProposition, claim: Claim, contract: ComponentContract,
              manifest: ModelManifest) -> Iterator[str]:
    function = question.function
    yield (f"{'An' if question.may_throw else 'An exception, an'} abort and anything the model cannot express make the "
           "statement false. A false statement therefore confirms the finding only if the counterexample shows the "
           "failure the finding reports.")
    if question.may_throw:
        yield ("What callers do with an exception: whether any of them catches it, what they do then, and whether it "
               "ends the program.")
    yield (f"Calls to {function.qualified_name} that break a precondition above, and calls to other functions, "
           "including direct calls to functions that it also uses.")
    if question.outside:
        yield (f"What {_and(row.symbol for row in question.outside)} may do outside the program's memory, such as to "
               "files, the network or a clock. Whether the assumptions about this are true, also for code that calls "
               "back into the program or keeps a pointer for later, is checked separately.")
    yield "Other threads, signals, timing, and undefined behaviour that the model does not check for."
    if question.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        yield "Results that are wrong but well defined, such as an unsigned number that wrapped around."
    elif question.template is PropertyTemplate.POSTCONDITION:
        yield "Every other effect of the call, and whether the property is the right one to ask for."
    elif question.template is PropertyTemplate.GUARDED_EFFECT:
        yield ("Every other effect of the call, and whether the guard is the right check. Another way to reach the "
               "same outcome through a different function is not covered.")
    else:
        yield "Time, stack use, memory kept from earlier calls, and what many calls use together."
    covered = manifest.closure(function.function_id)
    yield f"Code outside these functions: {', '.join(sorted({row.qualified_name for row in covered}))}."
    for place in claim.locations:
        if not _holding(place, covered):
            yield f"The finding also names {place.path}:{place.start_line}, which is not inside any of these functions."
    for row in contract.exclusions:
        yield f"The contract excludes {row.subject}: {row.reason}"


_UNSIGNED = re.compile(r"\b(unsigned|size_t|uint\w*_t|uintptr_t|u?char8_t|u8|u16|u32|u64)\b")
_SIGNED = re.compile(r"\b(signed|int|short|long|ssize_t|ptrdiff_t|int\w*_t|i8|i16|i32|i64)\b")


def _warnings(question: Question, proposition: FrozenProposition) -> Iterator[str]:
    claimed = question.claimed
    sources = {row.name: row.source_type for row in question.inputs}
    terms = [*question.allowed, *(term for _, term in question.terms)]
    read = dict.fromkeys(item for term in terms for item in term.walk() if item.op in ("signed", "unsigned"))
    results = sorted({f"{show(row.args[0])} as {row.op}" for row in read if row.args[0].op == "result"})
    if results:
        yield (f"The model does not record whether the returned value is signed in the source. The statement reads "
               f"{' and '.join(results)}.")
    for row in read:
        inner = row.args[0]
        if inner.op == "result":
            continue
        source = sources[inner.name]
        actual = "unsigned" if _UNSIGNED.search(source) else "signed" if _SIGNED.search(source) else None
        if actual is not None and actual != row.op:
            yield f"{inner.name} is {actual} in the source ({source}) but is read as {row.op}."
    for term in question.allowed:
        for row in conclusions(term):
            if row.op == "=" and any(side.op == "number" for side in row.args) and any(
                    item.op == "parameter" for item in row.walk()):
                yield f"A precondition allows only one value: {show(row)}."
    for outside in question.outside:
        yield from outside.warnings()
    if question.allocations_succeed:
        yield "Failures that need memory to run out are assumed away."
    if question.may_throw:
        yield ("Throwing an exception counts as handling the input properly. If the finding is about the exception "
               "itself, or about a crash, a failed assertion or a denial of service that one causes, this statement "
               "does not answer it.")
        yield from _unchecked_after_throw(question)
    if claimed is None:
        return
    asked = question.term("guard") if question.template is PropertyTemplate.GUARDED_EFFECT else claimed
    for row in dict.fromkeys(openings(asked)):
        if row.op == "∨":
            yield f"There is more than one way to meet {show(row, False)}. Each has to answer the finding."
        else:
            extra = "" if has_output(row.args[0]) else (
                " This is a condition on the input that no assumption stands behind.")
            yield f"Nothing is claimed when this is false: {show(row.args[0], False)}.{extra}"
    if question.template is not PropertyTemplate.GUARDED_EFFECT and not has_input(claimed):
        yield "The property does not depend on any input, so it says nothing about the relation between the two."
    if question.template is PropertyTemplate.BOUNDED_OUTPUT and has_input(question.term("bound")):
        yield "The limit depends on the input, so whoever controls the input also controls the limit."
    if question.template is PropertyTemplate.GUARDED_EFFECT:
        if has_input(question.term("effect")):
            yield "The effect depends on the input, so the same outcome for other input is not covered."
        yield ("Only one outcome and one check are covered. Compare both with the finding: the effect has to include "
               "every way this function can grant what the finding is about.")


def _unchecked_after_throw(question: Question) -> Iterator[str]:
    if question.template is PropertyTemplate.POSTCONDITION:
        if reads_memory_after(question.term("ensures")):
            yield "What the call had already changed in memory before it threw is not checked."
    elif question.template is PropertyTemplate.GUARDED_EFFECT:
        if question.thrown != question.claimed:
            yield ("Part of the effect is about the returned value and is not checked when it throws. If the call can "
                   "grant the same thing by changing memory before it throws, the effect has to include that.")
    elif question.template is PropertyTemplate.BOUNDED_OUTPUT and question.thrown is None:
        yield "The amount is the returned value, so what the call used before it threw is not checked."


_CALLERS = (DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM)
_PRESENT = ("readable", "writable", "initialized", "plain")


def _gaps(question: Question, proposition: FrozenProposition, contract: ComponentContract,
          manifest: ModelManifest) -> Iterator[str]:
    function = question.function
    present = {item.name for term in question.allowed for row in required(term)
               if row.op == "fact" and row.name in _PRESENT for item in row.walk() if item.op == "parameter"}
    for row in question.inputs:
        what = ("the object that the function is called on" if row.name == "this_" else
                f"a C++ reference ({row.source_type})" if row.source_type.rstrip().endswith("&") else None)
        if what is not None and row.name not in present:
            yield (f"Input {row.name} is {what}, so a correct caller passes a live object. No precondition says that "
                   "its memory is there.")
    known, scoped = assumption_index(contract, manifest), contract.function(function.function_id)
    used = [known[item] for need, _ in question.preconditions for item in need.assumption_ids]
    if scoped is None or scoped.role is FunctionRole.ENTRY or any(
            row.kind is AssumptionKind.CALLER_OBLIGATION or any(pin.kind in _CALLERS for pin in row.describes)
            for row in used):
        return
    callers = sorted({row.qualified_name for row in manifest.functions
                      if function.function_id in row.callees and row.function_id != function.function_id})
    if callers:
        yield (f"{function.qualified_name} is internal and is called by {', '.join(callers)}. No precondition records "
               "what they pass, so the statement also covers input that they may never pass.")
