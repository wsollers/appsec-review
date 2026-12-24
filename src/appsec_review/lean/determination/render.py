"""The exact Lean statement for a chosen property, and what that statement says in plain words.

Nothing here comes from a model as Lean text. The property and the contract's preconditions are
expressions in the language of ``expressions.py``. This file parses them, refuses those that say
nothing about the code, and writes the whole Lean file itself.

A rendered file defines, in its own namespace and in this order:

``Allowed mem' args``         the inputs the contract allows. In a long statement its conditions are
                              ``Allowed0``, ``Allowed1`` and so on
``Limits mem' args``          what else the contract says about calls that can happen, only if it has
                              preconditions with ``confirms_only``. No other definition uses it: a proof
                              does not assume it, and an input that is to confirm a finding has to meet it
``outcome fuel' mem' args``   what the model does on an input
``Claimed mem' args result' after'``   the property of a normal return
``Thrown mem' args after'``   the property of an exception, only if the property has ``may_throw``
``Stopped by'``               ``by'`` names a place where the program ends, only with ``may_abort``
``Holds fuel' mem' args``     a normal return with the property, an exception with its own, or a stop
                              at one of the named places. False on undefined behaviour of any kind, a
                              model limit, too few steps, every other stop, and without ``may_throw``
                              on every exception
``Occurs n fuel' mem' args``  situation ``n`` of ``situations`` happens on this input
``satisfiable``               some input is allowed
``exercised``                 every situation happens for some allowed input
``statement``                 every allowed input holds. This is the one to prove or refute

``Allowed``, ``Limits``, ``Claimed``, ``Holds`` and ``Occurs`` are decidable, so each can be run on an input. A
proof of ``statement`` says something only when ``satisfiable`` and ``exercised`` are true too.

With ``may_throw`` or ``may_abort`` the last situation is a normal return, so code that always throws
or stops exercises nothing. After an exception or a stop there is no result, so ``Thrown`` and
``Stopped`` ask only what the memory left there can answer. ``Place`` names where the program may end:
the places that the function can reach in the analysed build. If there is none, for example because
assertions are compiled out, ``may_abort`` is refused, and the statement is about what the code does
without them.

A statement about several compiled versions of a function has all of these for each version, in the
namespaces ``Version0``, ``Version1`` and so on. The outer ``statement`` is then every version's own one. In a long
statement, a version uses for example ``Version0.Allowed7`` instead of writing the same definition again.

A long statement is written in the first form of ``Form`` that is short enough. All forms mean the same.

A model that calls functions outside itself takes their behaviour as ``ext'``, which is then the
first argument of ``outcome`` and ``Holds`` and follows ``n`` in ``Occurs``. ``Outside ext'`` is
everything the contract assumes about them, and ``outside.py`` says how a contract does that. The
statement is about every ``ext'`` with ``Outside ext'``, and ``exercised`` asks for one of them.

If a condition or one of these functions is about objects of a described library (``library_module.py``), the
statement is also about every meaning that such objects can have. ``library_<name>'`` comes before ``ext'`` and
``mem'`` in each definition except ``outcome`` and ``Place``, and ``Outside`` says too that it is ``Lawful``.
``satisfiable`` then asks for one meaning, one behaviour and one input that fit together.

If a call outside changes memory that only the parameters of the function can name (``elsewhere.py``), what is
assumed about it depends on the input. ``Outside`` then takes ``mem'`` and the arguments after ``ext'``, and
``statement`` is about every ``ext'`` and input with ``Outside ext' mem' args``. ``Elsewhere<n>``, ``Reached<n>`` and
``Kept<n>`` say once for all these calls what changes, when that is covered and which facts are true again.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from enum import IntEnum
import hashlib
import re

from .at_null import ruled_out
from .blind_spots import why_unset
from .claims import Claim
from .component import ComponentContract, ExternalAssumption, Precondition, elsewhere_of
from .container_ends import reads_absent, why_absent
from .elsewhere import TAKEN, Elsewhere
from .expressions import (
    AFTER,
    BEFORE,
    DOUBLE,
    ERRNO,
    KEYWORDS,
    MEM,
    POINTER,
    RESULT,
    ExpressionError,
    Scope,
    Sort,
    Term,
    amount,
    at_least_one,
    at_most,
    called,
    conclusions,
    condition,
    decidable_by,
    defined,
    glossary,
    has_input,
    has_output,
    held_size,
    implies,
    indices,
    is_long,
    joined_condition,
    lean_condition,
    member_reads,
    mentioned_variables,
    negated,
    not_in,
    openings,
    parameters_of,
    reads_memory,
    reads_memory_after,
    required_each,
    say,
    set_in_result,
    show,
    situations,
    truth,
    value_types,
    variables_of,
    without_result,
)
from .frame import Code
from .helper_module import ending, shared_modules, with_definitions
from .identity import SourceLocation
from .inventory import FunctionFingerprint
from .libraries import outside_id, without_type
from .library_calls import LibraryCall, read_outside
from .library_module import MAPS, LibraryModule, described_libraries, lean_modules, scope_with, shared_imports
from .library_words import needs_objects, shared_glossary
from .member_bounds import TEXT_TYPE, only_past_the_end, promises_bytes, unseen, why_out_of_bounds
from .model import ModelFunction, ModelManifest, ModelParameter, ModelVariable, assumption_index
from .named_reads import with_names
from .outside import EXAMPLE, EXT, PREFIX, TERMINATE, Outside, Signature, ends_program, stop_name
from .proposition import LONGEST, FrozenProposition, LeanStatement, Property, StatementModule, used_assumptions
from .said_once import once_for_all_versions, one_proof, spaces
from .stated_limits import beyond_use, leaves_the_whole, open_elements
from .unmodeled import never_ends
from .vocabulary import (
    AssumptionKind,
    DependencyKind,
    FormalRole,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    RunEnding,
    UndecidedReason,
)

# A precondition of its own: no memory request fails. It is about the machine, not about an input.
ALLOCATIONS_SUCCEED = "allocations_succeed"

# What this file relies on in the Lean support library, apart from the facts in ``expressions.py``.
_OUTCOME = "CxxModel.Outcome"
_STRICT = f"{BEFORE}.strict = true"
_NO_FAILED_ALLOCATION = f"{{ {BEFORE} with oom := fun _ _ => false }}"
_CONSTANTS = f"""\
/-- Every constant the code uses is in memory with its compiled value. -/
def constants' (m : {MEM}) : Bool :=
  {{module}}.globals.all fun (name, block) => m.glob.lookup name == some block"""
_VARIABLES = f"""\
/-- Every variable the code uses is in memory with its size and alignment, whatever it holds. -/
def variables' (m : {MEM}) : Bool := m.hasState {{module}}.state"""

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Only longer statements name the reads that a condition repeats. The others are easy enough to read, and keep their text.
_NAME_READS_FROM = LONGEST // 2
_FUEL, _EXT, _BY, _ALL = "fuel'", "ext'", "by'", "Outside"
Called = Outside | LibraryCall


class Form(IntEnum):
    """How a statement is written. Each form also has what the earlier ones have, and only a long statement needs them."""

    PLAIN = 0
    NAMED = 1
    """Names for the reads that a condition repeats and that mean the same everywhere in it. What several compiled
    versions have in common is written once, and so is the way in which Lean decides a condition."""
    NAMED_BY_INDEX = 2
    """Also names for the reads that use an index."""
    JOINED = 3
    """Each part of a condition says for itself that what it reads is there (``joined_condition``)."""


class NotRendered(ValueError):
    """There is no honest statement. ``explanation`` is written so that a better choice can follow."""

    def __init__(self, reason: UndecidedReason, explanation: str, subject: str | None = None) -> None:
        super().__init__(explanation)
        self.reason, self.explanation, self.subject = reason, explanation, subject


_NUMBER = (r"(?:[\w:]+ \()?(?:u?int(?:8|16|32|64)_t|size_t|(?:(?:un)?signed |long |short )*(?:char|short|int|long|double)"
           r"|bool|float|wchar_t|char(?:8|16|32)_t|std::byte)\)?")
# The source types of pointers that a function takes as input only: to constant numbers and to text it cannot change.
_INPUT_ONLY = re.compile(
    rf"const {_NUMBER}(?:\[\d*\])* [*&](?: const)?|const {TEXT_TYPE}(?:_view)?(?:<[^*&]*>)? &"
    rf"|(?:const )?{TEXT_TYPE}_view(?:<[^*&]*>)? \(bytes \d+ to \d+\)")
_SCALAR = r"(?:Bool|BitVec \d+|Fp \d+)"
_NUMBERS = re.compile(rf"Unit|{_SCALAR}|\({_SCALAR} × {_SCALAR}\)")


class _NoStop(NotRendered):
    """``may_abort`` was chosen, and nothing the function can reach ends the program."""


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
    outside: tuple[Called, ...]
    stops: tuple[tuple[str, tuple[str, ...]], ...]
    """The names of the places where the program may end, each with the functions that call it. Empty without
    ``may_abort``."""
    limits: tuple[tuple[Precondition, Term], ...] = ()
    """The preconditions with ``confirms_only``. The statement does not assume them."""
    keeps: bool = False
    """Whether the postcondition is a fact about an object, which has to hold after an exception too."""
    named: str | None = None
    """The object of that fact when the function does not receive it. The statement is about every pointer."""
    libraries: tuple[LibraryModule, ...] = ()
    """The described libraries whose objects the conditions or the functions in ``outside`` are about."""
    elsewhere: tuple[Elsewhere, ...] = ()
    """What functions in ``outside`` change although none of their arguments leads there."""
    foreign: tuple[ModelVariable, ...] = ()
    """The variables that a condition names although the function's model does not use them."""

    def term(self, name: str) -> Term:
        return dict(self.terms)[name]

    @property
    def inputs(self) -> tuple[ModelParameter, ...]:
        """The parameters the source has. The model's own come before them."""
        return self.function.parameters[len(self.function.parameters) - len(self.parameters):]

    @property
    def variables(self) -> tuple[tuple[str, str], ...]:
        """Everything the statement holds for all of, besides memory: the parameters, and ``named`` after them."""
        return (*self.parameters, (self.named, "Ptr")) if self.named is not None else self.parameters

    @property
    def ways_out(self) -> tuple[tuple[str, str], ...]:
        """The names through which memory can reach the caller, each with the words for a reader.

        A number is none, because the model reports data that was not set when it makes a number from it. Nor is
        the guard of a variable that is set up on first use, because only the compiled code itself can read it.
        """
        rows = [(name, f"{name} ({row.source_type})") for (name, kind), row in zip(self.parameters, self.inputs)
                if kind == "Ptr" and not _INPUT_ONLY.fullmatch(row.source_type)]
        stored = [(f"variable({row.name})", f"the variable {row.qualified_name}") for row in self.function.variables
                  if not row.constant and not row.name.startswith("_ZGV")]
        return (*rows, *(() if _NUMBERS.fullmatch(self.result) else (("result", "the result"),)), *stored)

    @property
    def errno(self) -> bool:
        """Whether anything the statement is made of names ``errno``."""
        return any(ERRNO in variables_of(row) for row in _conditions(self))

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
    def unreturned(self) -> Term | None:
        """What has to hold after an accepted exception or stop, as far as that can be told without a result."""
        if self.keeps:
            return self.term("ensures")
        if self.template is PropertyTemplate.GUARDED_EFFECT:
            effect = without_result(self.term("effect"))
            return None if effect is None else implies(effect, self.term("guard"))
        if self.template is PropertyTemplate.BOUNDED_OUTPUT:
            measure = without_result(self.term("measure"))
            return None if measure is None else at_most(measure, self.term("bound"))
        return None

    @property
    def only_returns(self) -> bool:
        """Whether a normal return is the only accepted end."""
        return not self.may_throw and not self.stops

    @property
    def rejects(self) -> Term | None:
        """The situation that every accepted end can show: an input that fails the guard."""
        return negated(self.term("guard")) if not self.only_returns and (
            self.template is PropertyTemplate.GUARDED_EFFECT) else None

    @property
    def situations(self) -> tuple[Term, ...]:
        """What has to happen for some allowed input, or the claim is true for want of a case.

        If the function may also end in another way, a normal return has to happen too. It comes after these.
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
        return Property(self.template, may_throw=self.may_throw, may_abort=bool(self.stops),
                        **{name: show(term, name not in after) for name, term in self.terms})


@dataclass(frozen=True, slots=True)
class Versions:
    """One property of every compiled version of a function for which it can be written.

    ``left`` has the versions that a statement leaves out, each with the reason. A version that only
    the inventory knows is in neither.
    """

    questions: tuple[Question, ...]
    left: tuple[tuple[ModelFunction, NotRendered], ...]

    @property
    def function_ids(self) -> tuple[str, ...]:
        return tuple(row.function.function_id for row in self.questions)

    @property
    def property(self) -> Property:
        return replace(self.questions[0].property, may_abort=any(row.stops for row in self.questions))


def version_of(row: ModelFunction | FunctionFingerprint) -> tuple[str, str | None, int | None, int | None]:
    """The same for every compiled version of one source function. An instantiation for other types is another one."""
    return row.linkage_name, row.source_path, row.start_line, row.end_line


def check_modeled(function: ModelFunction, manifest: ModelManifest) -> None:
    for row in manifest.closure(function.function_id):
        if not row.modeled:
            raise NotRendered(UndecidedReason.FUNCTION_NOT_MODELED,
                              f"{row.qualified_name} has no model: {row.not_modeled_detail}", row.function_id)


def read_versions(chosen: Property, function: ModelFunction, contract: ComponentContract,
                  manifest: ModelManifest) -> Versions:
    """Read the property for this function and for each other compiled version of it. Raises ``NotRendered``.

    A version for which it cannot be written is left out. The function itself never is. With
    ``may_abort``, some versions may have no place to stop, for example where asserts are compiled out.
    """
    others = sorted((row for row in manifest.functions if row.key != function.key and row.in_target
                     and not row.compiler_generated and version_of(row) == version_of(function)),
                    key=lambda row: row.function_id)
    if not others:
        return Versions((read_question(chosen, function, contract, manifest),), ())

    def read(row: ModelFunction) -> Question:
        check_modeled(row, manifest)
        try:
            return read_question(chosen, row, contract, manifest)
        except _NoStop:
            return read_question(replace(chosen, may_abort=False), row, contract, manifest)

    def asked(row: Question) -> Property:
        return replace(row.property, may_abort=False)

    first = read(function)
    questions, left = [first], []
    for row in others:
        try:
            found = read(row)
            if (asked(found), found.parameters, found.result, found.function.registers) != (
                    asked(first), first.parameters, first.result, first.function.registers):
                raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                                  "its parameters or its result differ, so the property means something else there")
        except NotRendered as error:
            if error.explanation.startswith(("may_abort:", "may_throw:")):
                raise  # Without that option the property may well fit every version.
            left.append((row, error))
        else:
            questions.append(found)
    if chosen.may_abort and not any(row.stops for row in questions):
        read_question(chosen, function, contract, manifest)
    return Versions(tuple(questions), tuple(left))


def fact_question(fact: ExternalAssumption, function: ModelFunction, contract: ComponentContract,
                  manifest: ModelManifest, given: tuple[Precondition, ...] = ()) -> Question:
    """Whether the fact holds of memory after this function, however it ends. Raises ``NotRendered``.

    ``given`` is assumed besides what the function's own preconditions say. When the program stops
    no object is left, so a stop is accepted wherever the analysed build has one. The function has to
    name the object as the fact does, unless the fact has its own wording for it. A wording that uses
    the result says nothing about an exception, so the function then has to return normally.

    A wording can also name an object that the function does not receive. The statement is then about
    every pointer for which ``given`` holds. An address where there is no such object adds nothing to
    prove, because no condition holds that reads memory which is not there. Such a function can only keep
    the fact. It can't make it true of every such pointer.

    A run that ends at a use of an object that is gone does not count against the fact. A contract may say that a
    stored pointer can be dangling, and then nothing rules such a use out. This is sound only because whatever
    relies on a fact also takes for granted that no memory error happened earlier in the same run
    (``facts.relying_on_facts``). All other undefined behaviour still counts against it, and so do the limits
    of the model.
    """
    assert fact.keepers is not None
    wording = fact.keepers.worded(function.function_id)
    named = wording.object if wording is not None else None
    if named is not None and function.function_id in fact.keepers.established_by:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"{function.qualified_name} does not receive {named}, so it cannot make the fact true of every "
                          "object that may be meant. What a variable holds when the program starts is not covered yet")
    claimed = wording.lean_expr if wording is not None else fact.lean_expr
    question = read_question(
        Property(PropertyTemplate.POSTCONDITION, ensures=claimed, may_throw=True), function, contract, manifest,
        given=given, keeps=True, named=named)
    if named is not None:
        rows = {row.precondition_id: term for row, term in question.preconditions if row in given}
        for name, term in (("the fact", question.term("ensures")), *rows.items()):
            if term is None or not any(row.op == "parameter" and row.name == named for row in term.walk()):
                raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                                  f"{name}: it says nothing about {named}, the object that {function.qualified_name} does "
                                  "not receive")
    question = replace(question, stops=_places_to_stop(function, manifest, question.outside))
    returned = any(row.op == "result" for row in question.term("ensures").walk())
    return replace(question, may_throw=False) if returned else question


def read_question(chosen: Property, function: ModelFunction, contract: ComponentContract, manifest: ModelManifest,
                  *, given: tuple[Precondition, ...] = (), keeps: bool = False, named: str | None = None) -> Question:
    """Parse and check everything a statement is made of. Raises ``NotRendered``.

    ``named`` is a pointer that the function does not receive. Only the property and ``given`` can use it.
    """
    module, parameters, takes_ext, takes_fuel, result = _signature(function, manifest)
    foreign = _foreign(chosen, function, contract, manifest, given)
    known, variables = parameters, tuple(row.name for row in (*function.variables, *foreign))
    if named is not None:
        if named in dict(parameters) or named in KEYWORDS or _NAME.fullmatch(named) is None:
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                              f"the object that {function.qualified_name} does not receive cannot be called {named}, "
                              "because that name already has a meaning there")
        known = (*parameters, (named, "Ptr"))
    try:
        libraries = described_libraries(contract.libraries)
        own, before, after = (scope_with(libraries, *row, variables=variables, functions=manifest.function_names,
                                         registers=function.registers, named=manifest.variable_sizes)
                              for row in ((parameters,), (known,), (known, result)))
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, str(error)) from error
    scoped = contract.function(function.function_id)
    if scoped is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_IN_SCOPE,
                          f"{function.qualified_name} is not in the component contract")
    preconditions = (*((row, _precondition(row, own)) for row in scoped.required),
                     *((row, _precondition(row, before)) for row in given))
    limits = tuple((row, term) for row in scoped.limits if (term := _precondition(row, own)) is not None)
    if len(limits) != len(scoped.limits):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"{ALLOCATIONS_SUCCEED} is not about a call, so a precondition with it cannot be confirms_only")
    allowed = tuple(term for _, term in preconditions if term is not None)
    if allowed and not truth(allowed[0], allowed):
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
    outside = _outside(function, contract, manifest, libraries, foreign) if takes_ext else ()
    elsewhere = _elsewhere(function, contract, manifest, own, outside)
    if any(row.changes for row in elsewhere) and (taken := sorted(
            name for name, _ in known if TAKEN.fullmatch(name) or any(name in dict(row.entry) for row in elsewhere))):
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"{function.qualified_name} has a parameter {taken[0]}, a name that the statement needs for calls "
                          "that change memory elsewhere")
    said = [*allowed, *(term for _, term in (*limits, *terms)), *(term for row in elsewhere for term in row.terms)]
    libraries = tuple(row for row in libraries if any(map(row.words.named_in, said)) or any(
        isinstance(called, LibraryCall) and called.words.library_id == row.words.library_id for called in outside))
    question = Question(function, module, parameters, takes_fuel, result, preconditions, chosen.template,
                        chosen.may_throw, tuple(terms), outside,
                        _stops(function, manifest, outside) if chosen.may_abort else (), limits, keeps, named, libraries,
                        elsewhere, foreign)
    if question.errno:
        question = replace(question, outside=tuple(row.with_errno() for row in outside))
    if not question.only_returns and not keeps:
        _check_unreturned(question)
    if question.claimed is not None:
        can_be = truth(question.claimed, allowed)
        if len(can_be) == 1:
            what = ("always true whatever the code does, so proving it would say nothing" if True in can_be
                    else "never true whatever the code does, so refuting it would say nothing")
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                              f"the property {show(question.claimed, False)} is {what}")
    try:
        idle = [show(row, False) for row in question.situations if not truth(row, allowed) - {False}]
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, str(error)) from error
    if idle:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"part of the property can never come into play for an allowed input: {'; '.join(idle)}")
    return question


def _signature(function: ModelFunction,
               manifest: ModelManifest) -> tuple[str, tuple[tuple[str, str], ...], bool, bool, str]:
    def broken(what: str) -> NotRendered:
        return NotRendered(UndecidedReason.TOOL_FAILURE,
                           f"the model manifest entry of {function.qualified_name} {what}")

    if not function.modeled or function.model_symbol is None:
        raise NotRendered(UndecidedReason.FUNCTION_NOT_MODELED, f"{function.qualified_name} has no model")
    module = max((row.module for row in manifest.modules if function.model_symbol.startswith(f"{row.module}.")),
                 key=len, default=None)
    if module is None:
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
        plain = []
        for name, kind in (*parameters, (None, function.result_type or "")):
            if (size := held_size(kind)) is None:
                plain.append((name, value_types(kind)))
            elif [row.size for row in function.registers if row.parameter == name] != [size]:
                raise ExpressionError(f"it does not say which members {name or 'the result'} has in its register")
        if any(len(kinds) != 1 for name, kinds in plain if name is not None):
            raise ExpressionError("a parameter has no single value")
    except ExpressionError as error:
        raise broken(f"cannot be used: {error}") from error
    result = str(function.result_type).replace("CxxModel.", "").strip()
    return module, tuple(parameters), takes_ext, takes_fuel, result


def _foreign(chosen: Property, function: ModelFunction, contract: ComponentContract, manifest: ModelManifest,
             given: Iterable[Precondition]) -> tuple[ModelVariable, ...]:
    """The variables that this question's conditions name although no code of the model uses them.

    The function can reach such a variable only through a pointer. Nothing is known about what is stored there except
    what a condition says. Of what is assumed about outside functions, only the part that a call has to meet counts
    here. The rest would only allow more, so it is left out for a variable that nothing else is about.
    """
    own, scoped = {row.name for row in function.variables}, contract.function(function.function_id)
    rows = [row for row in manifest.named_variables if row.name not in own]
    if scoped is None or not rows:
        return ()
    texts = [*(row.lean_expr for row in (*scoped.required, *scoped.limits, *given)),
             chosen.ensures, chosen.effect, chosen.guard, chosen.measure, chosen.bound]
    index = assumption_index(contract, manifest)
    tables = {}
    for item in {item for row in manifest.closure(function.function_id) for item in row.assumption_ids if item in index}:
        texts += [part for part in (index[item].lean_expr or "").split(";") if part.split()[:1] == ["requires"]]
        if (table := elsewhere_of(index[item], index)) is not None:
            tables[table.assumption_id] = table.elsewhere_for(function.function_id)
    for place in filter(None, tables.values()):
        texts.append(place.lean_expr)
        for fact in (index[item] for item in place.keeps if item in index):
            worded = fact.keepers.worded(function.function_id) if fact.keepers is not None else None
            texts.append(fact.lean_expr if worded is None else worded.lean_expr)
    named = {name for text in texts if text for name in mentioned_variables(text)}
    return tuple(row for row in rows if row.name in named)


def _outside(function: ModelFunction, contract: ComponentContract, manifest: ModelManifest,
             libraries: tuple[LibraryModule, ...], foreign: tuple[ModelVariable, ...]) -> tuple[Called, ...]:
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
            rows.append(_outside_function(known[item], generated[item], covered, (*function.variables, *foreign), manifest,
                                          libraries))
        except ExpressionError as error:
            raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"assumption {item}: {error}", item) from error
    first: dict[tuple[str, tuple[str, ...]], Called] = {}
    for row in rows:
        same = first.setdefault((row.symbol, tuple(kind for _, kind in row.signature.parameters)), row)
        if same is not row:
            raise NotRendered(
                UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                f"{row.symbol} is called with the same arguments as {same.signature.compiled} and as "
                f"{row.signature.compiled}, and no single answer can have both types", row.assumption_id)
    return tuple(rows)


def _elsewhere(function: ModelFunction, contract: ComponentContract, manifest: ModelManifest, scope: Scope,
               outside: Iterable[Called]) -> tuple[Elsewhere, ...]:
    """What these calls change although no argument leads there, as the contract says it for this function."""
    index = assumption_index(contract, manifest)
    tables: dict[str, tuple[ExternalAssumption, list[str]]] = {}
    for called in outside:
        if (table := elsewhere_of(index[called.assumption_id], index)) is not None:
            tables.setdefault(table.assumption_id, (table, []))[1].append(called.assumption_id)
        elif isinstance(called, Outside) and called.elsewhere:
            raise NotRendered(
                UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                f"assumption {called.assumption_id} says that the call changes memory elsewhere, and no assumption among "
                "its limits says where", called.assumption_id)
    found = []
    for name, (table, users) in sorted(tables.items()):
        if table.elsewhere_for(function.function_id) is None:
            raise NotRendered(
                UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                f"{function.qualified_name} can reach {' and '.join(item.removeprefix(PREFIX) for item in users)}, which "
                f"changes memory elsewhere, and assumption {name} does not say what that is for this function. Add a row for "
                "it, with 'changes nothing' if none of that memory is within its reach", name)
        found.append(replace(_changed_by(table, function, contract, manifest, scope), described=tuple(users)))
    return tuple(found)


def _changed_by(table: ExternalAssumption, function: ModelFunction, contract: ComponentContract, manifest: ModelManifest,
                scope: Scope) -> Elsewhere:
    """The row that this function has in the table. Raises ``NotRendered``.

    The facts that a call keeps are proved for the functions it runs. Each of these proofs takes the facts for granted that
    its function relies on. So all of them have to hold when the call is made, and the row has to name them.
    """
    name, row, index = table.assumption_id, table.elsewhere_for(function.function_id), assumption_index(contract, manifest)
    assert row is not None
    try:
        for run in row.runs:
            if left := sorted(item for item in {*used_assumptions(run, contract, manifest)} - {*row.keeps}
                              if item in index and index[item].internal):
                raise ExpressionError(f"keeps: {run} relies on {' and '.join(left)}, so the calls keep these facts only as "
                                      "long as that holds too. Add it to keeps")
        return Elsewhere.read(name, row.lean_expr, scope, tuple(
            (item, _fact_for(index[item], function.function_id, scope)) for item in row.keeps))
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, f"assumption {name}: {error}", name) from error


def _fact_for(fact: ExternalAssumption, function_id: str, scope: Scope) -> Term:
    """A fact about an object as it reads with the parameters of this function."""
    keepers, text = fact.keepers, fact.lean_expr
    if keepers is None or text is None:
        raise ExpressionError(f"keeps: {fact.assumption_id} is not a fact that functions of the contract keep")
    worded = keepers.worded(function_id)
    if worded is not None and worded.object is not None:
        raise ExpressionError(f"keeps: this function does not receive the object that {fact.assumption_id} is about")
    try:
        term = condition(text if worded is None else worded.lean_expr, scope)
    except ExpressionError as error:
        raise ExpressionError(f"keeps {fact.assumption_id}: {error}") from error
    if function_id not in keepers.listed and parameters_of(term):
        raise ExpressionError(f"keeps: {fact.assumption_id} does not list this function, so nothing says what its "
                              f"{' and '.join(sorted(parameters_of(term)))} means here")
    return term


def _outside_function(assumption: ExternalAssumption, generated: ExternalAssumption, functions: Iterable[ModelFunction],
                      variables: Iterable[ModelVariable], manifest: ModelManifest,
                      libraries: tuple[LibraryModule, ...]) -> Called:
    callers = tuple(sorted({row.qualified_name for row in functions if generated.assumption_id in row.assumption_ids}))
    signature, text = Signature.read(generated.statement), str(assumption.lean_expr)
    variables = tuple(variables)
    code = code_behind(generated, variables, manifest)
    for row in libraries:
        if assumption.library is not None and row.words.library_id == assumption.library.library_id:
            return LibraryCall.read(assumption.assumption_id, signature, callers, text, row.words, variables, code)
    return read_outside(assumption.assumption_id, signature, callers, text, variables, code, manifest.function_names)


def code_behind(generated: ExternalAssumption, variables: Iterable[ModelVariable], manifest: ModelManifest) -> Code:
    """What the build shows about the code behind the calls that this assumption is about.

    A program that was not linked completely can have any code there, and then no digest is recorded.
    """
    for row in manifest.boundary_functions:
        if generated.assumption_id in row.assumption_ids:
            return Code(written=row.changed_variables, reason=row.changed_reason, returns=next(
                (f"{why.detail} ({why.source_path or body.source_path}{f':{why.line}' if why.line else ''})"
                 for body in row.bodies for why in body.reasons if why.can_return), None))
    if not generated.describes or any(row.kind is not DependencyKind.LIBRARY or row.sha256 is None
                                      for row in generated.describes):
        return Code()
    defined = {row.assumption_id for row in manifest.generated_assumptions}
    return Code(library=True, outer=tuple(row.name for row in variables if outside_id("storage", row.name) in defined))


def describe_outside(assumption: ExternalAssumption, manifest: ModelManifest,
                     contract: ComponentContract | None = None) -> tuple[str, ...]:
    """What a statement takes from this assumption about a function outside the model, in words.

    No single statement is meant, so this is for one that names every variable of the manifest and ``errno``. Empty
    for every other assumption. Raises ``NotRendered`` if its formal text has no exact meaning. One that was
    copied from a library's descriptions needs the contract, which has the words of that library.
    """
    generated = next((row for row in manifest.generated_assumptions if row.assumption_id == assumption.assumption_id
                      and row.assumption_id.startswith(PREFIX) and not ends_program(row.statement)), None)
    if generated is None or assumption.lean_expr is None:
        return ()
    if assumption.library is not None and contract is None:
        raise ValueError(f"assumption {assumption.assumption_id} is from a library, so its contract is needed to read it")
    try:
        libraries = described_libraries(contract.libraries) if contract is not None else ()
        found = _outside_function(assumption, generated, manifest.functions, manifest.variables, manifest,
                                  libraries).with_errno()
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"assumption {assumption.assumption_id}: {error}", assumption.assumption_id) from error
    if not isinstance(found, LibraryCall):
        return (*found.reading(), *found.warnings())
    home = next((row for row in libraries if row.words.library_id == found.words.library_id), None)
    return (*((home.reading(),) if home is not None else ()), *found.reading(), *found.warnings(),
            *(home.words.glossary(found.terms) if home is not None else ()), *shared_glossary(found.terms))


def describe_elsewhere(table: ExternalAssumption, contract: ComponentContract, manifest: ModelManifest) -> tuple[str, ...]:
    """What a statement about each function takes from this assumption about memory changed elsewhere, in words.

    Empty for every other assumption. Raises ``NotRendered`` if a row of it has no exact meaning.
    """
    if not table.elsewhere:
        return ()
    index, libraries = assumption_index(contract, manifest), described_libraries(contract.libraries)
    called = _and(dict.fromkeys(without_type(name).removeprefix(PREFIX) for name, row in sorted(index.items())
                                if table.assumption_id in row.limits))
    lines: list[str] = []
    for row in table.elsewhere:
        same: dict[Elsewhere, list[str]] = {}
        for item in row.function_ids:
            function = manifest.function(item)
            if function is None or not function.modeled:
                lines.append(f"{function.qualified_name if function else item} has no model, so no statement is about it.")
                continue
            parameters = _signature(function, manifest)[1]
            try:
                scope = scope_with(libraries, parameters, variables=manifest.nameable(function), named=manifest.variable_sizes,
                                   functions=manifest.function_names, registers=function.registers)
            except ExpressionError as error:
                raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE, str(error)) from error
            same.setdefault(_changed_by(table, function, contract, manifest, scope), []).append(function.qualified_name)
        for read, names in same.items():
            lines += read.reading(" or ".join(dict.fromkeys(names)), called, "; ".join(
                f"{index[item].statement} Here that is: {say(term)}. In the exact notation: {show(term)}"
                for item, term in read.keeps))
        if row.runs:
            runs = [part.qualified_name if (part := manifest.function(item)) else item for item in row.runs]
            lines.append(f"The facts are kept because the call changes this memory only through {_and(runs)}. For "
                         f"{'that function' if len(runs) == 1 else 'these functions'}, it is proved apart from this "
                         "question that the facts still hold afterwards, provided that its own conditions are met.")
    return tuple(lines)


def _places_to_stop(function: ModelFunction, manifest: ModelManifest,
                    outside: Iterable[Called]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Every place where the program can end while this function runs, by the name the model gives it."""
    written = {row.assumption_id: row.statement for row in manifest.generated_assumptions}
    found: dict[str, set[str]] = {}
    for called in outside:
        if called.ends:
            found.setdefault(called.symbol, set()).update(called.callers)
    for row in manifest.closure(function.function_id):
        for item in row.assumption_ids:
            name = stop_name(item, written.get(item, ""))
            if name is not None:
                found.setdefault(name, set()).add(row.qualified_name)
    return tuple((name, tuple(sorted(callers))) for name, callers in sorted(found.items()))


def _stops(function: ModelFunction, manifest: ModelManifest,
           outside: Iterable[Called]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """The same places for a statement that is to accept a stop, which needs at least one."""
    found = _places_to_stop(function, manifest, outside)
    if not found:
        raise _NoStop(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                      f"may_abort: nothing that {function.qualified_name} can reach ends the program in the "
                      "analysed build, so there is no stop to accept. Leave may_abort out")
    return found


def _check_unreturned(question: Question) -> None:
    """Refuse an exception or a stop where part of the property could not be checked and would go unseen."""
    option, when = ("may_abort", "a stop") if question.stops else ("may_throw", "an exception")
    try:
        question.unreturned
    except ExpressionError as error:
        raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                          f"{option}: {error}, and {when} returns no result. Ask about them as separate "
                          f"alternatives, ask only about memory, or leave {option} out") from error
    if question.stops and question.template is PropertyTemplate.POSTCONDITION and (
            reads_memory_after(question.term("ensures"))):
        raise NotRendered(UndecidedReason.STOP_NOT_ACCEPTED,
                          f"may_abort: {show(question.term('ensures'), False)} is about memory after the call, and it "
                          "does not say whether that has to be true already when the program stops. Ask for a limit "
                          "that holds there too as bounded_output or guarded_effect, ask only about the result, or "
                          "leave may_abort out", question.function.function_id)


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


# After one of these calls, two copies of the program run.
_COPIES = frozenset({"fork", "vfork", "_Fork"})


# The Lean file

_LATER = frozenset({"library:__cxa_atexit", "library:__cxa_thread_atexit"})
# Functions with a rule in the model whose real code leaves errno alone. glibc's free restores it.
LEAVES_ERRNO = frozenset({
    "memcpy", "memmove", "memset", "memcmp", "bcmp", "strlen", "strcmp", "strcpy", "strchr", "isdigit", "crc32", "free",
    "_ZdlPv", "_ZdaPv", "_ZdlPvm", "_ZdaPvm", "abort", "_ZSt9terminatev", "__clang_call_terminate", "__cxa_guard_acquire",
    "__cxa_guard_release", "__cxa_guard_abort", "__cxa_free_exception", "strncmp", "strncat", "isalnum", "tolower",
    "_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base", "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base",
    "_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base", "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base",
    "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_",
    "_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_",
})
_NEW = {"_Znwm": "operator new", "_Znam": "operator new[]"}
_STRING = re.compile(r"_ZNK?St7__cxx1112basic_string|_ZN9__gnu_cxx12__to_xstring")


def render_statement(question: Question, *others: Question) -> LeanStatement:
    """The same questions always give the same bytes, and the name is taken from those bytes.

    ``others`` ask the same of further compiled versions of the function. Each version then has its own
    namespace, ``Version0`` and so on, with the names that a file about a single one has.
    """
    questions = (question, *others)
    blocks = tuple(_blocks(questions, "@"))
    shared, own = shared_modules(*blocks), shared_imports(_only_shared(questions), *blocks)
    imports = tuple(dict.fromkeys((
        "CxxModel", *(row for row, _ in shared), *(row.module for row in questions),
        *own, *(row.name for item in questions for row in item.libraries))))
    last = re.sub(r"[^A-Za-z0-9_]", "_", question.function.qualified_name.split("::")[-1])[:40]

    def written(form: Form) -> LeanStatement:
        text = _source(questions, "@", imports, form)
        name = f"Determination.of_{last}_{hashlib.sha256(text.encode()).hexdigest()[:16]}"
        statement = LeanStatement(name, f"{name}.statement", imports, _source(questions, name, imports, form), (
            *(StatementModule(*row) for row in shared),
            *lean_modules(_libraries(questions), shared=_only_shared(questions), maps=MAPS in own)))
        if longest_text(statement) > LONGEST:
            raise ValueError("it is too long to be kept, or to be read by the independent check")
        return statement

    long = len(_source(questions, "@", imports)) > _NAME_READS_FROM
    for form in list(Form)[1:] if long else (Form.PLAIN, *list(Form)[2:]):
        try:
            return written(form)
        except ValueError as error:
            reason = error
    raise NotRendered(UndecidedReason.PROPERTY_NOT_EXPRESSIBLE,
                      f"the statement cannot be written down; use a shorter property ({reason})") from reason


def longest_text(statement: LeanStatement) -> int:
    """The length of its longest text: what Lean compiles has instances that a reader does not get."""
    return max(map(len, (statement.source, with_definitions(statement), *(row.source for row in statement.modules))))


def _libraries(questions: Iterable[Question]) -> tuple[LibraryModule, ...]:
    return tuple({row.name: row for question in questions for row in question.libraries}.values())


def _only_shared(questions: tuple[Question, ...]) -> bool:
    """Whether a condition uses a word such as ``string(p)``, which every library has, and none of a single library."""
    return not _libraries(questions) and needs_objects(term for question in questions for term in _terms(question))


def _terms(question: Question) -> tuple[Term, ...]:
    """Every condition in the Lean text about this version."""
    return (*_conditions(question), *question.situations)


def _conditions(question: Question) -> tuple[Term, ...]:
    """The same without the situations that have to happen, which are made of these."""
    return (*question.allowed, *(term for _, term in question.limits),
            *((question.claimed,) if question.claimed is not None else ()),
            *(term for row in question.outside for term in row.terms),
            *(term for row in question.elsewhere for term in row.terms))


def _source(questions: tuple[Question, ...], name: str, imports: Iterable[str], form: Form = Form.PLAIN) -> str:
    return "\n\n".join((
        "\n".join(f"import {row}" for row in imports),
        "/-! Written by code from a chosen property and the component contract. Do not edit. -/",
        "set_option autoImplicit false\nset_option linter.unusedVariables false\nset_option maxRecDepth 10000\n"
        "set_option synthInstance.maxSize 10000\nset_option synthInstance.maxHeartbeats 200000",
        f"namespace {name}", *_blocks(questions, name, form), f"end {name}")) + "\n"


def _blocks(questions: tuple[Question, ...], name: str, form: Form = Form.PLAIN) -> tuple[str, ...]:
    """Everything between the start and the end of the namespace."""
    if len(questions) == 1:
        blocks = (_constants(questions[0]), *_definitions(questions[0], name, form))
        return one_proof(blocks) if form is Form.JOINED else blocks
    parts = spaces(len(questions))
    versions = [(_constants(row), *_definitions(row, f"{name}.{part}", form)) for part, row in zip(parts, questions)]
    blocks = (*(block for part, rows in zip(parts, once_for_all_versions(versions) if form else versions)
                for block in (f"namespace {part}", *rows, f"end {part}")),
              "/-- The statement to decide, for every compiled version. -/\ndef statement : Prop :=\n  "
              + " ∧ ".join(f"{part}.statement" for part in parts))
    return one_proof(blocks) if form else blocks


def _constants(question: Question) -> str:
    texts = (_CONSTANTS, *((_VARIABLES,) if question.function.variables else ()))
    return "\n\n".join(text.format(module=question.module) for text in texts)


def _definitions(question: Question, name: str, form: Form = Form.PLAIN) -> tuple[str, ...]:
    """Everything about one compiled version, for the namespace ``name``.

    A form other than the plain one changes a condition only if Lean is led through its parts anyway.
    """
    limits, terms = [term for _, term in question.limits], _terms(question)
    long = is_long(terms)

    def write(term: Term) -> str:
        if not (form and long):
            return lean_condition(term)
        return with_names((joined_condition if form is Form.JOINED else lean_condition)(term), form > Form.NAMED)

    names = [row for row, _ in question.variables]
    args = "".join(f" {row}" for row in names)
    values = "".join(f" ({row} : {_ptr(kind)})" for row, kind in question.variables)
    passed = "".join(f" {row}" for row, _ in question.parameters)
    inputs, result = f" ({BEFORE} : {MEM}){values}", _lean_type(question.result)
    returned = f" ({RESULT} : {_ptr(question.result)}) ({AFTER} : {MEM})"
    memory = f"({_NO_FAILED_ALLOCATION})" if question.allocations_succeed else BEFORE
    ext, given_ext = (f" {_EXT}", f" ({_EXT} : {EXT})") if question.outside else ("", "")
    libs = "".join(f" {row.words.variable}" for row in question.libraries)
    given_libs = "".join(f" ({row.words.variable} : {row.name}.Meaning)" for row in question.libraries)
    world, given_world, on, given = libs + ext, given_libs + given_ext, f"{libs} {BEFORE}{args}", given_libs + inputs
    run = f"{question.function.model_symbol}{ext}{f' {_FUEL}' if question.takes_fuel else ''}{passed} {memory}"
    claimed, cases = question.claimed, question.situations
    after, by, which = f" ({AFTER} : {MEM})", f" ({_BY} : String)", " which'"
    throws, stops = question.may_throw, bool(question.stops)
    left = "True" if question.only_returns or question.unreturned is None else write(question.unreturned)
    situations = [*map(write, cases), *([] if question.only_returns else ["True"])]
    rejected = [(number, row) for number, row in enumerate(cases) if row == question.rejects]

    def use(what: str) -> str:
        """A definition of this file, also where a parameter has the same name."""
        return f"_root_.{name}.{what}" if what in names else what

    def decidable(what: str, binders: str, applied: str) -> str:
        return (f"instance{binders} : Decidable ({use(what)}{applied}) := by\n"
                f"  delta {use(what)}; {decidable_by(long, terms)}")

    def ends(what: str, first: str = "") -> str:
        """That the model ends as ``what`` says, or in another accepted way as its counterpart says."""
        applied, rest = first + on, what.removeprefix("Claimed")
        return (f"{ending(throws, stops)} ({use('outcome')}{ext} {_FUEL} {BEFORE}{args}) "
                f"({use(what)}{applied})"
                + (f" ({use(f'Thrown{rest}')}{applied})" if throws else "")
                + (f" ({use(f'Stopped{rest}')}{applied})" if stops else ""))

    def chosen(rows: Iterable[tuple[int, str]]) -> str:
        return " ∨\n  ".join(f"(which' = {number} ∧ {text})" for number, text in rows) or "False"

    excused = f"usedGone' ({use('outcome')}{ext} {_FUEL} {BEFORE}{args}) = true ∨\n  " if question.keeps else ""
    counts = f"(which' : Nat){given_world} ({_FUEL} : Nat){inputs}" if world else f"(which' {_FUEL} : Nat){inputs}"
    variables = question.function.variables
    needs = list(map(write, question.allowed))
    allowed = [_STRICT, f"constants' {BEFORE} = true", *([f"variables' {BEFORE} = true"] if variables else []),
               *([f"hasErrno' {BEFORE} = true"] if question.errno else []),
               *([f"{use(f'Allowed{number}')}{on}" for number, _ in enumerate(needs)] if long else needs)]
    tables = [row for row in question.elsewhere if row.changes]
    contexts = {item: (row, row.context(number, libs, given_libs, args, values))
                for number, row in enumerate(tables) for item in row.described}
    # What is assumed about these calls depends on the input, so it comes after it.
    more, extra = (inputs, f" {BEFORE}{args}") if tables else ("", "")
    assumed = " ∧ ".join((
        *(f"{row.name}.Lawful {row.words.variable}" for row in question.libraries),
        *(f"Outside{number}{row.meaning if isinstance(row, LibraryCall) else ''}{ext}"
          for number, row in enumerate(question.outside) if row.assumption_id not in contexts),
        *(table.assumed(" ∧ ".join(f"Outside{number}{ext}{contexts[row.assumption_id][1].passed}"
                                  for number, row in enumerate(question.outside) if row.assumption_id in table.described))
          for table in tables)))
    about = "functions outside the model" if not libs else (
        "objects of the described libraries" + " and functions outside the model" * bool(ext))
    return (
        *(block for number, need in enumerate(needs if long else ()) for block in (
            f"/-- Precondition {number + 1}. -/\ndef Allowed{number}{given} : Prop :=\n  {need}",
            decidable(f"Allowed{number}", given, on))),
        f"/-- The inputs the contract allows. -/\ndef Allowed{given} : Prop :=\n  " + " ∧\n  ".join(allowed),
        decidable("Allowed", given, on),
        *((f"/-- What else the contract says about calls that can happen. The statement does not assume it. -/\n"
           f"def Limits{given} : Prop :=\n  " + " ∧\n  ".join(map(write, limits)),
           decidable("Limits", given, on)) if limits else ()),
        *(block for number, row in enumerate(tables) for block in row.definitions(
            number, given, on, write, decidable, {term: f"{use(f'Allowed{place}')}{on}" for place, term in enumerate(
                question.allowed)} if long else {})),
        *(block for number, row in enumerate(question.outside) for block in (
            row.definitions(number, long, write) if row.assumption_id not in contexts or isinstance(row, LibraryCall) else
            row.definitions(number, long, write, contexts[row.assumption_id][1]))),
        *((f"/-- Everything assumed about {about}. -/\ndef Outside{given_world}{more} : Prop :=\n"
           f"  {assumed}",) if world else ()),
        f"/-- What the model does on an input. -/\ndef outcome{given_ext} ({_FUEL} : Nat){inputs} : "
        f"{_OUTCOME} {result} :=\n  {run}",
        f"/-- What has to hold after a normal return. -/\ndef Claimed{given}{returned} : Prop :=\n  "
        + (write(claimed) if claimed is not None else "True"),
        decidable("Claimed", given + returned, f"{on} {RESULT} {AFTER}"),
        *((f"/-- What has to hold when an exception leaves the function. -/\ndef Thrown{given}{after} : Prop :=\n  "
           + left, decidable("Thrown", given + after, f"{on} {AFTER}")) if throws else ()),
        *((f"/-- The places where the program may end. -/\ndef Place ({_BY} : String) : Prop :=\n  "
           + " ∨ ".join(f'{_BY} = "{place}"' for place, _ in question.stops),
           decidable("Place", f" ({_BY} : String)", f" {_BY}"),
           f"/-- What has to hold when the program ends. -/\ndef Stopped{given}{by}{after} : Prop :=\n  "
           f"{use('Place')} {_BY}" + ("" if question.keeps else f" ∧ {left}"),
           decidable("Stopped", given + by + after, f"{on} {_BY} {AFTER}")) if stops else ()),
        f"/-- The input is handled as claimed. -/\ndef Holds{given_world} ({_FUEL} : Nat){inputs} : Prop :=\n"
        f"  {excused}{ends('Claimed')}",
        decidable("Holds", f"{given_world} ({_FUEL} : Nat){inputs}", f"{world} {_FUEL} {BEFORE}{args}"),
        "/-- How many situations have to happen for the statement to say something. -/\n"
        f"def situations : Nat := {len(situations)}",
        f"def Situation (which' : Nat){given}{returned} : Prop :=\n  {chosen(enumerate(situations))}",
        decidable("Situation", f" (which' : Nat){given}{returned}", f" which'{on} {RESULT} {AFTER}"),
        *((f"/-- The situations that an exception can show too. -/\ndef ThrownSituation (which' : Nat){given}{after} "
           f": Prop :=\n  {chosen((number, write(row)) for number, row in rejected)}",
           decidable("ThrownSituation", f" (which' : Nat){given}{after}", f" which'{on} {AFTER}"))
          if throws else ()),
        *((f"/-- The situations that a stop can show too. -/\ndef StoppedSituation (which' : Nat){given}{by}{after} "
           f": Prop :=\n  {use('Place')} {_BY} ∧ ({chosen((number, write(row)) for number, row in rejected)})",
           decidable("StoppedSituation", f" (which' : Nat){given}{by}{after}", f" which'{on} {_BY} {AFTER}"))
          if stops else ()),
        f"def Occurs {counts} : Prop :=\n"
        f"  {ends('Situation', which)}",
        decidable("Occurs", f" {counts}", f" which'{world} {_FUEL} {BEFORE}{args}"),
        f"def satisfiable : Prop :=\n  ∃{given_world if libs else ''}{inputs}, "
        f"{f'{use(_ALL)}{world}{extra} ∧ ' if libs else ''}{use('Allowed')}{on}",
        f"def exercised : Prop :=\n  ∀ which' : Nat, which' < situations → ∃{given_world} ({_FUEL} : Nat){inputs},\n"
        f"    {f'{use(_ALL)}{world}{extra} ∧ ' if world else ''}{use('Allowed')}{on} ∧ "
        f"{use('Occurs')} which'{world} {_FUEL} {BEFORE}{args}",
        "/-- The statement to decide. -/\ndef statement : Prop :=\n  "
        + (f"∀{given_world}{inputs}, {use(_ALL)}{world}{extra} → {use('Allowed')}{on} →\n" if tables else
           f"{f'∀{given_world}, Outside{world} → ' if world else ''}∀{inputs}, {use('Allowed')}{on} →\n") +
        f"    ∃ {_FUEL} : Nat, {use('Holds')}{world} {_FUEL} {BEFORE}{args}",
    )


def _ptr(kind: str) -> str:
    return re.sub(r"\b(Held|Fp)\b", r"CxxModel.\1", re.sub(r"\bPtr\b", POINTER, kind))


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
_ENDINGS = {
    RunEnding.NEVER_ENDS: "a call that never ends",
    RunEnding.ABORTS: "the program being stopped by an abort or a failed assertion",
    RunEnding.THROWS: "an exception that leaves the function and that nothing in the program handles",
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


def _stated(proposition: FrozenProposition, contract: ComponentContract, manifest: ModelManifest) -> Versions:
    function = manifest.function(proposition.function_id)
    if function is None:
        raise ValueError("the proposition is about a function that is not in the model")
    versions = read_versions(proposition.property, function, contract, manifest)
    if versions.function_ids != proposition.stated_functions:
        raise ValueError("the proposition does not cover exactly the compiled versions that a statement can be about")
    return versions


def stated_questions(proposition: FrozenProposition, contract: ComponentContract,
                     manifest: ModelManifest) -> tuple[Question, ...]:
    """What the proposition asks about each compiled version it covers. Raises ``ValueError``."""
    return _stated(proposition, contract, manifest).questions


def _as_frozen(proposition: FrozenProposition, contract: ComponentContract, manifest: ModelManifest) -> Versions:
    versions = _stated(proposition, contract, manifest)
    if (versions.property, render_statement(*versions.questions)) != (proposition.property, proposition.statement):
        raise ValueError("the frozen Lean text is not what its property and contract render to")
    return versions


def not_as_frozen(proposition: FrozenProposition, contract: ComponentContract, manifest: ModelManifest) -> str | None:
    """Why these records don't render to the frozen Lean text, for example because rendering has changed since."""
    try:
        _as_frozen(proposition, contract, manifest)
    except ValueError as error:
        return f"the statement does not follow from its parts: {error}"
    return None


def describe(proposition: FrozenProposition, claim: Claim, contract: ComponentContract,
             manifest: ModelManifest) -> Reading:
    """Raises ``ValueError`` when the Lean text is not what these records render to."""
    versions = _as_frozen(proposition, contract, manifest)
    questions = versions.questions
    terms = [term for question in questions for term in (
        *question.allowed, *(term for _, term in question.limits), *(term for _, term in question.terms),
        *(term for row in question.outside for term in row.terms),
        *(term for row in question.elsewhere for term in row.terms))]

    def each(what: Callable[[Question], Iterable[str]]) -> tuple[str, ...]:
        return tuple(_merged([(_unit(row.function), tuple(what(row))) for row in questions]))

    several = len(questions) > 1
    failure = proposition.mapping.derived_failure
    unset = why_unset(claim, failure, proposition.claimed_error_kinds) is not None
    leaves_array = why_out_of_bounds(claim, proposition.claimed_error_kinds, failure) is not None
    past_end = leaves_array and only_past_the_end(claim, failure)
    libraries = tuple(row.words for row in _libraries(questions))
    fitting = (f", together with objects of {_and(row.terms.title for row in libraries)} and a behaviour of the functions "
               "outside the model that meet everything assumed about them" if libraries else "")
    return Reading(
        proposition.statement_sha256,
        (*_covers(questions), *each(lambda row: _claimed(row, proposition, claim, manifest))),
        each(lambda row: _assumed(row, proposition, contract, manifest)),
        (*("Each of these for every version on its own.",) * several,
         f"At least one input is allowed{fitting}. In the Lean text: satisfiable.", *each(_must_occur)),
        (*_not_covered(versions), *each(lambda row: _unseen_accesses(row, leaves_array, past_end)),
         *each(lambda row: _smaller_limits(row, claim, proposition.claimed_error_kinds, leaves_array, manifest, failure)),
         *each(lambda row: _absent_elements(row, claim, proposition.claimed_error_kinds, manifest, failure)),
         *(each(_unseen_unset) if unset else ()),
         *each(lambda row: _left_out(row, proposition, claim, contract, manifest, unset))),
        each(lambda row: _warnings(row, proposition, unset, leaves_array, manifest)),
        each(lambda row: _gaps(row, proposition, contract, manifest)),
        (*glossary(terms), *(line for row in libraries for line in row.glossary(terms)), *shared_glossary(terms)))


def _unit(function: ModelFunction) -> str:
    return function.unit or "an unnamed unit"


def _covers(questions: tuple[Question, ...]) -> Iterator[str]:
    if len(questions) > 1:
        yield (f"The build has several compiled versions of {questions[0].function.qualified_name}, and the statement "
               f"covers {len(questions)}: those from {_and(_unit(row.function) for row in questions)}. It is true only if "
               "everything below is true for each of them. The Lean text calls them "
               f"{_and(f'Version{number}' for number, _ in enumerate(questions))}, in this order.")


def _not_covered(versions: Versions) -> Iterator[str]:
    """The other versions. A reason may name an ID, so only what it is about is given."""
    function = versions.questions[0].function
    for row, error in versions.left:
        why = ("the property cannot be written for it" if error.reason is UndecidedReason.PROPERTY_NOT_EXPRESSIBLE
               else error.explanation)
        yield (f"THE COMPILED VERSION FROM {_unit(row)} IS NOT COVERED: {why}. If the finding names code that is in it "
               "too, the statement can confirm the finding but not dismiss it.")
    if function.unit is not None:
        yield (f"Any compiled version of {function.qualified_name} that the contract does not list. If the finding names "
               "code that is in one, the statement can confirm the finding but not dismiss it.")


def _merged(versions: Sequence[tuple[str, tuple[str, ...]]]) -> Iterator[str]:
    """A line that every version has comes once. Any other says which version it is about."""
    at = [0] * len(versions)

    def own(number: int, end: int) -> Iterator[str]:
        unit, lines = versions[number]
        yield from (f"In the version from {unit}: {line}" for line in lines[at[number]:end])

    for line in versions[0][1]:
        ends = [lines.index(line, at[number]) if line in lines[at[number]:] else None
                for number, (_, lines) in enumerate(versions)]
        if None in ends:
            continue
        for number, end in enumerate(ends):
            assert end is not None
            yield from own(number, end)
            at[number] = end + 1
        yield line
    for number, (_, lines) in enumerate(versions):
        yield from own(number, len(lines))


def _and(names: Iterable[str]) -> str:
    *rest, last = names
    return f"{', '.join(rest)} and {last}" if rest else last


def _symbols(question: Question) -> str:
    return _and(dict.fromkeys(row.symbol for row in question.outside))


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:] + "."


def _other_ends(question: Question) -> list[str]:
    """What the statement accepts apart from a normal return."""
    return ["an exception"] * question.may_throw + ["a stop of the program"] * bool(question.stops)


def _or(names: Iterable[str]) -> str:
    return "".join(f" or {name}" for name in names)


def _places(question: Question) -> str:
    return _and(f"{name} (called by {_and(callers)})" for name, callers in question.stops)


def _must_occur(question: Question) -> Iterator[str]:
    rows, others = question.situations, _other_ends(question)
    for number, row in enumerate(rows):
        when = "" if not others else (f"On a normal return{_or(others)}: " if row == question.rejects
                                      else "On a normal return: ")
        yield f"{when}{_sentence(say(row, False))} In the Lean text: Occurs {number}."
    if others:
        yield (f"The function returns normally, without {_or(others).removeprefix(' or ')}. In the Lean text: "
               f"Occurs {len(rows)}.")
    if question.outside and (rows or others):
        yield "Each of these for some behaviour of the functions outside the model that meets the assumptions."


def _holding(place: SourceLocation, rows: Iterable[ModelFunction]) -> list[str]:
    return sorted({row.qualified_name for row in rows if row.source_path == place.path
                   and row.start_line is not None and row.end_line is not None and place.start_line is not None
                   and row.start_line <= place.start_line <= row.end_line})


def _claimed(question: Question, proposition: FrozenProposition, claim: Claim,
             manifest: ModelManifest) -> Iterator[str]:
    function, claimed, others = question.function, question.claimed, _other_ends(question)
    lines = f":{function.start_line}-{function.end_line}" if function.start_line is not None else ""
    where = f"{function.qualified_name} ({function.source_path}{lines})"
    every = "For every allowed input" + (
        f", and whatever {_symbols(question)} may do within the assumptions below"
        if question.outside else "")
    if others:
        ways = ["by returning normally", *["by throwing an exception"] * question.may_throw,
                *["by stopping the program"] * bool(question.stops)]
        yield (f"{every}, {where} ends after finitely many steps, {', '.join(ways[:-1])} or {ways[-1]}, "
               "without any undefined behaviour before that, in itself or in anything it calls.")
    if question.stops:
        yield (f"THE PROGRAM MAY STOP. The statement accepts that the whole program ends in {_places(question)}. A "
               "stop like that can be a denial of service, and the statement does not say whether an allowed input "
               "causes one. If it is true, it rules out the failure named below. It does not show that the code is "
               "safe.")
        if copies := sorted({row.symbol for row in question.outside} & _COPIES):
            yield (f"After {_or(copies).removeprefix(' or ')}, two copies of the program run, each with its own memory. "
                   "A stop then ends only one of them, which can be the new one, so it does not mean that the "
                   "original program or a server stops.")
        if any(name == TERMINATE for name, _ in question.stops):
            yield f"The program ends in {TERMINATE} also when an exception reaches code that must not throw."
    if question.may_throw:
        yield ("Any exception that leaves the function is accepted, whatever its type and whichever code throws it"
               f"{'' if question.allocations_succeed else ', including one for lack of memory'}.")
    if not others:
        yield (f"{every}, {where} returns normally after finitely many steps, without any undefined behaviour, in "
               "itself or in anything it calls.")
    if question.template is PropertyTemplate.GUARDED_EFFECT:
        when = "a normal return" if others else "the call"
        yield f"If this is true after {when}: [{say(question.term('effect'), False)}]"
        yield f"then this was true when it was called: [{say(question.term('guard'))}]"
    elif claimed is not None:
        yield f"When it returns{' normally' if others else ''}, this is true: {say(claimed, False)}."
    if claimed is not None:
        yield f"In the exact notation: {show(claimed, False)}"
        if question.may_throw:
            yield from _when_not_returned(question, "it throws")
        if question.stops:
            yield from _when_not_returned(question, "the program stops")
        if defined(claimed) is not None:
            yield from _may_be_missing(
                claimed, "If a number or pointer this reads from memory is missing, uninitialized or partial, the claim "
                "is false.", "If a member this reads was never set, or holds a part of a pointer, the claim is false.")
    shown = [_FAULTS[row] for row in proposition.claimed_error_kinds]
    shown += [_ENDINGS[row] for row in proposition.claimed_endings]
    missing = "the property above being false" if claimed is not None else ""
    endless = never_ends(claim, proposition.mapping.derived_failure)
    otherwise = "a call that never ends" if endless else "undefined behaviour"
    yield f"The finding is taken to report: {' or '.join(filter(None, (missing, *shown))) or otherwise}."
    if endless:
        yield ("The finding says, or could say, that a call never ends. Such a call makes the statement false as well, but no "
               "test can show one. So for that the statement can dismiss the finding, but not confirm it.")
    for place in claim.locations:
        if names := _holding(place, manifest.closure(function.function_id)):
            yield f"The finding names {place.path}:{place.start_line}, which is in {', '.join(names)}."
    if proposition.mapping.derived_failure is not None:
        yield f"The finding names no failure. This one was chosen for it: {proposition.mapping.derived_failure}"
    for (name, kind), row in zip(question.parameters, question.inputs):
        yield f"Input {name}: any value of type {row.source_type} ({kind} in the model), " + (
            "also an infinity or a NaN. No condition below can restrict it." if kind == DOUBLE else "unless restricted below.")
    for layout in function.registers:
        who = "The result" if layout.parameter is None else f"Input {layout.parameter}"
        members = _and(f"{called(row, layout)} ({row.source_type}, {row.size} byte{'s' * (row.size != 1)}"
                       f"{', a part of a union' if row.variant else ''})" for row in layout.members)
        yield (f"{who} is a structure in a register of {layout.size} bytes with the member{'s' * (len(layout.members) > 1)} "
               f"{members}. A member can be without a value, because it was never set, "
               + ("wherever nothing above says that it has one." if layout.parameter is None else
                  "wherever no precondition rules it out.")
               + " The bytes between and after the members never have one, so a use of them is an error in the model.")


def _may_be_missing(term: Term, memory: str, members: str) -> Iterator[str]:
    """The sentences that fit what the term reads and what need not be there."""
    read = member_reads(term)
    if reads_memory(term) or not read:
        yield memory
    if read:
        yield members


def _when_not_returned(question: Question, when: str) -> Iterator[str]:
    claimed = question.unreturned
    if claimed is not None:
        yield (f"If {when}, this is true of the memory it leaves: {say(claimed, False)}. In the exact notation: "
               f"{show(claimed, False)}")
    elif question.template is PropertyTemplate.POSTCONDITION:
        yield f"If {when}, nothing is claimed about the result or about memory."
    elif question.template is PropertyTemplate.GUARDED_EFFECT:
        yield f"If {when}, nothing is returned, so the effect counts as not having happened."
    else:
        yield f"If {when}, nothing is returned, so no amount is compared with the limit."


def _assumed(question: Question, proposition: FrozenProposition, contract: ComponentContract,
             manifest: ModelManifest) -> Iterator[str]:
    names = {item: f"assumption {number}" for number, item in enumerate(sorted(proposition.assumption_ids), 1)}
    others = {*used_assumptions(proposition.function_id, contract, manifest, proposition.other_versions)} - {
        *used_assumptions(question.function.function_id, contract, manifest)}
    if not question.preconditions:
        yield "Nothing about the input."
    for number, (row, term) in enumerate(question.preconditions, 1):
        exact = (f"{say(term)}. In the exact notation: {show(term)}" if term is not None else
                 "every request for memory made during the call succeeds")
        extra = "".join(_may_be_missing(
            term, " Inputs for which something it reads or measures in memory is not there are left out too.",
            " Inputs for which a member it reads has no value are left out too.")) if (
            term is not None and defined(term) is not None) else ""
        yield (f"Precondition {number}, which its author describes as \"{row.statement}\", is used as: "
               f"{exact}.{extra} It rests on {', '.join(sorted(names[item] for item in row.assumption_ids))}.")
    for row, limit in question.limits:
        yield (f"NOT ASSUMED: the contract also says \"{row.statement}\" about the calls that can happen. In the exact "
               f"notation: {show(limit)}. The statement covers calls that break this too. An input has to meet it only "
               "to confirm the finding.")
    failing = "" if question.allocations_succeed else " Any request for memory may fail."
    yield ("Nothing else about memory: pointers may be null, invalid, released, or overlap, and memory may be "
           f"uninitialized, wherever no precondition rules it out.{failing}")
    yield "Constants the code uses have their compiled values, and the model applies all of its checks."
    if question.function.variables:
        shown = ", ".join(f"{row.qualified_name} ({row.source_type}{', constant' if row.constant else ''})"
                          for row in question.function.variables)
        yield ("The code uses storage that exists for the whole run. It may hold anything, also undefined bytes, "
               f"wherever no precondition rules it out: {shown}.")
    if question.foreign:
        shown = ", ".join(f"{row.qualified_name} ({row.source_type})" for row in question.foreign)
        yield (f"The conditions also name storage that the code does not use by name: {shown}. A pointer may lead there. It "
               "may hold anything, wherever no precondition rules it out.")
    if question.errno:
        yield ("errno is 4 bytes that hold some number and are separate from every variable and constant. Every function "
               "outside the model may change it. No function that the model has a rule for changes it there.")
    for library in question.libraries:
        yield library.reading()
    for outside in question.outside:
        yield from outside.reading()
    places = {term: f"precondition {number}" for number, (_, term) in enumerate(question.preconditions, 1)}
    for table in question.elsewhere:
        yield from table.reading(
            question.function.qualified_name, _and(dict.fromkeys(
                row.symbol for row in question.outside if row.assumption_id in table.described)),
            "; ".join(f"{names[item]}, which is {places[term]}" if term in places else
                      f"{names[item]}, here: {say(term)}. In the exact notation: {show(term)}" for item, term in table.keeps))
    known, disputed = assumption_index(contract, manifest), proposition.disputed_assumption_ids
    calls = {row.assumption_id: f"enters the statement only as what is assumed about calls to {row.symbol}"
             for row in question.outside}
    calls |= {item: "enters the statement only as something that such calls keep true" for row in question.elsewhere
              for item, _ in row.keeps}
    calls |= {row.assumption_id: "enters the statement only as what calls change elsewhere" for row in question.elsewhere}
    if question.stops:
        calls |= {row.assumption_id: "enters the statement as a place where the program may stop"
                  for row in manifest.generated_assumptions if stop_name(row.assumption_id, row.statement)}
        calls |= {row.assumption_id: f"{calls[row.assumption_id]} and as a place where the program may stop"
                  for row in question.outside if row.ends}
    for item, name in names.items():
        if item in others:
            continue
        assumption = known[item]
        users = [str(number) for number, (need, _) in enumerate(question.preconditions, 1)
                 if item in need.assumption_ids]
        role = (f"enters the statement only as precondition {', '.join(users)}" if users else
                calls.get(item, "is not written in the statement, and a decision relies on it"))
        text = (f" Its own formal text is {assumption.lean_expr}."
                if assumption.lean_expr is not None else "")
        dispute = " THE FINDING DISPUTES IT." if item in disputed else ""
        yield (f"{name.capitalize()} ({assumption.kind.value.replace('_', ' ')}, guaranteed by "
               f"{assumption.guarantor_detail}): {assumption.statement} It {role}.{text}{dispute}")
    yield f"The model {question.module} does what the compiled code does. That is checked separately."


def _left_out(question: Question, proposition: FrozenProposition, claim: Claim, contract: ComponentContract,
              manifest: ModelManifest, unset: bool) -> Iterator[str]:
    function = question.function
    ends = "a stop of the program anywhere else" if question.stops else "an abort"
    ends = f"{ends} and anything" if question.may_throw else f"an exception, {ends} and anything"
    yield (f"{_sentence(ends).removesuffix('.')} the model cannot express make the statement false. A false statement "
           "therefore confirms the finding only if the counterexample shows the failure the finding reports.")
    if question.may_throw:
        yield ("What callers do with an exception: whether any of them catches it, what they do then, and whether it "
               "ends the program.")
    if question.stops:
        yield (f"What happens in {_and(name for name, _ in question.stops)} before the program is gone, such as "
               "writing a log or running handlers, whether what is passed there is valid, and what a stop means for "
               "users, for other programs and for data that was not saved.")
        if replaced := [row.symbol for row in question.outside if row.ends]:
            yield f"What takes the place of the program in {_and(dict.fromkeys(replaced))}, if anything, and what that does."
    yield (f"Calls to {function.qualified_name} that break a precondition above, and calls to other functions, "
           "including direct calls to functions that it also uses.")
    if null := ruled_out(term for _, term in question.preconditions if term is not None):
        yield (f"Calls in which {null[0] if len(null) == 1 else 'one of these pointers'} is null, even with a size of 0"
               f"{'' if len(null) == 1 else ': ' + ', '.join(null)}. A precondition above is false then.")
    if question.outside:
        yield (f"What {_symbols(question)} may do outside the program's memory, such as to "
               "files, the network or a clock. Whether the assumptions about this are true, also for code that calls "
               "back into the program or keeps a pointer for later, is checked separately.")
        if question.template is PropertyTemplate.BOUNDED_OUTPUT:
            yield (f"Memory that {_symbols(question)} may use and release again before the call ends. If the finding is about "
                   "how much memory is used, a proof does not dismiss it.")
    if releasing := dict.fromkeys(row.symbol for row in question.outside if row.releases is not None):
        yield (f"Whether an object that {_and(releasing)} releases came from the function that belongs to this one is not "
               "checked. The statement does not answer a finding about that, whatever words the finding uses for it.")
    late = [row for row in function.variables if not row.constant and row.declared_const is not False]
    if known := [row.qualified_name for row in late if row.declared_const]:
        yield (f"Whether something writes to {_and(known)} after {'it was' if len(known) == 1 else 'they were'} set up. C++ "
               "declares that const, and the program sets it up while it runs, so the model takes it for an ordinary variable "
               "and does not report such a write. The statement does not answer a finding about that.")
    if other := [row.qualified_name for row in late if row.declared_const is None]:
        yield (f"Whether {_and(other)} {'is' if len(other) == 1 else 'are'} declared const. The build does not record it, and "
               "the model does not report a write to such a variable.")
    if not {item for row in manifest.closure(function.function_id) for item in row.assumption_ids}.isdisjoint(_LATER):
        yield ("What this code registers to run when the program or a thread ends, such as the destructors of static "
               "objects. The model leaves all of that out, so the statement does not answer a finding about it.")
    yield from _handed_on(question, unset and question.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR)
    yield "Other threads, signals, timing, and undefined behaviour that the model does not check for."
    yield ("Whether memory, files, connections and other objects are released again, also after an error or an exception. "
           "The statement does not answer a finding about that.")
    yield ("Whether a lock is held too long, not released, taken twice or in a different order, and whether something waits "
           "for what never comes. A function outside the model counts as one that returns.")
    yield ("How long a call takes and how much memory or other resources it uses"
           + (", apart from the property above" if question.template is PropertyTemplate.BOUNDED_OUTPUT else "")
           + ". The statement only says that every allowed call ends.")
    if question.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        yield "Results that are wrong but well defined, such as an unsigned number that wrapped around."
    elif question.template is PropertyTemplate.POSTCONDITION:
        yield "Every other effect of the call, and whether the property is the right one to ask for."
    elif question.template is PropertyTemplate.GUARDED_EFFECT:
        yield ("Every other effect of the call, and whether the guard is the right check. Another way to reach the "
               "same outcome through a different function is not covered.")
    else:
        yield "Memory kept from earlier calls, and what many calls use together."
    covered = manifest.closure(function.function_id)
    yield f"Code outside these functions: {', '.join(sorted({row.qualified_name for row in covered}))}."
    for place in claim.locations:
        if not _holding(place, covered):
            yield f"The finding also names {place.path}:{place.start_line}, which is not inside any of these functions."
    for row in contract.exclusions:
        yield f"The contract excludes {row.subject}: {row.reason}"


def _unseen_accesses(question: Question, claimed: bool, past_end: bool) -> Iterator[str]:
    if claimed:
        for text in unseen(question, only_past_end=past_end):
            yield (f"ACCESSES THAT LEAVE AN ARRAY OR A MEMBER BUT STAY INSIDE THE OBJECT AROUND IT. {text} The finding could "
                   "be about such an access, so the statement cannot dismiss it.")
    elif question.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        for text in unseen(question, only_past_end=False):
            yield f"Accesses that leave an array or a member but stay inside the object around it. {text}"


def _smaller_limits(question: Question, claim: Claim, kinds: Collection[ModelErrorKind], leaves_array: bool,
                    manifest: ModelManifest, failure: str | None) -> Iterator[str]:
    is_open = question.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR
    if (text := open_elements(question.function)) is not None:
        if leaves_array and not leaves_the_whole(claim, failure):
            yield (f"ACCESSES THAT LEAVE ONE ELEMENT OF AN ARRAY BUT STAY IN THE ARRAY. {text} The finding could be about such an "
                   "access, so the statement cannot dismiss it.")
        elif is_open:
            yield f"Accesses that leave one element of an array but stay in the array. {text}"
    for text in beyond_use(question, claim, manifest, failure, kinds) if leaves_array and is_open else ():
        yield (f"ACCESSES TO A PART OF AN ARRAY OR BLOCK THAT IS NOT IN USE. {text} The finding could be about such an access, so "
               "the statement cannot dismiss it.")


def _absent_elements(question: Question, claim: Claim, kinds: Collection[ModelErrorKind], manifest: ModelManifest,
                     failure: str | None) -> Iterator[str]:
    if question.template is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        return
    if (why := why_absent(claim, kinds, question.function, manifest, failure)) is not None:
        yield f"READS OF AN ELEMENT THAT A CONTAINER DOES NOT HAVE. {why[0].upper()}{why[1:]} The statement cannot dismiss that."
    elif (text := reads_absent(question.function, manifest)) is not None:
        yield f"Reads of an element that a container does not have. {text}"


SAY_SET = "Its clause 'requires' can say so, for example with initialized(...)"


def unset_can_leave(question: Question) -> Iterator[tuple[str | None, str]]:
    """How data that was never set can leave the call although nothing undefined happens in it.

    First comes the name of what the contract says about an outside function that gets the data. Its clause ``requires``
    could say that the data is set. The name is None for the ways to the caller, which no contract can close.
    """
    name = question.function.qualified_name
    for row in question.outside:
        if row.unclear:
            yield row.assumption_id, (
                f"{name} can pass data on through {' and '.join(row.unclear)} of {row.symbol}, which is outside the model, "
                "and the contract does not say whether the data there has to be set.")
    if ways := _to_caller(question):
        yield None, f"{name} can hand memory to its caller through {' or '.join(ways)}."


def _to_caller(question: Question) -> list[str]:
    return [text for _, text in question.ways_out] + ["an exception"] * question.may_throw


def _unseen_unset(question: Question) -> Iterator[str]:
    ways = [text for _, text in unset_can_leave(question)]
    if ways and question.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        yield (f"DATA THAT WAS NEVER SET AND LEAVES THE CALL. {' '.join(ways)} The model reports such data only where it is "
               "used, not where it is copied, and it counts bytes that an earlier use left there as set. The finding could be "
               "about data that leaves, so the statement cannot dismiss it. Returning it as a plain number counts as a use. If "
               "the finding is about a use in this call, a call that shows the use still confirms it.")


def _handed_on(question: Question, said_before: bool) -> Iterator[str]:
    """``said_before`` when ``_unseen_unset`` already names the ways."""
    ways = _to_caller(question)
    if not ways:
        return
    named = question.claimed is not None and any(
        row.op == "fact" and row.name == "initialized" and not row.before for row in question.claimed.walk())
    said = None if question.claimed is None else set_in_result(question.claimed)
    named = [*["the bytes that the property calls initialized"] * named,
             *["the members of the result that it says have a value"] * (said is not None)]
    if not said_before:
        yield (f"Whether the call hands data that was never set to its caller, through {' or '.join(ways)}"
               f"{f', except for {_and(named)}' if named else ''}. The model reports such "
               "data only where it is used, not where it is copied, and it counts bytes that an earlier use left there as "
               f"set. So the statement does not answer a finding about {'other bytes' if named else 'that'}, whatever words "
               "the finding uses.")
    for layout in question.function.registers if said is not None else ():
        for union in (False, True):
            if layout.parameter is None and (left := [called(row, layout) for row in layout.members
                                                      if row.variant == union and not_in(row, said)]):
                yield (f"Whether {_and(left)} of the result {'has' if len(left) == 1 else 'have'} a value. Nothing is claimed "
                       "about that" + (", because a part of a union that is not in use has none." if union else "."))
    given = {name for name, _ in question.ways_out}
    if inputs := [name for name, kind in question.parameters if kind == "Ptr" and name not in given]:
        yield (f"Whether the call changes what {_and(inputs)} points to. The source only lets it read there, so it is "
               "not listed as a way to hand data on.")


_UNSIGNED = re.compile(r"\b(unsigned|size_t|uint\w*_t|uintptr_t|u?char8_t|u8|u16|u32|u64)\b")
_SIGNED = re.compile(r"\b(signed|int|short|long|ssize_t|ptrdiff_t|int\w*_t|i8|i16|i32|i64)\b")


def _sets_errno(function_id: str, manifest: ModelManifest) -> list[str]:
    """The functions with a rule in the model that may set ``errno`` when they run, although no rule does."""
    ids = {without_type(item) for row in manifest.closure(function_id) for item in row.assumption_ids}
    found = sorted(item.removeprefix("library:") for item in ids if item.startswith("library:"))
    return [*dict.fromkeys("functions of std::string" if _STRING.match(name) else _NEW.get(name, name)
                           for name in found if name not in LEAVES_ERRNO)]


def _warnings(question: Question, proposition: FrozenProposition, unset: bool, leaves_array: bool,
              manifest: ModelManifest) -> Iterator[str]:
    claimed = question.claimed
    sources = {row.name: row.source_type for row in question.inputs}
    sources |= {f"{layout.parameter or 'result'}.{row.name}": row.source_type
                for layout in question.function.registers for row in layout.members}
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
        name = inner.name if inner.op == "parameter" else show(inner)
        source = sources[name]
        actual = "unsigned" if _UNSIGNED.search(source) else "signed" if _SIGNED.search(source) else None
        if actual is not None and actual != row.op:
            yield f"{name} is {actual} in the source ({source}) but is read as {row.op}."
    for term in question.allowed:
        for row in conclusions(term):
            if row.op == "=" and any(side.op == "number" for side in row.args) and any(
                    item.op in ("parameter", "variable") for item in row.walk()):
                yield f"A precondition allows only one value: {show(row)}.{_each(row)}"
    if leaves_array and promises_bytes(question):
        yield ("Where a condition says how many bytes a pointer leads to, they have to end where the array, member or object "
               "ends that the pointer is for. The code cannot check this. If a condition also counts bytes behind that, the "
               "model does not report an access there, and the statement could be true although the finding is real.")
    for outside in question.outside:
        yield from outside.warnings(unset)
    if question.errno and (setting := _sets_errno(question.function.function_id, manifest)):
        yield (f"The model takes it that {_and(setting)} never set{'s' * (len(setting) == 1)} errno. The real code can, for "
               "example when there is no memory left. If errno is read after such a call, the statement could be true although "
               "the finding is.")
    if question.allocations_succeed:
        yield "Failures that need memory to run out are assumed away."
    if question.may_throw:
        yield ("Throwing an exception counts as handling the input properly. If the finding is about the exception "
               "itself, or about a crash, a failed assertion or a denial of service that one causes, this statement "
               "does not answer it.")
        yield from _unchecked(question, "it throws")
    if question.stops:
        yield ("Stopping the program counts as avoiding the failure. If the finding is about a crash, a failed "
               "assertion, an unhandled exception, exhaustion or a denial of service, or if what it reports would "
               "itself only stop the program, this statement does not answer it.")
        described = {row.symbol for row in question.outside if row.ends}
        if never := [name for name, _ in question.stops if name not in described]:
            yield (f"That the whole program ends in {_and(never)} is assumed. The code only says that a call there never "
                   "returns. If it jumps back to an earlier call, or ends only a thread, the program runs on, and this "
                   "statement does not cover what follows.")
        if described:
            yield (f"That a call to {_and(sorted(described))} which does not return ends the program is what the "
                   "contract says. If the program can run on in another way, this statement does not cover it.")
        yield from _unchecked(question, "the program stops")
    if claimed is None:
        return
    asked = question.term("guard") if question.template is PropertyTemplate.GUARDED_EFFECT else claimed
    for row in dict.fromkeys(openings(asked)):
        if row.op == "chained":
            yield f"Nothing is claimed about any entry when {show(row.args[0], False)} is 0, in {show(row, False)}.{_each(row)}"
        elif row.op == "linked":
            yield (f"Nothing is claimed about any entry when {show(row.args[0], False)} is null, in {show(row, False)}."
                   + _each(row))
        elif row.op != "→":
            yield f"There is more than one way to meet {show(row, False)}. Each has to answer the finding.{_each(row)}"
        else:
            extra = "" if has_output(row.args[0]) else (
                " This is a condition on the input that no assumption stands behind.")
            yield f"Nothing is claimed when this is false: {show(row.args[0], False)}.{extra}{_each(row)}"
    if question.template is not PropertyTemplate.GUARDED_EFFECT and not has_input(claimed) and not any(
            row.name == "unchanged" for row in claimed.walk()):
        yield ("The property does not depend on any input. It answers the finding only if what the finding reports is "
               "wrong for every input.")
    if question.template is PropertyTemplate.BOUNDED_OUTPUT and has_input(question.term("bound")):
        yield "The limit depends on the input, so whoever controls the input also controls the limit."
    if question.template is PropertyTemplate.GUARDED_EFFECT:
        if has_input(question.term("effect")):
            yield "The effect depends on the input, so the same outcome for other input is not covered."
        yield ("Only one outcome and one check are covered. Compare both with the finding: the effect has to include "
               "every way this function can grant what the finding is about.")


def _each(term: Term) -> str:
    return "".join(f" Here {row.name} is any number from 0 to {row.high}." if row.high is not None else
                   f" Here {row.name} is any {'entry of the list' if row.sort is Sort.POINTER else 'number'} that the "
                   "condition around it is about."
                   for row in sorted(indices(term), key=lambda row: row.name))


def _unchecked(question: Question, when: str) -> Iterator[str]:
    left = question.unreturned
    if question.template is PropertyTemplate.POSTCONDITION and reads_memory_after(question.term("ensures")):
        yield f"What the call had already changed in memory is not checked when {when}."
    if question.template is PropertyTemplate.BOUNDED_OUTPUT and left is None:
        yield f"The amount is the returned value, so what the call has used is not checked when {when}."
    if question.template is PropertyTemplate.GUARDED_EFFECT and left != question.claimed:
        yield (f"{'The' if left is None else 'Part of the'} effect is about the returned value and is not checked when "
               f"{when}. If the call can grant the same thing by changing memory before that, the effect has to include "
               "it.")


_CALLERS = (DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM)
_PRESENT = ("readable", "writable", "initialized", "plain")


def _gaps(question: Question, proposition: FrozenProposition, contract: ComponentContract,
          manifest: ModelManifest) -> Iterator[str]:
    function = question.function
    present = {item.name for term in question.allowed for row in required_each(term)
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
