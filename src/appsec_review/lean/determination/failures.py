"""What kind of failure a finding reports, where no rule says it.

Two agents name the kinds independently: the author of the statement, and the checking agent, which sees only
the finding. A statement may answer the finding only if it covers every kind that either of them names. So a
kind that no statement covers stops the finding, whoever names it.

Every statement also fails for undefined behaviour, a call that never ends, and a stop or an exception that it
does not allow. These kinds are therefore covered whatever else the statement says. ``no_undefined_behavior``
covers nothing else, so it can only answer a finding that reports nothing else.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable
from types import MappingProxyType

from .blind_spots import failure_of, hint_of, rule_of
from .claims import Claim
from .proposition import Property
from .render import NotRendered
from .unmodeled import RULES_NOT_MODELED, Unmodeled
from .vocabulary import FailureClass as F
from .vocabulary import ModelErrorKind as E
from .vocabulary import PropertyTemplate as T
from .vocabulary import RunEnding as X
from .vocabulary import UndecidedReason as R

# What both agents read about each kind, in an order that does not show which kinds a statement can cover.
MEANINGS = MappingProxyType(dict(sorted({
    F.OUT_OF_BOUNDS: "Memory outside the buffer or object that is meant is read or written, or a pointer is moved out of it.",
    F.NULL_POINTER: "A null pointer is used to read, write or call something.",
    F.RELEASED_MEMORY: "Memory is used after it was released or after its scope ended, released twice, or released in a "
                       "way that does not fit where it came from.",
    F.UNSET_DATA: "A value is used, returned or sent that the program never set.",
    F.UNDEFINED_OPERATION: "A signed number overflows, a number is divided by zero or shifted by too many bits, a "
                           "floating-point number is converted to an integer type that cannot hold it, an address has the "
                           "wrong alignment, or a function that has to return a value ends without one.",
    F.INVALID_CALL: "A library function gets arguments that it does not accept, for example a format text that does not fit "
                    "the values or that comes from input.",
    F.ENDLESS_LOOP: "A loop never ends.",
    F.PROGRAM_STOPS: "The program ends although it should go on: by a failed assertion, an abort, an exception that nothing "
                     "handles, or a crash whose cause the text does not say.",
    F.WRONG_VALUE: "A function returns, stores or sends another value than the right one, for example a number that lost bits "
                   "or data left over from an earlier use.",
    F.CHECK_BYPASSED: "Input gets past a check that is in the code and should have stopped it.",
    F.OVER_LIMIT: "A single call produces, stores or allocates more than a limit allows.",
    F.RESOURCE_NOT_RELEASED: "Memory, a file, a lock or something else is not given back when it is no longer needed.",
    F.CONCURRENCY: "Threads, processes or signal handlers interfere with each other or wait for each other.",
    F.EXHAUSTION: "Time, memory, stack space or another resource is used up, by one costly call or by many.",
    F.INJECTION: "Input becomes part of a command, query, path, address, page or script and changes what it does.",
    F.ACCESS_POLICY: "Someone can see or do something without the right to, because the code does not ask who they are or "
                     "what they may do.",
    F.WEAK_PROTECTION: "A password, key, random number or signature can be guessed or forged, because the method is weak or "
                       "the secret is fixed in the code.",
    F.DISCLOSURE: "Private data reaches someone who must not have it, or a log or an error message.",
    F.SEVERAL_CALLS: "Each message or call is fine by itself, but several together are not, for example the same message "
                     "accepted twice.",
    F.OTHER: "Any other failure, for example an object that is used as a type that it does not have, a function that is "
             "called through a pointer to another type of function, or a write to an object that was declared const.",
}.items())))
HOW_TO_NAME = (
    "Name every kind of failure that the text reports. If events follow from each other, name the first one that is "
    "already a failure by itself. Leave out what only causes it, such as a missing check or a number that wraps around "
    "before it is used as a size. Leave out what only follows from it, such as a crash, code execution, or data that "
    "leaks because too much is read. If it is unclear whether something only follows, name it too. If the text reports "
    "no failure at all, name none.")

# The faults with which the model shows a kind. No fault shows an endless loop or a stop.
_FAULTS = MappingProxyType({
    F.OUT_OF_BOUNDS: frozenset({E.OUT_OF_BOUNDS_READ, E.OUT_OF_BOUNDS_WRITE, E.INVALID_POINTER_ARITHMETIC}),
    F.NULL_POINTER: frozenset({E.NULL_DEREFERENCE}),
    F.RELEASED_MEMORY: frozenset({E.DANGLING_POINTER, E.INVALID_FREE}),
    F.UNSET_DATA: frozenset({E.UNINITIALIZED_READ}),
    F.UNDEFINED_OPERATION: frozenset({
        E.SIGNED_OVERFLOW, E.DIVISION_BY_ZERO, E.INVALID_SHIFT, E.INVALID_CONVERSION, E.MISALIGNED_ACCESS,
        E.UNREACHABLE_EXECUTED}),
    F.INVALID_CALL: frozenset({E.CALLEE_PRECONDITION}),
    F.ENDLESS_LOOP: frozenset(),
    F.PROGRAM_STOPS: frozenset(),
})
# How else a call that shows a kind can end. Where the rule of a claim says it, nothing else counts.
_ENDINGS = MappingProxyType({
    F.ENDLESS_LOOP: (X.NEVER_ENDS,),
    F.PROGRAM_STOPS: (X.ABORTS, X.THROWS),
})
_RULE_ENDINGS = MappingProxyType({
    "CWE-835": (X.NEVER_ENDS,), "CWE-617": (X.ABORTS,), "CWE-248": (X.THROWS,),
})
# Kinds that need a statement of their own. Those in neither table have none.
_TEMPLATES = MappingProxyType({
    F.WRONG_VALUE: frozenset({T.POSTCONDITION}),
    F.CHECK_BYPASSED: frozenset({T.GUARDED_EFFECT, T.POSTCONDITION}),
    F.OVER_LIMIT: frozenset({T.BOUNDED_OUTPUT}),
})
_REASONS = MappingProxyType({
    F.RESOURCE_NOT_RELEASED: R.RELEASE_NOT_MODELED, F.CONCURRENCY: R.CONCURRENCY_NOT_MODELED,
    F.EXHAUSTION: R.COST_NOT_MODELED,
})

_POLICY = "whether an access should have been allowed is a policy that the code does not state"
_ONE_CALL = "a statement covers what one call does, and this is about what many calls add up to"
NOT_HONEST = MappingProxyType({
    **dict.fromkeys(("CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863"), _POLICY),
    "CWE-306": "a missing check has no expression in the code, and which operations need one is a policy",
    "CWE-294": "a replay takes two calls, and a statement covers one",
    "CWE-400": _ONE_CALL,
    "CWE-770": _ONE_CALL,
})
# CWEs that say clearly that no statement covers what they are about, whatever the agents answer. Those about
# leaks, other threads and cost are in ``unmodeled``.
NOT_COVERED = MappingProxyType({f"CWE-{number}": kind for kind, numbers in {
    F.INJECTION: (22, 23, 36, 59, 73, 74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 98, 113, 117, 601, 611, 643, 652,
                  917, 918, 943, 1236, 1336),
    F.ACCESS_POLICY: (250, 266, 267, 268, 269, 270, 271, 272, 273, 276, 277, 278, 279, 282, 286, 288, 425, 732),
    F.WEAK_PROTECTION: (256, 257, 259, 260, 261, 311, 321, 326, 327, 328, 329, 330, 331, 334, 335, 336, 337, 338, 340, 521,
                        547, 757, 759, 760, 780, 798, 916, 1240, 1241),
    F.DISCLOSURE: (209, 210, 211, 312, 313, 314, 315, 316, 319, 359, 497, 522, 523, 532, 538, 548),
    F.SEVERAL_CALLS: (307, 384, 799, 837),
    F.EXHAUSTION: (410, 730, 774, 776, 779),
}.items() for number in numbers})


def needs_classes(claim: Claim) -> bool:
    """Whether the two agents have to say what kind of failure the claim reports.

    An alert is judged by its rule alone. An unlisted one stays without an answer, because its place is often
    not where the fault happens.
    """
    rule = rule_of(claim)
    return claim.alert is None and failure_of(claim) is None and not (
        rule in NOT_HONEST or rule in NOT_COVERED or rule in RULES_NOT_MODELED)


def faults_of(kinds: Iterable[F]) -> frozenset[E]:
    """Every fault that can show one of these kinds."""
    return frozenset(fault for kind in kinds for fault in _FAULTS.get(kind, ()))


def endings_of(claim: Claim, kinds: Collection[F]) -> tuple[X, ...]:
    """How a call can end that shows the claimed failure without a fault, by the rule or else by these kinds."""
    return _RULE_ENDINGS.get(rule_of(claim) or "") or tuple(sorted({
        ending for kind in kinds for ending in _ENDINGS.get(kind, ())}))


def templates_covering(claim: Claim, kinds: Collection[F]) -> tuple[T, ...]:
    """The templates whose statement covers all of these kinds, and that the claim's rule allows if it has one."""
    if not kinds or not all(kind in _FAULTS or kind in _TEMPLATES for kind in kinds):
        return ()
    own, hint = [_TEMPLATES[kind] for kind in kinds if kind in _TEMPLATES], hint_of(claim)
    if own:
        found = frozenset(T).intersection(*own)
    elif hint is not None:
        found = frozenset(T)
    else:
        found = frozenset({T.NO_UNDEFINED_BEHAVIOR, *((T.POSTCONDITION,) if F.UNSET_DATA in kinds else ())})
    return tuple(row for row in T if row in found and (hint is None or row in hint.templates))


def beyond(claim: Claim, kinds: Collection[F]) -> Unmodeled | None:
    """Why no statement answers a claim that reports these kinds, however it is written. None if one can."""
    for kind in sorted(kinds):
        if kind not in _FAULTS and kind not in _TEMPLATES:
            return Unmodeled(_REASONS.get(kind, R.FAILURE_NOT_COVERED),
                             f"the finding is about {kind.value}, and no statement covers that")
    if kinds and not templates_covering(claim, kinds):
        return Unmodeled(R.FAILURE_NOT_COVERED, f"no statement covers {_listed(kinds)}" + (
            " together" if hint_of(claim) is None else f" and fits {rule_of(claim)}"))
    return None


def check_classes(claim: Claim, kinds: Collection[F]) -> None:
    """Raises ``NotRendered`` if no statement can answer a claim that reports these kinds."""
    if found := beyond(claim, kinds):
        raise NotRendered(found.reason, found.text)


def why_not_covered(claim: Claim, chosen: Property, faults: Collection[E], author: Collection[F],
                    reader: Collection[F] | None = None) -> Unmodeled | None:
    """Why the statement does not answer everything that the finding reports, or None.

    ``author`` is what the author of the statement named, ``reader`` what the checking agent named from the
    finding alone. Without ``reader`` only the author's answer is checked, which is not enough for a decision.
    """
    if not needs_classes(claim):
        return None
    for who, kinds in (("the author", author), ("the checking agent", reader)):
        if kinds is not None and not kinds:
            return Unmodeled(R.NO_CLAIMED_FAILURE, f"{who} finds no failure in the text of the finding")
    named, shared = {*author, *(reader or ())}, {*author}.intersection(author if reader is None else reader)
    if found := beyond(claim, named):
        return found
    if not shared:
        return Unmodeled(R.FAILURE_CLASS_NOT_CONFIRMED, f"the author reads {_listed(author)} in the finding, "
                                                        f"and the checking agent {_listed(reader or ())}")
    why = _misfit(claim, chosen, faults, named, shared)
    return None if why is None else Unmodeled(
        R.PROPERTY_NOT_EXPRESSIBLE if reader is None else R.FAILURE_NOT_COVERED, why)


def _misfit(claim: Claim, chosen: Property, faults: Collection[E], named: Collection[F],
            shared: Collection[F]) -> str | None:
    allowed, hint = templates_covering(claim, named), hint_of(claim)
    if chosen.template not in allowed:
        return (f"{chosen.template.value} does not cover {_listed(named)}; use "
                + " or ".join(row.value for row in allowed))
    if F.PROGRAM_STOPS in named and (chosen.may_throw or chosen.may_abort):
        return (f"the finding is about {F.PROGRAM_STOPS.value}, and the statement accepts "
                + ("an exception" if chosen.may_throw else "that the program stops"))
    if other := sorted({*faults} - faults_of(shared) - {*(() if hint is None else hint.error_kinds)}):
        return f"{', '.join(other)} is not what {_listed(shared)} means"
    # Unset data can also show as a value that the call hands out. Every other kind with faults shows only as one.
    by_result = chosen.template is not T.NO_UNDEFINED_BEHAVIOR and confirmed_by_result(claim, shared)
    if not faults and (silent := [kind for kind in shared if faults_of((kind,)) and not (
            by_result and kind is F.UNSET_DATA)]):
        return f"claimed_error_kinds has to name the fault that {_listed(silent)} means here"
    return None


def confirmed_by_result(claim: Claim, shared: Collection[F]) -> bool:
    """Whether a call that returned without a fault can show the claimed failure, because the statement is false then.

    A statement can say more than the finding does. If the finding reports only faults, or its rule says how the
    call ends, a wrong result shows something else. ``endings_of`` decides about calls that did not return.
    """
    return rule_of(claim) not in _RULE_ENDINGS and (
        not needs_classes(claim) or any(kind in _TEMPLATES or kind is F.UNSET_DATA for kind in shared))


def _listed(kinds: Iterable[F]) -> str:
    return " and ".join(sorted(kind.value for kind in kinds))
