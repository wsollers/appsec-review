"""Which property templates could express a CodeQL rule or a CWE.

The tables only suggest. A rule is listed under ``no_undefined_behavior`` only when its alert
location is the operation that would be undefined. Rules about a fault that happens elsewhere, for
example an allocation that is too small, are left out: proving the flagged function safe would not
answer them. Rules about wraparound are listed as postconditions because unsigned wraparound and
narrowing are defined behaviour and a proof of no undefined behaviour would dismiss them wrongly.

Rules about a wrong format or a wrong argument name only ``callee_precondition``: the model reports a call that
breaks the ``format`` clause of a description that way. An endless loop, a failed assertion and an exception that
nothing handles are no faults of the model, so what counts for them is how the call ends. A proof of no undefined
behaviour rules out all three. No run shows that a call never ends, so an endless loop can only be dismissed.
"""
from __future__ import annotations

from types import MappingProxyType

from .claims import PropertyHint
from .vocabulary import ModelErrorKind as E
from .vocabulary import PropertyTemplate as T

_READ, _WRITE = (E.OUT_OF_BOUNDS_READ,), (E.OUT_OF_BOUNDS_WRITE,)
_ACCESS = (*_READ, *_WRITE)
_LIFETIME = (E.DANGLING_POINTER,)
_NULL = (E.NULL_DEREFERENCE,)
_UNINITIALIZED = (E.UNINITIALIZED_READ,)
_UB, _POST, _GUARD, _BOUND = ((T.NO_UNDEFINED_BEHAVIOR,), (T.POSTCONDITION,), (T.GUARDED_EFFECT,),
                              (T.BOUNDED_OUTPUT,))

CODEQL_RULES = MappingProxyType({
    **{f"cpp/{rule}": (_UB, _WRITE) for rule in (
        "bad-strncpy-size", "badly-bounded-write", "dangerous-function-overflow", "overflow-destination",
        "overrun-write", "overrunning-write", "overrunning-write-with-float", "unbounded-write",
        "unsafe-strcat", "unsafe-strncat", "very-likely-overrunning-write",
    )},
    **{f"cpp/{rule}": (_UB, _ACCESS) for rule in (
        "access-memory-location-after-end-buffer-strlen", "constant-array-overflow", "invalid-pointer-deref",
        "network-to-host-function-as-array-bound", "off-by-one-array-access", "offset-use-before-range-check",
        "overflow-buffer", "static-buffer-overflow", "unclear-array-index-validation",
    )},
    **{f"cpp/{rule}": (_UB, _LIFETIME) for rule in (
        "iterator-to-expired-container", "use-after-expired-lifetime", "use-after-free",
        "use-of-string-after-lifetime-ends", "use-of-unique-pointer-after-lifetime-ends",
        "using-expired-stack-address",
    )},
    "cpp/double-free": (_UB, (E.INVALID_FREE,)),
    **{f"cpp/{rule}": (_UB, _NULL) for rule in ("inconsistent-null-check", "missing-null-test")},
    **{f"cpp/{rule}": (_UB, _UNINITIALIZED) for rule in (
        "conditionally-uninitialized-variable", "uninitialized-local")},
    "cpp/signed-overflow-check": (_UB, (E.SIGNED_OVERFLOW,)),
    "cpp/pointer-overflow-check": (_UB, (E.INVALID_POINTER_ARITHMETIC,)),
    "cpp/divide-by-zero-using-return-value": (_UB, (E.DIVISION_BY_ZERO,)),
    **{f"cpp/{rule}": (_POST, ()) for rule in (
        "arithmetic-with-extreme-values", "bad-addition-overflow-check", "integer-multiplication-cast-to-long",
        "integer-overflow-tainted", "tainted-arithmetic", "uncontrolled-arithmetic",
    )},
    **{f"cpp/{rule}": (_BOUND, ()) for rule in ("data-decompression-bomb", "uncontrolled-allocation-size")},
})

CWE_HINTS = MappingProxyType({
    **{f"CWE-{number}": (_UB, _READ) for number in (125, 126, 127)},
    **{f"CWE-{number}": (_UB, _WRITE) for number in (120, 121, 122, 124, 787)},
    **{f"CWE-{number}": (_UB, _ACCESS) for number in (119, 129, 193, 788, 805)},
    **{f"CWE-{number}": (_UB, _LIFETIME) for number in (416, 825)},
    "CWE-415": (_UB, (E.INVALID_FREE,)),
    "CWE-476": (_UB, _NULL),
    **{f"CWE-{number}": (_UB, _UNINITIALIZED) for number in (457, 824, 908)},
    "CWE-369": (_UB, (E.DIVISION_BY_ZERO,)),
    **{f"CWE-{number}": (_UB, (E.CALLEE_PRECONDITION,)) for number in (134, 685, 686, 688)},
    **{f"CWE-{number}": (_UB, ()) for number in (248, 617, 835)},
    "CWE-190": ((T.NO_UNDEFINED_BEHAVIOR, T.POSTCONDITION), (E.SIGNED_OVERFLOW,)),
    **{f"CWE-{number}": (_POST, ()) for number in (20, 191, 197, 347, 681, 682)},
    **{f"CWE-{number}": (_GUARD, ()) for number in (284, 285, 287, 294, 306, 345, 639, 862, 863)},
    **{f"CWE-{number}": (_BOUND, ()) for number in (400, 409, 770, 789)},
})


def hint_for(rule_id: str | None, cwe: str | None) -> PropertyHint | None:
    """An alert is judged by its rule alone, so an unlisted rule is never guessed from its CWE."""
    if rule_id is not None:
        found, basis = CODEQL_RULES.get(rule_id), f"CodeQL rule {rule_id}"
    else:
        found, basis = CWE_HINTS.get(cwe or ""), f"{cwe}"
    return None if found is None else PropertyHint(found[0], found[1], basis)
