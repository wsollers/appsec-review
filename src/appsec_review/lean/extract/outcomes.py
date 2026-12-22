"""What the outcomes of a generated model mean in the shared record formats."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from functools import cache

from appsec_review.lean.determination.vocabulary import ModelErrorKind as Kind
from appsec_review.lean.determination.vocabulary import NotModeledReason as Reason

#: Lean ``UB`` constructor to the error kinds it can stand for. An index check fails before the
#: access, so it cannot say whether a read or a write would follow.
ERROR_KINDS: dict[str, frozenset[Kind]] = {
    name: frozenset(kinds)
    for name, kinds in {
        "oobRead": (Kind.OUT_OF_BOUNDS_READ,),
        "oobWrite": (Kind.OUT_OF_BOUNDS_WRITE,),
        "writeConst": (Kind.OUT_OF_BOUNDS_WRITE,),
        "indexOob": (Kind.OUT_OF_BOUNDS_READ, Kind.OUT_OF_BOUNDS_WRITE),
        "subobjectOob": (Kind.OUT_OF_BOUNDS_READ, Kind.OUT_OF_BOUNDS_WRITE),
        "nullDeref": (Kind.NULL_DEREFERENCE,),
        "useAfterFree": (Kind.DANGLING_POINTER,),
        "useAfterScope": (Kind.DANGLING_POINTER,),
        "badFree": (Kind.INVALID_FREE,),
        "doubleFree": (Kind.INVALID_FREE,),
        "freeMismatch": (Kind.INVALID_FREE,),
        "uninitRead": (Kind.UNINITIALIZED_READ,),
        "misaligned": (Kind.MISALIGNED_ACCESS,),
        "signedOverflow": (Kind.SIGNED_OVERFLOW,),
        "divOverflow": (Kind.SIGNED_OVERFLOW,),
        "divByZero": (Kind.DIVISION_BY_ZERO,),
        "shiftAmount": (Kind.INVALID_SHIFT,),
        "shiftBase": (Kind.INVALID_SHIFT,),
        "badBool": (Kind.INVALID_CONVERSION,),
        "badEnum": (Kind.INVALID_CONVERSION,),
        "floatCast": (Kind.INVALID_CONVERSION,),
        "nullArith": (Kind.INVALID_POINTER_ARITHMETIC,),
        "ptrArith": (Kind.INVALID_POINTER_ARITHMETIC,),
        "ptrCompare": (Kind.INVALID_POINTER_ARITHMETIC,),
        "inexactDiv": (Kind.INVALID_POINTER_ARITHMETIC,),
        "unsignedWrapAssumed": (Kind.INVALID_POINTER_ARITHMETIC,),
        "missingReturn": (Kind.UNREACHABLE_EXECUTED,),
        "unreachable": (Kind.UNREACHABLE_EXECUTED,),
        "trap": (Kind.UNREACHABLE_EXECUTED,),
        "overlap": (Kind.CALLEE_PRECONDITION,),
        "nonnullArg": (Kind.CALLEE_PRECONDITION,),
        "libPrecondition": (Kind.CALLEE_PRECONDITION,),
    }.items()
}

#: Refused constructs that are not simply an instruction the translator lacks.
REFUSALS: dict[Reason, tuple[str, ...]] = {
    Reason.DEPENDS_ON_UNMODELED: ("call to a function that is not modeled",),
    Reason.UNBOUNDED_RECURSION: ("recursion",),
    Reason.FLOATING_POINT: ("floating point",),
    Reason.INDIRECT_CALL: ("indirect call",),
    Reason.INLINE_ASSEMBLY: ("inline assembly",),
    Reason.EXCEPTION_HANDLING: ("exception handler", "typed exception handler", "exception specification"),
    Reason.CONCURRENCY: ("atomic access", "thread-local variable"),
    Reason.SIZE_LIMIT: ("large constant table", "large stack object"),
    Reason.TRANSLATOR_FAILURE: ("compiled form that could not be read",),
    Reason.UNSUPPORTED_CALL: (
        "variadic function definition",
        "compiler intrinsic",
        "external function returning an aggregate",
        "aggregate passed to an external function",
        "declaration that disagrees with its contract",
        "function-local static with dynamic initialization",
        "call to a function with several different definitions",
        "format ",
    ),
    Reason.UNSUPPORTED_TYPE: (
        "value of type ",
        "index into ",
        "function pointer value",
        "aggregate load",
        "aggregate passed in registers with padding",
        "nested aggregate value",
        "indeterminate aggregate member",
        "bit-field",
    ),
}


def refusal_reason(construct: str) -> Reason:
    for reason, names in REFUSALS.items():
        if any(construct == n or (n.endswith(" ") and construct.startswith(n)) for n in names):
            return reason
    return Reason.UNSUPPORTED_INSTRUCTION


DEFINITION = re.compile(r"^(?:@\[[^\]]*\]\s*)?(?:(?:private|protected|partial|noncomputable)\s+)*(?:def|abbrev)\s+([\w.']+)", re.M)
TOP_LEVEL = re.compile(r"^(?=[^\s})\]|])", re.M)
NAMESPACE = re.compile(r"^(namespace|end)\s+([\w.]+)", re.M)
WORD = re.compile(r"(?<![\w.'])[A-Za-z_][\w']*(?:\.[A-Za-z_][\w']*)*")
CONSTRUCTOR = re.compile(r"(?:(?<![\w')])|\bUB)\.(\w+)\b")
OPEN = re.compile(r"^open +([\w. ]+)$", re.M)
FIELD = re.compile(r"\.([A-Za-z_][\w']*)")
#: Namespaces that hold rules rather than operations of a type, so ``x.f`` never means one of them.
RULE_SETS = {"Libc", "StdString", "Zlib", "Harness", "Wrong"}
COMMENT = re.compile(r"/-.*?-/|--[^\n]*", re.S)
ROOT = "CxxModel."


def _errors_named(text: str) -> set[str]:
    return {name for name in CONSTRUCTOR.findall(text) if name in ERROR_KINDS}


def library_errors(modules: Mapping[str, str]) -> dict[str, frozenset[str]]:
    """Every definition of the support library and the undefined behaviour its text can report.

    This reads the text and can only list too much. A name counts for every definition it could
    mean: one visible from the enclosing namespaces, or for ``x.f`` any ``f`` that belongs to a type.
    """
    own: dict[str, set[str]] = {}
    called: dict[str, set[str]] = {}
    for text in modules.values():
        inside: list[str] = []
        opened = [n for line in OPEN.findall(text) for n in line.split()]
        for part in TOP_LEVEL.split(COMMENT.sub("", text)):
            place = NAMESPACE.match(part)
            if place:
                if place[1] == "namespace":
                    inside.append(place[2])
                elif inside:
                    inside.pop()
            found = DEFINITION.match(part)
            if found:
                name = ".".join([*inside, found[1]])
                body = part[found.end() :]
                own.setdefault(name, set()).update(_errors_named(body))
                words = called.setdefault(name, set())
                words |= {f".{w.rsplit('.', 1)[-1]}" for w in WORD.findall(body) if "." in w}
                words |= {f".{w}" for w in FIELD.findall(body)}
                scopes = name.split(".")
                for w in WORD.findall(body):
                    words |= {".".join([*scopes[:i], w]) for i in range(len(scopes))}
                    words |= {f"{prefix}{n}.{w}" for n in opened for prefix in ("", ROOT)}
    names = {name: {name} for name in own}
    for name in own:
        scope, last = name.rsplit(".", 1) if "." in name else ("", name)
        if scope.removeprefix(ROOT) not in RULE_SETS:
            names.setdefault(f".{last}", set()).add(name)
    reaches = {name: set().union(*(names.get(w, set()) for w in words)) for name, words in called.items()}
    changed = True
    while changed:
        changed = False
        for name, kinds in own.items():
            reached = set().union(*(own[d] for d in reaches[name]))
            if not reached <= kinds:
                kinds |= reached
                changed = True
    return {name: frozenset(kinds) for name, kinds in own.items()}


@cache
def _library_errors() -> dict[str, frozenset[str]]:
    from .library import support_modules

    return library_errors(support_modules())


def model_errors(text: str, library: Mapping[str, frozenset[str]] | None = None) -> frozenset[str]:
    """Undefined behaviour one generated module can report, not counting the modules it imports."""
    known = _library_errors() if library is None else library
    text = COMMENT.sub("", text)
    out = _errors_named(text)
    for word in set(WORD.findall(text)):
        out |= known.get(ROOT + word, frozenset())
    return frozenset(out)


def error_kinds(names: Iterable[str]) -> tuple[Kind, ...]:
    return tuple(sorted({k for n in names for k in ERROR_KINDS[n]}, key=lambda k: k.value))
