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
        "noElement": (Kind.INVALID_POINTER_ARITHMETIC,),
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
    Reason.FLOATING_POINT: ("floating point",),
    Reason.INDIRECT_CALL: ("indirect call",),
    Reason.INLINE_ASSEMBLY: ("inline assembly",),
    Reason.EXCEPTION_HANDLING: ("exception handler for a pointer", "exception type without a handler", "rethrow outside a handler", "exception specification"),
    Reason.CONCURRENCY: ("atomic access",),
    Reason.SIZE_LIMIT: ("large constant table", "large stack object"),
    Reason.TRANSLATOR_FAILURE: ("compiled form that could not be read",),
    Reason.UNSUPPORTED_CALL: (
        "variadic function definition",
        "compiler intrinsic",
        "external function returning an aggregate",
        "aggregate passed to an external function",
        "declaration that disagrees with its contract",
        "result that the model leaves out",
        "call to a function with several different definitions",
        "format ",
        "jump out of the function",
        "call that can return twice",
    ),
    Reason.UNSUPPORTED_TYPE: (
        "value of type ",
        "index into ",
        "aggregate load",
        "aggregate passed in registers with padding",
        "nested aggregate value",
        "indeterminate aggregate member",
        "bit-field",
    ),
}


#: Each refused construct as something the function does, for a reader who does not know LLVM.
#: ``{0}`` is the recorded detail and ``{1}`` the rest of a construct whose name ends in a space here.
PLAIN: dict[str, str] = {
    "floating point": "uses floating-point numbers in a way that the model does not cover ({0})",
    "value of type ": "uses a value of a type that the model has no form for ({1})",
    "variadic function definition": "takes a variable number of arguments, as printf does",
    "compiled form that could not be read": "has a compiled form that the generator cannot read ({0})",
    "irreducible control flow": "jumps into the middle of a loop",
    "value that is not assigned on every path": "may use a variable that is not set on every path",
    "pointer converted to an integer": "uses an address as a number",
    "indeterminate aggregate member": "may use a struct member that was never set",
    "undefined operand": "uses a value that was never set",
    "constant address expression": "uses an address computed at compile time in a form the model does not cover",
    "constant address outside its object": "uses a constant address outside the object it belongs to",
    "external global variable": "uses the global variable {0}, whose size the build does not show",
    "large constant table": "uses a constant table that is too large for the model ({0})",
    "constant that contains an address": "uses constant data that contains an address in a form the model does not cover",
    "constant that refers to itself": "uses constant data that contains its own address ({0})",
    "global variable with several different declarations": "uses the global variable {0}, which the build declares in several different ways",
    "global variable with several different definitions": "uses the global variable {0}, which the build defines in several different ways",
    "symbol that may be absent": "uses the address of {0}, which only exists if the program is linked with it",
    "variable structure index": "selects a struct member with a value known only at run time",
    "index into ": "indexes a type that the model has no form for ({1})",
    "vector instruction": "uses instructions that work on several values at once",
    "aggregate load": "copies a whole struct in one step ({0})",
    "aggregate passed in registers with padding": "receives or returns a struct with unused bytes inside ({0})",
    "atomic access": "uses an atomic operation that the model does not cover ({0})",
    "bit-field": "uses bit-fields that cross a byte boundary",
    "unsupported instruction": "uses a machine-level operation that the generator does not support ({0})",
    "integer converted to a pointer": "turns a number into an address",
    "bitcast": "reinterprets the bits of a value as another type",
    "variable-length array": "has a local array whose size is known only at run time",
    "large stack object": "has a local object that is too large for the model ({0})",
    "nested aggregate value": "returns or passes a struct that contains another struct",
    "exception specification": "limits which C++ exceptions may leave it",
    "exception handler for a pointer": "catches a pointer that was thrown ({0})",
    "exception type without a handler": "asks about the type of an exception that it does not catch ({0})",
    "rethrow outside a handler": "throws an exception again that one of its callers has caught",
    "instruction ": "uses a machine-level operation that the generator does not support ({1})",
    "one-bit arithmetic": "does arithmetic on single bits",
    "exact ": "divides with a rule that the model does not cover (exact {1})",
    "flagged ": "does arithmetic with a rule that the model does not cover ({1})",
    "comparison ": "compares values in a way that the model does not cover ({1})",
    "signed pointer comparison": "compares addresses as signed numbers",
    "inline assembly": "contains assembly code",
    "indirect call": "makes a call through a pointer {0}, which the model does not cover",
    "result that the model leaves out": "uses the result of {0}, which the model does not cover",
    "call to a function with several different definitions": "calls {0}, which the build defines in several different ways",
    "call to a function that is not modeled": "calls {0}, which is not modeled",
    "external function returning an aggregate": "receives a struct from {0}, whose code is outside the build",
    "aggregate passed to an external function": "passes a struct to {0}, whose code is outside the build",
    "declaration that disagrees with its contract": "declares {0} differently from the library rule for it",
    "format directive": "formats text with a directive that the model does not cover ({0})",
    "format string with too few arguments": "formats text with fewer arguments than the pattern needs ({0})",
    "format argument of the wrong type": "formats text with an argument that does not fit the pattern ({0})",
    "format function other than vsnprintf": "formats text through a function that the model does not know ({0})",
    "jump out of the function": "can leave without returning while the program goes on ({0})",
    "call that can return twice": "calls {0}, which can return a second time",
    "compiler intrinsic": "uses a compiler operation that the generator does not support ({0})",
}
OPERAND = re.compile(r"\w+ operand of type (.*)")


def short_name(name: str) -> str:
    """A C++ name without the template arguments that every string and container carries."""
    for part in (", std::char_traits<", ", std::allocator<"):
        while (i := name.find(part)) >= 0:
            depth, j = 1, i + len(part)
            while j < len(name) and depth:
                depth += {"<": 1, ">": -1}.get(name[j], 0)
                j += 1
            name = name[:i] + name[j:]
    name = re.sub(r"\s+>", ">", name)
    return re.sub(r"std::(__cxx11::)?basic_string<char>", "std::string", name).replace("std::__cxx11::", "std::")


def clipped(name: str) -> str:
    """A name for a sentence. Names of templates can be longer than all the rest of it."""
    return name if len(name) <= 120 else f"{name[:58]}...{name[-59:]}"


def plain(construct: str, detail: str) -> str:
    """What a refused function does, as the rest of a sentence that starts with its name."""
    if construct in PLAIN:
        return PLAIN[construct].format(detail or "unnamed", "")
    for name, text in PLAIN.items():
        if name.endswith(" ") and construct.startswith(name):
            return text.format(detail, construct[len(name) :])
    if m := OPERAND.fullmatch(construct):
        return f"uses a constant that the model has no form for ({m[1]})"
    return f"uses {construct}{f' ({detail})' if detail else ''}, which the generator does not support"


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
RULE_SETS = {"Libc", "Exn", "StdString", "StdTree", "Zlib", "Harness", "Wrong"}
COMMENT = re.compile(r"/-.*?-/|--[^\n]*", re.S)
ROOT = "CxxModel."


def _errors_named(text: str) -> set[str]:
    return {name for name in CONSTRUCTOR.findall(text) if name in ERROR_KINDS}


def _is_yes_or_no(body: str) -> bool:
    signature = body.partition(":=")[0]
    return signature.rstrip().endswith(") : Bool") and signature.count("(") == signature.count(")")


def library_errors(modules: Mapping[str, str]) -> dict[str, frozenset[str]]:
    """Every definition of the support library and the undefined behaviour its text can report.

    This reads the text and can only list too much. A name counts for every definition it could
    mean: one visible from the enclosing namespaces, or for ``x.f`` any ``f`` that belongs to a type.
    A definition that is just a yes or no reports nothing, whatever it looked at.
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
                if _is_yes_or_no(body):
                    own.setdefault(name, set())
                    called.setdefault(name, set())
                    continue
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
