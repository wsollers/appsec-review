"""Named assumptions about functions whose bodies are not translated.

Each entry maps a linker symbol to a definition in the Lean support library. Using one is an
assumption about code outside the model, so every model's manifest lists the entries it depends on.
A contract takes precedence over the template instances of the C++ library in the IR and over the
names in ``OWN_COPY``, but not over a function that the program defines itself. A symbol with neither
a contract nor a body becomes an uninterpreted external function.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from appsec_review.lean.extract.mir import Ty


@dataclass(frozen=True)
class Contract:
    """``args`` has one code per C argument: ``p`` pointer, ``d`` pointer whose enclosing array
    member bounds the access, ``w`` integer, ``-`` ignored, ``f`` format string (which also
    consumes the variadic arguments), ``v`` the function ``vsnprintf``. ``ret`` is a MIR type, a tuple of them
    for a struct in registers, or ``never``. It is ``u`` for a function whose result the model does not cover,
    and a use of that result is refused."""

    op: str
    args: str
    ret: Ty
    about: str
    pre: tuple[str, ...] = ()


@dataclass(frozen=True)
class Limit:
    """Something about the whole program that rules take for granted. It holds if no program uses ``names``."""

    statement: str
    documentation: str
    names: tuple[str, ...]


def _c(op: str, args: str, ret: Ty, about: str, *pre: str) -> Contract:
    return Contract(op, args, ret, about, pre)


#: The installed versions that the rules follow where the standards leave a choice to the library.
GLIBC = "glibc 2.39"
LIBSTDCXX = "libstdc++ (headers 13.3, shared library 14.2)"
ZLIB = "zlib 1.3"

_LOCALE = "the program keeps the C locale"
_CHARACTER = f"argument must be EOF or an unsigned char; {_LOCALE}"
_COMPARED = "reads all n bytes of both blocks, which must be initialized"
_FRESH = "returns new storage, aligned to 16 bytes,"
_NEW = f"{_FRESH} with indeterminate content, or throws std::bad_alloc; the program does not replace it"
_PRINTS = f"prints as {GLIBC} in the C locale, never fails and changes nothing behind the terminator; output must not overlap its sources"
_TERMINATES = "ends the process; a handler set with std::set_terminate is not modeled"

LIBC: dict[str, Contract] = {
    "memcmp": _c("Libc.memcmp", "ddw", "i32", f"{_COMPARED}; only the sign of the result is known"),
    "bcmp": _c("Libc.bcmp", "ddw", "i32", f"{_COMPARED}; the result for different blocks is any value but zero"),
    "strlen": _c("Libc.strlen", "d", "i64", "requires a NUL inside the allocation"),
    "strcmp": _c("Libc.strcmp", "dd", "i32", "requires both terminators in bounds; only the sign of the result is known"),
    "strncmp": _c("Libc.strncmp", "ddw", "i32", "each text needs n characters or its terminator in bounds; only the sign of the result is known"),
    "strcpy": _c("Libc.strcpy", "dd", "p", "copies through the NUL; regions must not overlap"),
    "strncat": _c("Libc.strncat", "ddw", "p", "adds at most n characters and then a NUL; the source needs a NUL only if it is shorter, and must overlap neither the text before nor after"),
    "strchr": _c("Libc.strchr", "dw", "p", "requires a NUL inside the allocation"),
    "isdigit": _c("Libc.isdigit", "w", "i32", "argument must be EOF or an unsigned char; the result for a digit is any value but zero"),
    "isalnum": _c("Libc.isalnum", "w", "i32", f"{_CHARACTER}; the result for a letter or digit is any value but zero"),
    "tolower": _c("Libc.tolower", "w", "i32", _CHARACTER),
    "atoi": _c("Libc.atoi", "d", "i32", f"requires a NUL inside the allocation and a number that fits an int; {_LOCALE}"),
    "malloc": _c("Libc.malloc", "w", "p", f"{_FRESH} with indeterminate content, or null"),
    "calloc": _c("Libc.calloc", "ww", "p", f"{_FRESH} filled with zeros, or null"),
    "realloc": _c("Libc.realloc", "pw", "p", f"always moves the block or returns null; as in {GLIBC}, a zero size frees and returns null"),
    "free": _c("Libc.free", "p", "u", "argument must be null or a live malloc block start"),
    "sprintf": _c("Libc.sprintf", "df", "i32", _PRINTS),
    "snprintf": _c("Libc.snprintf", "dwf", "i32", _PRINTS),
    "crc32": _c("Zlib.crc32", "wdw", "i64", f"the CRC-32 of {ZLIB}: reads len bytes, writes nothing and returns 0 for a null buffer"),
    "abort": _c("Libc.abort", "", "never", "ends the process; a handler for SIGABRT is not modeled"),
    "_ZSt9terminatev": _c("Libc.terminate", "", "never", _TERMINATES),
    "__clang_call_terminate": _c("Libc.terminate", "-", "never", _TERMINATES),
    "_Znwm": _c("Libc.opNew", "w", "p", _NEW, ".new"),
    "_Znam": _c("Libc.opNew", "w", "p", _NEW, ".newArray"),
    "_ZdlPv": _c("Libc.opDelete", "p", "u", "argument must come from the matching operator new", ".new"),
    "_ZdaPv": _c("Libc.opDelete", "p", "u", "argument must come from the matching operator new", ".newArray"),
    "_ZdlPvm": _c("Libc.opDeleteSized", "pw", "u", "matching operator new and the same size", ".new"),
    "_ZdaPvm": _c("Libc.opDeleteSized", "pw", "u", "matching operator new and the same size", ".newArray"),
    "__cxa_allocate_exception": _c("Libc.cxaAllocate", "w", "p", "never fails; the program ends if no memory for exceptions is left, which is not shown"),
    "__cxa_guard_acquire": _c(
        "Libc.guardAcquire", "p", "i32", "starts the first use of a local static; coming back to it meanwhile is undefined"
    ),
    "__cxa_guard_release": _c("Libc.guardRelease", "p", "u", "marks a local static as ready"),
    "__cxa_guard_abort": _c("Libc.guardAbort", "p", "u", "marks a local static as not set up"),
    "__cxa_atexit": _c("Libc.atExit", "---", "u", "succeeds; what runs when the program ends is not part of the model"),
    "__cxa_thread_atexit": _c("Libc.atExit", "---", "u", "succeeds; what runs when the thread ends is not part of the model"),
    "__cxa_free_exception": _c("Libc.cxaFree", "p", "u", "releases an exception that was not thrown"),
    "__cxa_begin_catch": _c("Exn.beginCatch", "p", "p", "starts handling the exception"),
    "__cxa_end_catch": _c("Exn.endCatch", "", "u", "ends a handler; the last one destroys the exception"),
    "__cxa_rethrow": _c("Exn.rethrow", "", "never", "throws the exception that is being handled again"),
}
for _k in "12":
    LIBC[f"_ZNSt13runtime_errorC{_k}EPKc"] = _c(
        "Exn.runtimeError", "pd", "u", "copies the message, which must be terminated text, to the heap"
    )
    LIBC[f"_ZNSt13runtime_errorD{_k}Ev"] = _c("Exn.dropRuntimeError", "p", "u", "releases the message")
    LIBC[f"_ZNSt12out_of_rangeC{_k}EPKc"] = _c(
        "Exn.outOfRange", "pd", "u", "copies the message, which must be terminated text, to the heap"
    )
    LIBC[f"_ZNSt12out_of_rangeC{_k}ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE"] = _c(
        "Exn.outOfRangeStr", "pp", "u", "copies all characters of the string to the heap"
    )
    LIBC[f"_ZNSt12out_of_rangeD{_k}Ev"] = _c("Exn.dropOutOfRange", "p", "u", "releases the message")
#: Rules that stand for a function even if the program compiles its own copy of it. For any other
#: name, a definition in the program is what a call reaches.
OWN_COPY = frozenset({"crc32"})

for _sym, _ty in {
    "_ZSt20__throw_length_errorPKc": "std::length_error",
    "_ZSt20__throw_out_of_rangePKc": "std::out_of_range",
    "_ZSt19__throw_logic_errorPKc": "std::logic_error",
    "_ZSt24__throw_invalid_argumentPKc": "std::invalid_argument",
}.items():
    _about = f"copies the message, which must be terminated text, and throws {_ty}"
    LIBC[_sym] = _c("Libc.throwMsg", "d", "never", _about, f'"{_ty}"')
for _sym, _ty in {
    "_ZSt17__throw_bad_allocv": "std::bad_alloc",
    "_ZSt28__throw_bad_array_new_lengthv": "std::bad_array_new_length",
    "_ZSt25__throw_bad_function_callv": "std::bad_function_call",
    "_ZSt16__throw_bad_castv": "std::bad_cast",
}.items():
    LIBC[_sym] = _c("Libc.throwStd", "", "never", f"throws {_ty}", f'"{_ty}"')

_NODE = "St18_Rb_tree_node_base"
_WALKS = f"follows the links that the nodes hold, as {LIBSTDCXX} does; links that never end leave the model without an answer"
_ENDS = "; an iterator that is already at that end of its tree may not be moved"
_CHANGES = f"changes links and colors in the same steps as {LIBSTDCXX}; nothing checks that the nodes form a valid tree"
for _of in ("P", "PK"):
    LIBC[f"_ZSt18_Rb_tree_increment{_of}{_NODE}"] = _c("StdTree.increment", "p", "p", _WALKS + _ENDS)
    LIBC[f"_ZSt18_Rb_tree_decrement{_of}{_NODE}"] = _c("StdTree.decrement", "p", "p", _WALKS + _ENDS)
LIBC[f"_ZSt29_Rb_tree_insert_and_rebalancebP{_NODE}S0_RS_"] = _c("StdTree.insertAndRebalance", "wppp", "u", _CHANGES)
LIBC[f"_ZSt28_Rb_tree_rebalance_for_eraseP{_NODE}RS_"] = _c(
    "StdTree.rebalanceForErase", "pp", "p", f"{_CHANGES}; the end of the tree may not be removed")
#: What has to hold before a rule may run: a check of the rule's first argument.
CHECKS = {
    "StdTree.increment": "StdTree.checkElement",
    "StdTree.decrement": "StdTree.checkPrevious",
    "StdTree.rebalanceForErase": "StdTree.checkElement",
}
#: The member function of a tree node that every use of its element goes through. The header of a tree
#: has the type of such a node only by a cast.
_TREE_ELEMENT = re.compile(r"_ZNK?St13_Rb_tree_nodeI.+E9_M_valptrEv")


def element_check(symbol: str) -> str | None:
    """The check that the object of a member function is a node with an element, if that function needs one."""
    return "StdTree.checkElement" if _TREE_ELEMENT.fullmatch(symbol) else None


_S = "St7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
_LAYOUT = (
    f"std::string of {LIBSTDCXX}: a pointer to the text, its length, and room for 15 characters inside the object "
    "that otherwise holds the capacity of separate storage"
)
_GROWS = (
    "text that fits stays where it is; other text moves to new storage with the requested capacity or twice the old "
    "one, whichever is larger; more than 4611686018427387903 characters throw std::length_error"
)
_BUILDS = "text of up to 15 characters is kept inside the object, other text in new storage of exactly its length"
_STRING_NOTES = {
    **dict.fromkeys(("appendCstr", "appendStr", "appendChar", "appendN", "appendFill", "pushBack"), _GROWS),
    **dict.fromkeys(("assign", "assignCstr", "assignN", "assignFill", "resize", "resizeFill", "createAt"), _GROWS),
    **dict.fromkeys(("insertCstr", "insertN", "insertStr"), f"{_GROWS}; a bad position is reported before the length"),
    **dict.fromkeys(("ctorCopy", "ctorCstr", "ctorCstrN", "ctorFill", "constructFill"), _BUILDS),
    "substr": f"{_BUILDS}; a bad position throws std::out_of_range",
    "reserve": f"{_GROWS}; a request below the capacity changes nothing",
    "clear": "the storage is kept",
    "ctorMove": "takes over separate storage and leaves the source empty",
    "assignMove": "takes over separate storage and leaves the source empty",
    **dict.fromkeys(("compareStr", "compareCstr"), "only the sign of the result is known"),
    **dict.fromkeys(
        ("comparePartStr", "comparePartCstr"), "a bad position throws std::out_of_range; only the sign of the result is known"
    ),
}


def _string(name: str, op: str, args: str, ret: Ty, const: bool = False) -> None:
    about = "; ".join(filter(None, (_LAYOUT, _STRING_NOTES.get(op))))
    LIBC[f"_ZN{'K' if const else ''}{_S}{name}"] = _c(f"StdString.{op}", args, ret, about)


for _n, _op, _a, _r in (
    ("4sizeEv", "size", "p", "i64"),
    ("6lengthEv", "size", "p", "i64"),
    ("5emptyEv", "empty", "p", "b"),
    ("ixEm", "index", "pw", "p"),
    ("5beginEv", "begin_", "p", "p"),
    ("3endEv", "end_", "p", "p"),
    ("4dataEv", "data", "p", "p"),
    ("5c_strEv", "data", "p", "p"),
    ("4findEcm", "findChar", "pww", "i64"),
    ("4findEPKcm", "findCstr", "pdw", "i64"),
    ("5rfindEPKcm", "rfindCstr", "pdw", "i64"),
    ("7compareERKS4_", "compareStr", "pp", "i32"),
    ("7compareEPKc", "compareCstr", "pd", "i32"),
    ("7compareEmmRKS4_", "comparePartStr", "pwwp", "i32"),
    ("7compareEmmPKc", "comparePartCstr", "pwwd", "i32"),
    ("8capacityEv", "capacityOf", "p", "i64"),
    ("7_M_dataEv", "data", "p", "p"),
    ("13_M_local_dataEv", "localData", "p", "p"),
    ("13get_allocatorEv", "getAllocator", "-p", "u"),
    ("cvSt17basic_string_viewIcS2_EEv", "view", "p", ("i64", "p")),
):
    _string(_n, _op, _a, _r, True)
for _n, _op, _a, _r in (
    ("ixEm", "index", "pw", "p"),
    ("5beginEv", "begin_", "p", "p"),
    ("3endEv", "end_", "p", "p"),
    ("4dataEv", "data", "p", "p"),
    ("5clearEv", "clear", "p", "u"),
    ("7reserveEm", "reserve", "pw", "u"),
    ("6resizeEm", "resize", "pw", "u"),
    ("6resizeEmc", "resizeFill", "pww", "u"),
    ("9push_backEc", "pushBack", "pw", "u"),
    ("pLEc", "appendChar", "pw", "p"),
    ("pLEPKc", "appendCstr", "pd", "p"),
    ("pLERKS4_", "appendStr", "pp", "p"),
    ("6appendERKS4_", "appendStr", "pp", "p"),
    ("6appendEPKc", "appendCstr", "pd", "p"),
    ("6appendEPKcm", "appendN", "pdw", "p"),
    ("6appendEmc", "appendFill", "pww", "p"),
    ("6assignEPKc", "assignCstr", "pd", "p"),
    ("6assignEPKcm", "assignN", "pdw", "p"),
    ("6assignEmc", "assignFill", "pww", "p"),
    ("6insertEmPKc", "insertCstr", "pwd", "p"),
    ("6insertEmPKcm", "insertN", "pwdw", "p"),
    ("6insertEmRKS4_", "insertStr", "pwp", "p"),
    ("4backEv", "back", "p", "p"),
    ("10_M_disposeEv", "dtor", "p", "u"),
    ("11_M_capacityEm", "setCapacity", "pw", "u"),
    ("12_M_constructEmc", "constructFill", "pww", "u"),
    ("12_Alloc_hiderC1EPcRKS3_", "setData", "pp-", "u"),
    ("12_Alloc_hiderC1EPcOS3_", "setData", "pp-", "u"),
    ("13_M_local_dataEv", "localData", "p", "p"),
    ("13_M_set_lengthEm", "setLength", "pw", "u"),
    ("7_M_dataEPc", "setData", "pp", "u"),
    ("9_M_createERmm", "createAt", "-pw", "p"),
    ("13_S_copy_charsEPcPKcS7_", "copyChars", "ppp", "u"),
    ("13_S_copy_charsEPcS5_S5_", "copyChars", "ppp", "u"),
    ("13_S_copy_charsEPcN9__gnu_cxx17__normal_iteratorIPKcS4_EESA_", "copyChars", "ppp", "u"),
    ("13_S_copy_charsEPcN9__gnu_cxx17__normal_iteratorIS5_S4_EES8_", "copyChars", "ppp", "u"),
    ("aSERKS4_", "assign", "pp", "p"),
    ("aSEOS4_", "assignMove", "pp", "p"),
    ("aSEPKc", "assignCstr", "pd", "p"),
):
    _string(_n, _op, _a, _r)
for _k in "12":
    _string(f"C{_k}Ev", "init", "p", "u")
    _string(f"C{_k}ERKS3_", "init", "p-", "u")
    _string(f"D{_k}Ev", "dtor", "p", "u")
    _string(f"C{_k}ERKS4_", "ctorCopy", "pp", "u")
    _string(f"C{_k}EOS4_", "ctorMove", "pp", "u")
    _string(f"C{_k}IS3_EEPKcRKS3_", "ctorCstr", "pd-", "u")
    _string(f"C{_k}EPKcmRKS3_", "ctorCstrN", "pdw-", "u")
    _string(f"C{_k}EmcRKS3_", "ctorFill", "pww-", "u")
    _string(f"C{_k}IS3_EEmcRKS3_", "ctorFill", "pww-", "u")
# std::to_string of a number with a fraction.
_string_t = "NSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE"
LIBC[f"_ZN9__gnu_cxx12__to_xstringI{_string_t}cEET_PFiPT0_mPKS8_P13__va_list_tagEmSB_z"] = _c(
    "StdString.toText", "pvwf", "u", "libstdc++ __to_xstring over vsnprintf; C locale"
)
# substr returns through a hidden result pointer.
_string("6substrEmm", "substr", "ppww", "u", True)

UBSAN_TRAPS = {5: "floatCast", 10: "badBool", 11: "missingReturn", 20: "shiftBase"}


def lookup(symbol: str) -> Contract | None:
    return LIBC.get(symbol)


#: Handled without a table entry, because the compiler emits a special form for them.
SPECIAL = {
    "memcpy": ("Libc.memcpy", "copies n bytes; the regions must not overlap unless they are equal"),
    "memmove": ("Libc.memmove", "copies n bytes; the regions may overlap"),
    "memset": ("Libc.memset", "fills n bytes"),
    "__cxa_throw": ("Exn.raise", "throws the given exception object and does not return"),
}
#: Functions that access no memory when their length is zero.
BLOCK = frozenset({"memcpy", "memmove", "memset", "memcmp", "bcmp"})


#: What a function that ends the program still runs, which the model leaves out.
AT_EXIT = {
    "exit": " Functions registered with atexit and destructors of static objects run then, and are not modeled.",
    "quick_exit": " Functions registered with at_quick_exit run then, and are not modeled.",
}

#: Conditions on the whole program that a search of its code decides.
LIMITS = {
    "no-new-handler": Limit(
        "Nobody sets a new-handler, a function that operator new calls when memory has run out. "
        "std::set_new_handler does that.",
        "https://timsong-cpp.github.io/cppwp/n4868/set.new.handler",
        ("_ZSt15set_new_handlerPFvvE",),
    ),
}
#: Rules for functions that get memory from operator new, also for the text of an exception they throw.
ALLOCATES = frozenset({
    "Libc.opNew", "Libc.throwMsg",
    *(f"Exn.{op}" for op in ("outOfRange", "outOfRangeStr", "runtimeError")),
    *(f"StdString.{op}" for op in (
        "appendChar", "appendCstr", "appendFill", "appendN", "appendStr", "assign", "assignCstr", "assignFill", "assignN",
        "comparePartCstr", "comparePartStr", "constructFill", "createAt", "ctorCopy", "ctorCstr", "ctorCstrN", "ctorFill",
        "insertCstr", "insertN", "insertStr", "pushBack", "reserve", "resize", "resizeFill", "substr", "toText")),
})  # fmt: skip


def limits(symbol: str) -> tuple[str, ...]:
    """The entries of ``LIMITS`` that the rule for this function takes for granted."""
    rule = LIBC.get(symbol)
    return ("no-new-handler",) if rule and rule.op in ALLOCATES else ()


def names_ruled_out() -> frozenset[str]:
    """Every name that a rule may need the programs to be searched for."""
    return frozenset(name for limit in LIMITS.values() for name in limit.names)


def statement(symbol: str) -> str:
    """What the model takes for granted about a function it does not translate."""
    c = LIBC.get(symbol)
    op, about = (c.op, c.about) if c else SPECIAL[symbol]
    return f"{symbol} behaves as the support library rule CxxModel.{op} describes: {about}."
