"""Named assumptions about functions whose bodies are not translated.

Each entry maps a linker symbol to a definition in the Lean support library. Using one is an
assumption about code outside the model, so every model's manifest lists the entries it depends on.
A contract takes precedence over a body in the IR; a symbol with neither becomes an uninterpreted
external function.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Contract:
    """``args`` has one code per C argument: ``p`` pointer, ``d`` pointer whose enclosing array
    member bounds the access, ``w`` integer, ``-`` ignored, ``f`` constant format string (which
    also consumes the variadic arguments). ``ret`` is a MIR type, or ``never``. It is ``u`` for a
    function whose result the model does not cover, and a use of that result is refused."""

    op: str
    args: str
    ret: str
    about: str
    pre: tuple[str, ...] = ()


def _c(op: str, args: str, ret: str, about: str, *pre: str) -> Contract:
    return Contract(op, args, ret, about, pre)


LIBC: dict[str, Contract] = {
    "memcmp": _c("Libc.memcmp", "ppw", "i32", "reads n bytes of both operands; result is -1, 0 or 1"),
    "bcmp": _c("Libc.memcmp", "ppw", "i32", "reads n bytes of both operands; result is -1, 0 or 1"),
    "strlen": _c("Libc.strlen", "p", "i64", "requires a NUL inside the allocation"),
    "strcmp": _c("Libc.strcmp", "pp", "i32", "requires both terminators in bounds; result is -1, 0 or 1"),
    "strcpy": _c("Libc.strcpy", "dd", "p", "copies through the NUL; regions must not overlap"),
    "strchr": _c("Libc.strchr", "pw", "p", "requires a NUL inside the allocation"),
    "isdigit": _c("Libc.isdigit", "w", "i32", "argument must be EOF or an unsigned char; C locale"),
    "malloc": _c("Libc.malloc", "w", "p", "returns fresh indeterminate storage or null"),
    "calloc": _c("Libc.calloc", "ww", "p", "returns fresh zeroed storage or null"),
    "realloc": _c("Libc.realloc", "pw", "p", "always moves; a zero size frees and returns null"),
    "free": _c("Libc.free", "p", "u", "argument must be null or a live malloc block start"),
    "sprintf": _c("Libc.sprintf", "df", "i32", "C locale; output must not overlap its sources"),
    "snprintf": _c("Libc.snprintf", "dwf", "i32", "C locale; output must not overlap its sources"),
    "crc32": _c("Zlib.crc32", "wpw", "i64", "zlib CRC-32: reads len bytes, writes nothing"),
    "abort": _c("Libc.abort", "", "never", "ends the process"),
    "_ZSt9terminatev": _c("Libc.terminate", "", "never", "ends the process"),
    "__clang_call_terminate": _c("Libc.terminate", "-", "never", "ends the process"),
    "_Znwm": _c("Libc.opNew", "w", "p", "returns fresh indeterminate storage or throws std::bad_alloc", ".new"),
    "_Znam": _c("Libc.opNew", "w", "p", "returns fresh indeterminate storage or throws std::bad_alloc", ".newArray"),
    "_ZdlPv": _c("Libc.opDelete", "p", "u", "argument must come from the matching operator new", ".new"),
    "_ZdaPv": _c("Libc.opDelete", "p", "u", "argument must come from the matching operator new", ".newArray"),
    "_ZdlPvm": _c("Libc.opDeleteSized", "pw", "u", "matching operator new and the same size", ".new"),
    "_ZdaPvm": _c("Libc.opDeleteSized", "pw", "u", "matching operator new and the same size", ".newArray"),
    "__cxa_allocate_exception": _c("Libc.cxaAllocate", "w", "p", "never fails"),
    "__cxa_guard_acquire": _c(
        "Libc.guardAcquire", "p", "i32", "starts the first use of a local static; coming back to it meanwhile is undefined"
    ),
    "__cxa_guard_release": _c("Libc.guardRelease", "p", "u", "marks a local static as ready"),
    "__cxa_guard_abort": _c("Libc.guardAbort", "p", "u", "marks a local static as not set up"),
    "__cxa_atexit": _c("Libc.atExit", "---", "u", "succeeds; what runs when the program ends is not part of the model"),
    "__cxa_thread_atexit": _c("Libc.atExit", "---", "u", "succeeds; what runs when the thread ends is not part of the model"),
    "__cxa_free_exception": _c("Libc.cxaFree", "p", "u", "releases an exception that was not thrown"),
}

for _sym, _ty in {
    "_ZSt20__throw_length_errorPKc": "std::length_error",
    "_ZSt20__throw_out_of_rangePKc": "std::out_of_range",
    "_ZSt19__throw_logic_errorPKc": "std::logic_error",
    "_ZSt24__throw_invalid_argumentPKc": "std::invalid_argument",
}.items():
    _about = f"throws {_ty}, or std::logic_error for a null message; the message is not read"
    LIBC[_sym] = _c("Libc.throwMsg", "p", "never", _about, f'"{_ty}"')
for _sym, _ty in {
    "_ZSt17__throw_bad_allocv": "std::bad_alloc",
    "_ZSt28__throw_bad_array_new_lengthv": "std::bad_array_new_length",
}.items():
    LIBC[_sym] = _c("Libc.throwStd", "", "never", f"throws {_ty}", f'"{_ty}"')

_S = "St7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
_ABOUT = "libstdc++ std::string on its documented ABI layout"


def _string(name: str, op: str, args: str, ret: str, const: bool = False) -> None:
    about = f"{_ABOUT}; result is -1, 0 or 1" if op.startswith("compare") else _ABOUT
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
    ("4findEPKcm", "findCstr", "ppw", "i64"),
    ("5rfindEPKcm", "rfindCstr", "ppw", "i64"),
    ("7compareERKS4_", "compareStr", "pp", "i32"),
    ("7compareEPKc", "compareCstr", "pp", "i32"),
    ("7compareEmmRKS4_", "comparePartStr", "pwwp", "i32"),
    ("7compareEmmPKc", "comparePartCstr", "pwwp", "i32"),
    ("8capacityEv", "capacityOf", "p", "i64"),
    ("7_M_dataEv", "data", "p", "p"),
    ("13_M_local_dataEv", "localData", "p", "p"),
    ("13get_allocatorEv", "getAllocator", "-p", "u"),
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
    ("pLEPKc", "appendCstr", "pp", "p"),
    ("pLERKS4_", "appendStr", "pp", "p"),
    ("6appendERKS4_", "appendStr", "pp", "p"),
    ("6appendEPKc", "appendCstr", "pp", "p"),
    ("6appendEPKcm", "appendN", "ppw", "p"),
    ("6appendEmc", "appendFill", "pww", "p"),
    ("6assignEPKc", "assignCstr", "pp", "p"),
    ("6assignEPKcm", "assignN", "ppw", "p"),
    ("6assignEmc", "assignFill", "pww", "p"),
    ("6insertEmPKc", "insertCstr", "pwp", "p"),
    ("6insertEmPKcm", "insertN", "pwpw", "p"),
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
    ("aSEPKc", "assignCstr", "pp", "p"),
):
    _string(_n, _op, _a, _r)
for _k in "12":
    _string(f"C{_k}Ev", "init", "p", "u")
    _string(f"C{_k}ERKS3_", "init", "p-", "u")
    _string(f"D{_k}Ev", "dtor", "p", "u")
    _string(f"C{_k}ERKS4_", "ctorCopy", "pp", "u")
    _string(f"C{_k}EOS4_", "ctorMove", "pp", "u")
    _string(f"C{_k}IS3_EEPKcRKS3_", "ctorCstr", "pp-", "u")
    _string(f"C{_k}EPKcmRKS3_", "ctorCstrN", "ppw-", "u")
    _string(f"C{_k}EmcRKS3_", "ctorFill", "pww-", "u")
    _string(f"C{_k}IS3_EEmcRKS3_", "ctorFill", "pww-", "u")
# substr returns through a hidden result pointer.
LIBC[f"_ZNK{_S}6substrEmm"] = _c("StdString.substr", "ppww", "u", _ABOUT)

UBSAN_TRAPS = {5: "floatCast", 10: "badBool", 11: "missingReturn", 20: "shiftBase"}


def lookup(symbol: str) -> Contract | None:
    return LIBC.get(symbol)


#: Handled without a table entry, because the compiler emits a special form for them.
SPECIAL = {
    "memcpy": ("Libc.memcpy", "copies n bytes; the regions must not overlap unless they are equal"),
    "memmove": ("Libc.memmove", "copies n bytes; the regions may overlap"),
    "memset": ("Libc.memset", "fills n bytes"),
    "__cxa_throw": ("Libc.cxaThrow", "throws the given exception object and does not return"),
}
#: Functions that access no memory when their length is zero.
BLOCK = frozenset({"memcpy", "memmove", "memset", "memcmp", "bcmp"})


def statement(symbol: str) -> str:
    """What the model takes for granted about a function it does not translate."""
    c = LIBC.get(symbol)
    op, about = (c.op, c.about) if c else SPECIAL[symbol]
    return f"{symbol} behaves as the support library rule CxxModel.{op} describes: {about}."
