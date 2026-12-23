"""Calls that leave the model: which real functions may answer them, and the C++ code that records them.

In the native build a wrapper takes the place of such a function in the target's code. It passes the call
on and lets ``native_outside.h`` write down what the call found and did, as an answer (``answers.py``)
that the model then gets for the same call.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from appsec_review.lean.extract import contracts
from appsec_review.lean.extract.library import Key, Library
from appsec_review.lean.extract.statics import Storage, functions_in
from appsec_review.lean.extract.translate import Project, Translated

LETTERS = {"ptr": "p", "i1": "b", "i8": "c", "i16": "s", "i32": "i", "i64": "l"}
#: Library functions that may run on made-up arguments: they only touch memory they are given, their own
#: state, or the clock. Everything else could reach files, processes or the network, or stop the run.
#: ``_exit`` and its kind may, because the runtime keeps the memory of a run that ends there.
REAL = re.compile(
    r"getenv|ato(i|l|ll)|(__isoc23_)?strto(l|ul|ll|ull)|mem(chr|rchr|mem)|str(cspn|spn|pbrk|str|ncmp|casecmp|ncasecmp"
    r"|ncat|cat|ncpy|cpy|nlen|rchr|chr)|v?snprintf|inet_(ntop|pton)|[hn]to[hn][sl]|__errno_location|strerror"
    r"|time|clock_gettime|gmtime_r|localtime_r|(un)?compress2?|compressBound|adler32|pthread_mutex_(un)?lock"
    r"|v?printf|puts|putchar|(MD5|SHA1|SHA256|SHA512)(_(Init|Update|Final))?|EVP_(Digest|md5|sha\d+)|HMAC|CRYPTO_memcmp"
    r"|_ZSt11_Hash_bytesPKvmm|_ZSt\d+__throw_\w+|_ZSt18_Rb_tree_(in|de)crementP\w+|_ZSt29_Rb_tree_insert_and_rebalance\w+"
    r"|_ZNK?St7__cxx1112basic_stringI\w+|_ZNSt6chrono3_V21[23](system|steady)_clock3nowEv"
    r"|_ZNK?St(9exception|9bad_alloc|11logic_error|12length_error|12out_of_range|13runtime_error|16invalid_argument)\w+"
    r"|_ZNKSt8__detail20_Prime_rehash_policy\w+|_exit|_Exit|quick_exit"
)
#: What compiled C++ refers to besides the functions it calls: tables, and the runtime for exceptions.
RUNTIME = re.compile(
    r"_ZT[VIST]\w+|__cxa_\w+|_Unwind_Resume|__gxx_personality_v0|_ZSt9terminatev|std(out|err)"
)
#: Results that point to memory of the library: a text, or this many bytes.
KEEPS = {"getenv": -1, "strerror": -1, "__errno_location": 4}


@dataclass(frozen=True)
class Outside:
    """A function outside the model with the types of one call, by the letters of ``answers.py``."""

    name: str
    symbol: str
    arguments: str
    results: str
    keeps: int = 0
    variadic: bool = False


def _harmless(symbol: str) -> bool:
    ruled = contracts.lookup(symbol) or symbol in contracts.SPECIAL or symbol.startswith("llvm.")
    return bool(ruled or REAL.fullmatch(symbol) or RUNTIME.fullmatch(symbol))


class NotRecorded(Exception):
    """Why no real function can answer the calls of a model."""


def letters(types: str) -> tuple[str, str]:
    """The letters for the text ``<result> (<arguments>)`` that the translator writes for a call."""
    result, _, arguments = types.removesuffix(")").partition(" (")
    names = arguments.split(", ") if arguments else []
    # A small structure comes back in two registers.
    parts = result[1:-1].split(", ") if result.startswith("{") else [] if result == "void" else [result]
    if {*parts, *names} - {*LETTERS} or len(parts) > 2:
        raise NotRecorded(f"passes or returns a value that no answer can hold: {types}")
    return "".join(LETTERS[t] for t in names), "".join(LETTERS[t] for t in parts)


def _outside(project: Project, unit: str, name: str, text: str, variadic: bool) -> Outside:
    """The real function that answers one kind of call, made by code of ``unit``."""
    if "@" in name:
        raise NotRecorded(f"calls {name}, which other files cannot call")
    body = project.body(unit, name)
    reached = project.outside([(unit, name)]) if body else {name}
    unsafe = sorted(s for s in reached if not _harmless(s))
    if unsafe:
        what = f"which reaches {unsafe[0]}, " if body else "which "
        raise NotRecorded(f"calls {name}, {what}no run may call with made-up arguments")
    return Outside(name, name, *letters(text), KEEPS.get(name, 0), variadic)


def outside_calls(library: Library, key: Key) -> tuple[Outside, ...]:
    """The calls that the model of ``key`` leaves outside, each with the real function that may answer it.

    Every function that ``key`` calls by name needs one. Behind a pointer there can be functions that no
    case reaches, so those without an answer are left out here, and a case that calls one proves nothing."""
    named = {*library.direct(key)}
    calls = []
    for k in library.closure(key):
        t = library.translated(k)
        assert isinstance(t, Translated)
        calls += [
            (k in named, k[0], name, text, (name, text) in t.variadic)
            for name, texts in t.externals.items() for text in texts
        ]
    table = library.table(key)
    calls += [(False, unit, name, text, False) for name, (unit, text) in table.outside.items()] if table else []
    found: dict[str, set[Outside | None]] = {}
    for needed, unit, name, text, variadic in calls:
        try:
            row = _outside(library.project, unit, name, text, variadic)
        except NotRecorded:
            if needed:
                raise
            row = None
        found.setdefault(name, set()).add(row)
    out = []
    for name, (row, *others) in sorted(found.items()):
        # The recorder knows a call only by the function and its caller.
        if row and not others:
            out.append(row)
        elif any(needed and name == called for needed, _, called, *_ in calls):
            raise NotRecorded(f"calls {name} with different numbers or types of arguments")
    return tuple(out)


def refused(library: Library, key: Key) -> frozenset[str]:
    """The functions that only pointers can lead ``key`` to, and that no run may call with made-up arguments.

    The model stops at a call of one. The native build would run it, so it must stop there as well."""
    project, statics = library.project, library.project.statics
    covered = {library.canonical(k) for k in library.closure(key)}
    names: set[str] = set()
    held = []
    for k in covered:
        t = library.translated(k)
        assert isinstance(t, Translated)
        names.update(t.externals, t.code)
        held += [*t.globals.values(), *t.state.values()]
    if table := library.table(key):
        names.update(table.outside, (e.name for e in table.entries))
        held += [*table.constants.values(), *table.state.values()]
    for g in held:
        names.update(statics.starts_with(g) if isinstance(g, Storage) else functions_in(g.data))
    starts = []
    for name in names:
        unit, symbol = statics.home(name)
        at = unit or key[0]
        body = project.body(at, symbol)
        if not (body and library.canonical(body) in covered) and project.rule(at, symbol) is None:
            starts.append((at, symbol))
    # A variable of a library is outside the program too, and has to keep its name.
    functions = {s for u in project.units.values() for s in u.module.declares}
    return frozenset(s for s in project.outside(starts) if s in functions and not _harmless(s))


def wrappers(calls: Sequence[Sequence[Outside]], stopped: Collection[str] = ()) -> dict[str, int]:
    """The number of the wrapper for each symbol whose calls are recorded or, in ``stopped``, end the case."""
    recorded = {c.symbol for row in calls for c in row}
    return {s: n for n, s in enumerate([*sorted(recorded), *sorted({*stopped} - recorded)])}


def _text(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _wrapper(n: int, symbol: str, stack: int, stops: bool = False) -> str:
    """The function that the target calls instead of ``symbol``.

    It hands on every register and stack slot that can hold an argument, whatever the types are. If it
    ``stops``, no case gets past it, and only code that runs before the first one gets an answer."""
    words = [f"a{i}" for i in range(6)] + [f"s{i}" for i in range(stack)]
    names = ", ".join([*words[:6], *(f"d{i}" for i in range(8)), *words[6:]])
    params = ", ".join(("double " if x[0] == "d" else "uint64_t ") + x for x in names.split(", "))
    real = f'extern "C" __attribute__((weak)) LxRegisters lx_real_{n}(uint64_t, ...) __asm__({_text(symbol)});'
    present = f'if (!&lx_real_{n}) lx_bad("the native build has no code for a function that is called");'
    if stops:
        return f"""{real}
extern "C" LX_PLAIN LxRegisters lx_out_{n}({params}) {{
  lx_refuse({_text(symbol)});
  {present}
  return lx_real_{n}({names});
}}"""
    return f"""{real}
extern "C" LX_PLAIN LxRegisters lx_out_{n}({params}) {{
  {present}
  const uint64_t words[] = {{{", ".join(words)}}};
  int row = lx_counts({n}, __builtin_return_address(0));
  if (row < 0) return lx_real_{n}({names});
  lx_before(row, words);
  LxRegisters result;
  try {{
    result = lx_real_{n}({names});
  }} catch (...) {{
    lx_threw(row);
    throw;
  }}
  lx_after(row, result.r);
  return result;
}}"""


def native_outside(
    calls: Sequence[Sequence[Outside]], scopes: Sequence[Sequence[str]], stopped: Collection[str] = ()
) -> str:
    """C++ text with the wrappers and tables for the functions under test, in the order of ``lx_functions``.

    ``calls`` holds what the model of each leaves outside, and ``scopes`` the symbols that the model covers.
    A case ends where it calls one of ``stopped``."""
    numbers = wrappers(calls, stopped)
    rows = list(dict.fromkeys(c for row in calls for c in row))
    out = ['#define LX_PLAIN __attribute__((no_sanitize("address", "undefined"), noinline))']
    for symbol, n in numbers.items():
        mine = [c for c in rows if c.symbol == symbol]
        # A call with a variable number of arguments can come from code that no model covers.
        out.append(
            _wrapper(
                n,
                symbol,
                max([0, *(len(c.arguments) - 6 for c in mine)]) + 10 * (not mine or any(c.variadic for c in mine)),
                not mine,
            )
        )
    out.append("extern const LxOutside lx_outside[] = {")
    out += [
        f'{{{numbers[c.symbol]}, {_text(c.name)}, "{c.arguments}", "{c.results}", {c.keeps}}},' for c in rows
    ]
    out.append("{-1, nullptr, nullptr, nullptr, 0}};")
    table = []
    for n, (row, scope) in enumerate(zip(calls, scopes, strict=True)):
        out.append(
            f"static const char *const lx_scope{n}[] = {{{', '.join([*map(_text, scope if row else ()), 'nullptr'])}}};"
        )
        out.append(
            f"static const int lx_calls{n}[] = {{{', '.join([*(str(rows.index(c)) for c in row), '-1'])}}};"
        )
        table.append(f"{{lx_scope{n}, lx_calls{n}}}")
    out += ["extern const LxCaller lx_callers[] = {", ",\n".join(table), "};", ""]
    return "\n".join(out)
