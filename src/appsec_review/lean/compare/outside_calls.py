"""Calls that leave the model: which real functions may answer them, and the C++ code that records them.

In the native build a wrapper takes the place of such a function in the target's code. It passes the call
on and lets ``native_outside.h`` write down what the call found and did, as an answer (``answers.py``)
that the model then gets for the same call.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from appsec_review.lean.extract import contracts
from appsec_review.lean.extract.library import Key, Library
from appsec_review.lean.extract.translate import Translated

LETTERS = {"ptr": "p", "i1": "b", "i8": "c", "i16": "s", "i32": "i", "i64": "l"}
#: Library functions that may run on made-up arguments: they only touch memory they are given, their own
#: state, or the clock. Everything else could reach files, processes or the network, or stop the run.
REAL = re.compile(
    r"getenv|ato(i|l|ll)|(__isoc23_)?strto(l|ul|ll|ull)|mem(chr|rchr|mem)|str(cspn|spn|pbrk|str|ncmp|casecmp|ncasecmp"
    r"|ncat|cat|ncpy|cpy|nlen|rchr|chr)|v?snprintf|inet_(ntop|pton)|[hn]to[hn][sl]|__errno_location|strerror"
    r"|time|clock_gettime|gmtime_r|localtime_r|(un)?compress2?|compressBound|adler32|pthread_mutex_(un)?lock"
    r"|v?printf|puts|putchar|(MD5|SHA1|SHA256|SHA512)(_(Init|Update|Final))?|EVP_(Digest|md5|sha\d+)|HMAC|CRYPTO_memcmp"
    r"|_ZSt11_Hash_bytesPKvmm|_ZSt\d+__throw_\w+|_ZSt18_Rb_tree_(in|de)crementP\w+|_ZSt29_Rb_tree_insert_and_rebalance\w+"
    r"|_ZNK?St7__cxx1112basic_stringI\w+|_ZNSt6chrono3_V21[23](system|steady)_clock3nowEv"
    r"|_ZNK?St(9exception|9bad_alloc|11logic_error|12length_error|12out_of_range|13runtime_error|16invalid_argument)\w+"
    r"|_ZNKSt8__detail20_Prime_rehash_policy\w+"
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


def outside_calls(library: Library, key: Key) -> tuple[Outside, ...]:
    """The calls that the model of ``key`` leaves outside, each with the real function that may answer it."""
    project = library.project
    found: dict[str, Outside] = {}
    for k in library.closure(key):
        t = library.translated(k)
        assert isinstance(t, Translated)
        for name, texts in t.externals.items():
            if "@" in name:
                raise NotRecorded(f"calls {name}, which other files cannot call")
            body = project.body(k[0], name)
            reached = project.outside([(k[0], name)]) if body else {name}
            unsafe = sorted(s for s in reached if not _harmless(s))
            if unsafe:
                what = f"which reaches {unsafe[0]}, " if body else "which "
                raise NotRecorded(f"calls {name}, {what}no run may call with made-up arguments")
            for text in texts:
                arguments, results = letters(text)
                variadic = (name, text) in t.variadic
                new = Outside(name, name, arguments, results, KEEPS.get(name, 0), variadic)
                if found.setdefault(name, new) != new:
                    raise NotRecorded(f"calls {name} with different numbers or types of arguments")
    return tuple(found[name] for name in sorted(found))


def wrappers(calls: Sequence[Sequence[Outside]]) -> dict[str, int]:
    """The number of the wrapper for each symbol."""
    return {s: n for n, s in enumerate(sorted({c.symbol for row in calls for c in row}))}


def _text(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _wrapper(n: int, symbol: str, stack: int) -> str:
    """The function that the target calls instead of ``symbol``.

    It hands on every register and stack slot that can hold an argument, whatever the types are."""
    words = [f"a{i}" for i in range(6)] + [f"s{i}" for i in range(stack)]
    names = ", ".join([*words[:6], *(f"d{i}" for i in range(8)), *words[6:]])
    params = ", ".join(("double " if x[0] == "d" else "uint64_t ") + x for x in names.split(", "))
    return f"""extern "C" __attribute__((weak)) LxRegisters lx_real_{n}(uint64_t, ...) __asm__({_text(symbol)});
extern "C" LX_PLAIN LxRegisters lx_out_{n}({params}) {{
  if (!&lx_real_{n}) lx_bad("the native build has no code for a function that is called");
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


def native_outside(calls: Sequence[Sequence[Outside]], scopes: Sequence[Sequence[str]]) -> str:
    """C++ text with the wrappers and tables for the functions under test, in the order of ``lx_functions``.

    ``calls`` holds what the model of each leaves outside, and ``scopes`` the symbols that the model covers."""
    numbers = wrappers(calls)
    rows = list(dict.fromkeys(c for row in calls for c in row))
    out = ['#define LX_PLAIN __attribute__((no_sanitize("address", "undefined"), noinline))']
    for symbol, n in numbers.items():
        mine = [c for c in rows if c.symbol == symbol]
        # A call with a variable number of arguments can come from code that no model covers.
        out.append(
            _wrapper(
                n, symbol, max(0, *(len(c.arguments) - 6 for c in mine)) + 10 * any(c.variadic for c in mine)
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
