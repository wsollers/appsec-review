"""What a statement may assume about a function outside the model, such as ``recv``, and where a program ends.

A model takes ``ext`` when it reaches functions that the generator has neither code nor a rule for.
The manifest lists each of them as an assumption ``external:<symbol>`` that says nothing about what
the function does. A contract describes the function by restating that assumption, with the same ID,
as a hypothesis whose ``lean_expr`` is a list of clauses separated by ``;``::

    returns; requires C; format P; scan F, S; changes P, N; keeps variable(X); keeps variables; releases P; creates;
    ensures C

``returns``            comes first. A covered call comes back, without undefined behaviour. Write
                       ``returns or throws`` if an exception may leave it instead, and ``returns or
                       ends`` if the program may end there instead, as with ``execv``: it comes back
                       only if it failed. Without ``may_abort``, a statement about code that can reach
                       such a call is false.
``throws``             comes first instead of ``returns`` for a function such as ``std::__throw_system_error``
                       that never comes back: every covered call throws an exception, without undefined behaviour.
                       The compiled code after such a call counts as never reached, so with ``returns or throws``
                       the model would report it as an error. The other clauses then say what is true when the
                       exception leaves. ``ensures`` has no meaning, and neither has a result.
``requires C``         the calls the assumption covers, as a condition on arguments and memory. For a structure
                       passed by value in memory, ``argN`` is the address of the copy that only this call has.
                       It ends with the call, so no other clause can name it, except inside ``old(...)``.
``format P``           for a function like ``printf``: P, one of the arguments, is its format, and the
                       arguments after the fixed ones are printed. The call is covered only if they fit
                       the text that P leads to when the call is made, everything it reads is there, and
                       nothing it reads is in a range the call changes. A function with a variable number
                       of arguments cannot be described without this clause, because the statement would
                       call a wrong format harmless. ``open`` and the like have no format and need none.
``scan F, S``          for ``sscanf``: F is the argument with its format and S the one with the text it reads.
                       The arguments after them are where the conversions store. The call is covered only if
                       they fit the text at F, which has to be a constant of the compiled code, if every
                       place it stores to can be written, and if no two of them share a byte, or one of them
                       and the text at S. The call then returns a number n from -1 to the number of
                       conversions. It changes the first n places, each to some number, and none after them.
                       With -1 that can be any number of places from the first on, because glibc also
                       returns it when it runs out of memory after it has stored some.
                       So the use of a place that was never set stays an error unless n says that it is
                       set now. The only conversion that can be described is ``%lg``. The clause says all that
                       the call changes, so none that says more can stand next to it.
``changes P, N``       the call may overwrite the N bytes at P with anything. May be repeated. Every
                       such range also has to be writable for the call to be covered. With ``changes
                       P, N if C``, for a pointer that may be null as in ``strtol``, both only count
                       if C is true when the call is made. C must not be about which memory is there.
``changes variables``  the call may change every variable of the program that is not constant, also behind a
                       library function. That is for one that calls back into the program without being
                       given the address of a function.
``changes elsewhere``  the call may change memory to which none of its arguments leads, such as a connection through
                       which a log line is sent. One of the ``limits`` of the description is then an assumption
                       that names this memory for each function a statement can be about (``elsewhere.py``). A
                       function that it does not name has no statement. A test of the description calls the
                       function alone, so it says nothing about what a caller does after such a change.
``keeps variable(X)``  the call leaves the variable X of the program as it is, also through code that it calls
                       back. It is for what the build does not show, for example because the call goes through a
                       pointer to a function. May be repeated. X can be a variable that no model uses, if a condition
                       names it. Where no condition does, the clause changes nothing.
``keeps variables``    the call leaves every variable of the program as it is. Only the shared description of a library
                       can say it (``libraries.py``), because it is true of a template only if no code of the
                       program runs in it. The library's own variables can still change.
``releases P``         the call releases the heap object that starts at P, as ``free`` would. For the
                       call to be covered, P has to be the start of a live heap object. Any later use
                       or release of that object is an error in the model. At most once, because two
                       pointers could name the same object. With ``returns or ends`` it is released only
                       if the call returns. Nothing checks that the object came from the function that
                       belongs to this one, such as ``fopen`` to ``fclose``, so ``mapping.py`` leaves
                       every finding about that undecided. For a function such as ``freeaddrinfo``, P can be a list,
                       ``releases linked(x, Q, E)``: the call then releases the object that starts at each entry.
                       The first is at Q and the one after x at E, as it is when the call is made, until that is
                       null. Each has to be the start of a live heap object, and none may come twice. With Q = null
                       there are no entries, so say ``Q ≠ null`` in ``requires`` if the function does not allow that.
``creates``            the call may add new objects to memory. Without ``ensures created(result)``, the
                       result may still point into memory that was there before.
``ensures C``          what is true of the result and of memory once it has returned.

Conditions use the language of ``expressions.py``. The arguments are ``arg1``, ``arg2`` and so on,
and an ``i1`` is a truth value. ``variable(name)`` and ``errno`` can be named too. A part of ``ensures`` about a
variable that neither the model of the question nor a condition in it names is left out, so one description serves
all of them.

A description that speaks about a ``std::string``, for example with ``alters string(arg1)``, is read by
``library_calls.py``, which has more clauses and refuses ``releases`` and ``format``.

Whatever no clause mentions stays as it was, except ``errno`` and variables of the program. ``frame.py`` says
which of those a call may change, and ``ensures unchanged(...)`` or ``keeps`` takes one out again.

The statement then speaks about every behaviour that meets the assumptions. Two rules keep an
assumption from hiding a fault:

* A call that is not covered may do anything, undefined behaviour included. Code that can make such
  a call has no true statement.
* Where no return could meet ``ensures``, nothing is assumed about that call either. So the assumptions
  of a statement can always be met together, and a contradictory one makes nothing true.

A function that always ends the program, such as ``__assert_fail``, needs no such assumption. The model stops
there with a name for the place, and ``stop_name`` says which one.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
import re
from typing import TYPE_CHECKING, TypeVar

from .expressions import (
    AFTER,
    BEFORE,
    DOUBLE,
    ERRNO,
    MEM,
    POINTER,
    RESULT,
    ExpressionError,
    Scope,
    Term,
    both,
    condition,
    decidable_by,
    encoded,
    entry_starts,
    following,
    format_of,
    from_heap,
    has_output,
    implies,
    lean,
    lean_condition,
    parameters_of,
    pins_output,
    place,
    pointer_start,
    region,
    required,
    say,
    scan_of,
    scanned_places,
    show,
    to_release,
    truth,
    two_places,
    variables_of,
    writable,
)
from .frame import Code, Frame
from .vocabulary import ModelErrorKind

if TYPE_CHECKING:
    from .elsewhere import Context
    from .model import ModelVariable

PREFIX = "external:"
TERMINATE = "std::terminate"
EXAMPLE = "returns; requires writable(arg1, arg2.toNat); changes arg1, arg2.toNat; ensures result.toInt ≥ -1"

# What this file relies on in the Lean support library, and in the text the generator writes.
EXT, _VALUE, _OUTCOME = "CxxModel.Ext", "CxxModel.Val", "CxxModel.Outcome"
_TYPES = {"ptr": "Ptr", "i1": "Bool", "void": "Unit", "double": DOUBLE, **{f"i{bits}": f"BitVec {bits}" for bits in (8, 16, 32, 64)}}
# A function that only its own file can call is named with its file, as in ``name@src/file.c``.
_COMPILED = re.compile(r"([A-Za-z0-9_$.@?/+-]+), compiled as ([^()]+) \((.*)\), is not modeled\.")
_PAIR = re.compile(r"\{ ?(\w+), (\w+) ?\}")
_COPY = re.compile(r"ptr to a copy of %.+")
# The generator adds this sentence for a function declared with ``...``.
_FIXED = re.compile(r"\bIt takes (\d+) fixed arguments? and then a variable number of others\.")
# A C++ name says the same with a ``z`` at its end. A C name does not, so the usual ones are listed.
_VARIABLE = re.compile(r"_Z\w*z(?:\..*)?")
_FORMAT_AT = {"printf": 1, "warn": 1, "warnx": 1, **dict.fromkeys(
    ("fprintf", "sprintf", "dprintf", "asprintf", "obstack_printf", "syslog", "err", "errx", "__printf_chk"), 2),
    **dict.fromkeys(("snprintf", "error", "__fprintf_chk", "__dprintf_chk", "__asprintf_chk", "__obstack_printf_chk",
                     "__syslog_chk"), 3), "__sprintf_chk": 4, "__snprintf_chk": 5, "error_at_line": 5}
# The functions that the clause ``scan F, S`` can describe, and where they take the format and the text.
_SCANS = dict.fromkeys(("sscanf", "__isoc99_sscanf"), ("arg2", "arg1"))
_NO_FORMAT = re.compile(r"open(?:at)?(?:64)?|(?:mq|sem)_open|fcntl(?:64)?|ioctl|prctl|ptrace|syscall|semctl|mremap|execl[ep]?")
# Their arguments say what is written, are behind a pointer, or are wide characters. No clause covers that.
_NOT_DESCRIBED = re.compile(r"(?:__isoc\d+_)?v?[fs]?w?scanf|v(?:f|s|sn|d|as)?printf|__v\w*printf_chk|(?:__)?vsyslog(?:_chk)?"
                            r"|v(?:err|warn)x?|_*v?[fs]?wprintf(?:_chk)?|_Z\w*__va_list_tag\w*")
#: The functions that ``errno`` stands for in C code. They return its address.
ERRNO_PLACE = frozenset({"__errno_location", "__errno", "___errno", "_errno", "__error"})
_FIRST = ("returns", "returns or throws", "returns or ends", "throws")
KEEPS_ALL = "keeps variables"
EVERY_VARIABLE = (f"{KEEPS_ALL}: it says that every variable of the program stays as it is, so besides it the text can have no "
                  "'changes variables', 'changes elsewhere', 'keeps variable(X)' or change of a variable")
_ENDS = re.compile(r"([A-Za-z0-9_$.@?/+-]+), compiled as .*, ends the program\.")
# The library functions with a rule in the model that stops, and the name it gives.
_STOPS = {"library:abort": "abort", "library:_ZSt9terminatev": TERMINATE, "library:__clang_call_terminate": TERMINATE}
# These never return to their caller, which is all that a compiler records, but the program goes on.
_GOES_ON = re.compile(r".*longjmp.*|pthread_exit|thrd_exit|png_(?:chunk_)?error")

_T = TypeVar("_T")
_K = ModelErrorKind
_BAD_POINTER = frozenset({_K.NULL_DEREFERENCE, _K.DANGLING_POINTER})
_ORIGINS = ("from_malloc", "from_new", "from_new_array")
BROKEN = {"writable": _BAD_POINTER | {_K.OUT_OF_BOUNDS_WRITE}, "readable": _BAD_POINTER | {_K.OUT_OF_BOUNDS_READ},
           **dict.fromkeys(("initialized", "plain", "terminated", "lacks"),
                           _BAD_POINTER | {_K.OUT_OF_BOUNDS_READ, _K.UNINITIALIZED_READ}),
           # A %n that does not fit writes.
           "format": _BAD_POINTER | {_K.OUT_OF_BOUNDS_READ, _K.OUT_OF_BOUNDS_WRITE, _K.UNINITIALIZED_READ},
           "scan": _BAD_POINTER | {_K.OUT_OF_BOUNDS_READ, _K.OUT_OF_BOUNDS_WRITE, _K.UNINITIALIZED_READ,
                                   _K.MISALIGNED_ACCESS},
           **dict.fromkeys(_ORIGINS, _BAD_POINTER), "from_heap": _BAD_POINTER}
# The facts that are false, or have no value, where memory was never set.
READS_SET = frozenset({"initialized", "plain", "terminated", "lacks", "strlen", "same", "ptr", "format", "scan",
                        *(f"{sign}{bits}" for sign in "iu" for bits in (8, 16, 32, 64))})


def only_data(signature: Signature, needed: Iterable[Term], objects: Callable[[str], bool] = lambda _: False) -> tuple[str, ...]:
    """The pointers that are null or lead to data in every call that meets ``needed``. None is the address of a function.

    ``objects`` tells the words for an object of a library.
    """
    def is_null(row: Term, name: str, op: str = "=") -> bool:
        return row.op == op and {side.op for side in row.args} == {"null", "parameter"} and name in parameters_of(row)

    def shows(row: Term, name: str) -> bool:
        if row.op == "→":
            return is_null(row.args[0], name, "≠") and shows(row.args[1], name)
        if row.op in ("∧", "∨"):
            return (any if row.op == "∧" else all)(shows(item, name) for item in row.args)
        if row.op != "linked" and (row.op != "fact" or not (row.name in BROKEN or objects(row.name))):
            return is_null(row, name)
        start = pointer_start(row.args[0])
        return start.op == "parameter" and start.name == name

    needed = tuple(needed)
    return tuple(name for name, kind in signature.parameters if kind == "Ptr" and any(shows(row, name) for row in needed))


def ends_program(statement: str) -> bool:
    """Whether the model aborts at this function, by its generated assumption, and so never asks ``ext``."""
    return _ENDS.match(statement) is not None


def always_throws(lean_expr: str | None) -> bool:
    """Whether a description says that every call it covers throws, so that none comes back."""
    return lean_expr is not None and lean_expr.split(";")[0].strip() == "throws"


def stop_name(assumption_id: str, statement: str) -> str | None:
    """The name with which the model stops at this function, or None if the program does not end there."""
    found = _ENDS.match(statement)
    if found is None or assumption_id in _STOPS:
        return _STOPS.get(assumption_id)
    return None if _GOES_ON.fullmatch(found[1]) else found[1]


@dataclass(frozen=True, slots=True)
class Signature:
    """A function outside the model as the compiled code calls it. ``fixed`` counts the arguments before ``...``.

    ``copies`` are the arguments that pass a structure by value in memory. Each is the address of a copy that
    only this call has. The model ends the copy when the call returns.
    """

    symbol: str
    compiled: str
    parameters: tuple[tuple[str, str], ...]
    result: str
    fixed: int | None = None
    copies: tuple[str, ...] = ()

    @classmethod
    def read(cls, statement: str) -> Signature:
        """From the generated assumption. Raises ``ExpressionError`` if its values have no meaning here."""
        found = _COMPILED.match(statement)
        if found is None:
            raise ExpressionError("its generated assumption does not name a symbol and a compiled type")
        symbol, returned, taken = found.groups()
        fixed = _FIXED.search(statement)
        return cls.of(symbol, f"{returned} ({taken})", None if fixed is None else int(fixed[1]))

    @classmethod
    def of(cls, symbol: str, compiled: str, fixed: int | None = None) -> Signature:
        """From a compiled type such as ``{ptr, i8} (ptr, ptr)``."""
        returned, _, taken = compiled.removesuffix(")").partition(" (")
        rows = _listed(taken)
        kinds = [_pair(returned), *("Ptr" if _COPY.fullmatch(row) else _TYPES.get(row) for row in rows)]
        if None in kinds or "Unit" in kinds[1:]:
            raise ExpressionError(f"{symbol} is compiled as {compiled}, and only pointers, doubles and integers of 1, 8, "
                                  "16, 32 or 64 bits can be described, as an argument also a structure passed by value in "
                                  "memory, and as a result also two of them")
        result, *parameters = map(str, kinds)
        return cls(symbol, compiled, tuple((f"arg{number}", kind) for number, kind in enumerate(parameters, 1)), result,
                   _FORMAT_AT.get(symbol, 2 if symbol in _SCANS else None) if fixed is None else fixed,
                   tuple(f"arg{number}" for number, row in enumerate(rows, 1) if _COPY.fullmatch(row)))

    @property
    def variable(self) -> bool:
        """Whether it takes a variable number of arguments, as far as its name and the generator tell."""
        return self.fixed is not None or _VARIABLE.fullmatch(self.symbol) is not None

    def printed(self, start: Term) -> tuple[tuple[str, str], ...]:
        """The arguments that a format at ``start`` prints. Raises ``ExpressionError`` if it cannot be there."""
        names = [name for name, _ in self.parameters]
        at = names.index(start.name) + 1 if start.op == "parameter" else 0
        expected = _FORMAT_AT.get(self.symbol)
        if not at or at > (self.fixed or at) or at != (expected or at):
            raise ExpressionError(f"format: {show(start)} is not " + (
                f"arg{expected}, which is where {self.symbol} takes its format" if expected else
                "one of the arguments that every call has"))
        printed = self.parameters[self.fixed or at:]
        if whole := [name for name, _ in printed if name in self.copies]:
            raise ExpressionError(f"format: {' and '.join(whole)} is a whole structure, and no format prints one")
        return printed

    def scanned(self, start: Term, text: Term) -> Term:
        """What a call needs whose format is at ``start`` and whose input is at ``text``."""
        if (expected := _SCANS.get(self.symbol)) is None:
            raise ExpressionError(f"scan: only {' and '.join(_SCANS)} can be described with it, not {self.symbol}")
        if (start.name, text.name) != expected or {start.op, text.op} != {"parameter"}:
            raise ExpressionError(f"scan: {self.symbol} takes its format in {expected[0]} and the text it reads in "
                                  f"{expected[1]}, so the clause has to be 'scan {', '.join(expected)}'")
        if self.fixed != len(expected) or self.result != "BitVec 32":
            raise ExpressionError(f"scan: {self.symbol} is compiled as {self.compiled} with {self.fixed} fixed arguments, "
                                  "and it should return 32 bits and have 2 of them")
        if self.copies:
            raise ExpressionError(f"scan: {' and '.join(self.copies)} is a whole structure, and no format stores to one")
        return scan_of(start, text, self.parameters[len(expected):])


@dataclass(frozen=True, slots=True)
class Outside:
    """One function outside the model and everything that is assumed about it."""

    assumption_id: str
    signature: Signature
    callers: tuple[str, ...]
    returns: bool
    throws: bool
    ends: bool
    covered: Term | None
    changes: tuple[tuple[Term, Term, Term | None], ...]
    releases: Term | None
    """Where the heap object starts that it releases. With ``release_list``, that is the first one."""
    creates: bool
    ensures: Term | None
    scan: Term | None = None
    """What ``scan F, S`` requires. It also tells what such a call changes."""
    frame: Frame = field(default_factory=Frame)
    unknown: tuple[str, ...] = ()
    """Variables that the text names and the model does not have."""
    doubt: str | None = None
    """Why the compiled code can return although the text says that it never does."""
    release_list: Term | None = None
    """The ``linked`` whose entries it releases."""
    elsewhere: bool = field(default=False, repr=False)
    """Whether it also changes memory that only the function a statement is about can name."""

    @classmethod
    def read(cls, assumption_id: str, signature: Signature, callers: tuple[str, ...], text: str,
             variables: Iterable[ModelVariable] = (), code: Code = Code(),
             functions: tuple[str, ...] = ()) -> Outside:
        """Raises ``ExpressionError`` if the text has no exact meaning.

        ``variables`` are those of the model, and ``code`` is what the build shows about the function.
        ``functions`` are the names that ``is_function`` can take.
        """
        variables = tuple(variables)
        known, unknown = {ERRNO, *(row.name for row in variables)}, set()
        kept: set[str] = set()
        first, *rows = [" ".join(row.split()) for row in text.split(";")]
        if first not in _FIRST:
            raise ExpressionError(f"it has to start with {' or '.join(map(repr, _FIRST))}, as in '{EXAMPLE}'")
        before = Scope(signature.parameters, variables=None, functions=functions,
                       named=tuple((row.name, row.size) for row in variables) or None)
        after = Scope(signature.parameters, signature.result, variables=None, functions=functions, named=None)
        calls_back = elsewhere = keeps_all = False
        changes: list[tuple[Term, Term, Term | None]] = []
        changed: set[str | None] = set()
        found: dict[str, str] = {}
        for row in rows:
            word, _, rest = row.partition(" ")
            if word not in ("requires", "format", "scan", "changes", "keeps", "releases", "creates", "ensures") or (
                    bool(rest) == (word == "creates")):
                raise ExpressionError(f"{row!r} is not a clause; the clauses are 'requires C', 'format P', 'scan F, S', "
                                      "'changes P, N', 'changes P, N if C', 'changes variables', 'changes elsewhere', "
                                      "'keeps variable(X)', 'keeps variables', 'releases P', 'creates' and 'ensures C'")
            if row == "changes variables":
                calls_back = True
            elif row == "changes elsewhere":
                elsewhere = True
            elif row == KEEPS_ALL:
                keeps_all = True
            elif word == "changes":
                span, _, only = rest.partition(" if ")
                start, size = clause(word, region, span, before)
                when = clause(word, condition, only, before) if only else None
                changed.add(name := _variable(start))
                if name is not None and name not in known:
                    unknown.add(name)
                else:
                    changes.append((start, size, when))
            elif word == "keeps":
                kept.add(clause(word, one_variable, rest, before))
            elif word in found:
                raise ExpressionError(f"{word} is given twice; " + (
                    "two pointers could name the same object, which the call would then release twice"
                    if word == "releases" else "a call has one format" if word in ("format", "scan") else
                    "join the conditions with ∧"))
            else:
                found[word] = rest
        if first == "throws" and "ensures" in found:
            raise ExpressionError("ensures: it says what is true once the call has returned, and with 'throws' it never does")
        if elsewhere and first not in ("returns", "returns or ends"):
            raise ExpressionError(f"changes elsewhere: nothing says what holds there when an exception leaves "
                                  f"{signature.symbol}, so the text has to start with 'returns' or 'returns or ends'")
        said = required(clause("requires", condition, found["requires"], before)) if "requires" in found else []
        if first == "throws" and code.returns is not None and all(truth(row) == {True} for row in said):
            raise ExpressionError(f"throws: the compiled code of {signature.symbol} can return. {code.returns}")
        freed = clause("releases", to_release, found["releases"], before) if "releases" in found else None
        release_list = freed if freed is not None and freed.op == "linked" else None
        releases: Term | None = freed if release_list is None else release_list.args[0]
        start = clause("format", place, found["format"], before) if "format" in found else None
        scan = signature.scanned(*clause("scan", two_places, found["scan"], before)) if "scan" in found else None
        if scan is not None and (first != "returns" or calls_back or elsewhere or changes or kept or keeps_all
                                 or found.keys() - {"scan", "requires", "ensures"}):
            raise ExpressionError(f"scan: it says that {signature.symbol} returns and all that it changes, so besides it the "
                                  "text can only have 'returns', 'requires C' and 'ensures C'")
        if keeps_all and (calls_back or elsewhere or kept or changed - {None}):
            raise ExpressionError(EVERY_VARIABLE)
        if both_ways := kept & changed:
            raise ExpressionError(f"keeps: the clause 'changes' says that the call may change {' and '.join(sorted(both_ways))}")
        unknown |= kept - known
        needed = [*said,
                  *(() if start is None else (format_of(start, signature.printed(start), changes),)),
                  *(() if scan is None else (scan,)),
                  *(writable(start, size) if when is None else implies(when, writable(start, size))
                    for start, size, when in changes), *(() if releases is None else (from_heap(releases),) if release_list is None else
                    () if any(_origins(said, releases, release_list)) else (release_list,))]
        covered = both(*dict.fromkeys(needed)) if needed else None
        _check_arguments(signature, needed)
        if strange := {name for row in (*needed, *(term for row in changes for term in row if term is not None))
                       for name in (*variables_of(row), *_led_into(row))} - known:
            raise ExpressionError(f"{' and '.join(sorted(strange))} is not a variable of this model, so nothing tells which "
                                  "calls the assumption covers or how much they change")
        ensures = clause("ensures", condition, found["ensures"], after) if "ensures" in found else None
        if ensures is not None and (led := _led_into(ensures)):
            raise ExpressionError(f"ensures: in_variable(...) can only be required. To say that a pointer leads into {led[0]}, say "
                                  f"which byte it leads to, as in 'result = variable({led[0]})'")
        _check_copies(signature, {"changes": [start for start, _, _ in changes], "releases": [releases], "format": [start]},
                      ensures)
        if ensures is not None and (missing := variables_of(ensures) - known):
            unknown |= missing
            left = [row for row in required(ensures) if variables_of(row) <= known]
            ensures = both(*left) if left else None
        if signature.symbol in ERRNO_PLACE and not any(map(_is_errno, required(ensures) if ensures is not None else ())):
            raise ExpressionError(f"{signature.symbol} is how compiled code finds errno, so its description has to say "
                                  "'ensures result = errno'. Otherwise a statement would take errno to be unchanged by calls "
                                  "that set it")
        for _, _, when in changes:
            if when is not None and len(truth(when)) == 1:
                raise ExpressionError(f"changes: {show(when)} is {'always' if True in truth(when) else 'never'} true, so "
                                      "it is no condition")
            if when is not None and any(row.op == "fact" and row.name in BROKEN for row in when.walk()):
                raise ExpressionError(f"changes: {show(when)} says which memory is there. As a condition it would make a "
                                      "call with a wrong pointer harmless, so it belongs in 'requires'")
        if covered is not None and truth(covered) == {False}:
            raise ExpressionError(f"no call can meet {show(covered)}")
        if ensures is not None and not has_output(ensures):
            raise ExpressionError(f"ensures: {show(ensures, False)} mentions neither the result nor memory after the call")
        if ensures is not None and "creates" not in found and any(row.name == "created" for row in ensures.walk()):
            raise ExpressionError("ensures: created(...) needs the clause 'creates'; without it the call creates nothing")
        if ensures is not None and True not in truth(ensures, () if covered is None else (covered,)):
            raise ExpressionError(f"ensures: nothing can meet {show(ensures, False)}")
        # sscanf calls nothing it is given, whatever its places are.
        data = only_data(signature, needed) if scan is None else tuple(name for name, _ in signature.parameters)
        frame = Frame.of(signature.parameters, variables, code, calls_back=calls_back, data=data, kept=kept,
                         keeps_all=keeps_all)
        return cls(assumption_id, signature, callers, first != "throws", first in ("returns or throws", "throws"),
                   first == "returns or ends", covered, tuple(changes), releases, "creates" in found, ensures, scan, frame,
                   tuple(sorted(unknown)), code.returns if first == "throws" else None, release_list, elsewhere)

    def with_errno(self) -> Outside:
        """The same for a statement that needs to know what may happen to ``errno``."""
        return replace(self, frame=replace(self.frame, errno=True))

    @property
    def symbol(self) -> str:
        return self.signature.symbol

    @property
    def terms(self) -> tuple[Term, ...]:
        rows = (self.covered, *(term for row in self.changes for term in row), self.releases, self.release_list, self.ensures)
        return tuple(row for row in rows if row is not None)

    @property
    def unstated(self) -> tuple[tuple[Term, Term, Term | None], ...]:
        """The ranges it changes of which ``requires`` does not say that all their bytes are set."""
        needed = required(self.covered) if self.covered is not None else []

        def is_set(row: Term, start: Term, size: Term) -> bool:
            return row.op == "fact" and row.name in ("initialized", "plain") and row.args[0] == start and (
                row.args[1] == size or row.args[1].op == size.op == "number" and row.args[1].value >= size.value)

        return tuple((start, size, when) for start, size, when in self.changes if not any(
            is_set(row, start, size) or when is not None and row.op == "→" and row.args[0] == when
            and any(is_set(item, start, size) for item in required(row.args[1])) for row in needed))

    @property
    def unclear(self) -> tuple[str, ...]:
        """The pointers for which nothing tells whether the memory they lead to has to be set.

        A range that the function changes counts as one it writes. One that is only ``writable`` does not.
        """
        needed = required(self.covered) if self.covered is not None else []
        said = [*(row for need in needed for row in need.walk() if row.op == "fact" and row.name in READS_SET),
                *(row for row in needed if row.op == "=" and any(side.op == "null" for side in row.args)),
                *(start for start, _, _ in self.changes), *(() if self.releases is None else (self.releases,))]
        named = {name for row in said for name in parameters_of(row)}
        return tuple(name for name, kind in self.signature.parameters if kind == "Ptr" and name not in named)

    @property
    def detects(self) -> frozenset[ModelErrorKind]:
        """The failures that show as a call this assumption does not cover."""
        if self.covered is None:
            return frozenset()
        always = {_K.CALLEE_PRECONDITION} | ({_K.INVALID_FREE} if self.releases is not None else set())
        return frozenset(always).union(
            *(BROKEN.get(row.name, ()) for row in self.covered.walk() if row.op == "fact"))

    def kept(self, returned: bool = True, first: str = BEFORE) -> str:
        """The memory after a covered call as a Lean expression, without the change to the list of calls.

        A call that ends the program has not released anything. With ``scan`` the result says what has changed.
        ``first`` is memory before the call, already with what the call changes elsewhere.
        """
        memory = first if self.scan is None else (
            f"(takenFirst' {BEFORE} {AFTER} {_SCANNED} {scanned_places(self.scan)})")
        for start, size, when in self.changes:
            what = "taken'" if when is None else "takenIf'"
            may = "" if when is None else f" (decide ({lean_condition(when)}))"
            memory = f"({what} {memory} {AFTER}{may} {lean(start)} {lean(size)})"
        if returned and self.releases is not None:
            memory = f"(released' {memory} {lean(self.releases)})" if self.release_list is None else (
                f"(releasedList' ({following(self.release_list)}) {BEFORE}.dyn.size {lean(self.releases)} {memory})")
        memory = self.frame.around(memory)
        return f"(grown' {memory} {AFTER})" if self.creates else memory

    def definitions(self, number: int, long: bool = False, write: Callable[[Term], str] = lean_condition,
                    table: Context | None = None) -> tuple[str, ...]:
        """The Lean definitions, of which ``Outside<number>`` is the assumption. ``write`` puts a condition in Lean.

        With a ``table``, each of them also takes the inputs of the function that the statement is about.
        """
        own = f" ({BEFORE} : {MEM})" + "".join(f" ({name} : {lean_type(kind)})" for name, kind in
                                             self.signature.parameters)
        given, passed = ("", "") if table is None else (table.given, table.passed)
        binders = given + own
        on = f"{passed} {BEFORE}" + "".join(f" {name}" for name, _ in self.signature.parameters)
        values = ", ".join(encoded(kind, name) for name, kind in self.signature.parameters)
        returns = self.signature.result != "Unit"
        left = f"{f' ({RESULT} : {lean_type(self.signature.result)})' if returns else ''} ({AFTER} : {MEM})"
        first = BEFORE if table is None else table.start
        kept, stopped = (f"{AFTER} = {{ {self.kept(returned, first)} with calls := {AFTER}.calls }}"
                         for returned in (True, False))
        some = f"∃ {RESULT} : {lean_type(self.signature.result)}, value' = {encoded(self.signature.result, RESULT)} ∧ "
        ends = (f"{kept} ∧ Returned{number}{on} {AFTER}" if not returns else
                f"{kept} ∧ {some}Returned{number}{on} {RESULT} {AFTER}" if self.scan is None else
                f"{some}{kept} ∧ Returned{number}{on} {RESULT} {AFTER}")
        value = "value'" if returns else ".unit"
        # The facts that a table keeps held before the call, so memory that stays as it was is always an answer. That is
        # not so once an object is released that one of them is about.
        kept_facts = () if table is None else table.returned
        possible = (f"(∃ {f'{value} ' if returns else ''}{AFTER}, Answer{number}{on} (.ok {value} {AFTER})) →\n    "
                    if self.ensures is not None or kept_facts and self.releases is not None else "")
        true = [*(() if self.scan is None else (
            f"(assigned' {AFTER} {_SCANNED} {scanned_places(self.scan)} = true)",)),
                *(() if self.ensures is None else (write(self.ensures),)), *kept_facts]
        covered = [*(() if self.covered is None else (write(self.covered),)), *(() if table is None else table.covered)]
        returned = (
            f"/-- What is true once such a call has returned. -/\ndef Returned{number}{binders}{left} : Prop :=\n  "
            + (" ∧ ".join(true) or "True"),
            decidable(f"Returned{number}", binders + left, f"{on}{f' {RESULT}' if returns else ''} {AFTER}", long, self.terms),
        )
        return (
            f"/-- The calls to `{self.symbol}` that the assumption about it covers. -/\n"
            f"def Covered{number}{binders} : Prop :=\n  "
            + (" ∧ ".join(covered) or "True"),
            decidable(f"Covered{number}", binders, on, long, self.terms),
            *(returned if self.returns else ()),
            f"/-- How such a call may end, and what it leaves in memory. -/\n"
            f"def Answer{number}{binders} (answer' : {_OUTCOME} {_VALUE}) : Prop :=\n  match answer' with\n"
            + (f"  | .ok {value if returns else '_'} {AFTER} => {ends}\n" if self.returns else "")
            + (f"  | .threw _ {AFTER} => {kept}\n" if self.throws else "")
            + (f"  | .aborted place' {AFTER} => place' = \"{self.symbol}\" ∧ {stopped}\n" if self.ends else "")
            + "  | _ => False",
            f"/-- The assumption about `{self.symbol}`. A call that is not covered may do anything"
            f"{', and so may one that no return could answer as assumed' if possible else ''}. -/\n"
            f"def Outside{number} (ext' : {EXT}){given} : Prop :=\n  ∀{own}, Covered{number}{on} →\n"
            f"    {possible}Answer{number}{on} (ext' \"{self.symbol}\" [{values}] {BEFORE})",
        )

    # What it says

    def reading(self) -> Iterator[str]:
        name = self.symbol
        taken = [f"{row} ({kind_words(kind)})" for row, kind in self.signature.parameters]
        yield (f"{name} is outside the model. It is called by {', '.join(self.callers)}, compiled as "
               f"{self.signature.compiled}{', with arguments ' + ', '.join(taken) if taken else ''}. A compiled type does "
               "not tell which integers are signed.")
        if copies := self.signature.copies:
            one = len(copies) == 1
            yield (f"{' and '.join(copies)} {'is the address of a structure' if one else 'are the addresses of structures'} "
                   f"passed by value: a copy that only this call has. {'It ends' if one else 'They end'} with the call, so "
                   "any later use of that address makes the statement false.")
        yield (f"The assumption covers every call to {name}." if self.covered is None else
               f"The assumption covers a call to {name} only if this is true when it is made: {say(self.covered)}. "
               f"In the exact notation: {show(self.covered)}")
        stored = None if self.scan is None else (
            f"the first n places that the conversions of the text at {say(self.scan.args[0])} store to (n is the "
            "returned value; with -1 it can be any number of them from the first on)")
        apart = "memory to which none of its arguments leads, as said separately for this code" if self.elsewhere else None
        ranges = " and ".join(filter(None, (_ranges(self.changes), stored, self.frame.words, apart)))
        way = ("never returns: it always throws an exception" if not self.returns else
               "returns or throws an exception" if self.throws else
               "returns or ends the program there" if self.ends else "returns")
        yield (f"A covered call to {name} {way}, without undefined "
               f"behaviour. It {f'may change {ranges}, to anything, and nothing else' if ranges else 'changes no memory'}. "
               f"It {'may create' if self.creates else 'creates no'} new objects and "
               + self._released())
        if (spared := self.frame.spared(name, bool(self.changes) or self.scan is not None)) is not None:
            yield spared
        if (claimed := self.frame.claimed(name)) is not None:
            yield claimed
        if self.unknown:
            yield (f"What the text says about {' and '.join(self.unknown)} is left out, because the code in question does not "
                   f"use {'that variable' if len(self.unknown) == 1 else 'those variables'}.")
        if self.ends:
            yield (f"If {name} ends the program, or another program takes its place, no code after the call runs. A "
                   "statement accepts that only if it says that the program may stop. Otherwise such an end makes it "
                   "false.")
        if not self.returns:
            yield (f"No code after a covered call to {name} runs, except what handles the exception. Whatever is said here "
                   "about memory is true when the exception leaves. Nothing is assumed about which exception it is"
                   f"{f', or about what {name} writes' if ranges else ''}.")
        elif self.scan is not None:
            yield ("The returned n is a number from -1 to the number of conversions. Each of the first n places then holds "
                   "some number, and nothing is assumed about which. Every later place keeps what it held before the call. "
                   "If one of those was never set, a use of it makes the statement false. With -1, any number of places "
                   "from the first on can hold a new number, because glibc also returns -1 when it runs out of memory after "
                   "it has stored some. The others keep what they held.")
        elif self.ensures is None:
            yield (f"Nothing is assumed about what {name} returns{' or writes' if ranges else ''}"
                   f"{', except what is said separately about memory elsewhere' if self.elsewhere else ''}.")
        if self.returns and self.ensures is not None:
            yield (f"Once {name} has returned, this is true: {say(self.ensures, False)}. In the exact notation: "
                   f"{show(self.ensures, False)}")
        yield (f"{name} may do anything these limits allow, and equal calls may get different answers wherever they "
               "leave room. A call that is not covered, that is compiled with types not listed here"
               f"{', or that no return could answer as assumed' if self.ensures is not None else ''}, may do anything "
               "at all, so the statement is false if one can be reached.")

    def _released(self) -> str:
        if self.releases is None:
            return "releases none."
        when, start = "releases, if it returns," if self.ends else "always releases", say(self.releases)
        if self.release_list is None:
            return (f"{when} the heap object that starts at {start}, and no other. Any later use or release of that object "
                    "makes the statement false, and so does this call if the pointer is null, was already released or is not "
                    "the start of a heap object.")
        name, step = self.release_list.name, say(self.release_list.args[1])
        return (f"{when} the heap object that starts at each entry of a list, and no other. The entries are at {name}, which is "
                f"first [{start}] and then each time [{step}] until that is null. If [{start}] is null, there are none. Any "
                "later use or release of one of those objects makes the statement false, and so does this call if an entry was "
                "already released, is not the start of a heap object or comes twice.")

    def warnings(self, unset: bool = False) -> Iterator[str]:
        """What a reader has to check. ``unset``: whether the claim is about data that was never set."""
        name, named = self.symbol, parameters_of(self.covered) if self.covered is not None else frozenset()
        loose = [row for row, kind in self.signature.parameters if kind == "Ptr" and row not in named]
        if loose:
            yield (f"Nothing is required of {' and '.join(loose)} of {name}. A call that passes a null, released or "
                   "wrong pointer, or too little memory, there is assumed to be harmless.")
        if not self.returns:
            yield (f"The assumption says that {name} never returns, so a fault in the code after a call does not count. Check "
                   "in the documentation that every call the assumption covers throws."
                   + (f" Its compiled code can return: {self.doubt}" if self.doubt is not None else ""))
        if self.elsewhere and self.covered is not None and any(
                row.op == "fact" and row.name == "format" for row in self.covered.walk()):
            yield (f"Nothing checks whether what the format of {name} reads lies in memory that the call changes elsewhere. "
                   "The statement takes it that the call reads all of it before it changes that memory.")
        if unset and (open_ranges := self.unstated):
            yield only_written(name, open_ranges)
        if self.releases is not None and not any(
                row.name in _ORIGINS for row in _origins(
                    required(self.covered) if self.covered is not None else (), self.releases, self.release_list)):
            what = "object that {} releases comes" if self.release_list is None else "objects that {} releases come"
            yield (f"Nothing is required about where the {what.format(name)} from. A call that passes "
                   f"memory from malloc, new or another function, which {name} must not release, is assumed to be "
                   "harmless.")
        pinned = [row for row in required(self.ensures) if not _is_errno(row)] if self.ensures is not None else []
        if pinned and (row := pins_output(both(*pinned))) is not None:
            yield (f"The assumption about {name} ties its answer to exact values: {show(row, False)}. Where that "
                   "leaves one value, the same call with the same memory always gets the same answer. Check that it "
                   "really does.")


# What a function with the clause ``scan`` returned, as a number.
_SCANNED = f"(BitVec.toInt {RESULT})"


def _variable(place: Term) -> str | None:
    """The variable that the place is in, if it is counted from one."""
    while place.op.startswith("move"):
        place = place.args[0]
    return place.name if place.op == "variable" else None


def one_variable(text: str, scope: Scope) -> str:
    """The variable after ``keeps``."""
    found = place(text, scope)
    if found.op != "variable" or found.name == ERRNO:
        raise ExpressionError("it takes one variable of the program, as in 'keeps variable(name)'")
    return found.name


def _led_into(term: Term) -> tuple[str, ...]:
    """The variables that ``in_variable`` names."""
    return tuple(sorted({row.name for row in term.walk() if row.op == "named"}))


def _is_errno(row: Term) -> bool:
    return row.op == "=" and {side.op for side in row.args} == {"result", "variable"} and variables_of(row) == {ERRNO}


def only_written(name: str, ranges: Iterable[tuple[Term, Term, Term | None]]) -> str:
    """The warning about ranges that a function changes and may read first."""
    return (f"{name} may change {_ranges(ranges)}. The contract does not say that these bytes are set before the call, and "
            f"not whether {name} reads them before it changes them. The statement takes it that they are only written. "
            "Check that in the documentation, because the finding is about data that was never set.")


def _ranges(rows: Iterable[tuple[Term, Term, Term | None]]) -> str:
    return " and ".join(f"the {say(size)} bytes at {say(start)}"
                        + (f" (only if {say(when)} when it is called)" if when is not None else "")
                        for start, size, when in rows)


def clause(word: str, read: Callable[[str, Scope], _T], text: str, scope: Scope) -> _T:
    try:
        return read(text, scope)
    except ExpressionError as error:
        raise ExpressionError(f"{word}: {error}") from error


def _pair(compiled: str) -> str | None:
    """The Lean type of a result, which can also be a structure of two values."""
    if (found := _PAIR.fullmatch(compiled)) is None:
        return _TYPES.get(compiled)
    parts = [_TYPES.get(row) for row in found.groups()]
    return None if None in parts or "Unit" in parts else f"({parts[0]} × {parts[1]})"


def lean_type(kind: str) -> str:
    """The type as it is written in a statement."""
    if " × " in kind:
        return f"({' × '.join(map(lean_type, kind[1:-1].split(' × ')))})"
    return {"Ptr": POINTER, DOUBLE: f"(CxxModel.{DOUBLE})"}.get(kind, kind)


def kind_words(kind: str) -> str:
    """What an argument of the type is, in words."""
    return {"Ptr": "a pointer", "Bool": "a truth value", DOUBLE: "a double"}.get(
        kind, f"{kind.removeprefix('BitVec ')} bits")


def _listed(taken: str) -> list[str]:
    """The types between ``, ``. The name of a C++ template can have commas of its own, inside brackets."""
    rows, depth = [""], 0
    for part in re.split(r"(, |[<>(){}\[\]])", taken):
        depth += (part in {*"<({["}) - (part in {*">)}]"})
        if depth < 0:
            break
        if part == ", " and depth == 0:
            rows.append("")
        else:
            rows[-1] += part
    if depth != 0:
        raise ExpressionError(f"the types ({taken}) cannot be told apart")
    return rows if taken else []


def _check_copies(signature: Signature, places: dict[str, list[Term | None]], ensures: Term | None) -> None:
    """Refuses a text by which the copy of a structure passed by value could outlive the call."""
    def root(term: Term) -> Term:
        return root(term.args[0]) if term.op.startswith("move") else term

    def named(term: Term) -> Iterator[str]:
        if term.op == "parameter":
            yield term.name
        # What memory held before the call can come from the copy.
        elif term.op != "fact" or not term.before:
            for row in term.args:
                yield from named(row)

    found = [(word, root(row).name) for word, rows in places.items() for row in rows if row is not None]
    found += [("ensures", name) for name in (() if ensures is None else named(ensures))]
    for word, name in found:
        if name in signature.copies:
            raise ExpressionError(f"{word}: {name} is the address of a copy that only this call has, and the copy ends with "
                                  "the call. Only 'requires' can name it, and 'ensures' inside old(...)")


def _origins(said: Iterable[Term], start: Term, entries: Term | None) -> Iterator[Term]:
    """What these conditions say about ``start`` alone, or about what starts at each of ``entries``."""
    for row in said:
        if entries is not None:
            if row.op == "linked" and row.args[:2] == entries.args[:2]:
                yield from entry_starts(row)
        elif row.op == "fact" and row.args == (start,):
            yield row


def _check_arguments(signature: Signature, needed: list[Term]) -> None:
    """Whether the description says all it has to about arguments whose number and types vary."""
    name = signature.symbol
    if name in _SCANS:
        if any(row.op == "fact" and row.name == "scan" for row in needed):
            return
        raise ExpressionError(f"{name} stores where its format says. Add the clause 'scan {', '.join(_SCANS[name])}'. Without "
                              "it, the statement would call a format harmless that does not fit the arguments")
    if _NOT_DESCRIBED.fullmatch(name):
        raise ExpressionError(f"no clause can describe {name}: what it reads or writes follows from a format, and that is "
                              f"for scanf (only {' and '.join(_SCANS)} can be described), for wide characters or for "
                              "arguments that the call does not show")
    if not signature.variable or _NO_FORMAT.fullmatch(name) or any(
            row.op == "fact" and (row.name == "format" or row.name == "lacks" and row.args[1].value == ord("%")
                                  and row.args[0].name == f"arg{_FORMAT_AT.get(name)}") for row in needed):
        return
    raise ExpressionError(f"{name} takes a variable number of arguments. Add the clause 'format P' for the argument P that is "
                          "its format. Without it, the statement would call a format harmless that does not fit the arguments")


def decidable(what: str, binders: str, on: str, long: bool, terms: tuple[Term, ...]) -> str:
    return f"instance{binders} : Decidable ({what}{on}) := by\n  delta {what}; {decidable_by(long, terms)}"
