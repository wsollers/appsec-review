"""The small language that preconditions and properties are written in.

A contract author or a model writes an expression as text. It never reaches Lean as text. It is
parsed, checked against the function's parameters, and printed again by code, so an expression can
only say what this file gives a meaning to, and every one of them can be decided on a given input.

Values
  ``n.toNat`` / ``n.toInt``   an integer parameter read as unsigned / signed. A bare ``n`` is refused.
  ``flag``                    a ``Bool`` parameter is a condition.
  ``trunc(x)`` / ``finite(x)`` / ``nan(x)``  a ``double`` without its fraction / whether it is a finite number / whether
                              it is a NaN. An infinite x is neither. No other arithmetic or order of doubles can be
                              written. ``x = y`` compares their bits. A ``double`` that the function of a statement
                              receives has no name: the statement is about every value of it, also a NaN.
  ``result``                  the returned value, read the same way. A pair is ``result.1``, ``result.2``.
  ``x.pos.y.toNat``           a member of a structure that is passed in a register, or of ``result`` if one is returned
                              there. An element of an array is ``x.arr[3].toNat``. The names are the ones the model's
                              manifest lists under ``registers``.
  ``0x1F``, ``31``, ``-1``    numbers. All arithmetic is exact, so nothing wraps or saturates.
  ``null``, ``p + n``         pointers. ``p + n`` is n bytes further. ``null + n`` is null.
  ``variable(name)``          the address of a variable that exists for the whole run, as in
                              ``i32(variable(_ZL7retries@src/net.c)) ≥ 0``. The name is the one the model's
                              manifest lists under ``variables``. It says nothing about what is stored there.
  ``errno``                   the address of the C library's error number, 4 bytes that always hold a number.

Operators, loosest first
  ``→``  ``∨``  ``∧``  ``¬``  then ``= ≠ < ≤ > ≥`` (not chained), then ``+ -``, then ``*``.
  ASCII forms: ``->  \\/  /\\  !  !=  <=  >=``.

Facts about memory are in ``FACTS`` below. In a precondition, ``guard`` or ``bound`` they describe
memory before the call. In ``ensures``, ``effect`` or ``measure`` they describe memory after it, and
``old(...)`` describes memory before it.

``is_function(p, "f", "g")`` says that p is the address of one of these functions. Without it, nothing is known
about a call through a pointer that the caller hands over. The names are the ones the model's manifest lists under
``named_functions``. Null is none of them, so a pointer that may be null needs ``p = null ∨ is_function(p, "f")``.
It says nothing about what the functions do, or about other pointers that they need. For a ``std::function``, name
both of its functions and what its data has to be, with one alternative for each callable:
``(is_function(ptr(f + 16), "manager1") ∧ is_function(ptr(f + 24), "invoker1") ∧ readable(ptr(f), 8)) ∨ ...``.

``in_variable(p, variable(X))`` says that p leads into this one variable of the program. The function need not use it
itself: X is one of the names that the model's manifest lists under ``named_variables``. It does not say which byte p
leads to, so it needs a ``readable(p, n)`` beside it. It is for a text that callers keep in a variable, together with a
description of outside code that ``keeps variable(X)``: ``not_in_variable(p) ∨ in_variable(p, variable(X))``.

``is_set(x.pos.y)`` says that every byte of such a member has a value, and ``is_set(x)`` says it for each member of x
that is not a part of a union. A member can also hold a part of a pointer. ``x.pos.y.toNat ≥ 0`` rules that out as well.
Bytes between the members never have a value, and nothing can be said about them.

``every(i, 16, C)`` says that C holds for each whole number i from 0 to 15, as in
``every(i, 16, readable(table + 24 * i, 24))``. The count is written as a number. It is for arrays, where
the place of an element follows from its number. For a linked list there is ``linked``, and for the entries of a
``std::map`` there are the words ``map`` and ``entry`` of ``library_words.py``.

``total(i, 24, E)`` is the sum of the number E over the same values of i, and ``total(i, 24, E if C)`` adds
up only those for which C holds, as in ``total(i, 24, u32(slots + 16 * i + 8) if u64(slots + 16 * i) ≥ since)``.
C can compare numbers and test truth values. It cannot ask which memory is there.

``chained(i, n, 40, E, C)`` is for entries that follow each other in memory without a gap, each with a size of its
own, as in ``chained(i, u64(log + 8), 40, 40 + u32(ptr(log) + i + 8))``. i is where an entry starts, counted from the
start of the first: 0, then E for i = 0, and so on. The last one has to end at exactly n, and E is at least 40. How
many there are is open. C holds for each of them and may be left out.

``linked(x, P, E, C)`` is for a list whose next entry is found by following a pointer, as in
``linked(x, ptr(list), ptr(x + 8), from_heap(x) ∧ plain(x, 8))``. x is the address of an entry: first P, then E each
time, until that is null. With P = null there are no entries and it is true. How many there are is open, but none
comes twice, so every list ends. C holds for each of them. It has to say that x is the start of an object that is
alive, with ``from_heap(x)``, ``from_malloc(x)``, ``from_new(x)``, ``from_new_array(x)`` or ``created(x)``.

``Scope.words`` adds words that ``library_words.py`` explains. Every contract has those about a ``std::string``
and its text, as in ``string(this_ + 24)``. A described library brings others, for its own objects.

Reading a number or pointer that is not there makes the surrounding condition false, whichever way
round the condition is written. It never yields a default value.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import reduce
from itertools import product
from operator import and_, or_
import re
from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .model import RegisterLayout, RegisterMember

# Everything taken from the Lean support library is named here or in ``HELPERS``.
MEM, POINTER, NULL, BYTE, BLOCK, KIND, VALUE = (
    f"CxxModel.{name}" for name in ("Mem", "Ptr", "Ptr.null", "Byte", "Block", "Kind", "Val"))
BEFORE, AFTER, RESULT = "mem'", "after'", "result'"

_MAX_TERMS, _MAX_DEPTH, _MAX_CASES = 200, 40, 20_000
MAX_REPEATS = 4096  # for ``every`` and ``total``, over all that are nested in each other
_MAX_WAYS = 16
DOUBLE = "Fp 64"  # The type of a ``double``, as the generator and the support library name it.
ERRNO = "(errno)"  # No variable of a model has this name, because no symbol has brackets.
ERRNO_STORAGE = f'[{{ name := "{ERRNO}", align := 4, size := 4 }}]'


class ExpressionError(ValueError):
    """The text has no exact meaning in this language."""


class Sort(StrEnum):
    CONDITION = "a condition"
    NUMBER = "a number"
    POINTER = "a pointer"
    BITS = "a machine integer"
    REAL = "a floating-point number"
    PAIR = "a pair"
    TEXT = "a text"
    CHOICE = "a named answer"
    LIBRARY = "a value of a library's type"
    STRUCTURE = "a structure in a register"
    MEMORY = "a piece of memory"


C, N, P = Sort.CONDITION, Sort.NUMBER, Sort.POINTER


@dataclass(frozen=True, slots=True)
class Term:
    """One node. ``before`` is set on a memory fact that describes memory before the call.

    ``variable`` is the address of the variable in ``name``, and of ``errno`` if that is ``ERRNO``.
    ``function`` is the address of the function in ``name``. Only the fact ``is_function`` has such arguments.
    ``named`` is the variable in ``name`` with its size in ``value``. Only the fact ``in_variable`` has such an argument.
    ``every`` has its index in ``name`` and the count in ``value``. Inside it, the index is a term of its own.
    So has ``total``, whose ``args`` are the number to add up and, if there is one, the condition for it.
    ``each`` is the same with a count that is not written as a number. It has the count as its first argument,
    only a library's words can make one, and it may be about nothing at all.
    ``linked`` has the first entry, the next one and the condition as ``args``. Its index is a pointer, and ``before``
    says which memory limits how many entries there can be.
    ``family`` has a piece of memory for each index, for the fact ``disjoint``. Its arguments are the count, the memory and,
    if there is one, the condition for it. A count that is written as a number is its value too.
    ``meaning`` is set on a fact that is not in ``FACTS`` but comes from ``Scope.words`` or ``Scope.registers``.
    One about a structure in a register has a bit in ``value`` for each byte it is about.
    """

    op: str
    sort: Sort
    args: tuple[Term, ...] = ()
    name: str = ""
    value: int = 0
    before: bool = True
    low: int | None = None
    high: int | None = None
    meaning: Fact | None = field(default=None, repr=False)

    def walk(self) -> Iterator[Term]:
        yield self
        for item in self.args:
            yield from item.walk()


@dataclass(frozen=True, slots=True)
class Fact:
    """``lean`` and ``defined`` use {m} for the memory and {0}, {1} for the arguments.

    The last four are for facts from ``Scope.words``: how the fact is written, the Lean type of a value that
    only values of the same type can be compared with, the names such a value can have, and conditions that hold
    wherever the fact does.
    """

    takes: tuple[Sort, ...]
    gives: Sort
    lean: str
    words: str
    means: str
    defined: str = ""
    low: int | None = None
    high: int | None = None
    memory: bool = True
    after_only: bool = False
    shown: str = ""
    kind: str = ""
    names: tuple[str, ...] = ()
    implies: tuple[str, ...] = ()


# Lean definitions a statement may need, in the order in which ``helper_module.py`` prints them. A new one also
# belongs in its ``_LATER``, or every statement changes.
HELPERS = MappingProxyType({
    "moved'": f"""\
/-- The pointer `n` bytes after `p`. -/
def moved' (p : {POINTER}) (n : Int) : {POINTER} :=
  match p with
  | .null => .null
  | .loc b i => .loc b (i + n)""",
    "object'": f"""\
/-- The live object `p` points into, and where in it. Nothing if `p` is null or the object is gone. -/
def object' (m : {MEM}) (p : {POINTER}) : Option ({BLOCK} × Int) :=
  match p with
  | .null => none
  | .loc b i => match m.block? b with
    | some o => if o.live then some (o, i) else none
    | none => none""",
    "readable'": f"""\
def readable' (m : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  match object' m p with
  | some (o, i) => decide (0 ≤ n) && decide (0 ≤ i) && decide (i + n ≤ o.data.size)
  | none => false""",
    "writable'": f"""\
def writable' (m : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  readable' m p n && match object' m p with
  | some (o, _) => o.kind.writable
  | none => false""",
    "aligned'": f"""\
def aligned' (m : {MEM}) (p : {POINTER}) (k : Int) : Bool :=
  match object' m p with
  | some (o, i) => (o.align : Int) % k == 0 && i % k == 0
  | none => false""",
    "bytes'": f"""\
def bytes' (m : {MEM}) (p : {POINTER}) (n : Int) : List {BYTE} :=
  match object' m p with
  | some (o, i) => (List.range n.toNat).map fun k => o.data.getD (i.toNat + k) .undef
  | none => []""",
    "initialized'": f"""\
def initialized' (m : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  readable' m p n && (bytes' m p n).all fun | .undef => false | _ => true""",
    "exact'": f"""\
/-- Whether the `n` bytes at `p` are initialized and none is part of a NaN whose bits are open. -/
def exact' (m : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  readable' m p n && (bytes' m p n).all fun | .undef | .nan _ _ => false | _ => true""",
    "plain'": f"""\
def plain' (m : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  readable' m p n && (bytes' m p n).all fun | .val _ => true | _ => false""",
    "number'": f"""\
/-- The unsigned little-endian number in the `n` bytes at `p`, if they are all there and plain. -/
def number' (m : {MEM}) (p : {POINTER}) (n : Nat) : Option Nat :=
  if readable' m p n then (CxxModel.leNat (bytes' m p n)).toOption else none""",
    "pointer'": f"""\
/-- The pointer stored at `p`, if one is. -/
def pointer' (m : {MEM}) (p : {POINTER}) : Option {POINTER} :=
  if readable' m p 8 then (CxxModel.decodePtr (bytes' m p 8)).toOption else none""",
    "distance'": f"""\
/-- The exact number of bytes from `p` to `q`, if both are in one live object or just past its end. -/
def distance' (m : {MEM}) (p q : {POINTER}) : Option Int :=
  match p, q, object' m p with
  | .loc b i, .loc c j, some (o, _) =>
    if b = c ∧ 0 ≤ i ∧ i ≤ o.data.size ∧ 0 ≤ j ∧ j ≤ o.data.size then some (j - i) else none
  | _, _, _ => none""",
    "untilZero'": f"""\
def untilZero' (n : Nat) : List {BYTE} → Option Nat
  | .val v :: rest => if v = 0#8 then some n else untilZero' (n + 1) rest
  | _ => none""",
    "length'": f"""\
/-- How many bytes precede the first zero byte at or after `p`, if there is one in the object. -/
def length' (m : {MEM}) (p : {POINTER}) : Option Nat :=
  match object' m p with
  | some (o, i) => if 0 ≤ i then untilZero' 0 (o.data.toList.drop i.toNat) else none
  | none => none""",
    "lacks'": f"""\
/-- Whether a zero byte ends the bytes at `p` and none of those before it has the value `c`. -/
def lacks' (m : {MEM}) (p : {POINTER}) (c : Int) : Bool :=
  match length' m p with
  | some n => (bytes' m p n).all fun | .val v => (v.toNat : Int) != c | _ => false
  | none => false""",
    "same'": f"""\
def same' (m : {MEM}) (p q : {POINTER}) (n : Int) : Bool := bytes' m p n == bytes' m q n""",
    "separate'": f"""\
def separate' (p : {POINTER}) (n : Int) (q : {POINTER}) (k : Int) : Bool :=
  match p, q with
  | .loc b i, .loc c j => b != c || decide (n ≤ 0) || decide (k ≤ 0) || decide (i + n ≤ j) || decide (j + k ≤ i)
  | _, _ => true""",
    "differentObjects'": f"""\
/-- Whether `p` and `q` lead into two objects, or one of them is null. A released object still counts. -/
def differentObjects' (p q : {POINTER}) : Bool :=
  match p, q with
  | .loc b _, .loc c _ => b != c
  | _, _ => true""",
    "notInVariable'": f"""\
/-- Whether `p` does not lead into a variable of the program that can change. -/
def notInVariable' (m : {MEM}) (p : {POINTER}) : Bool :=
  match p with
  | .loc (.glob g) _ => match m.glob.lookup g with
    | some b => b.kind != .global
    | none => true
  | _ => true""",
    "inVariable'": f"""\
/-- `p` leads into this variable of the program, which is there with its size. -/
def inVariable' (m : {MEM}) (p : {POINTER}) (name : String) (size : Nat) : Bool :=
  match p with
  | .loc (.glob g) _ => g == name && (m.glob.lookup name).any fun b => b.kind == .global && b.live && b.data.size == size
  | _ => false
""",
    "dangling'": f"""\
/-- Whether `p` points into an object that is gone: it was released, or its scope has ended. -/
def dangling' (m : {MEM}) (p : {POINTER}) : Bool :=
  match p with
  | .null => false
  | .loc b _ => (m.block? b).any fun o => !o.live""",
    "digits'": """\
/-- The decimal number at the start of a text, 0 if there is none, and what follows it. -/
def digits' (n : Nat) : List Char → Nat × List Char
  | [] => (n, [])
  | c :: t => if '0' ≤ c ∧ c ≤ '9' then digits' (10 * n + (c.toNat - 48)) t else (n, c :: t)""",
    "count'": f"""\
/-- A width or a precision: a number, or `*` for the next argument. With what is left of both lists. -/
def count' (t : List Char) (vs : List {VALUE}) : Option (Int × List Char × List {VALUE}) :=
  match t, vs with
  | '*' :: t, .int 32 n :: vs => some (n.toInt, t, vs)
  | '*' :: _, _ => none
  | t, vs => some ((digits' 0 t).1, (digits' 0 t).2, vs)""",
    "size'": """\
/-- How many bits the length letters stand for, and what follows them. -/
def size' : List Char → Option Nat × List Char
  | 'h' :: 'h' :: t | 'h' :: t => (some 32, t)
  | 'l' :: 'l' :: t | 'l' :: t | 'j' :: t | 'z' :: t | 't' :: t => (some 64, t)
  | t => (none, t)""",
    "conversion'": f"""\
/-- One conversion after its `%`, if the next arguments fit it: the string it reads and at most how
much of it, then what is left of both lists. -/
def conversion' (t : List Char) (vs : List {VALUE}) :
    Option (List ({POINTER} × Option Nat) × List Char × List {VALUE}) := do
  let flags := t.takeWhile fun c => ['-', '+', ' ', '#', '0'].contains c
  let (_, t, vs) ← count' (t.drop flags.length) vs
  let (limit, t, vs) ← match t with
    | '.' :: t => (count' t vs).map fun (n, rest) => (some n, rest)
    | t => some (none, t, vs)
  let (size, t) := size' t
  let bare := size.isNone && !flags.contains '#' && !flags.contains '0'
  match t, vs with
  | 's' :: t, .ptr p :: vs => if bare then some ([(p, limit.bind Int.toNat?)], t, vs) else none
  | 'p' :: t, .ptr _ :: vs => if bare && limit.isNone then some ([], t, vs) else none
  | 'c' :: t, .int 32 _ :: vs => if bare && limit.isNone then some ([], t, vs) else none
  | c :: t, .int w _ :: vs =>
    if w == size.getD 32 && (['o', 'x', 'X'].contains c || (['d', 'i', 'u'].contains c && !flags.contains '#'))
    then some ([], t, vs) else none
  | _, _ => none""",
    "strings'": f"""\
/-- The strings that a `printf` format reads, if the arguments fit it. `n` is the length of the format. -/
def strings' : Nat → List Char → List {VALUE} → Option (List ({POINTER} × Option Nat))
  | _, [], _ => some []
  | n + 1, '%' :: '%' :: t, vs => strings' n t vs
  | n + 1, '%' :: t, vs => do
    let (reads, t, vs) ← conversion' t vs
    return reads ++ (← strings' n t vs)
  | n + 1, _ :: t, vs => strings' n t vs
  | 0, _, _ => none""",
    "extent'": f"""\
/-- How many bytes are read to print the string at `p`, at most `limit`. Nothing if they are not all there. -/
def extent' (m : {MEM}) (p : {POINTER}) (limit : Option Nat) : Option Nat :=
  match length' m p, limit with
  | some n, none => some (n + 1)
  | some n, some k => some (min (n + 1) k)
  | none, some k => if plain' m p k then some k else none
  | none, none => none""",
    "format'": f"""\
/-- Whether the arguments `vs` fit the `printf` format at `p`, all it reads is there, and none of that
is in one of the ranges `changed`. -/
def format' (m : {MEM}) (p : {POINTER}) (vs : List {VALUE}) (changed : List ({POINTER} × Int)) : Bool :=
  match length' m p with
  | none => false
  | some n =>
    match strings' n ((bytes' m p n).map fun | .val v => Char.ofNat v.toNat | _ => '%') vs with
    | none => false
    | some reads => ((p, none) :: reads).all fun (q, limit) =>
      match extent' m q limit with
      | none => false
      | some k => changed.all fun (r, j) => separate' q k r j""",
    "stores'": f"""\
/-- Where a `scanf` format stores and how many bytes, in this order, if the arguments fit it. Of all conversions only
`%lg` is known. -/
def stores' : List Char → List {VALUE} → Option (List ({POINTER} × Int))
  | [], _ => some []
  | '%' :: 'l' :: 'g' :: t, .ptr p :: vs => (stores' t vs).map fun rest => (p, 8) :: rest
  | c :: t, vs => if c = '%' ∨ 128 ≤ c.toNat then none else stores' t vs""",
    "places'": f"""\
/-- The same for the format at `p`. Nothing if the text there has no end. -/
def places' (m : {MEM}) (p : {POINTER}) (vs : List {VALUE}) : Option (List ({POINTER} × Int)) :=
  match length' m p with
  | none => none
  | some n => stores' ((bytes' m p n).map fun | .val v => Char.ofNat v.toNat | _ => '%') vs""",
    "disjoint'": f"""\
/-- Whether no two of these ranges share a byte. -/
def disjoint' : List ({POINTER} × Int) → Bool
  | [] => true
  | (p, n) :: rest => rest.all (fun (q, k) => separate' p n q k) && disjoint' rest""",
    "scan'": f"""\
/-- Whether the text at `p` is a constant and a `scanf` format that the arguments `vs` fit, the text at `s` ends in a
zero byte, and every place that the format stores to can be written, is aligned and shares no byte with another one or
with the text at `s`. -/
def scan' (m : {MEM}) (p s : {POINTER}) (vs : List {VALUE}) : Bool :=
  match object' m p, length' m s, places' m p vs with
  | some (o, _), some n, some l =>
    !o.kind.writable && disjoint' ((s, (n : Int) + 1) :: l) && l.all fun (q, k) => writable' m q k && aligned' m q k
  | _, _, _ => false""",
    "takenFirst'": f"""\
/-- `m` with those of these places as they are in `a` that a function like `sscanf` can have changed if it returned `n`:
the first `n`. With -1 it can have stopped after any of them, so then it is all from the first on that are set in `a`. -/
def takenFirst' (m a : {MEM}) (n : Int) (l : List ({POINTER} × Int)) : {MEM} :=
  (if n < 0 then l.takeWhile fun (p, k) => plain' a p k else l.take n.toNat).foldl (fun m (p, k) => taken' m a p k) m""",
    "assigned'": f"""\
/-- Whether a function like `sscanf` can have returned `n` and left `a`, if its format stores to these places: `n` is
-1 or a number of places, and the first `n` of them are set. -/
def assigned' (a : {MEM}) (n : Int) (l : List ({POINTER} × Int)) : Bool :=
  decide (-1 ≤ n) && decide (n ≤ l.length) && (l.take n.toNat).all fun (p, k) => plain' a p k""",
    "unchanged'": f"""\
def unchanged' (m a : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  readable' m p n && readable' a p n && bytes' m p n == bytes' a p n""",
    "compared'": f"""\
/-- Whether it is known if the `n` bytes at `p` changed: not if the bits of a NaN are open and there
was something else before or after it. -/
def compared' (m a : {MEM}) (p : {POINTER}) (n : Int) : Bool :=
  bytes' m p n == bytes' a p n || (bytes' m p n ++ bytes' a p n).all fun | .nan _ _ => false | _ => true""",
    "owned'": f"""\
def owned' (k : {KIND}) (m : {MEM}) (p : {POINTER}) : Bool :=
  match object' m p with
  | some (o, i) => o.kind == k && i == 0
  | none => false""",
    "heap'": f"""\
def heap' (m : {MEM}) (p : {POINTER}) : Bool :=
  owned' .malloc m p || owned' .new m p || owned' .newArray m p""",
    "created'": f"""\
/-- Whether `p` is the start of an object that is live in `a` and that `m` does not have. -/
def created' (m a : {MEM}) (p : {POINTER}) : Bool :=
  match p, object' a p with
  | .loc (.dyn n) i, some _ => decide (m.dyn.size ≤ n) && i == 0
  | _, _ => false""",
    "allocated'": f"""\
/-- The total size of the heap objects created between two memories, also if released since. -/
def allocated' (m a : {MEM}) : Nat :=
  (a.dyn.toList.drop m.dyn.size).foldl (fun n o =>
    if o.kind == .malloc || o.kind == .new || o.kind == .newArray then n + o.data.size else n) 0""",
    "taken'": f"""\
/-- `m` with the `n` bytes at `p` as they are in `a`. -/
def taken' (m a : {MEM}) (p : {POINTER}) (n : Int) : {MEM} :=
  match p with
  | .null => m
  | .loc b i => m.write b i.toNat (bytes' a p n)""",
    "takenIf'": f"""\
/-- `m` with the `n` bytes at `p` as they are in `a`, if `may` is true. -/
def takenIf' (m a : {MEM}) (may : Bool) (p : {POINTER}) (n : Int) : {MEM} := if may then taken' m a p n else m""",
    "takenEach'": f"""\
/-- `m` with the `n i` bytes at `p i` as they are in `a`, for each `i` below the count. -/
def takenEach' (a : {MEM}) (p : Nat → {POINTER}) (n : Nat → Int) : (count : Nat) → {MEM} → {MEM}
  | 0, m => m
  | i + 1, m => taken' (takenEach' a p n i m) a (p i) (n i)""",
    "varied'": f"""\
/-- `m` with these variables, each with its size, as they are in `a`. -/
def varied' (m a : {MEM}) : List (String × Int) → {MEM}
  | [] => m
  | (name, n) :: rest => varied' (taken' m a (.loc (.glob name) 0) n) a rest""",
    "function'": f"""\
/-- Whether one of the pointers is the address of a function. -/
def function' (ps : List {POINTER}) : Bool :=
  ps.any fun p => match p with
    | .loc (.code _) _ => true
    | _ => false""",
    "variedBut'": f"""\
/-- `m` with every variable that can change as it is in `a`, except those with one of these names. -/
def variedBut' (m a : {MEM}) (kept : List String) : {MEM} :=
  {{ m with glob := m.glob.map fun row =>
    if row.2.kind != .global || kept.contains row.1 then row else
      match a.glob.lookup row.1 with
      | some b => if b.data.size = row.2.data.size then (row.1, {{ row.2 with data := b.data }}) else row
      | none => row }}""",
    "calledBack'": f"""\
/-- The same if one of the pointers `ps` is the address of a function, and otherwise just `m`. -/
def calledBack' (m a : {MEM}) (ps : List {POINTER}) (kept : List String) : {MEM} :=
  if function' ps then variedBut' m a kept else m""",
    "errno'": f"""\
/-- The storage of `errno`. -/
def errno' : List CxxModel.Storage := {ERRNO_STORAGE}""",
    "hasErrno'": f"""\
/-- Whether `errno` is in memory and holds a number. -/
def hasErrno' (m : {MEM}) : Bool := m.hasState errno' && plain' m (.loc (.glob "{ERRNO}") 0) 4""",
    "errnoFrom'": f"""\
/-- `m` with `errno` as it is in `a`, if that is a number. -/
def errnoFrom' (m a : {MEM}) : {MEM} :=
  if plain' a (.loc (.glob "{ERRNO}") 0) 4 then taken' m a (.loc (.glob "{ERRNO}") 0) 4 else m""",
    "released'": f"""\
/-- `m` without the object `p` points into: it can no longer be used or released. -/
def released' (m : {MEM}) (p : {POINTER}) : {MEM} :=
  match p with
  | .null => m
  | .loc b _ => m.modifyBlock b fun o => {{ o with live := false }}""",
    "total'": """\
/-- `f 0 + f 1 + …`, with `n` numbers in all. -/
def total' : Nat → (Nat → Int) → Int
  | 0, _ => 0
  | n + 1, f => total' n f + f n""",
    "walk'": """\
/-- Goes from entry to entry, from `i`, where one starts, to `i + size i`, where it ends, until `n`. `each` has to
hold for every entry on the way. `other` is the answer if an entry is smaller than `low` or ends after `n`. The first
number is how many entries there can still be. -/
def walk' (n : Nat) (low : Int) (size : Nat → Int) (each : Nat → Bool) (other : Bool) : Nat → Nat → Bool
  | 0, i => i == n
  | more + 1, i =>
    if i = n then true
    else if n < i + low then other
    else if each i then
      if low ≤ size i ∧ i + size i ≤ n then walk' n low size each other more (i + (size i).toNat) else other
    else false""",
    "chained'": """\
/-- Whether entries fill the range from 0 to `n` without a gap. The one that starts at `i` is `size i` long, which
is at least `low`, and `each i` holds. With `n = 0` there are none. -/
def chained' (n low : Int) (size : Nat → Int) (each : Nat → Bool) : Bool :=
  decide (0 ≤ n) && walk' n.toNat low size each false n.toNat 0""",
    "chainThere'": """\
/-- Whether `there i` holds for every entry that `chained'` has to look at. That includes the first one whose size
does not fit, but none after it, and none for which not even `low` bytes are left. -/
def chainThere' (n low : Int) (size : Nat → Int) (there : Nat → Bool) : Bool :=
  walk' n.toNat low size there true n.toNat 0""",
    "grown'": f"""\
/-- `m` with the objects that `a` has beyond those of `m`. -/
def grown' (m a : {MEM}) : {MEM} := {{ m with dyn := m.dyn ++ a.dyn.extract m.dyn.size a.dyn.size }}""",
    "follow'": f"""\
/-- Whether `each` holds for `p`, `next p` and so on up to null. After `limit` of them the answer is `other`. -/
def follow' (next : {POINTER} → {POINTER}) (each : {POINTER} → Bool) (other : Bool) : (limit : Nat) → {POINTER} → Bool
  | _, .null => true
  | 0, _ => other
  | more + 1, p => each p && follow' next each other more (next p)""",
    "linked'": f"""\
/-- Whether a list starts at `p`: it goes on at `next` until that is null, `each` holds for every entry, and no entry
comes twice. Every entry is the start of another object of `m`, so a list with more entries than `m` has objects comes
back to one of them and never ends. -/
def linked' (m : {MEM}) (p : {POINTER}) (next : {POINTER} → {POINTER}) (each : {POINTER} → Bool) : Bool :=
  follow' next each false m.dyn.size p""",
    "linkThere'": f"""\
/-- Whether `there` holds for every entry that `linked'` has to look at. -/
def linkThere' (m : {MEM}) (p : {POINTER}) (next : {POINTER} → {POINTER}) (there : {POINTER} → Bool) : Bool :=
  follow' next there true m.dyn.size p""",
    "releasedList'": f"""\
/-- `m` after the objects that start at `p`, `next p` and so on up to null were released, at most `limit` of them. -/
def releasedList' (next : {POINTER} → {POINTER}) : (limit : Nat) → {POINTER} → {MEM} → {MEM}
  | _, .null, m => m
  | 0, _, m => m
  | more + 1, p, m => releasedList' next more (next p) (released' m p)""",
})


def _number(size: int, signed: bool) -> Fact:
    bits, read = 8 * size, f"number' {{m}} {{0}} {size}"
    value = f"(BitVec.toInt (BitVec.ofNat {bits} (({read}).getD 0)))" if signed else f"((({read}).getD 0 : Nat) : Int)"
    kind = "signed" if signed else "unsigned"
    return Fact((P,), N, value, f"the {kind} {bits}-bit number stored at {{0}}",
                f"the {size} bytes from p as a little-endian {kind} number. They have to be readable and plain.",
                f"(({read}).isSome = true)",
                -(1 << bits - 1) if signed else 0, (1 << bits - signed) - 1)


def _owned(kind: str, call: str) -> Fact:
    return Fact((P,), C, f"(owned' .{kind} {{m}} {{0}} = true)", f"{{0}} is the start of a live object from {call}",
                f"p points to the first byte of an object that {call} returned and that has not been released.")


FACTS = MappingProxyType({
    "readable": Fact((P, N), C, "(readable' {m} {0} {1} = true)", "{0} points to at least {1} bytes of live memory",
                     "n is not negative, p is not null, the object p points into has not been released, and the "
                     "n bytes from p are inside it. They may be uninitialized."),
    "writable": Fact((P, N), C, "(writable' {m} {0} {1} = true)",
                     "{0} points to at least {1} bytes of live memory that may be written",
                     "readable(p, n), and the object is not a constant."),
    "initialized": Fact((P, N), C, "(initialized' {m} {0} {1} = true)", "the {1} bytes at {0} are all initialized",
                        "readable(p, n), and every one of the bytes has been written."),
    "plain": Fact((P, N), C, "(plain' {m} {0} {1} = true)", "the {1} bytes at {0} all hold ordinary data",
                  "initialized(p, n), and none of the bytes is part of a stored pointer."),
    "aligned": Fact((P, N), C, "(aligned' {m} {0} {1} = true)", "{0} is aligned to {1} bytes",
                    "p points into a live object at an address that is a multiple of k."),
    "terminated": Fact((P,), C, "((length' {m} {0}).isSome = true)", "{0} points to a zero-terminated string",
                       "a zero byte follows at or after p inside the same live object, with only ordinary data "
                       "before it."),
    "strlen": Fact((P,), N, "(((length' {m} {0}).getD 0 : Nat) : Int)", "the length of the string at {0}",
                   "the number of bytes before the first zero byte. terminated(p) has to hold.",
                   "((length' {m} {0}).isSome = true)", low=0),
    "lacks": Fact((P, N), C, "(lacks' {m} {0} {1} = true)",
                  "the zero-terminated string at {0} contains no byte with the value {1}",
                  "none of the bytes before the first zero byte has the value n, which has to be written as a number "
                  "from 1 to 255. terminated(p) has to hold. If it does not, the condition is false.",
                  "((length' {m} {0}).isSome = true)"),
    **{f"{'i' if signed else 'u'}{8 * size}": _number(size, signed)
       for signed in (False, True) for size in (1, 2, 4, 8)},
    "ptr": Fact((P,), P, "((pointer' {m} {0}).getD .null)", "the pointer stored at {0}",
                "the 8 bytes from p, which have to be readable and hold one whole pointer.",
                "((pointer' {m} {0}).isSome = true)"),
    "distance": Fact((P, P), N, "((distance' {m} {0} {1}).getD 0)",
                     "the number of bytes from {0} to {1}, both in the same live object,",
                     "the exact number of bytes from p to q, negative if q comes first. It is never wrapped or cut "
                     "off at zero. Both have to point into the same live object or just past its end. If either is "
                     "null, outside the object, or in another or a released object, the condition is false.",
                     "((distance' {m} {0} {1}).isSome = true)"),
    "same": Fact((P, P, N), C, "(same' {m} {0} {1} {2} = true)", "the {2} bytes at {0} and at {1} are equal",
                 "the n bytes from p equal the n bytes from q. Both ranges have to be initialized, and hold no NaN "
                 "that the program computed, because its exact bits are not known.",
                 "(exact' {m} {0} {2} = true ∧ exact' {m} {1} {2} = true)"),
    "separate": Fact((P, N, P, N), C, "(separate' {0} {1} {2} {3} = true)",
                     "the {1} bytes at {0} and the {3} bytes at {2} do not overlap",
                     "no byte belongs to both the n bytes from p and the k bytes from q.", memory=False),
    "different_objects": Fact((P, P), C, "(differentObjects' {0} {1} = true)",
                              "{0} and {1} do not point into the same object in memory",
                              "p and q point into two different heap allocations or variables, or at least one of them is "
                              "null. This only compares where the two pointers come from, also if that object has been "
                              "released since. So it is false for a member and the object that contains it, and for two elements "
                              "of one array. It does not say which accesses are allowed: one that leaves a member or an "
                              "array is undefined even if it stays inside the object that contains it. Releasing or resizing the "
                              "object at p leaves the one at q as it is, which separate(p, n, q, k) does not say.", memory=False),
    "dangling": Fact((P,), C, "(dangling' {m} {0} = true)",
                     "{0} points into an object that has been released or whose scope has ended",
                     "p is not null, and the object it points into was there but is gone: it was released, or it was a "
                     "local variable of a call that has ended. Nothing can be read or written through p. The condition is "
                     "false for a pointer that never led to an object."),
    "not_in_variable": Fact((P,), C, "(notInVariable' {m} {0} = true)",
                            "{0} does not point into a variable of the program or into errno",
                            "p is null or leads to something else: a heap allocation, a local variable of a caller, a "
                            "constant or a function. A variable is any object that exists as long as the program runs and can "
                            "be changed, also one that the function does not name itself. So writing to a variable leaves what "
                            "p leads to as it is. Pointers stored at p can still lead into one."),
    "in_variable": Fact((P,), C, "(inVariable' {m} {0} {1} = true)", "{0} points into {1}",
                        "p points into this variable of the program: an object that exists as long as the program runs and "
                        "can be changed. The function need not name it itself. Which byte of it p leads to stays open."),
    "unchanged": Fact((P, N), C, "(unchanged' {before} {m} {0} {1} = true)",
                      "the {1} bytes at {0} are the same after the call as before it",
                      "readable(p, n) both before and after the call, with the same n bytes. The exact bits of a NaN that "
                      "the program computed are not known: another such NaN in its place counts as the same, and "
                      "if anything else was or is there, the condition is false.",
                      "(compared' {before} {m} {0} {1} = true)", after_only=True),
    "allocated": Fact((), N, "((allocated' {before} {m} : Nat) : Int)", "the heap memory the call allocated, in bytes",
                      "the total size of all heap objects the call created, including those it released again.", low=0, after_only=True),
    "created": Fact((P,), C, "(created' {before} {m} {0} = true)",
                    "{0} is the start of a live object that did not exist before the call",
                    "p points to the first byte of an object that the call created and that has not been released. So it "
                    "shares no memory with anything the caller already had. What kind of object it is stays open.", after_only=True),
    "from_malloc": _owned("malloc", "malloc"),
    "from_new": _owned("new", "new"),
    "from_new_array": _owned("newArray", "new[]"),
    "from_heap": Fact((P,), C, "(heap' {m} {0} = true)", "{0} is the start of a live heap object",
                      "p points to the first byte of an object from malloc, new or new[] that has not been released. "
                      "Which of the three it came from is open, so it cannot be released with free or delete."),
    "is_function": Fact((P,), C, "({is_one})", "{0} is the address of {named}",
                        "p is the address of one of the functions named after it, each as the program that this statement "
                        "is about has it. Null is not. It says nothing about what the function does, or about "
                        "memory that it needs.", memory=False),
    "finite": Fact((Sort.REAL,), C, "(({0}).trunc.isSome = true)", "{0} is a finite number",
                   "x is a number: neither infinite nor NaN.", memory=False),
    "nan": Fact((Sort.REAL,), C, "(({0}).isNaN = true)", "{0} is a NaN",
                "x is one of the values that stand for no number, whatever its bits are. Infinity is not one of them.",
                memory=False),
    "trunc": Fact((Sort.REAL,), N, "(({0}).trunc.getD 0)", "{0} without its fraction",
                  "the whole number that is left when the fraction of x is dropped, as when C converts it to an integer. It "
                  "is exact, however large x is. It has no value unless finite(x).",
                  "(({0}).trunc.isSome = true)", memory=False),
})


# What only the clause ``format P`` of an outside function says. No condition can name it.
_FORMAT = Fact((P,), C, "(format' {m} {0} [{passed}] [{changed}] = true)",
               "the text at {0} is a printf format that fits {passed}{changed}",
               "the bytes from p up to the first zero byte are a format for printf as the C standard defines it, and the "
               "arguments of the call after the format fit it. There are enough of them. %s and %p get a pointer, every "
               "other conversion and every * an integer of the right size. The text for each %s ends in a zero byte or is "
               "at least as long as its precision. It counts what is in memory when the call is made. So if the format "
               "can be any text, there are calls that do not fit. Floating point numbers, wide characters, %n and "
               "numbered arguments never fit. Arguments that the format does not use are allowed. Nothing checks whether "
               "an integer is signed, or what the pointer for a %p points to.")
# The same for ``scan F, S``.
_SCAN = Fact((P, P), C, "(scan' {m} {0} {1} [{passed}] = true)",
             "the text at {0} is a constant and a scanf format that fits {passed}, and the text at {1} ends in a zero byte",
             "the bytes from p up to the first zero byte are a format for scanf, and the arguments of the call after p and q "
             "fit it. They are a constant of the compiled code, so a text that the program could have made never fits. The "
             "only conversion that fits is %lg, with a pointer to 8 bytes that can be written and are aligned to 8. The "
             "other characters of the format are ASCII. No two of these places share a byte, and none shares one with the "
             "text at q or its zero byte. It counts what is in memory when the call is made. Arguments that the format does "
             "not use are allowed. Nothing checks that the pointers have the type double *. C leaves the behaviour undefined "
             "if the number in the text is too large for a double. The manual of glibc does not say what happens then. The "
             "statement takes it that the call returns and that the 8 bytes hold some number.")
_ALL_FACTS = MappingProxyType({**FACTS, "format": _FORMAT, "scan": _SCAN})
EVERY = ("C holds for each whole number i from 0 to n - 1. If C reads something that is not there for one of them, the "
         "whole condition is false.")
TOTAL = ("The sum of the number E over each whole number i from 0 to n - 1, or with 'if C' over those for which C holds. It "
         "is exact and never wraps. C can compare numbers, test truth values and compare pointers. If C reads something that "
         "is not there for one of them, or E for one that counts, the whole condition is false.")
LINKED = ("A list is found by following pointers. x is the address of an entry: first P and then each time E, until that is "
          "null. C holds for every entry, and it says that each one is the start of a live object. No entry comes twice, so "
          "a list that comes back to one of its entries makes the condition false. With P = null there are no entries and "
          "the condition is true. If E or C reads something that is not there for one of them, the whole condition is "
          "false.")
CHAINED = ("Entries follow each other without a gap. i is where an entry starts, counted from the start of the first, so i is 0 "
           "and then each time i + E, where the entry before it ends. The last one ends at exactly n. Every E is at least k, "
           "a written number, and no entry ends after n. C, if there is one, holds for every entry. With n = 0 there are no "
           "entries and the condition is true, with a negative n it is false. If E or C reads something that is not there "
           "for one of the entries, the whole condition is false. If fewer than k bytes are left, no entry fits and "
           "nothing is read. chained(i, distance(p, q), k, E) says that entries fill "
           "the memory from p to q, so q is where one ends and the next one can start.")

_VARIABLE_MEANS = ("The address of the first byte of a variable that exists for the whole run. Naming it says nothing "
                   "about what is stored there.")
_ERRNO_MEANS = ("The address of the error number of the C library: 4 bytes that can be read and written, are separate from "
                "every variable and constant, and always hold a number.")
MEMBER = ("The number in the member m of x, a structure that is passed or returned in a register. m need not have a "
                 "value. If one of its bytes was never set, or holds a part of a pointer, the condition is false.")
MEMBERS_SET = ("Every byte of the member m of x was set. is_set(x) says so for each member of x that is not a part of a "
                 "union, because only one part of a union is in use. Bytes that belong to no member never have a value.")


# Reading the text

@dataclass(frozen=True, slots=True)
class Scope:
    """What an expression may name. ``result`` is a Lean type, or None before the call.

    ``variables`` are the names for ``variable(...)``. None takes any name, and the caller has to check them.
    ``functions`` are the names for ``is_function(...)``.
    ``named`` are the names for ``in_variable(...)`` with their sizes. None takes any name and says 1 byte for each.
    ``registers`` has the members of each parameter, and of the result, that is a structure in a register.
    ``unnamed`` are parameters that only the error for them knows.
    Each of ``words`` reads what follows ``word(``, up to and with the closing bracket.
    """

    parameters: tuple[tuple[str, str], ...]
    result: str | None = None
    words: Mapping[str, Callable[[Parser], Term]] = field(default_factory=dict, compare=False, repr=False)
    variables: tuple[str, ...] | None = ()
    functions: tuple[str, ...] = ()
    registers: tuple[RegisterLayout, ...] = ()
    unnamed: tuple[str, ...] = ()
    named: tuple[tuple[str, int], ...] | None = ()

    @property
    def after(self) -> bool:
        return self.result is not None


def variables_of(term: Term) -> frozenset[str]:
    """The variables it names. ``errno`` is ``ERRNO``."""
    return frozenset(row.name for row in term.walk() if row.op == "variable")


def function_names(text: str) -> tuple[str, ...]:
    """The functions that a condition or a description names, without reading it any further."""
    return tuple(dict.fromkeys(_NAMED.findall(text)))


def variable_names(text: str) -> tuple[str, ...]:
    """The variables in ``in_variable(p, variable(X))`` and ``keeps variable(X)``, without reading the text any further."""
    found = [(row.start(), row[1].strip()) for row in _KEPT.finditer(text)]
    for start in _IN_VARIABLE.finditer(text):
        open_brackets, at = 1, start.end()
        while at < len(text) and open_brackets:
            open_brackets += {"(": 1, ")": -1}.get(text[at], 0)
            at += 1
        if (last := _LAST_VARIABLE.search(text, start.end(), at)) is not None:
            found.append((start.start(), last[1].strip()))
    return tuple(dict.fromkeys(name for _, name in sorted(found)))


def mentioned_variables(text: str) -> tuple[str, ...]:
    """Every variable that a text names with ``variable(X)`` in any way, without reading it any further."""
    return tuple(dict.fromkeys(row[1].strip() for row in _MENTIONED.finditer(text)))


def value_types(lean_type: str) -> tuple[str, ...]:
    """The scalar types of a Lean type the generator can produce: none, one or two of them."""
    text = re.sub(r"\bCxxModel\.", "", lean_type).strip()
    if text == "Unit":
        return ()
    parts = text[1:-1].split(" × ") if text.startswith("(") and text.endswith(")") else [text]
    if len(parts) > 2 or any(row not in _TYPES for row in parts):
        raise ExpressionError(f"values of type {lean_type} are not supported")
    return tuple(parts)


def held_size(lean_type: str) -> int | None:
    """The number of bytes if it is the type of a structure in a register of which not every byte is used."""
    found = _HELD.fullmatch(lean_type.strip())
    return None if found is None else int(found[1])


_HELD = re.compile(r"(?:CxxModel\.)?Held ([0-9]+)")
_TYPES = MappingProxyType({"Bool": Sort.CONDITION, "Ptr": Sort.POINTER, DOUBLE: Sort.REAL,
                           **{f"BitVec {bits}": Sort.BITS for bits in (8, 16, 32, 64)}})
_TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|[0-9]+)(?![A-Za-z0-9_])|([A-Za-z_][A-Za-z0-9_]*)"
                    r"|(->|→|\\/|∨|/\\|∧|!=|≠|<=|≤|>=|≥|[!¬=<>+\-*().,\[\]])"
                    r'|"([^"\\\s]+)")')
_NAMED = re.compile(r'"([^"\\\s]+)"')
# A name with ``@``, ``/`` or ``-`` in it would otherwise fall apart into several tokens.
_VARIABLE = re.compile(r"\s*variable\s*\(([^()]*)\)")
_MENTIONED = re.compile(r"\bvariable\s*\(([^()]*)\)")
_IN_VARIABLE = re.compile(r"\bin_variable\s*\(")
_LAST_VARIABLE = re.compile(r",\s*variable\s*\(([^()]*)\)\s*\)$")
_KEPT = re.compile(r"(?:^|;)\s*keeps\s+variable\s*\(([^()]*)\)")
_MAX_FUNCTIONS = 16
_ONE_VARIABLE = "variable(...) takes the name of one variable, as the model's manifest lists it"
_FUNCTIONS = 'is_function(p, "f", "g") takes a pointer and then the names of functions in quotation marks'
_SPELLING = MappingProxyType({"->": "→", "\\/": "∨", "/\\": "∧", "!": "¬", "!=": "≠", "<=": "≤", ">=": "≥"})
_COMPARE = ("=", "≠", "<", "≤", ">", "≥")
_OPAQUE = (Sort.TEXT, Sort.CHOICE, Sort.LIBRARY, Sort.REAL)
_OPPOSITE = MappingProxyType({"=": "≠", "≠": "=", "<": "≥", "≥": "<", ">": "≤", "≤": ">"})
KEYWORDS = ("result", "null", "old", "errno")
_MEMBER, IS_SET = "a member", "is_set"
_NO_NUMBER = re.compile(r"[*&]|\b(?:float|double)\b")
_REPEATED = MappingProxyType({"every": "C", "total": "E"})  # with what is said for each index
_INDEXED = MappingProxyType({**{name: f"i, n, {what}" for name, what in _REPEATED.items()}, "chained": "i, n, k, E, C",
                             "linked": "x, P, E, C"})
_OPEN = ("each", "chained", "linked", "family")  # how often these repeat something need not be written
_STARTS = ("from_heap", "from_malloc", "from_new", "from_new_array", "created")  # true only at the start of a live object


def _tokens(text: str) -> list[tuple[str, str]]:
    rows, at, end = [], 0, len(text.rstrip())
    while at < end:
        if (found := _VARIABLE.match(text, at)) is not None:
            rows.append(("variable", found[1].strip()))
            at = found.end()
            continue
        found = _TOKEN.match(text, at)
        if found is None:
            raise ExpressionError(f"cannot read {text[at:at + 20].strip()!r}")
        which = found.lastindex or 0
        rows.append((("number", "name", "sign", "function")[which - 1], _SPELLING.get(found[which], found[which])))
        at = found.end()
    return [*rows, ("end", "the end")]


class Parser:
    def __init__(self, text: str, scope: Scope) -> None:
        self.rows, self.at, self.scope = _tokens(text), 0, scope
        self.types, self.before = dict(scope.parameters), not scope.after
        self.depth = self.count = 0
        self.indices: dict[str, Term] = {}

    def take(self, *wanted: str) -> str | None:
        kind, text = self.rows[self.at]
        if kind == "sign" and text in wanted:
            self.at += 1
            return text
        return None

    def need(self, text: str) -> None:
        if self.take(text) is None:
            raise ExpressionError(f"expected {text!r} but found {self.rows[self.at][1]!r}")

    def make(self, op: str, sort: Sort, args: tuple[Term, ...] = (), **more: object) -> Term:
        self.count += 1
        if self.count > _MAX_TERMS:
            raise ExpressionError(f"the expression has more than {_MAX_TERMS} parts")
        return Term(op, sort, args, **more)  # type: ignore[arg-type]

    def want(self, term: Term, sort: Sort) -> Term:
        if term.sort is sort:
            return term
        if term.sort is Sort.BITS:
            raise ExpressionError(f"write {show(term)}.toNat for its unsigned value or {show(term)}.toInt for its "
                                  "signed value")
        raise ExpressionError(f"{show(term)!r} is {term.sort.value}, but {sort.value} is needed here")

    def implication(self) -> Term:
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise ExpressionError(f"the expression is nested more than {_MAX_DEPTH} deep")
        left = self.joined("∨", lambda: self.joined("∧", self.negation))
        if self.take("→"):
            left = self.make("→", C, (self.want(left, C), self.want(self.implication(), C)))
        self.depth -= 1
        return left

    def joined(self, sign: str, part: Callable[[], Term]) -> Term:
        left = part()
        while self.take(sign):
            left = self.make(sign, C, (self.want(left, C), self.want(part(), C)))
        return left

    def negation(self) -> Term:
        signs = 0
        while self.take("¬"):
            signs += 1
        term = self.comparison()
        for _ in range(signs):
            term = self.make("¬", C, (self.want(term, C),))
        return term

    def comparison(self) -> Term:
        left = self.sum()
        sign = self.take(*_COMPARE)
        if sign is None:
            return left
        right = self.answer(left) or self.sum()
        if self.take(*_COMPARE):
            raise ExpressionError("comparisons cannot be chained; join two with ∧")
        if left.sort in _OPAQUE:
            return self.alike(left, sign, right)
        if left.sort is Sort.POINTER and sign in ("=", "≠"):
            return self.make(sign, C, (left, self.want(right, P)))
        if left.sort is Sort.POINTER:
            raise ExpressionError(f"pointers can be compared only with = and ≠, not {sign}")
        return self.make(sign, C, (self.want(left, N), self.want(right, N)))

    def answer(self, asked: Term) -> Term | None:
        """One of the names that a question can be answered with. They mean something only beside that question."""
        (kind, name), after = self.rows[self.at], self.rows[min(self.at + 1, len(self.rows) - 1)]
        if asked.meaning is None or kind != "name" or name not in asked.meaning.names or after == ("sign", "("):
            return None
        self.at += 1
        of = asked.meaning.kind
        return self.make("fact", Sort.CHOICE, name=name, meaning=Fact(
            (), Sort.CHOICE, f"{of}.{name}'", name, "", memory=False, shown=name, kind=of, names=asked.meaning.names))

    def alike(self, left: Term, sign: str, right: Term) -> Term:
        if sign not in ("=", "≠"):
            raise ExpressionError(f"{show(left)} is {left.sort.value}, which can be compared only with = and ≠, not {sign}")
        one, other = ("" if row.meaning is None else row.meaning.kind for row in (left, right))
        if left.sort is not right.sort or one != other:
            names = left.meaning.names if left.meaning is not None else ()
            raise ExpressionError(f"{show(left)} cannot be compared with {show(right)}" + (
                f"; it is one of {', '.join(names)}" if names else ""))
        return self.make(sign, C, (left, right))

    def sum(self) -> Term:
        left = self.term()
        while sign := self.take("+", "-"):
            right = self.want(self.term(), N)
            if left.sort is Sort.POINTER:
                left = self.make("move" + sign, P, (left, right))
            else:
                if sign == "-" and left == right:
                    raise ExpressionError(f"{show(left)} - {show(right)} is always 0")
                left = _arithmetic(self.make(sign, N, (self.want(left, N), right)))
        return left

    def term(self) -> Term:
        left = self.value()
        while self.take("*"):
            left = _arithmetic(self.make("*", N, (self.want(left, N), self.want(self.value(), N))))
            if left.low == left.high == 0:
                raise ExpressionError(f"{show(left)} is always 0")
        return left

    def value(self) -> Term:
        if self.take("("):
            inside = self.implication()
            self.need(")")
            return inside
        negative = self.take("-") is not None
        kind, text = self.rows[self.at]
        self.at += 1
        if kind == "number":
            number = int(text, 16) if text[:2] in ("0x", "0X") else int(text)
            if number >= 1 << 128:
                raise ExpressionError(f"{text} is too large")
            number = -number if negative else number
            return self.make("number", N, value=number, low=number, high=number)
        if negative:
            raise ExpressionError("a minus sign can only negate a number; write 0 - x")
        if kind == "variable":
            return self.variable(text)
        if kind != "name":
            raise ExpressionError(f"expected a value but found {text!r}")
        if self.rows[self.at] == ("sign", "("):
            self.at += 1
            forms: dict[str, Callable[[], Term]] = {
                "old": self.old, "every": self.every, "total": self.total, "chained": self.chained, "linked": self.linked}
            named = forms.get(text)
            return self.fact(text) if named is None else named()
        if text == "allocations_succeed":
            raise ExpressionError("allocations_succeed has to be a whole precondition of its own")
        return self.named(text)

    def variable(self, name: str) -> Term:
        if re.fullmatch(r'[^\s"\\]+', name) is None:
            raise ExpressionError(_ONE_VARIABLE)
        known = self.scope.variables
        if known is not None and name not in known:
            raise ExpressionError(f"{name} is not a variable of this model; its variables are {', '.join(known) or 'none'}")
        return self.make("variable", P, name=name)

    def old(self) -> Term:
        if self.before:
            raise ExpressionError("old(...) has no meaning where only memory before the call is described")
        self.before = True
        inside = self.implication()
        self.before = False
        self.need(")")
        if any(row.op == "result" for row in inside.walk()):
            raise ExpressionError("the result does not exist before the call, so it cannot be inside old(...)")
        if not any(_is_memory(row) for row in inside.walk()):
            raise ExpressionError(f"old({show(inside)}) reads no memory; parameters never change")
        return inside

    def index_name(self, what: str) -> str:
        kind, name = self.rows[self.at]
        self.at += 1
        if kind != "name":
            raise ExpressionError(f"{what}({_INDEXED[what]}) starts with a name for the index, not {name!r}")
        if name in self.types or name in self.indices or name in FACTS or name in (
                *KEYWORDS, *_INDEXED, "variable", "if", *self.scope.words) or name == IS_SET and self.scope.registers:
            raise ExpressionError(f"{name} already has a meaning here, so {what}(...) needs another name for its index")
        if not name[0].isalpha():
            raise ExpressionError(f"the index of {what}(...) has to start with a letter, not {name}")
        self.need(",")
        return name

    def index(self, what: str, fewer: str = "") -> tuple[Term, int]:
        """The index of ``every`` or ``total``, which can be used until it is taken out of ``indices``, and the count.

        ``fewer`` shows how something is said for fewer indices, if not in the usual way.
        """
        name = self.index_name(what)
        count = self.sum()
        if count.op != "number" or count.value < 1:
            inside = fewer.format(name) or (f"{name} < n.toNat → C" if what == "every" else f"E if {name} < n.toNat")
            raise ExpressionError(f"how often {what}({name}, ...) repeats has to be written as a number, and at least 1; "
                                  f"{show(count, self.before)} is not. For fewer, write a condition on {name} inside, as in "
                                  f"{what}({name}, 16, {inside})")
        repeats = count.value
        for row in self.indices.values():
            repeats *= 1 + (row.high or 0)
        if repeats > MAX_REPEATS:
            raise ExpressionError(f"{what}({name}, ...) would repeat {'its condition ' if what == 'every' else ''}{repeats} "
                                  f"times; at most {MAX_REPEATS} are possible")
        self.need(",")
        self.indices[name] = Term("index", N, name=name, low=0, high=count.value - 1)
        return self.indices[name], count.value

    def every(self) -> Term:
        index, count = self.index("every")
        body = self.want(self.implication(), C)
        self.need(")")
        del self.indices[index.name]
        if index not in body.walk():
            raise ExpressionError(f"{show(body, self.before)} does not use {index.name}, so it is the same condition each time")
        return self.make("every", C, (body,), name=index.name, value=count)

    def total(self) -> Term:
        index, count = self.index("total")
        number, when = self.want(self.implication(), N), None
        if self.rows[self.at] == ("name", "if"):
            self.at += 1
            when = self.counted(self.want(self.implication(), C), index, count)
        self.need(")")
        del self.indices[index.name]
        if not any(index in row.walk() for row in (number, when) if row is not None):
            raise ExpressionError(f"{show(number, self.before)} does not use {index.name}, so it is the same number each time; "
                                  f"write {count} * {show(number, self.before)}")
        low, high = number.low, number.high
        if when is not None:
            low, high = None if low is None else min(low, 0), None if high is None else max(high, 0)
        term = self.make("total", N, (number,) if when is None else (number, when), name=index.name, value=count,
                         low=None if low is None else count * low, high=None if high is None else count * high)
        if _is_computable(term):
            raise ExpressionError(f"{show(term, self.before)} is always {_computed(term, {})}; write that number")
        return term

    def chained(self) -> Term:
        name = self.index_name("chained")
        end = self.want(self.implication(), N)
        if end.high is not None and end.high < 1:
            raise ExpressionError(f"{show(end, self.before)} is never more than 0, so chained({name}, ...) has no entries")
        self.need(",")
        low = self.sum()
        if low.op != "number" or low.value < 1:
            raise ExpressionError(f"the smallest size of an entry in chained({name}, ...) has to be written as a number, and at "
                                  f"least 1; {show(low, self.before)} is not. It is the size of the part that every entry has")
        self.need(",")
        index = self.indices[name] = Term("index", N, name=name, low=0)
        size, when = self.want(self.implication(), N), None
        if self.take(","):
            when = self.want(self.implication(), C)
        self.need(")")
        del self.indices[name]
        parts = (size,) if when is None else (size, when)
        if not any(index in row.walk() for row in parts):
            raise ExpressionError(f"chained({name}, ...) says the same about each entry, because "
                                  f"{' and '.join(show(row, self.before) for row in parts)} does not use {name}")
        if not any(_is_memory(item) for row in parts for item in row.walk()):
            raise ExpressionError(f"chained({name}, ...) reads no memory, so it says nothing about entries")
        if size.high is not None and size.high < low.value:
            raise ExpressionError(f"{show(size, self.before)} is never as much as {low.value}, so there can be no entry")
        if when is not None and len(known := truth(when)) == 1:
            raise ExpressionError(f"{show(when, self.before)} is {'always' if True in known else 'never'} true, so it says "
                                  "nothing about the entries")
        return self.make("chained", C, (end, *parts), name=name, value=low.value)

    def linked(self, bare: bool = False) -> Term:
        """``bare`` is for the clause ``releases``, where the condition is always that x starts a heap object."""
        name = self.index_name("linked")
        start = self.want(self.implication(), P)
        if pointer_start(start).op == "null":
            raise ExpressionError(f"{show(start, self.before)} is null, so linked({name}, ...) has no entries")
        self.need(",")
        index = self.indices[name] = Term("index", P, name=name)
        step = self.want(self.implication(), P)
        if not any(_is_memory(row) and index in row.walk() for row in step.walk()):
            raise ExpressionError(f"{show(step, self.before)} does not read where the entry after {name} is; an example is "
                                  f"ptr({name} + 8)")
        when = from_heap(index)
        if not bare:
            starts = ", ".join(f"{row}({name})" for row in _STARTS)
            if self.rows[self.at] == ("sign", ")"):
                raise ExpressionError(f"linked({name}, ...) needs a condition for each entry. It has to say what starts there, with "
                                      f"one of {starts}")
            self.need(",")
            when = self.want(self.implication(), C)
            if not _starts(when, index):
                raise ExpressionError(f"the condition in linked({name}, ...) has to say that each entry is the start of an object, "
                                      f"with one of {starts}. Only then does a list that never ends come back to an entry")
            if len(truth(when)) == 1:
                raise ExpressionError(f"{show(when, self.before)} is never true, so there can be no entry")
        self.need(")")
        del self.indices[name]
        return self.make("linked", C, (start, step, when), name=name, before=self.before)

    def counted(self, when: Term, index: Term, count: int, what: str = "total") -> Term:
        """The condition for a number to count. It decides about values, so it hides no question about memory.

        ``count`` is 0 if it is not written in the condition.
        """
        for row in when.walk():
            if row.op == "fact" and row.sort is C or row.op in _COMPARE and row.args[0].sort is P and not (
                    any(side.op == "null" for side in row.args) or all(_is_read(side) for side in row.args)):
                raise ExpressionError(f"{show(row, self.before)} is about memory. After 'if', {what}(...) can only compare "
                                      "numbers, test truth values and compare a pointer with null or two pointers that "
                                      "ptr(...) reads")
        for said, row in (("always", when), ("never", negated(when))):
            if truth(Term("every", C, (row,), name=index.name, value=count) if count else row) == {True}:
                raise ExpressionError(f"{show(when, self.before)} is {said} true, so it is no condition")
        return when

    def fact(self, name: str) -> Term:
        if name in self.scope.words:
            return self.scope.words[name](self)
        if name == IS_SET and self.scope.registers:
            return self.is_set()
        fact = FACTS.get(name)
        if fact is None and name == "variable":
            raise ExpressionError(_ONE_VARIABLE)
        if fact is None:
            raise ExpressionError(f"{name}(...) is not a known fact; known are "
                                  + ", ".join(sorted((*FACTS, *_INDEXED, *self.scope.words,
                                                      *((IS_SET,) if self.scope.registers else ())))))
        if fact.after_only and self.before:
            raise ExpressionError(f"{name}(...) describes the call, so it cannot be used about memory before it")
        args: list[Term] = []
        for number, sort in enumerate(fact.takes):
            if number:
                self.need(",")
            args.append(self.want(self.implication(), sort))
        if name == "is_function":
            args.extend(self.functions(args[0]))
        elif name == "in_variable":
            args.append(self.named_variable(args[0]))
        self.need(")")
        if name == "aligned" and not (args[1].op == "number" and args[1].value in (1, 2, 4, 8, 16, 32, 64)):
            raise ExpressionError("the alignment has to be 1, 2, 4, 8, 16, 32 or 64")
        if name == "lacks" and not (args[1].op == "number" and 1 <= args[1].value <= 255):
            raise ExpressionError("the byte that lacks(p, n) rules out has to be a number from 1 to 255")
        if name == "distance":
            self.informative(*args)
        if name == "not_in_variable" and pointer_start(args[0]).op in ("null", "variable"):
            raise ExpressionError(f"not_in_variable({show(args[0], self.before)}) is known without any condition")
        if name == "different_objects" and pointer_start(args[0]) == pointer_start(args[1]):
            raise ExpressionError(f"both pointers in different_objects({show(args[0], self.before)}, {show(args[1], self.before)}) "
                                  f"are counted from {show(pointer_start(args[0]), self.before)}, so they never point into different ones")
        return self.make("fact", fact.gives, tuple(args), name=name, before=self.before or not fact.memory,
                         low=fact.low, high=fact.high)

    def functions(self, pointer: Term) -> list[Term]:
        """The names after the pointer in ``is_function``."""
        if pointer_start(pointer).op in ("null", "variable"):
            raise ExpressionError(f"{show(pointer, self.before)} is never the address of a function")
        found: list[Term] = []
        while self.take(","):
            kind, name = self.rows[self.at]
            self.at += 1
            if kind != "function":
                raise ExpressionError(f'{_FUNCTIONS}, not {name!r}')
            if name not in self.scope.functions:
                raise ExpressionError(f"{name} is not listed under named_functions in the model's manifest, so nothing "
                                      "shows that the program has a function of this name")
            if any(row.name == name for row in found):
                raise ExpressionError(f"is_function(...) names {name} twice")
            found.append(self.make("function", Sort.TEXT, name=name))
        if not 0 < len(found) <= _MAX_FUNCTIONS:
            raise ExpressionError(f"{_FUNCTIONS}, and at most {_MAX_FUNCTIONS} of them; {len(found)} are given")
        return found

    def named_variable(self, pointer: Term) -> Term:
        """The variable after the pointer in ``in_variable``."""
        if pointer_start(pointer).op in ("null", "variable"):
            raise ExpressionError(f"which variable {show(pointer, self.before)} leads into is known without any condition")
        self.need(",")
        kind, name = self.rows[self.at]
        self.at += 1
        if kind != "variable":
            raise ExpressionError(f"in_variable(p, variable(X)) needs a variable after the pointer, not {name!r}")
        sizes = None if self.scope.named is None else dict(self.scope.named)
        if sizes is not None and name not in sizes:
            raise ExpressionError(f"{name} is not listed under named_variables in the model's manifest, so nothing "
                                  "shows that the program has a variable of this name")
        return self.make("named", Sort.TEXT, name=name, value=1 if sizes is None else sizes[name])

    def informative(self, p: Term, q: Term) -> None:
        """Refuse a distance whose value is known without looking at what the function does."""
        shown = f"distance({show(p, self.before)}, {show(q, self.before)})"
        if pointer_start(p).op == pointer_start(q).op == "variable" and pointer_start(p) != pointer_start(q):
            raise ExpressionError(f"both ends of {shown} are in different objects, so it has no value")
        if pointer_start(p) == pointer_start(q):
            raise ExpressionError(f"both ends of {shown} are counted from {show(pointer_start(p), self.before)}, so its value "
                                  "is fixed; use readable(p, n) to say that memory is there")
        if not self.before and not has_output(p) and not has_output(q):
            raise ExpressionError(f"the call cannot change {shown}; write old(distance({show(p)}, {show(q)}))")

    def named(self, name: str) -> Term:
        if name in KEYWORDS and name in self.types:
            raise ExpressionError(f"{name} is also a parameter of this function, so its meaning is unclear")
        if name in self.indices:
            index = self.indices[name]
            return self.read(self.make("index", index.sort, name=name, low=index.low, high=index.high), "")
        if name == "null":
            return self.make("null", P)
        if name == "errno":
            return self.make("variable", P, name=ERRNO)
        if name == "result":
            if self.scope.result is None:
                raise ExpressionError("the result does not exist before the call")
            if held_size(self.scope.result) is not None:
                return self.member(name)
            types = value_types(self.scope.result)
            if not types:
                raise ExpressionError("the function returns nothing")
            if len(types) == 1:
                return self.read(self.make("result", _TYPES[types[0]]), types[0])
            if self.take(".") and self.rows[self.at][1] in ("1", "2"):
                self.at += 1
                part = self.rows[self.at - 1][1]
                return self.read(self.make("result", _TYPES[types[int(part) - 1]], name=part), types[int(part) - 1])
            raise ExpressionError("the function returns two values; write result.1 or result.2")
        if name == "variable" and name not in self.types:
            raise ExpressionError("variable needs the name of the variable in brackets, as in variable(retries)")
        if name in self.scope.unnamed:
            raise ExpressionError(f"{name} is a floating-point number, and no condition can name one that the function "
                                  "receives. The statement covers every value of it")
        if name not in self.types:
            raise ExpressionError(f"{name} is not a parameter; the parameters are {', '.join(self.types) or 'none'}")
        if held_size(self.types[name]) is not None:
            return self.member(name)
        lean_type = value_types(self.types[name])
        if len(lean_type) != 1:
            raise ExpressionError(f"parameter {name} has no single value")
        return self.read(self.make("parameter", _TYPES[lean_type[0]], name=name), lean_type[0])

    def read(self, term: Term, lean_type: str) -> Term:
        """``x.toNat`` or ``x.toInt``, or the value itself."""
        if self.rows[self.at] != ("sign", "."):
            return term
        self.at += 1
        kind, text = self.rows[self.at]
        self.at += 1
        if term.sort is not Sort.BITS or kind != "name" or text not in ("toNat", "toInt"):
            raise ExpressionError(f"{show(term)}.{text} has no meaning here")
        return self.number(term, int(lean_type.split()[1]), text == "toInt")

    def number(self, term: Term, bits: int, signed: bool) -> Term:
        return self.make("signed" if signed else "unsigned", N, (term,), value=bits,
                         low=-(1 << bits - 1) if signed else 0, high=(1 << bits - signed) - 1)

    def register(self, name: str) -> tuple[Term, RegisterLayout, list[str]]:
        """A structure in a register, its members, and the names and positions that follow it in the text."""
        is_result = name == "result"
        size = held_size((self.scope.result if is_result else self.types[name]) or "")
        found = [row for row in self.scope.registers if row.parameter == (None if is_result else name)]
        if len(found) != 1 or found[0].size != size:
            raise ExpressionError(f"{name} is a structure in a register, and the model's manifest does not say which members "
                                  "it has, so nothing can be said about its value")
        path = []
        while sign := self.take(".", "["):
            kind, text = self.rows[self.at]
            self.at += 1
            if kind != ("name" if sign == "." else "number") or sign == "[" and not text.isdecimal():
                raise ExpressionError(f"expected {'the name of a member' if sign == '.' else 'the number of an element'} "
                                      f"but found {text!r}")
            if sign == "[":
                self.need("]")
            path.append(f".{text}" if sign == "." else f"[{int(text)}]")
        given = self.make("result", Sort.STRUCTURE) if is_result else self.make("parameter", Sort.STRUCTURE, name=name)
        return given, found[0], path

    def member(self, name: str) -> Term:
        """The number in a member of a structure in a register."""
        given, layout, path = self.register(name)
        read = path.pop() if path and path[-1] in (".toNat", ".toInt") else ""
        if not path:
            raise ExpressionError(f"{name} is a structure in a register and has no value of its own. {_members(name, layout)}")
        shown, row = f"{name}{''.join(path)}", _member(name, layout, path)
        if row.size not in (1, 2, 4, 8) or _NO_NUMBER.search(row.source_type):
            raise ExpressionError(f"{shown} has the type {row.source_type} and {row.size} bytes, so it cannot be read as a "
                                  f"number; only {IS_SET}({shown}) can be asked")
        if not read:
            raise ExpressionError(f"write {shown}.toNat for its unsigned value or {shown}.toInt for its signed value")
        value = f"{{0}}.int {row.offset} {row.size}"
        return self.number(self.make("fact", Sort.BITS, (given,), name=_MEMBER, value=_bytes_of(row), meaning=Fact(
            (Sort.STRUCTURE,), Sort.BITS, f"(({value}).getD 0)", f"the member {row.name} of {{0}}", MEMBER,
            f"(({value}).isSome = true)", memory=False, shown=f"{{0}}.{row.name}")), 8 * row.size, read == ".toInt")

    def is_set(self) -> Term:
        """That a member of a structure in a register has a value, or each one that is not a part of a union."""
        kind, name = self.rows[self.at]
        self.at += 1
        if name == "result" and self.scope.result is None:
            raise ExpressionError("the result does not exist before the call")
        lean_type = self.scope.result if name == "result" else self.types.get(name)
        if kind != "name" or lean_type is None or held_size(lean_type) is None:
            known = [*(row for row in self.types if held_size(self.types[row]) is not None),
                     *["result"] * (held_size(self.scope.result or "") is not None)]
            raise ExpressionError(f"{IS_SET}(...) takes a structure in a register or a member of one, not {name}; such "
                                  f"structures are {', '.join(known) or 'none'}. For memory, use initialized(p, n)")
        given, layout, path = self.register(name)
        self.need(")")
        rows = (_member(name, layout, path),) if path else tuple(row for row in layout.members if not row.variant)
        if not rows:
            raise ExpressionError(f"every member of {name} is a part of a union, and which of them is in use is not known. "
                                  f"Name one of them. {_members(name, layout)}")
        asked = [f"({{0}}.isSet {at} {size} = true)" for at, size in dict.fromkeys((row.offset, row.size) for row in rows)]
        words = f"the member{'s' * (len(rows) > 1)} {', '.join(called(row, layout) for row in rows)} of {{0}} " + (
            "have a value" if len(rows) > 1 else "has a value")
        if open_ := [] if path else [called(row, layout) for row in layout.members if row.variant]:
            words += f" (nothing is said about {', '.join(open_)}, which can be a part of a union that is not in use)"
        covered = 0
        for row in rows:
            covered |= _bytes_of(row)
        return self.make("fact", C, (given,), name=IS_SET, value=covered, meaning=Fact(
            (Sort.STRUCTURE,), C, asked[0] if len(asked) == 1 else f"({' ∧ '.join(asked)})", words, MEMBERS_SET,
            memory=False, shown=f"{IS_SET}({{0}}{''.join(path)})"))


def _bytes_of(row: RegisterMember) -> int:
    return (1 << row.size) - 1 << row.offset


def called(row: RegisterMember, layout: RegisterLayout) -> str:
    """The name of a member, with its place if another one has the same name."""
    name = row.name or "without a name"
    alone = sum(item.name == row.name for item in layout.members) == 1
    return name if alone and row.name else f"{name} at byte {row.offset}"


def _members(name: str, layout: RegisterLayout) -> str:
    return f"The members of {name} are " + ", ".join(
        f"{called(row, layout)} ({row.source_type}, {row.size} byte{'s' * (row.size > 1)})" for row in layout.members)


def _member(name: str, layout: RegisterLayout, path: list[str]) -> RegisterMember:
    """The one member with this name. Two with the same name are at different places, or have different types."""
    found = [row for row in layout.members if f".{row.name}" == "".join(path)]
    if len(found) == 1:
        return found[0]
    shown = f"{name}{''.join(path)}"
    raise ExpressionError((f"{shown} is not one member" if not found else f"several members are called {shown}")
                          + f". {_members(name, layout)}")


def parse(text: str, scope: Scope) -> Term:
    """The condition or number the text stands for. Raises ``ExpressionError`` if it has no exact meaning."""
    parser = Parser(text, scope)
    term = parser.implication()
    if parser.rows[parser.at][0] != "end":
        raise ExpressionError(f"did not expect {parser.rows[parser.at][1]!r}")
    if term.sort is Sort.BITS:
        parser.want(term, N)
    return term


def condition(text: str, scope: Scope) -> Term:
    term = parse(text, scope)
    if term.sort is not C:
        raise ExpressionError(f"{show(term)!r} is {term.sort.value}, not a condition")
    return term


def amount(text: str, scope: Scope) -> Term:
    term = parse(text, scope)
    if term.sort is not N:
        raise ExpressionError(f"{show(term)!r} is {term.sort.value}, not a number")
    return term


def place(text: str, scope: Scope) -> Term:
    """The pointer the text stands for."""
    term = parse(text, scope)
    if term.sort is not P:
        raise ExpressionError(f"{show(term)!r} is {term.sort.value}, not {P.value}")
    return term


def region(text: str, scope: Scope) -> tuple[Term, Term]:
    """The place and the number of bytes that ``P, N`` stands for."""
    parser = Parser(text, scope)
    start = parser.want(parser.implication(), P)
    parser.need(",")
    size = parser.want(parser.implication(), N)
    if parser.rows[parser.at][0] != "end":
        raise ExpressionError(f"did not expect {parser.rows[parser.at][1]!r}")
    if size.high is not None and size.high <= 0:
        raise ExpressionError(f"{show(size)} is never more than 0 bytes")
    return start, size


def each_region(text: str, scope: Scope) -> tuple[Term, int, Term, Term]:
    """The index, how many values it has, and the place and the number of bytes that ``every(i, n, P, N)`` stands for."""
    parser = Parser(text, scope)
    if parser.rows[:2] != [("name", "every"), ("sign", "(")]:
        raise ExpressionError("expected every(i, n, P, N)")
    parser.at = 2
    index, count = parser.index("every", "P, {0} < n.toNat → N")
    start = parser.want(parser.implication(), P)
    parser.need(",")
    size = parser.want(parser.implication(), N)
    parser.need(")")
    if parser.rows[parser.at][0] != "end":
        raise ExpressionError(f"did not expect {parser.rows[parser.at][1]!r}")
    if index not in start.walk():
        raise ExpressionError(f"{show(start)} does not use {index.name}, so it is the same place each time")
    if size.high is not None and size.high <= 0:
        raise ExpressionError(f"{show(size)} is never more than 0 bytes")
    return index, count, start, size


def to_release(text: str, scope: Scope) -> Term:
    """The place that ``P`` stands for, or the list that ``linked(x, P, E)`` stands for."""
    parser = Parser(text, scope)
    if parser.rows[:2] != [("name", "linked"), ("sign", "(")]:
        return place(text, scope)
    parser.at = 2
    entries = parser.linked(bare=True)
    if parser.rows[parser.at][0] != "end":
        raise ExpressionError(f"did not expect {parser.rows[parser.at][1]!r}")
    return entries


def two_places(text: str, scope: Scope) -> tuple[Term, Term]:
    """The two pointers that ``P, Q`` stands for."""
    parser = Parser(text, scope)
    first = parser.want(parser.implication(), P)
    parser.need(",")
    second = parser.want(parser.implication(), P)
    if parser.rows[parser.at][0] != "end":
        raise ExpressionError(f"did not expect {parser.rows[parser.at][1]!r}")
    return first, second


def _arithmetic(term: Term) -> Term:
    """The term with the range its value can have."""
    (a, b), low, high = term.args, None, None
    if term.op == "+":
        low = None if a.low is None or b.low is None else a.low + b.low
        high = None if a.high is None or b.high is None else a.high + b.high
    elif term.op == "-":
        low = None if a.low is None or b.high is None else a.low - b.high
        high = None if a.high is None or b.low is None else a.high - b.low
    elif None not in (a.low, a.high, b.low, b.high):
        corners = [x * y for x in (a.low, a.high) for y in (b.low, b.high)]  # type: ignore[operator]
        low, high = min(corners), max(corners)
    elif a.low is not None and b.low is not None and a.low >= 0 and b.low >= 0:
        low = a.low * b.low
    return replace(term, low=low, high=high)


# Building and examining conditions

def both(*parts: Term) -> Term:
    result = parts[0]
    for part in parts[1:]:
        result = Term("∧", C, (result, part))
    return result


def either(*parts: Term) -> Term:
    result = parts[0]
    for part in parts[1:]:
        result = Term("∨", C, (result, part))
    return result


def implies(left: Term, right: Term) -> Term:
    return Term("→", C, (left, right))


def negated(term: Term) -> Term:
    return term.args[0] if term.op == "¬" else Term("¬", C, (term,))


def writable(start: Term, size: Term) -> Term:
    return Term("fact", C, (start, size), name="writable")


def from_heap(start: Term) -> Term:
    return Term("fact", C, (start,), name="from_heap")


def format_of(start: Term, passed: Iterable[tuple[str, str]],
              changed: Iterable[tuple[Term, Term, Term | None]]) -> Term:
    """That the text at ``start`` is a format for the arguments ``passed``, each a name and its Lean type.

    What the call reads must not be in a range it changes. The caller says that those ranges are there.
    """
    return Term("fact", C, (start, *_passed(passed), *(
        Term("range", P, tuple(row for row in span if row is not None)) for span in changed)), name="format")


def scan_of(start: Term, text: Term, passed: Iterable[tuple[str, str]]) -> Term:
    """That the text at ``start`` is a scan format for the arguments ``passed``, and the one at ``text`` can be scanned."""
    return Term("fact", C, (start, text, *_passed(passed)), name="scan")


def _passed(rows: Iterable[tuple[str, str]]) -> Iterator[Term]:
    return (Term("passed", _TYPES[kind], (Term("parameter", _TYPES[kind], name=name),), name=kind) for name, kind in rows)


def at_most(left: Term, right: Term) -> Term:
    return Term("≤", C, (left, right))


def at_least_one(term: Term) -> Term:
    return Term("<", C, (Term("number", N, low=0, high=0), term))


def pointer_start(term: Term) -> Term:
    """The pointer that offsets are added to."""
    return pointer_start(term.args[0]) if term.op.startswith("move") else term


def _fact(term: Term) -> Fact:
    return term.meaning or _ALL_FACTS[term.name]


def _is_read(term: Term) -> bool:
    return term.op == "fact" and term.name == "ptr"


def _is_memory(term: Term) -> bool:
    return term.op == "fact" and _fact(term).memory


def has_output(term: Term) -> bool:
    """Whether the call can influence the value: the result, or memory after the call."""
    return any(row.op == "result" for row in term.walk()) or reads_memory_after(term)


def reads_memory(term: Term) -> bool:
    return any(map(_is_memory, term.walk()))


def reads_memory_after(term: Term) -> bool:
    return any(_is_memory(row) and not row.before for row in term.walk())


def without_result(term: Term) -> Term | None:
    """What can still be asked when nothing was returned, or None when all of it is about the result.

    An alternative that is only about the result is left out: it did not happen. One that also reads
    memory after the call cannot be told either way, so it raises ``ExpressionError``.
    """
    rows, kept = _parts(_spread(term), "∨"), []
    for row in rows:
        if not any(item.op == "result" for item in row.walk()):
            kept.append(row)
        elif reads_memory_after(row):
            raise ExpressionError(f"{show(row, False)} needs both the result and memory after the call")
    return term if len(kept) == len(rows) else either(*kept) if kept else None


def set_in_result(term: Term) -> int | None:
    """A bit for each byte of the result, a structure in a register, that the condition says has a value.

    The cases that it says nothing about do not count. None if it does not say so of any member.
    """
    if term.op == "→":
        return set_in_result(term.args[1])
    if term.op == "every":
        return set_in_result(term.args[0])
    if term.op in ("∧", "∨"):
        rows = [row for part in _parts(term, term.op) if (row := set_in_result(part)) is not None]
        return reduce(or_ if term.op == "∧" else and_, rows) if rows else None
    return term.value if term.op == "fact" and term.name == IS_SET and term.args[0].op == "result" else None


def not_in(row: RegisterMember, covered: int) -> bool:
    """Whether a byte of the member is not among those that ``covered`` has a bit for."""
    return bool(_bytes_of(row) & ~covered)


def member_reads(term: Term) -> tuple[Term, ...]:
    """The members of structures in a register whose numbers the term reads."""
    return tuple(dict.fromkeys(row for row in term.walk() if row.op == "fact" and row.name == _MEMBER))


def has_input(term: Term, place: bool = False) -> bool:
    """Whether a value the caller supplies takes part. A pointer that only says where to look does not."""
    if term.op == "parameter":
        return not (place and term.sort is P)
    if _is_memory(term) and term.before:
        return True
    return any(has_input(row, place or term.op in ("fact", "linked") and row.sort is P) for row in term.args)


def indices(term: Term) -> frozenset[Term]:
    """The indices the term uses and does not explain itself, when it was taken out of an ``every``."""
    if term.op == "index":
        return frozenset((term,))
    if term.op in _OPEN:
        first, *rest = term.args
        return indices(first) | (frozenset(item for row in rest for item in indices(row)) - {_index(term)})
    inside = frozenset(item for row in term.args for item in indices(row))
    return inside - {_index(term)} if term.op in _REPEATED else inside


def _index(term: Term) -> Term:
    """The index of an ``every``, an ``each``, a ``total``, a ``chained``, a ``family`` or a ``linked``."""
    if term.op == "linked":
        return Term("index", P, name=term.name)
    return Term("index", N, name=term.name, low=0, high=None if term.op in ("each", "chained") or not term.value else
                term.value - 1)


def _for_each(every: Term, body: Term) -> Term:
    """That the part ``body`` of ``every`` holds each time."""
    return replace(every, args=(*every.args[:-1], body)) if _index(every) in indices(body) else body


def _for_some(every: Term, body: Term) -> Term:
    """That it holds at least once."""
    if every.op in ("chained", "linked"):
        if _index(every) not in indices(body):
            return both(_has_entries(every), body)
        # Without the first part this would also be true for entries that do not end where the next one starts.
        starts = entry_starts(every) if every.op == "linked" else ()
        entries, without = (replace(every, args=(*every.args[:2], *((both(*rows),) if rows else ())))
                            for rows in (starts, (*starts, negated(body))))
        return both(entries, negated(without))
    return negated(_for_each(every, negated(body)))


def _starts(when: Term, index: Term) -> tuple[Term, ...]:
    """What a condition says about ``index`` that is true only at the start of a live object."""
    return tuple(row for row in required(when) if row.name in _STARTS and row.args == (index,))


def entry_starts(term: Term) -> tuple[Term, ...]:
    """The same for the entries of a ``linked``."""
    return _starts(term.args[2], _index(term))


def _has_entries(term: Term) -> Term:
    """That an ``each``, a ``chained`` or a ``linked`` is about something."""
    first = term.args[0]
    return Term("≠", C, (first, Term("null", P))) if term.op == "linked" else at_least_one(first)


def _is_some(term: Term) -> bool:
    """Whether it says that at least one of several numbered cases fails."""
    return term.op == "¬" and term.args[0].op == "every"


def _at(term: Term, index: Term, number: int) -> Term:
    """The term for one value of the index."""
    if term == index:
        return Term("number", N, value=number, low=number, high=number)
    args = tuple(_at(row, index, number) for row in term.args)
    if args == term.args:
        return term
    term = replace(term, args=args)
    return _arithmetic(term) if term.op in ("+", "-", "*") else term


def parameters_of(term: Term) -> frozenset[str]:
    return frozenset(row.name for row in term.walk() if row.op == "parameter")


def _spread(term: Term) -> Term:
    """The same condition with ``¬`` moved inwards until only facts are negated.

    What does not depend on the index of an ``every`` is taken out of it, and one about several
    conditions becomes several, so that ``every`` hides nothing from the checks. An ``every`` that is
    left can be negated: at least one of its cases fails.
    """
    if term.op in ("∧", "∨", "→"):
        return replace(term, args=tuple(_spread(row) for row in term.args))
    if term.op == "every":
        body = _spread(term.args[0])
        if _index(term) not in indices(body):
            return body
        if body.op == "∧":
            return both(*(_spread(_for_each(term, row)) for row in required(body)))
        if body.op == "→" and _index(term) not in indices(body.args[0]):
            return implies(body.args[0], _spread(_for_each(term, body.args[1])))
        if body.op == "∨":
            rows = _parts(body, "∨")
            fixed = [row for row in rows if _index(term) not in indices(row)]
            if fixed:
                return either(*fixed, _spread(_for_each(term, either(*(row for row in rows if row not in fixed)))))
        return replace(term, args=(body,))
    if term.op != "¬":
        return term
    inner = term.args[0]
    if inner.op == "¬":
        return _spread(inner.args[0])
    if inner.op == "∧":
        return Term("∨", C, tuple(_spread(negated(row)) for row in inner.args))
    if inner.op == "∨":
        return Term("∧", C, tuple(_spread(negated(row)) for row in inner.args))
    if inner.op == "→":
        return Term("∧", C, (_spread(inner.args[0]), _spread(negated(inner.args[1]))))
    if inner.op == "every":
        inner = _spread(inner)
        return negated(inner) if inner.op == "every" else _spread(negated(inner))
    return replace(inner, op=_OPPOSITE[inner.op]) if inner.op in _OPPOSITE else term


def _parts(term: Term, op: str) -> list[Term]:
    return [part for row in term.args for part in _parts(row, op)] if term.op == op else [term]


def required(term: Term) -> list[Term]:
    """The conditions that all have to hold for this one to hold."""
    return _parts(term, "∧")


def alternatives(term: Term) -> list[Term]:
    """The conditions of which one has to hold for this one to hold."""
    return _parts(term, "∨")


def reached_through(place: Term) -> Iterator[Term]:
    """The place, the pointer it is counted from, where that was stored, and so on to a parameter or the result."""
    yield place
    while place.args:
        place = place.args[0]
        yield place


def required_each(term: Term) -> Iterator[Term]:
    """The same, with what holds for each index of an ``every``. It is there at least once."""
    for row in required(term):
        yield from required_each(row.args[0]) if row.op == "every" else (row,)


def pins_output(term: Term) -> Term | None:
    """A part that has to hold and compares what the call produced with an exact value."""
    term = _spread(term)
    if term.op == "∧":
        return next((row for row in map(pins_output, required(term)) if row is not None), None)
    if term.op == "∨":
        return term if has_input(term) and all(pins_output(row) for row in _parts(term, "∨")) else None
    if _is_some(term):
        return term if has_input(term) and pins_output(negated(term.args[0].args[0])) else None
    pinned = (pins_output(term.args[-1]) is not None if term.op in ("→", "every", "chained", "linked") else
              has_output(term) and (term.op == "=" or term.op == "fact" and term.name in ("same", "is_function", "in_variable")))
    return term if pinned else None


def conclusions(term: Term) -> Iterator[Term]:
    """The comparisons and facts a condition can be met by, leaving out what it only asks about."""
    term = _spread(term)
    if term.op in ("∧", "∨"):
        for row in term.args:
            yield from conclusions(row)
    elif term.op in ("→", "every", "each"):
        yield from conclusions(term.args[-1])
    elif term.op in ("chained", "linked"):
        yield term
        for row in term.args[2:]:
            yield from conclusions(row)
    elif _is_some(term):
        yield from conclusions(negated(term.args[0].args[0]))
    else:
        yield term


def openings(term: Term) -> Iterator[Term]:
    """The conditional parts and alternatives of a condition: where it can hold without saying much."""
    term = _spread(term)
    if term.op in ("→", "∨", *_OPEN) or _is_some(term) or term.op == "¬" and term.args[0].op in _OPEN:
        yield term
    for row in (_parts(term, term.op) if term.op in ("∧", "∨") else term.args[-1:] if term.op in ("→", "every") else
                term.args[2:] if term.op in ("chained", "linked") else
                (negated(term.args[0].args[0]),) if _is_some(term) else ()):
        yield from openings(row)


def situations(term: Term, given: tuple[Term, ...] = ()) -> tuple[Term, ...]:
    """Conditions that have to occur somewhere, or the claim is true for want of a case.

    An implication says something only when its left side happens. With alternatives, if one of
    them always holds, the others are never needed and may be hiding that.
    """
    term = _spread(term)
    if term.op == "∧":
        rows = [item for row in term.args for item in situations(row, given)]
    elif term.op == "→":
        rows = [both(*given, term.args[0]), *situations(term.args[1], (*given, term.args[0]))]
    elif term.op == "∨":
        rows = [both(*given, negated(row)) for row in _parts(term, "∨")]
    elif term.op == "every":
        rows = [both(*given, _for_some(term, row)) for row in situations(term.args[0])]
    elif term.op == "each":
        rows = [both(*given, _has_entries(term)),
                *(both(*given, _for_some(term, row)) for row in situations(term.args[1]))]
    elif term.op in ("chained", "linked"):
        rows = [both(*given, _has_entries(term)),
                *(both(*given, _for_some(term, row)) for part in term.args[2:] for row in situations(part))]
    elif _is_some(term):
        every = term.args[0]
        if every.value > _MAX_WAYS:
            raise ExpressionError(f"{show(term, False)} can be met in {every.value} ways; a property may leave at most "
                                  f"{_MAX_WAYS} open")
        rows = [both(*given, _at(every.args[0], _index(every), number)) for number in range(every.value)]
    else:
        rows = []
    return tuple(dict.fromkeys(rows))


def truth(term: Term, given: Iterable[Term] = ()) -> frozenset[bool]:
    """The truth values the term can have when its comparisons and facts are otherwise unrelated.

    ``{True}`` or ``{False}`` means it says nothing about the code. The empty set means that
    ``given`` contradicts itself. Both values are returned when there are too many cases to try.
    """
    choices: dict[object, tuple[int, ...]] = {}
    known, decide = [_table(row, choices) for row in given], _table(term, choices)
    size = 1
    for options in choices.values():
        size *= len(options)
        if size > _MAX_CASES:
            return frozenset((True, False))
    return frozenset(decide(case) for case in product(*choices.values()) if all(row(case) for row in known))


_ORDER = MappingProxyType({"=": (0,), "≠": (-1, 1), "<": (-1,), "≤": (-1, 0), ">": (1,), "≥": (0, 1)})


def _table(term: Term, choices: dict[object, tuple[int, ...]]) -> Callable[[tuple[int, ...]], bool]:
    """A function from the outcome of every comparison and fact to the truth of the term.

    ``choices`` collects those outcomes. A comparison has -1, 0 or 1 as its left side is less than,
    equal to or more than its right side, without the outcomes the ranges of both sides rule out.
    A case has one outcome for each entry, in the same order. Looking them up by place keeps every
    case from hashing whole terms.
    """
    if term.op in ("∧", "∨", "→", "¬"):
        first, *rest = (_table(row, choices) for row in term.args)
        if term.op == "¬":
            return lambda case: not first(case)
        second = rest[0]
        if term.op == "∧":
            return lambda case: first(case) and second(case)
        if term.op == "∨":
            return lambda case: first(case) or second(case)
        return lambda case: not first(case) or second(case)
    if term.op == "every":
        term = _spread(term)
        if term.op != "every":
            return _table(term, choices)
        always = frozenset((bool(_computed(term, {})),)) if _is_computable(term) else truth(term.args[0])
        if len(always) == 1:
            return lambda case: True in always
    if term.op not in _COMPARE:
        choices[term] = (0, 1)
        place = list(choices).index(term)
        return lambda case: case[place] == 1
    left, right = term.args
    turned = repr(left) > repr(right)
    key = (right, left) if turned else (left, right)
    choices[key] = tuple(sorted(-row if turned else row for row in _outcomes(left, right)))
    wanted, place = {-row if turned else row for row in _ORDER[term.op]}, list(choices).index(key)
    return lambda case: case[place] in wanted


def _is_computable(term: Term) -> bool:
    """Whether the value follows from the term alone, without an index of an ``every`` around it."""
    return not indices(term) and all(
        row.op in ("index", "number", *_REPEATED) or row.op in _LEVEL and row.sort is not P for row in term.walk())


def _computed(term: Term, known: dict[str, int]) -> int:
    """The value of a term that reads nothing but indices. A condition is 0 or 1."""
    if term.op == "number":
        return term.value
    if term.op == "index":
        return known[term.name]
    if term.op == "every":
        return all(_computed(term.args[0], {**known, term.name: at}) for at in range(term.value))
    if term.op == "total":
        number, *when = term.args
        each = ({**known, term.name: at} for at in range(term.value))
        return sum(_computed(number, at) for at in each if all(_computed(row, at) for row in when))
    if term.op == "¬":
        return not _computed(term.args[0], known)
    left, right = (_computed(row, known) for row in term.args)
    if term.op in _COMPARE:
        return (left > right) - (left < right) in _ORDER[term.op]
    return {"∧": left and right, "∨": left or right, "→": not left or right,
            "+": left + right, "-": left - right, "*": left * right}[term.op]


def _outcomes(left: Term, right: Term) -> tuple[int, ...]:
    if left == right:
        return (0,)
    if left.sort is P:
        return (1,) if {left.op, right.op} <= {"null", "variable"} else (0, 1)
    if left.sort is not N:
        return (0, 1)
    below = left.low is None or right.high is None or left.low < right.high
    above = left.high is None or right.low is None or left.high > right.low
    meet = (left.low is None or right.high is None or left.low <= right.high) and (
        left.high is None or right.low is None or left.high >= right.low)
    return (*((-1,) if below else ()), *((0,) if meet else ()), *((1,) if above else ()))


# Printing

_LEVEL = MappingProxyType({"→": 1, "∨": 2, "∧": 3, "¬": 4, **dict.fromkeys(_COMPARE, 5),
                           "+": 6, "-": 6, "move+": 6, "move-": 6, "*": 7})


def show(term: Term, before: bool = True) -> str:
    """The one spelling of a term. ``before`` says whether facts describe memory before the call here."""
    def part(row: Term, level: int) -> str:
        text = show(row, before)
        return f"({text})" if _LEVEL.get(row.op, 9) < level else text

    if term.op == "number":
        return str(term.value)
    if term.op == "null":
        return "null"
    if term.op == "variable":
        return "errno" if term.name == ERRNO else f"variable({term.name})"
    if term.op == "function":
        return f'"{term.name}"'
    if term.op == "named":
        return f"variable({term.name})"
    if term.op in ("parameter", "index"):
        return term.name
    if term.op == "every":
        return f"every({term.name}, {term.value}, {show(term.args[0], before)})"
    if term.op == "each":
        return f"each({term.name}, {show(term.args[0], before)}, {show(term.args[1], before)})"
    if term.op == "total":
        return f"total({term.name}, {term.value}, {' if '.join(show(row, before) for row in term.args)})"
    if term.op == "family":
        count, *rest = (show(row, before) for row in term.args)
        return f"{'every' if term.value else 'each'}({term.name}, {count}, {' if '.join(rest)})"
    if term.op == "chained":
        end, *rest = (show(row, before) for row in term.args)
        return f"chained({', '.join((term.name, end, str(term.value), *rest))})"
    if term.op == "linked":
        if term.before and not before:
            return f"old({show(term, True)})"
        return f"linked({', '.join((term.name, *(show(row, before) for row in term.args)))})"
    if term.op == "result":
        return f"result.{term.name}" if term.name else "result"
    if term.op in ("signed", "unsigned"):
        if not before and _is_memory(term.args[0]) and term.args[0].before:
            return f"old({show(term, True)})"
        return f"{show(term.args[0], before)}.{'toInt' if term.op == 'signed' else 'toNat'}"
    if term.op == "fact":
        if _is_memory(term) and term.before and not before:
            return f"old({show(term, True)})"
        args = [show(row, before) for row in term.args if row.op not in ("passed", "range")]
        return _fact(term).shown.format(*args) if _fact(term).shown else f"{term.name}({', '.join(args)})"
    if term.op == "¬":
        return f"¬{part(term.args[0], 6 if term.args[0].op in _COMPARE else 4)}"
    level = _LEVEL[term.op]
    left, right = (level + 1, level) if term.op == "→" else (level, level + 1)
    return f"{part(term.args[0], left)} {term.op.removeprefix('move')} {part(term.args[1], right)}"


def lean(term: Term) -> str:
    """The value in Lean. It means something only where ``defined`` holds."""
    args = [lean(row) for row in term.args]
    if term.op == "number":
        return f"({term.value} : Int)"
    if term.op == "null":
        return NULL
    if term.op == "variable":
        return f'({POINTER}.loc (.glob "{term.name}") 0)'
    if term.op == "function":
        return f'({POINTER}.loc (.code "{term.name}") 0)'
    if term.op == "named":
        return f'"{term.name}" {term.value}'
    if term.op in ("parameter", "result"):
        text = term.name if term.op == "parameter" else f"{RESULT}.{term.name}" if term.name else RESULT
        return f"({text} = true)" if term.sort is C else text
    if term.op == "index":
        return f"{term.name}''" if term.sort is P else f"({term.name}'' : Int)"
    if term.op in ("every", "each"):
        return _repeated(term, args[-1])
    if term.op == "total":
        number = args[0] if len(args) == 1 else f"if {args[1]} then {args[0]} else 0"
        return f"(total' {term.value} fun {term.name}'' => {number})"
    if term.op == "family":
        inside = args[1] if len(args) == 2 else f"if {args[2]} then {args[1]} else []"
        return f"((List.range ({_times(term)})).flatMap fun ({term.name}'' : Nat) => ({inside} : List CxxObjects.Thing))"
    if term.op == "chained":
        when = f"decide {args[2]}" if len(args) == 3 else "true"
        return f"(chained' {_entries(term)} ({_function(term, term.args[2:], when)}) = true)"
    if term.op == "linked":
        return f"(linked' {_list(term)} ({_function(term, term.args[2:], f'decide {args[2]}')}) = true)"
    if term.op == "unsigned":
        return f"(BitVec.toNat {args[0]} : Int)"
    if term.op == "signed":
        return f"(BitVec.toInt {args[0]})"
    if term.op == "passed":
        return encoded(term.name, term.args[0].name)
    if term.op == "range":
        return f"({args[0]}, {args[1] if len(args) == 2 else f'if {lean_condition(term.args[2])} then {args[1]} else 0'})"
    if term.op == "fact":
        rows = {op: ", ".join(text for text, row in zip(args, term.args) if row.op == op) for op in ("passed", "range")}
        return _fact(term).lean.format(*args, m=BEFORE if term.before else AFTER, before=BEFORE,
                                       passed=rows["passed"], changed=rows["range"],
                                       is_one=" ∨ ".join(f"{args[0]} = {row}" for row in args[1:]))
    if term.op == "¬":
        return f"(¬{args[0]})"
    if term.op.startswith("move"):
        return f"(moved' {args[0]} {args[1] if term.op == 'move+' else f'(-{args[1]})'})"
    return f"({args[0]} {term.op} {args[1]})"


def scanned_places(scan: Term) -> str:
    """The places that a call with this ``scan_of`` can store to, in the order of the conversions, in Lean."""
    start, _, *passed = map(lean, scan.args)
    return f"((places' {BEFORE} {start} [{', '.join(passed)}]).getD [])"


def encoded(kind: str, name: str) -> str:
    """A value of a Lean type as an argument or a result of a function outside the model."""
    if " × " in kind:
        parts = kind[1:-1].split(" × ")
        return f".pair ({encoded(parts[0], f'{name}.1')}) ({encoded(parts[1], f'{name}.2')})"
    return {"Ptr": f".ptr {name}", "Bool": f".int 1 (CxxModel.b2i 1 {name})", DOUBLE: f".fp 64 {name}"}.get(
        kind, f".int {kind.removeprefix('BitVec ')} {name}")


def _repeated(term: Term, body: str) -> str:
    """The Lean name of an index ends in two marks, which no parameter and no helper does."""
    return f"(∀ {term.name}'' : Nat, {term.name}'' < {_times(term)} → {body})"


def _times(term: Term) -> str:
    """How often an ``every``, an ``each``, a ``total`` or a ``family`` repeats something."""
    return f"Int.toNat {lean(term.args[0])}" if term.op == "each" or not term.value else str(term.value)


def _function(term: Term, uses: Iterable[Term], body: str) -> str:
    """The body for each index of the term. Lean refuses a name that ``body`` does not use."""
    return f"fun {f'{term.name}{chr(39) * 2}' if any(_index(term) in indices(row) for row in uses) else '_'} => {body}"


def _entries(term: Term) -> str:
    end, size = term.args[:2]
    return f"{lean(end)} {term.value} ({_function(term, (size,), lean(size))})"


def _list(term: Term) -> str:
    first, step = term.args[:2]
    return f"{BEFORE if term.before else AFTER} {lean(first)} ({following(term)})"


def following(term: Term) -> str:
    """The next entry of a ``linked`` as a function of the one before it, in Lean."""
    return _function(term, term.args[1:2], lean(term.args[1]))


def _all(*parts: str | None) -> str | None:
    rows = [row for row in parts if row is not None]
    return None if not rows else rows[0] if len(rows) == 1 else f"({' ∧ '.join(rows)})"


def defined(term: Term, known: frozenset[str] = frozenset(), every: bool = False) -> str | None:
    """That everything the term reads is there, or None when it reads nothing that could be missing.

    ``known`` has conditions that hold wherever this is asked. They are not repeated. Those about facts from
    ``Scope.words`` are added on the way, and with ``every`` also what any other read asks for.
    """
    if term.op in ("∧", "→", "∨"):
        *earlier, last = term.args if term.op == "→" else _parts(term, term.op)
        rows = []
        for row in earlier:
            rows.append((row, defined(row, known, every)))
            known |= _told(row, term.op != "∨", every)
        needed = defined(last, known, every)
        for row, own in reversed(rows):
            if needed is not None:
                needed = f"({lean(negated(row) if term.op == '∨' else row)} → {needed})"
            needed = _all(own, needed)
        return needed
    if term.op in ("each", "family"):
        count, body, *when = term.args
        inside = defined(implies(*when, body) if when else body, known, every)
        return _all(defined(count, known, every), None if inside is None else _repeated(term, inside))
    if term.op == "chained":
        end, *rest = term.args
        inside = _all(*(defined(row, known) for row in rest))
        return _all(defined(end, known), None if inside is None else
                    f"(chainThere' {_entries(term)} ({_function(term, rest, f'decide {inside}')}) = true)")
    if term.op == "linked":
        inside = _all(*(defined(row, known) for row in term.args[1:]))
        return _all(defined(term.args[0], known), None if inside is None else
                    f"(linkThere' {_list(term)} ({_function(term, term.args[1:], f'decide {inside}')}) = true)")
    if term.op in _REPEATED:
        # A number that does not count need not be there: the same as for a condition with a case before it.
        inside = defined(term.args[0] if len(term.args) == 1 else implies(term.args[1], term.args[0]), known, every)
        return None if inside is None else _repeated(term, inside)
    if term.op == "range":
        return None
    if _is_sized_piece(term):
        # At null there is nothing, so then its size need not have a value: an empty vector has no start and no end.
        start, size = term.args
        needed = defined(size, known | _told(start, False, every), every)
        return _all(defined(start, known, every), None if needed is None else
                    f"({lean(Term('≠', C, (start, Term('null', P))))} → {needed})")
    parts = []
    for row in term.args:
        parts.append(defined(row, known, every))
        known |= _told(row, False, every)
    own = _own(term, _fact(term).defined) if term.op == "fact" and _fact(term).defined else None
    return _all(*parts, None if own in known else own)


def _always_read(term: Term) -> Iterator[Term]:
    """The parts of a term whose reads ``defined`` asks for whatever else holds.

    Those are not in a part that is repeated, since what is there for one index need not be there for others. They are
    not in a later part of ``∧``, ``∨`` or ``→`` either, which counts only on a condition, and not in a range. The size
    of a piece of memory counts only if the piece is not at null.
    """
    yield term
    if term.op in ("∧", "→", "∨") or _is_sized_piece(term):
        yield from _always_read(term.args[0])
    elif term.op not in ("range", *_OPEN, *_REPEATED):
        for row in term.args:
            yield from _always_read(row)


def _is_sized_piece(term: Term) -> bool:
    """Whether this is a start and a size in ``disjoint``: a range, or several objects in a row."""
    return term.op == "fact" and term.sort is Sort.MEMORY and len(term.args) == 2


def _own(term: Term, text: str) -> str:
    return text.format(*map(lean, term.args), m=BEFORE if term.before else AFTER, before=BEFORE)


def _told(term: Term, holds: bool, every: bool = False) -> frozenset[str]:
    """What is known once ``defined`` holds for this term, and the term itself if ``holds``.

    That is about objects of a library, and with ``every`` about all that the term reads.
    """
    if term.op in (*_OPEN, *_REPEATED):
        return frozenset()
    if term.op in ("∧", "→", "∨"):
        if not every:
            return frozenset()
        if term.op == "∧" and holds:
            return frozenset().union(*(_told(row, True, True) for row in _parts(term, "∧")))
        return _told(term.args[0], False, True)
    rows = {_own(row, _fact(row).defined) for row in _always_read(term)
            if row.op == "fact" and _fact(row).defined and (every or row.meaning is not None)}
    if holds and term.meaning is not None:
        rows |= {lean(term), *(_own(term, text) for text in term.meaning.implies)}
    return frozenset(rows)


def lean_condition(term: Term) -> str:
    """The condition in Lean, false also when something it reads is not there."""
    text = _all(defined(term), lean(term))
    assert text is not None
    return text


def joined_condition(term: Term) -> str:
    """The same condition, shorter: each part says right before it that what it reads is there, and only once.

    ``lean_condition`` says all of it first, which repeats what comes before each part. With D(x) for "what x reads is
    there", these are equivalent, and so is each of them if a D that was already said is left out:

    ``D(A ∧ B) ∧ (A ∧ B)``        ``(D(A) ∧ A) ∧ (D(B) ∧ B)``
    ``D(A → B) ∧ (A → B)``        ``D(A) ∧ (A → D(B) ∧ B)``, and ``(A ∧ B) → C`` is ``A → B → C``
    ``D(A ∨ B) ∧ (A ∨ B)``        ``D(A) ∧ (A ∨ D(B) ∧ B)``
    ``D(∀ i, A) ∧ (∀ i, A)``      ``∀ i, D(A) ∧ A``

    Every other term stays together, for example a ``¬``: that something is not there does not make it true.
    """
    return _joined(term, frozenset())


def _joined(term: Term, known: frozenset[str]) -> str:
    rows: list[str | None]
    if term.op == "∧":
        rows = []
        for row in _parts(term, "∧"):
            rows.append(_joined(row, known))
            known |= _told(row, True, True)
    elif term.op == "→":
        left, right = term.args
        if left.op == "∧":
            for row in reversed(_parts(left, "∧")):
                right = implies(row, right)
            return _joined(right, known)
        rows = [defined(left, known, True), f"({lean(left)} → {_joined(right, known | _told(left, True, True))})"]
    elif term.op == "∨":
        first, *others = _parts(term, "∨")
        last = others.pop()
        for row in reversed(others):
            last = Term("∨", C, (row, last))
        rows = [defined(first, known, True), f"({lean(first)} ∨ {_joined(last, known | _told(first, False, True))})"]
    elif term.op == "each":
        rows = [defined(term.args[0], known, True), _repeated(term, _joined(term.args[1], known))]
    elif term.op == "every":
        rows = [_repeated(term, _joined(term.args[0], known))]
    else:
        rows = [defined(term, known, True), lean(term)]
    text = _all(*rows)
    assert text is not None
    return text


# Lean gives up on conditions with more parts than this, and sooner if one of them is repeated for each index.
_LONG, _LONG_REPEATED = 200, 100


def is_long(terms: Iterable[Term]) -> bool:
    """Whether Lean has to be led through the parts of these conditions to see that they are decidable."""
    rows = tuple(terms)
    return _size(rows) > _LONG or any(
        _size((row,)) > _LONG_REPEATED for term in rows for row in term.walk() if row.op in (*_REPEATED, "family"))


def _size(terms: Iterable[Term]) -> int:
    return sum(1 for term in terms for _ in term.walk())


def decidable_by(long: bool, terms: Iterable[Term]) -> str:
    """How Lean finds out that conditions are decidable. It gives up on a long one unless it is led through its parts."""
    if not long:
        return "infer_instance"
    parts = "".join(f"    | with_reducible refine @instDecidable{row} _ _ ?_ ?_\n" for row in ("And", "Or", "Forall"))
    if any(row.op in ("each", "family", *_REPEATED) for term in terms for row in term.walk()):
        parts += ("    | with_reducible refine @instDecidableNot _ ?_\n"
                  "    | with_reducible refine @Nat.decidableBallLT _ _ ?_; intro _ _\n")
    return f"repeat' first\n{parts}    | infer_instance"


_WORDS = MappingProxyType({"=": "equals", "≠": "is different from", "<": "is less than", "≤": "is at most",
                           ">": "is more than", "≥": "is at least"})


def _counted(how: str, term: Term) -> str:
    if term.value == 1:
        return f"{term.name} = 0"
    return f"{how} of the {term.value} values of {term.name} from 0 to {term.value - 1}"


def say(term: Term, before: bool = True) -> str:
    """The term in plain words."""
    args = [say(row, before) for row in term.args]
    if term.op == "number":
        return f"{term.value} ({term.value:#x})" if term.value >= 4096 else str(term.value)
    if term.op == "null":
        return "null"
    if term.op == "variable":
        return "errno" if term.name == ERRNO else f"the variable {term.name}"
    if term.op == "function":
        return term.name
    if term.op == "named":
        return f"the variable {term.name}"
    if term.op == "parameter":
        return f"{term.name} is true" if term.sort is C else term.name
    if term.op == "index":
        return term.name
    if term.op == "every":
        return f"for {_counted('each', term)}, [{args[0]}]"
    if term.op == "each":
        return f"for each whole number {term.name} from 0 to one less than [{args[0]}], [{args[1]}]"
    if term.op == "family":
        count, body, *when = args
        times = (_counted("each", term) if term.value else
                 f"each whole number {term.name} from 0 to one less than [{count}]")
        return f"for {times}{f' for which [{when[0]}]' if when else ''}, {body}"
    if term.op == "total":
        return f"(the sum of {args[0]} over {_counted('all', term)}{f' for which [{args[1]}]' if len(args) == 2 else ''})"
    if term.op == "chained":
        return (f"entries follow each other without a gap from 0 to exactly [{args[0]}], or there are none and it is 0, "
                f"where the entry that starts at {term.name} is [{args[1]}] long and that is at least {term.value}"
                + (f", and for each of them, [{args[2]}]" if len(args) == 3 else ""))
    if term.op == "linked":
        return (f"[{args[0]}] is null, or a list starts there: its entries are at {term.name}, which is first [{args[0]}] and "
                f"then each time [{args[1]}] until that is null, no entry comes twice, and for each of them, [{args[2]}]")
    if term.op == "result":
        text = {"": "the returned value", "1": "the first returned value", "2": "the second returned value"}[term.name]
        return f"{text} is true" if term.sort is C else text
    if term.op in ("signed", "unsigned"):
        return f"{args[0]} ({term.op})"
    if term.op == "passed":
        return args[0].removesuffix(" is true")
    if term.op == "range":
        return f"the {args[1]} bytes at {args[0]}"
    if term.op == "fact":
        passed, spans = ([text for text, row in zip(args, term.args) if row.op == op] for op in ("passed", "range"))
        text = _fact(term).words.format(
            *args, passed=" and ".join(passed) or "a call without further arguments",
            changed=f", and nothing it reads is in {' or '.join(spans)}" if spans else "",
            named=f"the function {args[-1]}" if len(args) == 2 else f"one of the functions {', '.join(args[1:])}",
        ).replace("the the ", "the ")
        if before or not _is_memory(term) or _fact(term).after_only or term.sort is Sort.MEMORY:
            return text
        return f"{text} ({'before' if term.before else 'after'} the call)"
    if _is_some(term):
        return f"for {_counted('at least one', term.args[0])}, [{say(negated(term.args[0].args[0]), before)}]"
    if term.op == "¬":
        return f"it is not true that [{args[0]}]"
    if term.op == "→":
        return f"if [{args[0]}] then [{args[1]}]"
    if term.op in ("∧", "∨"):
        rows = [say(row, before) for row in _parts(term, term.op)]
        return (" and " if term.op == "∧" else " or ").join(f"[{row}]" for row in rows)
    if term.op in _WORDS and term.args[0].sort is Sort.REAL:
        return f"{args[0]} {'has' if term.op == '=' else 'does not have'} the same bits as {args[1]}"
    if term.op in _WORDS:
        return f"{args[0]} {_WORDS[term.op]} {args[1]}"
    sign = {"*": "×", "move+": "+", "move-": "-"}.get(term.op, term.op)
    return f"({args[0]} {sign} {args[1]}{' bytes' if term.op.startswith('move') else ''})"


def glossary(terms: Iterable[Term]) -> tuple[str, ...]:
    """What each fact in the terms means exactly, and each fact those meanings mention."""
    terms = tuple(terms)
    used = {row.name for term in terms for row in term.walk() if row.op == "fact"}
    for name in reversed(_ALL_FACTS):
        if name in used:
            used.update(re.findall(r"(\w+)\([px]", _ALL_FACTS[name].means))
    letters = {name: {4: "p, n, q, k", 3: "p, q, n", 
        2: {"aligned": "p, k", "distance": "p, q", "different_objects": "p, q", "scan": "p, q"}.get(name, "p, n"),
        1: "x" if fact.takes == (Sort.REAL,) else "p", 0: ""}[
        len(fact.takes)] for name, fact in _ALL_FACTS.items()} | {"is_function": 'p, "f", "g"', "in_variable": "p, variable(x)"}
    repeats = {row.op for term in terms for row in term.walk()} & _INDEXED.keys()
    named = {name for term in terms for name in variables_of(term)}
    return (*(f"{name}({letters[name]}): {fact.means}" for name, fact in _ALL_FACTS.items() if name in used),
            *((f"every(i, n, C): {EVERY}",) if "every" in repeats else ()),
            *((f"total(i, n, E if C): {TOTAL}",) if "total" in repeats else ()),
            *((f"chained(i, n, k, E, C): {CHAINED}",) if "chained" in repeats else ()),
            *((f"linked(x, P, E, C): {LINKED}",) if "linked" in repeats else ()),
            *((f"variable(name): {_VARIABLE_MEANS}",) if named - {ERRNO} else ()),
            *((f"errno: {_ERRNO_MEANS}",) if ERRNO in named else ()),
            *((f"x.m.toNat, x.m.toInt: {MEMBER}",) if _MEMBER in used else ()),
            *((f"is_set(x.m), is_set(x): {MEMBERS_SET}",) if IS_SET in used else ()))
