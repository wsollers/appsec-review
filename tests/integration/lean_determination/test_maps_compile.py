"""What ``map(p, SIZE)`` and ``entry(p, SIZE, i)`` say about a ``std::map`` in memory, and ``disjoint`` about many objects.

Skips, naming the gap, when Docker or the Lean image is missing.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.lean_determination.test_statements_compile import MODELS, compiled, reader
from tests.unit.lean_determination.scenes import NO_UB

ENTRIES = "each(i, u64(r + 40), {})"
FINITE = "(u64({0}) < 0x7ff0000000000000 ∨ (0x8000000000000000 ≤ u64({0}) ∧ u64({0}) < 0xfff0000000000000))"
USERS, EACH_USER, USER, OTHER = "map(r + 88, 480)", "each(i, u64(r + 128), {})", "entry(r + 88, 480, i)", "entry(r + 88, 480, j)"
OPTIONAL, OPTION = "map(r + 136, 64)", "entry(r + 136, 64, j)"
VECTOR = "({0}, distance({0}, {1}))"
STATEMENTS = {name: reader(*needs).statement(NO_UB) for name, needs in {
    # The value of each entry is at most 3.
    "SMALL": ("map(r, 8)", ENTRIES.format("u64(entry(r, 8, i)) ≤ 3")),
    "TEXTS": ("map(r, 64)", ENTRIES.format("string(entry(r, 64, i)) ∧ string(entry(r, 64, i) + 32)")),
    "THIRD": ("u64(entry(r, 8, 2)) = 3",),
    "BESIDE": ("apart(map(r, 8), r + 48, 8)",),
    # A map from string to string in which no two entries share memory.
    "OPTIONS": ("map(r, 64)", ENTRIES.format("string(entry(r, 64, i), 2) ∧ distinct(string(entry(r, 64, i), 2))"),
                ENTRIES.format("apart(owned(string(entry(r, 64, i), 2)), map(r, 64))"),
                ENTRIES.format("each(j, u64(r + 40), i ≠ j → apart(string(entry(r, 64, i), 2), string(entry(r, 64, j), 2)))")),
    # The last two conditions of OPTIONS in one.
    "PIECES": ("map(r, 64)", "disjoint(map(r, 64), each(i, u64(r + 40), owned(string(entry(r, 64, i), 2))))"),
    "LISTS": ("disjoint((r, 56), each(i, u64(r), every(k, 2, (ptr(ptr(r + 8 + 8 * i) + 8 * k), 4) if ptr(r + 8 + 8 * i) ≠ null)))",),
    # Two vectors, which are at null when empty, and a piece whose size is somewhere else.
    "VECTORS": (f"disjoint((r, 56), {VECTOR.format('ptr(r)', 'ptr(r + 8)')}, {VECTOR.format('ptr(r + 16)', 'ptr(r + 24)')}, "
                "(ptr(r + 32), u64(ptr(r + 40))))",),
    "BEHIND": (f"disjoint((r, 56), {VECTOR.format('ptr(ptr(r))', 'ptr(ptr(r) + 8)')})",),
    "EACH": (f"disjoint((r, 56), each(i, u64(r), {VECTOR.format('ptr(ptr(r + 8) + 16 * i)', 'ptr(ptr(r + 8) + 16 * i + 8)')}))",),
    # With more parts than other conditions may have.
    "MANY": (f"disjoint((ptr(r + 8), 8), {', '.join(f'every(i, 2, (r + {16 * k} + 8 * i, 8) if i < u64(r))' for k in range(30))})",),
    # As long as what a contract needs for a server with a map of users, each with eleven strings, and one of options.
    "SERVER": (
        f"{USERS} ∧ u64(r + 128) < 0x4000000000 ∧ {OPTIONAL} ∧ apart({USERS}, {OPTIONAL}) ∧ apart(owned({USERS}), r, 1784)",
        EACH_USER.format(f"string({USER}, 10) ∧ string({USER} + 448) ∧ 1 ≤ u64({USER} + 8) ∧ u64({USER} + 456) < 65535 ∧ "
                         f"every(k, 10, u64({USER} + 32 * k + 8) < 65535)"),
        EACH_USER.format(f"u64({USER} + 40) = 0 ∨ text({USER} + 32) = text({USER})"),
        EACH_USER.format(f"every(k, 6, {FINITE.format(f'{USER} + 320 + 8 * k')}) ∧ {FINITE.format(f'{USER} + 392')} ∧ "
                         f"every(k, 6, {FINITE.format(f'{USER} + 400 + 8 * k')})"),
        EACH_USER.format(f"initialized({USER} + 368, 12) ∧ 0 ≤ i64({USER} + 384) ∧ i64({USER} + 384) ≤ 9223372036854"),
        EACH_USER.format(f"distinct(string({USER}, 10)) ∧ apart(string({USER}, 10), string({USER} + 448)) ∧ "
                         f"apart(owned(string({USER}, 10)), {USERS}) ∧ apart(owned(string({USER} + 448)), {USERS})"),
        EACH_USER.format(f"each(j, u64(r + 128), i ≠ j → apart(string({USER}, 10), string({OTHER}, 10)) ∧ "
                         f"apart(string({USER}, 10), string({OTHER} + 448)) ∧ apart(string({USER} + 448), string({OTHER} + 448)))"),
        EACH_USER.format(f"each(j, u64(r + 176), apart(string({USER}, 10), string({OPTION}, 2)) ∧ "
                         f"apart(string({USER} + 448), string({OPTION}, 2)))")),
    # The last three conditions of SERVER in one, and that nothing is in the server itself.
    "MEMBERS": (f"{USERS} ∧ {OPTIONAL}", f"disjoint((r, 1784), owned({USERS}), owned({OPTIONAL}), "
                f"{EACH_USER.format(f'every(k, 11, owned(string({USER} + 32 * k)) if k < 10)')}, "
                f"{EACH_USER.format(f'owned(string({USER} + 448))')}, each(j, u64(r + 176), owned(string({OPTION}, 2))))"),
}.items()}
OPEN = """
set_option maxRecDepth 10000
open CxxModel CxxMaps
"""
MEMORY = OPEN + """
def num (n k : Nat) : List Byte := (List.range k).map fun i => .val (BitVec.ofNat 8 (n / 256 ^ i))
def gap (k : Nat) : List Byte := List.replicate k Byte.undef
def r : Ptr := .loc (.dyn 0) 0
def h : Ptr := .loc (.dyn 0) 8
def top (root first last : Ptr) (n : Nat) : List Byte :=
  gap 8 ++ num 0 4 ++ gap 4 ++ ptrBytes root ++ ptrBytes first ++ ptrBytes last ++ num n 8
/-- A map in an object of 56 bytes. -/
def head (root first last : Ptr) (n : Nat) : Block := { kind := .stack, data := (top root first last n ++ gap 8).toArray }
def item (c : Nat) (up left right : Ptr) (v : Nat) : Block :=
  { kind := .new, data := (num c 4 ++ gap 4 ++ ptrBytes up ++ ptrBytes left ++ ptrBytes right ++ num v 8).toArray }
def memory (blocks : List Block) : Mem := { dyn := blocks.toArray, strict := true }
/-- A string whose text is in block `b`, and an empty one at byte `i` of block `b`. -/
def long (b n : Nat) : List Byte := ptrBytes (.loc (.dyn b) 0) ++ num n 8 ++ num n 8 ++ gap 8
def short (b i : Nat) : List Byte := ptrBytes (.loc (.dyn b) (i + 16)) ++ num 0 8 ++ num 0 1 ++ gap 15
def letters (n : Nat) : Block := { kind := .new, data := (List.replicate n (Byte.val 65#8) ++ num 0 1).toArray }
def option (c : Nat) (up right : Ptr) (key value : List Byte) : Block :=
  { kind := .new, data := (num c 4 ++ gap 4 ++ ptrBytes up ++ ptrBytes .null ++ ptrBytes right ++ key ++ value).toArray }
"""
VERDICTS = MEMORY + """
def empty : Mem := memory [head .null h h 0]
/-- 2 above 1 and `v`, which have the colour `c`. -/
def three (c v : Nat) : Mem := memory [head (start 2) (start 1) (start 3) 3, item c (start 2) .null .null 1,
  item 1 h (start 1) (start 3) 2, item c (start 2) .null .null v]
/-- 2 above 3, and what is wrong with it: colour of 3, its parent, the last node, the count. -/
def two (c : Nat) (up last : Ptr) (n : Nat) : Mem := memory [head (start 1) (start 1) last n, item 1 h .null (start 2) 2,
  item c up .null .null 3]

example : nodes empty 8 r = some [] := by decide +kernel
example : nodes (three 0 3) 8 r = some [1, 2, 3] := by decide +kernel
example : nodes (three 1 3) 8 r = some [1, 2, 3] := by decide +kernel
example : nodes (two 0 (start 1) (start 2) 2) 8 r = some [1, 2] := by decide +kernel
example : entries (two 0 (start 1) (start 2) 2) 8 r = [.loc (.dyn 1) 32, .loc (.dyn 2) 32] := by decide +kernel
example : nodes (two 1 (start 1) (start 2) 2) 8 r = none := by decide +kernel
example : nodes (two 0 h (start 2) 2) 8 r = none := by decide +kernel
example : nodes (two 0 (start 1) (start 1) 2) 8 r = none := by decide +kernel
example : nodes (two 0 (start 1) (start 2) 3) 8 r = none := by decide +kernel
example : nodes (two 0 (start 1) (start 2) 2) 16 r = none := by decide +kernel
/-- An erased entry that the map still leads to. -/
example : nodes (memory ((three 0 3).dyn.toList.modify 3 fun b => { b with live := false })) 8 r = none := by decide +kernel
/-- An entry in memory that need not be aligned for its links. -/
example : nodes (memory ((three 0 3).dyn.toList.modify 3 fun b => { b with align := 1 })) 8 r = none := by decide +kernel
/-- An entry that is on the way down from itself. -/
example : nodes (memory [head (start 1) (start 1) (start 1) 1, item 1 h (start 1) .null 2]) 8 r = none := by decide +kernel

example : SMALL.Allowed empty r := by unfold SMALL.Allowed; decide +kernel
example : SMALL.Allowed (three 0 3) r := by unfold SMALL.Allowed; decide +kernel
example : ¬ SMALL.Allowed (three 0 4) r := by unfold SMALL.Allowed; decide +kernel
example : ¬ SMALL.Allowed (two 1 (start 1) (start 2) 2) r := by unfold SMALL.Allowed; decide +kernel
example : THIRD.Allowed (three 0 3) r := by unfold THIRD.Allowed; decide +kernel
example : ¬ THIRD.Allowed (two 0 (start 1) (start 2) 2) r := by unfold THIRD.Allowed; decide +kernel
example : BESIDE.Allowed (three 0 3) r := by unfold BESIDE.Allowed; decide +kernel

/-- Two options. The value of the second one has its text in block `b`. -/
def options (b : Nat) : Mem := memory [head (start 1) (start 1) (start 2) 2, option 1 h (start 2) (long 3 20) (short 1 64),
  option 0 (start 1) .null (short 2 32) (long b 20), letters 20, letters 20]

example : OPTIONS.Allowed (options 4) r := by unfold OPTIONS.Allowed; decide +kernel
/-- Both options have the same text: erasing one leaves the other without. -/
example : ¬ OPTIONS.Allowed (options 3) r := by unfold OPTIONS.Allowed; decide +kernel
/-- A text in memory of the map. -/
example : ¬ OPTIONS.Allowed (options 1) r := by unfold OPTIONS.Allowed; decide +kernel
example : OPTIONS.Allowed empty r := by unfold OPTIONS.Allowed; decide +kernel

example : PIECES.Allowed (options 4) r := by unfold PIECES.Allowed; decide +kernel
example : PIECES.Allowed empty r := by unfold PIECES.Allowed; decide +kernel
example : ¬ PIECES.Allowed (options 3) r := by unfold PIECES.Allowed; decide +kernel
/-- What is no string owns nothing here. That it is one has to be said as well, as in `OPTIONS`. -/
example : PIECES.Allowed (options 1) r := by unfold PIECES.Allowed; decide +kernel

def pair (one two : Ptr) : Block := { kind := .new, data := (ptrBytes one ++ ptrBytes two).toArray }
/-- `n` lists, with two pointers each. -/
def lists (n : Nat) (a b : Ptr) (one two : Block) : Mem := memory [
  { kind := .stack, data := (num n 8 ++ ptrBytes a ++ ptrBytes b ++ gap 32).toArray }, one, two, letters 7, letters 3, letters 3]
def inside (b i : Nat) : Ptr := .loc (.dyn b) i

example : LISTS.Allowed (lists 2 (start 1) (start 2) (pair (start 3) (start 4)) (pair (start 5) (inside 3 4))) r := by
  unfold LISTS.Allowed; decide +kernel
/-- Two pieces that have two bytes in common, in different lists and in the same one. -/
example : ¬ LISTS.Allowed (lists 2 (start 1) (start 2) (pair (start 3) (start 4)) (pair (start 5) (inside 3 2))) r := by
  unfold LISTS.Allowed; decide +kernel
example : ¬ LISTS.Allowed (lists 2 (start 1) (start 2) (pair (start 4) (start 5)) (pair (start 3) (inside 3 2))) r := by
  unfold LISTS.Allowed; decide +kernel
/-- One that is in the first piece. -/
example : ¬ LISTS.Allowed (lists 1 (start 1) .null (pair (start 3) (inside 0 52)) (pair .null .null)) r := by
  unfold LISTS.Allowed; decide +kernel
/-- Nothing is at null, however often it is there. -/
example : LISTS.Allowed (lists 2 (start 1) (start 2) (pair .null .null) (pair (start 3) .null)) r := by
  unfold LISTS.Allowed; decide +kernel
/-- No memory is asked for where the condition does not hold, or past the end. -/
example : LISTS.Allowed (lists 2 (start 1) .null (pair (start 3) (start 4)) (pair .null .null)) r := by
  unfold LISTS.Allowed; decide +kernel
example : LISTS.Allowed (lists 1 (start 1) (start 4) (pair (start 3) (start 5)) (pair .null .null)) r := by
  unfold LISTS.Allowed; decide +kernel
/-- The second list has no pointers. -/
example : ¬ LISTS.Allowed (lists 2 (start 1) (start 4) (pair (start 3) (start 5)) (pair .null .null)) r := by
  unfold LISTS.Allowed; decide +kernel

/-- Two vectors from `a` to `b` and from `c` to `d`, and a piece at `e` whose size is at `f`. -/
def vectors (a b c d e f : Ptr) (live : Bool := true) : Mem := memory [
  { kind := .stack, data := ([a, b, c, d, e, f].flatMap ptrBytes ++ gap 8).toArray },
  { letters 15 with live }, letters 15, { kind := .new, data := (num 4 8).toArray }]
example : VECTORS.Allowed (vectors (start 1) (inside 1 8) (start 2) (inside 2 8) (inside 2 8) (start 3)) r := by
  unfold VECTORS.Allowed; decide +kernel
/-- One or both of them are empty. At null there is nothing, whether its size can be read or not. -/
example : VECTORS.Allowed (vectors .null .null (start 2) (inside 2 8) .null .null) r := by unfold VECTORS.Allowed; decide +kernel
example : VECTORS.Allowed (vectors .null .null .null .null .null (start 3)) r := by unfold VECTORS.Allowed; decide +kernel
/-- The other pieces still have nothing in common. -/
example : ¬ VECTORS.Allowed (vectors .null .null (start 2) (inside 2 9) (inside 2 8) (start 3)) r := by
  unfold VECTORS.Allowed; decide +kernel
example : ¬ VECTORS.Allowed (vectors (start 1) (inside 1 8) (inside 1 7) (inside 1 9) .null .null) r := by
  unfold VECTORS.Allowed; decide +kernel
/-- Something is there, but no size: the end is null or in another block, the number is nowhere, or the memory was released. -/
example : ¬ VECTORS.Allowed (vectors (start 1) .null .null .null .null .null) r := by unfold VECTORS.Allowed; decide +kernel
example : ¬ VECTORS.Allowed (vectors (start 1) (start 2) .null .null .null .null) r := by unfold VECTORS.Allowed; decide +kernel
example : ¬ VECTORS.Allowed (vectors .null .null .null .null (start 2) .null) r := by unfold VECTORS.Allowed; decide +kernel
example : ¬ VECTORS.Allowed (vectors (start 1) (inside 1 8) .null .null .null .null false) r := by
  unfold VECTORS.Allowed; decide +kernel
/-- What the start itself is read from has to be there. -/
example : BEHIND.Allowed (memory [{ kind := .stack, data := (ptrBytes (start 1) ++ gap 48).toArray }, pair .null .null]) r := by
  unfold BEHIND.Allowed; decide +kernel
example : ¬ BEHIND.Allowed (memory [{ kind := .stack, data := (ptrBytes .null ++ gap 48).toArray }]) r := by
  unfold BEHIND.Allowed; decide +kernel
/-- The function reads the first byte of the first vector. So a statement about it has to be false, and it is. -/
example : VECTORS.Holds 0 (vectors (start 1) (inside 1 8) .null .null .null .null) r := by decide +kernel
example : ¬ VECTORS.statement := by
  intro h
  obtain ⟨f, h⟩ := h (vectors .null .null (start 2) (inside 2 8) .null .null) r (by unfold VECTORS.Allowed; decide +kernel)
  exact absurd h (by simp only [VECTORS.Holds, VECTORS.outcome]; decide +kernel)

/-- `n` vectors in a row. -/
def row (n : Nat) (at_ : Ptr) (one two : Block) : Mem := memory [
  { kind := .stack, data := (num n 8 ++ ptrBytes at_ ++ gap 40).toArray },
  { kind := .new, data := one.data ++ two.data }, letters 15, letters 15]
example : EACH.Allowed (row 2 (start 1) (pair (start 2) (inside 2 8)) (pair (start 3) (inside 3 8))) r := by
  unfold EACH.Allowed; decide +kernel
example : EACH.Allowed (row 2 (start 1) (pair .null .null) (pair (start 3) (inside 3 8))) r := by unfold EACH.Allowed; decide +kernel
example : EACH.Allowed (row 2 (start 1) (pair (start 2) (inside 2 8)) (pair .null .null)) r := by unfold EACH.Allowed; decide +kernel
example : ¬ EACH.Allowed (row 2 (start 1) (pair .null .null) (pair (start 3) .null)) r := by unfold EACH.Allowed; decide +kernel
example : ¬ EACH.Allowed (row 2 (start 1) (pair (start 2) (inside 2 8)) (pair (inside 2 7) (inside 2 9))) r := by
  unfold EACH.Allowed; decide +kernel
example : ¬ EACH.Allowed (row 2 .null (pair .null .null) (pair .null .null)) r := by unfold EACH.Allowed; decide +kernel

/-- In the first or in both halves of each 16 bytes is something, and one more piece is at `p`. -/
def many (n : Nat) (p : Ptr) : Mem := memory [
  { kind := .stack, data := (num n 8 ++ ptrBytes p ++ List.replicate 464 (Byte.val 0#8)).toArray }]
example : MANY.Allowed (many 2 .null) r := by unfold MANY.Allowed; decide +kernel
example : ¬ MANY.Allowed (many 2 (inside 0 200)) r := by unfold MANY.Allowed; decide +kernel
example : MANY.Allowed (many 1 (inside 0 200)) r := by unfold MANY.Allowed; decide +kernel

/-- A proof gets both strings of any entry from the condition, however many there are. -/
theorem texts (m : Mem) (p : Ptr) (h : TEXTS.Allowed m p) : ∀ e ∈ entries m 64 p,
    (CxxObjects.string m e).isSome = true ∧ (CxxObjects.string m (CxxObjects.moved e 32)).isSome = true := by
  obtain ⟨_, _, valid, _, each⟩ := h
  have count : Determination.number' m (Determination.moved' p 40) 8 = some (entries m 64 p).length := entries_count valid
  rw [count] at each
  exact (every_entry (C := fun e => (CxxObjects.string m e).isSome = true ∧ (CxxObjects.string m (CxxObjects.moved e 32)).isSome = true)
    valid (entries_count valid)).mp fun i hi => each i hi
"""
SERVERS = MEMORY + """
/-- A user with a key and an ID of 20 letters in blocks `key` and `id`, or without an ID. -/
def user (b c : Nat) (up right : Ptr) (key : Nat) (id : Option Nat) : Block :=
  { kind := .new, data := (num c 4 ++ gap 4 ++ ptrBytes up ++ ptrBytes .null ++ ptrBytes right ++ long key 20 ++
    (match id with | some t => long t 20 | none => short b 64) ++ ((List.range 8).flatMap fun k => short b (96 + 32 * k)) ++
    List.replicate 128 (Byte.val 0#8) ++ short b 480).toArray }
/-- A server with two users and two options. The key of the second user has its text in block `b`. -/
def server (b : Nat) : Mem := memory [
  { kind := .new, data := (gap 88 ++ top (start 1) (start 1) (start 2) 2 ++ top (start 3) (start 3) (start 4) 2 ++ gap 1600).toArray },
  user 1 1 (.loc (.dyn 0) 96) (start 2) 5 (some 6), user 2 0 (start 1) .null b none,
  option 1 (.loc (.dyn 0) 144) (start 4) (long 8 20) (short 3 64), option 0 (start 3) .null (short 4 32) (long 9 20),
  letters 20, letters 20, letters 20, letters 20, letters 20]
"""
# Lean can compute the longest conditions as well, if it takes one precondition at a time.
PARTS = {f"Part{k}": f"""{OPEN}
set_option maxHeartbeats 0 in
theorem part{k} : SERVER.Allowed{k} (server 7) r := by decide +kernel
""" for k in range(8)}
WHOLE = "".join(f"import {name}\n" for name in PARTS) + OPEN + """
example : SERVER.Allowed (server 7) r :=
  ⟨by decide +kernel, by decide +kernel, part0, part1, part2, part3, part4, part5, part6, part7⟩
/-- The second user shares the text of its key with the first one, or with an option. -/
example : ¬ SERVER.Allowed (server 5) r := by
  intro ⟨_, _, _, _, _, _, _, _, h, _⟩
  exact absurd h (by decide +kernel)
example : ¬ SERVER.Allowed (server 8) r := by
  intro ⟨_, _, _, _, _, _, _, _, _, h⟩
  exact absurd h (by decide +kernel)
"""
MEMBERS = {
    "Apart": OPEN + """
example : MEMBERS.Allowed (server 7) r := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> decide +kernel
""",
    "Shared": OPEN + """
example : ¬ MEMBERS.Allowed (server 5) r := by
  intro ⟨_, _, _, h⟩
  exact absurd h (by decide +kernel)
example : ¬ MEMBERS.Allowed (server 8) r := by
  intro ⟨_, _, _, h⟩
  exact absurd h (by decide +kernel)
""",
}
LONG = {"SERVER": {**PARTS, "Whole": WHOLE}, "MEMBERS": MEMBERS}


def test_a_map_is_valid_only_if_all_of_it_fits_together(tmp_path: Path) -> None:
    short = {name: row for name, row in STATEMENTS.items() if name not in LONG}
    assert compiled(tmp_path, {"next": MODELS["next"]}, short, VERDICTS) == {}


@pytest.mark.parametrize("name", sorted(LONG))
def test_what_a_contract_needs_for_a_server_can_be_computed(name: str, tmp_path: Path) -> None:
    assert compiled(tmp_path, {"next": MODELS["next"]}, {name: STATEMENTS[name]}, SERVERS, **LONG[name]) == {}
