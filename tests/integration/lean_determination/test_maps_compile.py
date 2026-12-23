"""What ``map(p, SIZE)`` and ``entry(p, SIZE, i)`` say about a ``std::map`` in memory.

Skips, naming the gap, when Docker or the Lean image is missing.
"""
from __future__ import annotations

from pathlib import Path

from tests.integration.lean_determination.test_statements_compile import MODELS, compiled, reader
from tests.unit.lean_determination.scenes import NO_UB

ENTRIES = "each(i, u64(r + 40), {})"
STATEMENTS = {name: reader(*needs).statement(NO_UB) for name, needs in {
    # The value of each entry is at most 3.
    "SMALL": ("map(r, 8)", ENTRIES.format("u64(entry(r, 8, i)) ≤ 3")),
    "TEXTS": ("map(r, 64)", ENTRIES.format("string(entry(r, 64, i)) ∧ string(entry(r, 64, i) + 32)")),
    "THIRD": ("u64(entry(r, 8, 2)) = 3",),
    "BESIDE": ("apart(map(r, 8), r + 48, 8)",),
}.items()}
VERDICTS = """
set_option maxRecDepth 10000
open CxxModel CxxMaps

def num (n k : Nat) : List Byte := (List.range k).map fun i => .val (BitVec.ofNat 8 (n / 256 ^ i))
def gap (k : Nat) : List Byte := List.replicate k Byte.undef
def r : Ptr := .loc (.dyn 0) 0
def h : Ptr := .loc (.dyn 0) 8
/-- A map in an object of 56 bytes. -/
def head (root first last : Ptr) (n : Nat) : Block :=
  { kind := .stack, data := (gap 8 ++ num 0 4 ++ gap 4 ++ ptrBytes root ++ ptrBytes first ++ ptrBytes last ++ num n 8 ++ gap 8).toArray }
def item (c : Nat) (up left right : Ptr) (v : Nat) : Block :=
  { kind := .new, data := (num c 4 ++ gap 4 ++ ptrBytes up ++ ptrBytes left ++ ptrBytes right ++ num v 8).toArray }
def memory (blocks : List Block) : Mem := { dyn := blocks.toArray, strict := true }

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

/-- A proof gets both strings of any entry from the condition, however many there are. -/
theorem texts (m : Mem) (p : Ptr) (h : TEXTS.Allowed m p) : ∀ e ∈ entries m 64 p,
    (CxxObjects.string m e).isSome = true ∧ (CxxObjects.string m (CxxObjects.moved e 32)).isSome = true := by
  obtain ⟨_, _, _, valid, each⟩ := h
  exact (every_entry (C := fun e => (CxxObjects.string m e).isSome = true ∧ (CxxObjects.string m (CxxObjects.moved e 32)).isSome = true)
    valid (entries_count valid)).mp fun i hi => each i (by
      have : number' m (moved' p 40) 8 = some (entries m 64 p).length := entries_count valid
      simpa [this] using hi)
"""


def test_a_map_is_valid_only_if_all_of_it_fits_together(tmp_path: Path) -> None:
    assert compiled(tmp_path, {"next": MODELS["next"]}, STATEMENTS, VERDICTS) == {}
