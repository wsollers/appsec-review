"""What a described call may do to variables and ``errno``, in the Lean container.

A statement that is true only if the call leaves them alone must have a counterexample, and it must have a proof
once the description says that they stay.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from appsec_review.lean.determination.model import ModelVariable
from tests.integration.lean_determination.test_statements_compile import compiled
from tests.unit.lean_determination.scenes import Scene, ensures
from tests.unit.lean_determination.test_frame import in_project

MODELS = {
    # Whether a variable holds the same number before and after a call.
    "watch": ("""
def Model.t.watch.state : List Storage := [{ name := "retries", align := 4, size := 4 }]
def Model.t.watch.run (ext : Ext) : M Bool := do
  let before ← loadInt 4 (.loc (.glob "retries") 0) 4 (site 0)
  ext.unit "log" [] (site 1)
  let after ← loadInt 4 (.loc (.glob "retries") 0) 4 (site 2)
  pure (before == after)
""", "[]"),
    # `errno = 0; work(); return errno == 0;`
    "failed": ("""
def Model.t.failed.run (ext : Ext) : M Bool := do
  let first ← ext.ptr "__errno_location" [] (site 0)
  storeInt 4 first 0#32 4 (site 1)
  ext.unit "work" [] (site 2)
  let second ← ext.ptr "__errno_location" [] (site 3)
  let code ← loadInt 4 second 4 (site 4)
  pure (code == 0#32)
""", "[]"),
}
ALWAYS = ensures("result")
PLACE = "returns; ensures result = errno ∧ unchanged(errno, 4)"


def watching(text: str) -> Scene:
    return in_project(Scene.of("plain(variable(retries), 4)", parameters=(), result="Bool", model="Model.t.watch",
                               outside={"log": ("void ()", text)},
                               variables=(ModelVariable("retries", "retries", "int", 4, False),)), "log", "retries")


def failing(text: str) -> Scene:
    return Scene.of(parameters=(), result="Bool", model="Model.t.failed",
                    outside={"__errno_location": ("ptr ()", PLACE), "work": ("void ()", text)})


STATEMENTS = {
    "MOVED": watching("returns").statement(ALWAYS),
    "KEPT": watching("returns; ensures unchanged(variable(retries), 4)").statement(ALWAYS),
    "ERRED": failing("returns").statement(ALWAYS),
    "QUIET": failing("returns; ensures unchanged(errno, 4)").statement(ALWAYS),
}
VERDICTS = """
open CxxModel
abbrev at' (g : String) : Ptr := .loc (.glob g) 0

-- A call that changes nothing the description leaves open is always an allowed answer, whatever is in memory.
theorem lookup_write (m : Mem) (g k : String) (i : Nat) (xs : List Byte) :
    (m.write (.glob g) i xs).glob.lookup k =
      if k = g then (m.glob.lookup k).map fun o => { o with data := Mem.writeAt o.data i xs } else m.glob.lookup k := by
  simp only [Mem.write, Mem.modifyBlock]
  induction m.glob with
  | nil => simp
  | cons row rest ih =>
    obtain ⟨j, o⟩ := row
    by_cases hj : j = g <;> by_cases hk : k = j <;> simp_all [List.lookup]

theorem writeAt_self (n : Nat) : ∀ (d : Array Byte) (i : Nat),
    Mem.writeAt d i ((List.range' i n).map fun k => d.getD k .undef) = d := by
  induction n with
  | zero => intros; rfl
  | succ n ih =>
    intro d i
    have h : d.setIfInBounds i (d.getD i .undef) = d := by
      apply Array.ext (by simp)
      intro j h1 h2
      by_cases hj : i = j
      · subst hj; simp [Array.getD_eq_getD_getElem?, h2]
      · simp [Array.getElem_setIfInBounds, hj]
    rw [List.range'_succ, List.map_cons, Mem.writeAt, h]
    exact ih d (i + 1)

abbrev Same (a m : Mem) : Prop := ∀ g, a.glob.lookup g = m.glob.lookup g

theorem same_bytes {a m : Mem} (h : Same a m) (g : String) (n : Int) :
    QUIET.bytes' a (at' g) n = QUIET.bytes' m (at' g) n := by
  simp only [QUIET.bytes', QUIET.object', Mem.block?, h g]

theorem taken_same {x m : Mem} (h : Same x m) (g : String) (n : Int) : Same (QUIET.taken' x m (at' g) n) m := by
  intro k
  simp only [QUIET.taken', lookup_write, h k]
  split
  · next hk =>
    subst hk
    cases hb : m.glob.lookup k with
    | none => rfl
    | some o =>
      simp only [Option.map_some, QUIET.bytes', QUIET.object', Mem.block?, hb]
      cases hl : o.live
      · rfl
      · have := writeAt_self n.toNat o.data 0
        simp only [← List.range_eq_range'] at this
        simp [this]
  · rfl

theorem varied_same (m : Mem) : ∀ (l : List (String × Int)) (x : Mem), Same x m → Same (MOVED.varied' x m l) m
  | [], _, h => h
  | (g, n) :: rest, _, h => varied_same m rest _ (taken_same h g n)

theorem varied_of_same {a m : Mem} (h : Same a m) : ∀ (l : List (String × Int)) (x : Mem),
    MOVED.varied' x a l = MOVED.varied' x m l
  | [], _ => rfl
  | (g, n) :: rest, x => by
    have : MOVED.taken' x a (at' g) n = MOVED.taken' x m (at' g) n := by
      show x.write _ _ (QUIET.bytes' a (at' g) n) = x.write _ _ (QUIET.bytes' m (at' g) n)
      rw [same_bytes h]
    simp only [MOVED.varied', this]
    exact varied_of_same h rest _

theorem varied_possible (m : Mem) (l : List (String × Int)) :
    MOVED.varied' m m l = { MOVED.varied' m (MOVED.varied' m m l) l with calls := (MOVED.varied' m m l).calls } := by
  rw [varied_of_same (varied_same m l m fun _ => rfl)]

abbrev errno : String := "(errno)"
theorem errno_same (m : Mem) : Same (QUIET.errnoFrom' m m) m := by
  unfold QUIET.errnoFrom'
  split
  · exact taken_same (fun _ => rfl) errno 4
  · exact fun _ => rfl

theorem same_plain {a m : Mem} (h : Same a m) (g : String) (n : Int) :
    QUIET.plain' a (at' g) n = QUIET.plain' m (at' g) n := by
  simp only [QUIET.plain', QUIET.readable', QUIET.bytes', QUIET.object', Mem.block?, h g]

theorem errno_possible (m : Mem) :
    QUIET.errnoFrom' m m = { QUIET.errnoFrom' m (QUIET.errnoFrom' m m) with calls := (QUIET.errnoFrom' m m).calls } := by
  have h := errno_same m
  have : QUIET.errnoFrom' m (QUIET.errnoFrom' m m) = QUIET.errnoFrom' m m := by
    generalize QUIET.errnoFrom' m m = a at h ⊢
    simp only [QUIET.errnoFrom', QUIET.taken', same_plain h, same_bytes h]
  rw [this]

-- So this call is allowed: it sets the four bytes to 1 if they are 0, and otherwise changes nothing.
def numbers (g : String) (l : List Nat) : List (String × Block) :=
  [(g, { kind := .global, align := 4, data := (l.map fun n => .val (BitVec.ofNat 8 n)).toArray })]
def start (g : String) : Mem := { glob := numbers g [0, 0, 0, 0] }
def raising (g : String) (still : Mem → Mem) : Ext := fun f _ m =>
  if f = "__errno_location" then .ok (.ptr (at' errno)) (still m)
  else .ok .unit (if m.glob = numbers g [0, 0, 0, 0] then { m with glob := numbers g [1, 0, 0, 0] } else still m)

theorem moved : MOVED.Outside (raising "retries" fun m => MOVED.varied' m m [("retries", 4)]) := by
  intro m _
  simp only [raising, show ("log" = "__errno_location") = False from by decide, ite_false]
  split
  · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
  · exact ⟨varied_possible m _, trivial⟩
example : ¬ MOVED.statement := fun h =>
  have ⟨_, h⟩ := h _ moved (start "retries") (by decide)
  absurd h (show ¬ MOVED.Holds _ 0 _ by decide)

theorem erred : ERRED.Outside (raising errno fun m => QUIET.errnoFrom' m m) := by
  refine ⟨fun m _ h => ?_, fun m _ => ?_⟩
  · obtain ⟨_, a, _, r, _, _, _, hu⟩ := h
    simp only [raising, ite_true]
    refine ⟨errno_possible m, _, rfl, fun _ => ?_, rfl, ?_⟩
    · show (QUIET.compared' _ _ _ _) = true
      simp [QUIET.compared', same_bytes (errno_same m)]
    · have hr : QUIET.readable' m (at' errno) 4 = true := by
        have : QUIET.unchanged' m a (at' errno) 4 = true := hu
        simp only [QUIET.unchanged', Bool.and_eq_true] at this
        exact this.1.1
      have ht : QUIET.readable' (QUIET.errnoFrom' m m) (at' errno) 4 = true := by
        rw [← hr]; simp only [QUIET.readable', QUIET.object', Mem.block?, errno_same m errno]
      show QUIET.unchanged' _ _ _ _ = true
      simp [QUIET.unchanged', hr, ht, same_bytes (errno_same m)]
  · simp only [raising, show ("work" = "__errno_location") = False from by decide, ite_false]
    split
    · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
    · exact ⟨errno_possible m, trivial⟩
example : ¬ ERRED.statement := fun h =>
  have ⟨_, h⟩ := h _ erred (start errno) (by decide)
  absurd h (show ¬ ERRED.Holds _ 0 _ by decide)

-- With a description that says so, they stay.
def number (m : Mem) (g : String) : BitVec 32 :=
  BitVec.ofNat 32 (match leNat (QUIET.bytes' m (at' g) 4) with | .ok v => v | .error _ => 0)
def Good (m : Mem) (g : String) : Prop :=
  Storage.present m { name := g, align := 4, size := 4 } = true ∧ QUIET.plain' m (at' g) 4 = true

theorem loaded {m : Mem} {g : String} (h : Good m g) (s : Site) : loadInt 4 (at' g) 4 s m = .ok (number m g) m := by
  obtain ⟨hs, hp⟩ := h
  obtain ⟨b, hb, hl, hk, ha, hz⟩ := Storage.present_iff.mp hs
  dsimp only at hb ha hz
  have hr : List.range 4 = [0, 1, 2, 3] := rfl
  simp only [QUIET.plain', QUIET.bytes', QUIET.object', Mem.block?, hb, hl, ite_true, Bool.and_eq_true,
    show (4 : Int).toNat = 4 from rfl, show (0 : Int).toNat = 0 from rfl, hr, List.map, List.all, Nat.zero_add] at hp
  obtain ⟨_, h0, h1, h2, h3, _⟩ := hp
  simp only [loadInt, readBytes, Mem.access, Mem.bytes, Mem.block?, M.bind_apply, hb, hl, ha, hz, number, QUIET.bytes',
    QUIET.object', show (4 : Int).toNat = 4 from rfl, show (0 : Int).toNat = 0 from rfl, hr, List.map, Nat.zero_add, ite_true]
  revert h0 h1 h2 h3
  cases b.data.getD 0 .undef <;> cases b.data.getD 1 .undef <;> cases b.data.getD 2 .undef <;>
    cases b.data.getD 3 .undef <;> simp [leNat, liftFault, M.bind_apply]

theorem present_write {m : Mem} {s : Storage} (h : s.present m = true) (g : String) (i : Nat) (xs : List Byte) :
    s.present (m.write (.glob g) i xs) = true := by
  have size (xs : List Byte) : ∀ (d : Array Byte) (i : Nat), (Mem.writeAt d i xs).size = d.size := by
    induction xs with
    | nil => intros; rfl
    | cons x xs ih => intro d i; simp [Mem.writeAt, ih]
  obtain ⟨b, hb, h⟩ := Storage.present_iff.mp h
  refine Storage.present_iff.mpr ?_
  rw [lookup_write]
  split
  · exact ⟨_, by rw [hb]; rfl, by simpa [size] using h⟩
  · exact ⟨b, hb, h⟩

theorem unchanged_number {m a : Mem} {g : String} (hg : Good m g) (hs : Storage.present a { name := g, align := 4, size := 4 } = true)
    (hu : QUIET.unchanged' m a (at' g) 4 = true) : Good a g ∧ number a g = number m g := by
  simp only [QUIET.unchanged', Bool.and_eq_true, beq_iff_eq] at hu
  have hp := hg.2
  simp only [QUIET.plain', Bool.and_eq_true] at hp
  exact ⟨⟨hs, by simp only [QUIET.plain', hu.1.2, ← hu.2, hp.2, Bool.and_self]⟩, by simp only [number, hu.2]⟩

theorem kept : KEPT.statement := by
  intro e he m ⟨_, _, hs, hp⟩
  have hs : Storage.present m { name := "retries", align := 4, size := 4 } = true := by
    simpa [KEPT.variables', Mem.hasState, Model.t.watch.state] using hs
  have hg : Good m "retries" := ⟨hs, hp⟩
  have h := he m trivial ⟨MOVED.varied' m m [("retries", 4)], varied_possible m _, by
    show QUIET.compared' _ _ _ _ = true
    simp [QUIET.compared', same_bytes (varied_same m _ m fun _ => rfl)], by
    have h := varied_same m [("retries", 4)] m fun _ => rfl
    have hr : QUIET.readable' m (at' "retries") 4 = true := (Bool.and_eq_true_iff.mp hp).1
    show QUIET.unchanged' _ _ _ _ = true
    simp only [QUIET.unchanged', same_bytes h, hr, Bool.and_eq_true, beq_self_eq_true, and_true, true_and]
    rw [← hr]; simp only [QUIET.readable', QUIET.object', Mem.block?, h "retries"]⟩
  refine ⟨0, ?_⟩
  simp only [KEPT.Holds, KEPT.outcome, Model.t.watch.run, Ext.unit, M.bind_apply, loaded hg, Ext.call]
  revert h
  cases e "log" [] m <;> intro h <;> try exact h.elim
  next v a =>
  obtain ⟨hm, _, hu⟩ := h
  have hs' : Storage.present a { name := "retries", align := 4, size := 4 } = true := by
    have := congrArg Mem.glob hm
    simp only [Storage.present, this]
    exact present_write hs "retries" 0 _
  obtain ⟨ha, hn⟩ := unchanged_number hg hs' hu
  have ha : Good { a with calls := m.calls + 1 } "retries" := ha
  simp only [M.pure_apply, loaded ha]
  show (number m "retries" == number a "retries") = true
  simp [hn]

-- `errno` always holds a number, whatever a call does to it.
theorem errno_after {m a : Mem} (hg : Good m errno) (h : a = { QUIET.errnoFrom' m a with calls := a.calls }) :
    Storage.present a { name := errno, align := 4, size := 4 } = true := by
  have := congrArg Mem.glob h
  unfold QUIET.errnoFrom' at this
  split at this
  · simp only [Storage.present, this]; exact present_write hg.1 errno 0 _
  · simp only [Storage.present, this]; exact hg.1

theorem quiet_possible {m : Mem} (hg : Good m errno) :
    QUIET.unchanged' m (QUIET.errnoFrom' m m) (at' errno) 4 = true ∧
    QUIET.compared' m (QUIET.errnoFrom' m m) (at' errno) 4 = true := by
  have h := errno_same m
  have hr : QUIET.readable' m (at' errno) 4 = true := (Bool.and_eq_true_iff.mp hg.2).1
  have ht : QUIET.readable' (QUIET.errnoFrom' m m) (at' errno) 4 = true := by
    rw [← hr]; simp only [QUIET.readable', QUIET.object', Mem.block?, h errno]
  constructor
  · simp [QUIET.unchanged', hr, ht, same_bytes h]
  · simp [QUIET.compared', same_bytes h]

theorem stored {m : Mem} (hg : Good m errno) (s : Site) :
    ∃ t, storeInt 4 (at' errno) 0#32 4 s m = .ok () t ∧ Good t errno ∧ number t errno = 0#32 := by
  obtain ⟨b, hb, hl, hk, ha, hz⟩ := Storage.present_iff.mp hg.1
  dsimp only at hb ha hz
  have hk : b.kind = .global := hk
  have hr : List.range 4 = [0, 1, 2, 3] := rfl
  refine ⟨m.write (.glob errno) 0 (leBytes 4 0#32), ?_, ?_⟩
  · simp [storeInt, writeBytes, Mem.access, Mem.block?, leBytes, hb, hl, ha, hz, hk, Kind.writable]
  · have hw := lookup_write m errno errno 0 (leBytes 4 0#32)
    rw [ite_eq_left rfl, hb] at hw
    have hd : (Mem.writeAt b.data 0 (leBytes 4 0#32)) = #[.val 0#8, .val 0#8, .val 0#8, .val 0#8] := by
      apply Array.ext (by simp [leBytes, hr, Mem.writeAt, hz])
      intro i h1 h2
      have : i < 4 := h2
      match i, this with
      | 0, _ | 1, _ | 2, _ | 3, _ => simp [leBytes, hr, Mem.writeAt, Array.getElem_setIfInBounds]
    simp only [Option.map_some, hd] at hw
    refine ⟨⟨present_write hg.1 errno 0 _, ?_⟩, ?_⟩
    · simp [QUIET.plain', QUIET.readable', QUIET.bytes', QUIET.object', Mem.block?, hw, hl, hr]
    · simp [number, QUIET.bytes', QUIET.object', Mem.block?, hw, hl, hr, leNat]

theorem quiet : QUIET.statement := by
  intro e ⟨place, work⟩ m ⟨_, _, hs⟩
  have hs : QUIET.hasErrno' m = true := hs
  have hg : Good m errno := by
    simp only [QUIET.hasErrno', Bool.and_eq_true] at hs
    exact ⟨by simpa [QUIET.errno', Mem.hasState] using hs.1, hs.2⟩
  -- What each call for the address does.
  have find {m : Mem} (hg : Good m errno) (s : Site) : ∃ a, e.ptr "__errno_location" [] s m = .ok (at' errno) a ∧
      Good a errno ∧ number a errno = number m errno := by
    have h := place m trivial ⟨.ptr (at' errno), QUIET.errnoFrom' m m, errno_possible m, _, rfl,
      fun _ => (quiet_possible hg).2, rfl, (quiet_possible hg).1⟩
    simp only [Ext.ptr, M.bind_apply, Ext.call]
    revert h
    cases e "__errno_location" [] m <;> intro h <;> try exact h.elim
    next v a =>
    obtain ⟨hm, r, rfl, _, rfl, hu⟩ := h
    exact ⟨{ a with calls := m.calls + 1 }, rfl, unchanged_number hg (errno_after hg hm) hu⟩
  refine ⟨0, ?_⟩
  obtain ⟨a, ea, ga, _⟩ := find hg (Model.t.failed.site 0)
  obtain ⟨b, eb, gb, nb⟩ := stored ga (Model.t.failed.site 1)
  have h := work b trivial ⟨QUIET.errnoFrom' b b, errno_possible b, (quiet_possible gb).2, (quiet_possible gb).1⟩
  simp only [QUIET.Holds, QUIET.outcome, Model.t.failed.run]
  rw [M.bind_of_ok ea, M.bind_of_ok eb]
  simp only [Ext.unit, M.bind_apply, Ext.call]
  revert h
  cases e "work" [] b <;> intro h <;> try exact h.elim
  next v c =>
  obtain ⟨hm, _, hu⟩ := h
  obtain ⟨gc, nc⟩ := unchanged_number gb (errno_after gb hm) hu
  have gc : Good { c with calls := b.calls + 1 } errno := gc
  obtain ⟨d, ed, gd, nd⟩ := find gc (Model.t.failed.site 3)
  simp only [M.pure_apply, ed, loaded gd]
  show (number d errno == 0#32) = true
  have nc : number { c with calls := b.calls + 1 } errno = number b errno := nc
  simp [nd, nc, nb]
"""


def test_only_what_the_description_says_stays(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}
