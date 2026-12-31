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

STATE = "\ndef Model.t.{}.state : List Storage := [{{ name := \"retries\", align := 4, size := 4 }}]"
AROUND = """
def Model.t.{0}.run (ext : Ext) (p : Ptr) : M Bool := do
  let before ← loadInt {1} {2} {1} (site 0)
  ext.unit "log" [{3}] (site 1)
  let after ← loadInt {1} {2} {1} (site 2)
  pure (before == after)
"""
MODELS = {
    # Whether a variable holds the same number before and after a call.
    "watch": (STATE.format("watch") + """
def Model.t.watch.run (ext : Ext) : M Bool := do
  let before ← loadInt 4 (.loc (.glob "retries") 0) 4 (site 0)
  ext.unit "log" [] (site 1)
  let after ← loadInt 4 (.loc (.glob "retries") 0) 4 (site 2)
  pure (before == after)
""", "[]"),
    # The same if `log` gets a pointer, and for what a pointer leads to.
    "handed": (STATE.format("handed") + AROUND.format("handed", 4, '(.loc (.glob "retries") 0)', ".ptr p"), "[]"),
    "aside": (AROUND.format("aside", 1, "p", ""), "[]"),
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


POINTER = (("p", "const char *", "Ptr"),)


def watched(text: str, name: str = "retries") -> Scene:
    return Scene.of("plain(variable(retries), 4)", parameters=(), result="Bool", model="Model.t.watch",
                    outside={"log": ("void ()", text)}, variables=(ModelVariable("retries", name, "int", 4, False),))


def watching(text: str) -> Scene:
    return in_project(watched(text), "log", "retries")


def handed(*needs: str) -> Scene:
    return Scene.of("plain(variable(retries), 4)", *needs, parameters=POINTER, result="Bool", model="Model.t.handed",
                    outside={"log": ("void (ptr)", "returns")},
                    variables=(ModelVariable("retries", "retries", "int", 4, False),))


def aside(*needs: str, text: str = "returns", written: tuple[str, ...] = ()) -> Scene:
    """The code of ``log`` is known, but the model names no variable, so nothing is known about others."""
    return in_project(Scene.of("plain(p, 1)", *needs, parameters=POINTER, result="Bool", model="Model.t.aside",
                               outside={"log": ("void ()", text)}), "log", *written)


def naming(text: str) -> Scene:
    """The pointer may also lead into one variable, which only the conditions and the description name. The code can write it."""
    scene = aside("not_in_variable(p) ∨ in_variable(p, variable(retries))", text=text, written=("retries",))
    row = ModelVariable("retries", "retries", "int", 4, False)
    return replace(scene, manifest=replace(scene.manifest, named_variables=(row,)))


def failing(text: str) -> Scene:
    return Scene.of(parameters=(), result="Bool", model="Model.t.failed",
                    outside={"__errno_location": ("ptr ()", PLACE), "work": ("void ()", text)})


STATEMENTS = {
    "MOVED": watching("returns").statement(ALWAYS),
    "KEPT": watching("returns; ensures unchanged(variable(retries), 4)").statement(ALWAYS),
    "OWNED": watched("returns", "std::retries").statement(ALWAYS),
    "HANDED": handed().statement(ALWAYS),
    "LED": aside().statement(ALWAYS),
    "ASIDE": aside("not_in_variable(p)").statement(ALWAYS),
    "NAMED": naming("returns").statement(ALWAYS),
    "SPARED": naming("returns; keeps variable(retries)").statement(ALWAYS),
    "ERRED": failing("returns").statement(ALWAYS),
    "QUIET": failing("returns; ensures unchanged(errno, 4)").statement(ALWAYS),
}
# A call that changes nothing the description leaves open is always an allowed answer, whatever is in memory. If a
# variable is there twice, a lookup finds only the first, so the memory itself need not be the answer.
POSSIBLE = """
abbrev Same (a m : Mem) : Prop := ∀ g, a.glob.lookup g = m.glob.lookup g

def left (a : Mem) (kept : List String) (g : String) (o : Block) : Block :=
  if o.kind != .global || kept.contains g then o else
    match a.glob.lookup g with
    | some b => if b.data.size = o.data.size then { o with data := b.data } else o
    | none => o

theorem but_glob (m a : Mem) (kept : List String) :
    (variedBut' m a kept).glob = m.glob.map fun row => (row.1, left a kept row.1 row.2) := by
  simp only [variedBut']
  apply List.map_congr_left
  intro ⟨g, o⟩ _
  simp only [left]
  by_cases h : (o.kind != .global || kept.contains g) = true
  · rw [ite_eq_left h, ite_eq_left h]
  · rw [ite_eq_right h, ite_eq_right h]
    cases a.glob.lookup g with
    | none => rfl
    | some b =>
      dsimp only
      split <;> rfl

theorem map_lookup (f : String → Block → Block) (g : String) : ∀ l : List (String × Block),
    (l.map fun row => (row.1, f row.1 row.2)).lookup g = (l.lookup g).map (f g)
  | [] => rfl
  | (k, o) :: rest => by
    simp only [List.map_cons, List.lookup]
    cases h : g == k with
    | true => cases eq_of_beq h; rfl
    | false => exact map_lookup f g rest

theorem lookup_but (m a : Mem) (kept : List String) (g : String) :
    (variedBut' m a kept).glob.lookup g = (m.glob.lookup g).map (left a kept g) := by
  rw [but_glob, map_lookup (left a kept)]

theorem but_same (m : Mem) (kept : List String) : Same (variedBut' m m kept) m := by
  intro g
  rw [lookup_but]
  cases h : m.glob.lookup g with
  | none => rfl
  | some o =>
    show some (left m kept g o) = some o
    unfold left
    rw [h]
    split
    · rfl
    · dsimp only; rw [ite_eq_left rfl]

theorem but_of_same {m a b : Mem} {kept : List String} (h : Same a b) : variedBut' m a kept = variedBut' m b kept := by
  have h : ∀ g, a.glob.lookup g = b.glob.lookup g := h
  simp only [variedBut', h]

theorem but_possible (m : Mem) (kept : List String) :
    variedBut' m m kept = { variedBut' m (variedBut' m m kept) kept with calls := (variedBut' m m kept).calls } := by
  rw [but_of_same (but_same m kept)]

theorem back_possible (m : Mem) (ps : List Ptr) (kept : List String) :
    calledBack' m m ps kept = { calledBack' m (calledBack' m m ps kept) ps kept with
      calls := (calledBack' m m ps kept).calls } := by
  unfold calledBack'
  split
  · exact but_possible m kept
  · rfl
"""
VERDICTS = """
set_option linter.unusedSimpArgs false
open CxxModel Determination
POSSIBLE
abbrev at' (g : String) : Ptr := .loc (.glob g) 0

theorem lookup_write (m : Mem) (g k : String) (i : Nat) (xs : List Byte) :
    (m.write (.glob g) i xs).glob.lookup k =
      if k = g then (m.glob.lookup k).map fun o => { o with data := Mem.writeAt o.data i xs } else m.glob.lookup k := by
  simp only [Mem.write, Mem.modifyBlock]
  induction m.glob with
  | nil => simp
  | cons row rest ih =>
    obtain ⟨j, o⟩ := row
    have no {a b : String} (h : ¬a = b) : (a == b) = false := beq_eq_false_iff_ne.mpr h
    by_cases hj : j = g
    · subst hj
      by_cases hk : k = j
      · subst hk; simp [List.lookup]
      · simp only [hk, ite_false] at ih
        simp only [List.map_cons, beq_self_eq_true, ite_true, List.lookup, no hk, hk, ite_false]
        exact ih
    · by_cases hk : k = j
      · subst hk; simp [List.lookup, hj]
      · simp only [List.map_cons, no hj, Bool.false_eq_true, ite_false, List.lookup, no hk]
        exact ih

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
      · grind
    rw [List.range'_succ, List.map_cons, Mem.writeAt, h]
    exact ih d (i + 1)

theorem same_bytes {a m : Mem} (h : Same a m) (g : String) (n : Int) :
    bytes' a (at' g) n = bytes' m (at' g) n := by
  simp only [bytes', object', Mem.block?, h g]

theorem same_compared {a m : Mem} (h : Same a m) (g : String) (n : Int) : compared' m a (at' g) n = true := by
  simp [compared', same_bytes h]

theorem same_unchanged {a m : Mem} (h : Same a m) (g : String) (n : Int) (hr : readable' m (at' g) n = true) :
    unchanged' m a (at' g) n = true := by
  have ht : readable' a (at' g) n = true := by
    rw [← hr]; simp only [readable', object', Mem.block?, h g]
  simp [unchanged', hr, ht, same_bytes h]

theorem taken_same {x m : Mem} (h : Same x m) (g : String) (n : Int) : Same (taken' x m (at' g) n) m := by
  intro k
  simp only [taken', lookup_write, h k]
  split
  · next hk =>
    subst hk
    cases hb : m.glob.lookup k with
    | none => rfl
    | some o =>
      simp only [Option.map_some, bytes', object', Mem.block?, hb]
      obtain ⟨kind, align, live, data, release, named⟩ := o
      cases live
      · rfl
      · have := writeAt_self n.toNat data 0
        simp only [← List.range_eq_range'] at this
        show some (Block.mk kind align true
          (Mem.writeAt data 0 ((List.range n.toNat).map fun k => data.getD (0 + k) .undef)) release named) = _
        simp only [Nat.zero_add, this]
  · rfl

theorem varied_same (m : Mem) : ∀ (l : List (String × Int)) (x : Mem), Same x m → Same (varied' x m l) m
  | [], _, h => h
  | (g, n) :: rest, _, h => varied_same m rest _ (taken_same h g n)

theorem varied_of_same {a m : Mem} (h : Same a m) : ∀ (l : List (String × Int)) (x : Mem),
    varied' x a l = varied' x m l
  | [], _ => rfl
  | (g, n) :: rest, x => by
    have : taken' x a (at' g) n = taken' x m (at' g) n := by
      show x.write _ _ (bytes' a (at' g) n) = x.write _ _ (bytes' m (at' g) n)
      rw [same_bytes h]
    simp only [varied', this]
    exact varied_of_same h rest _

theorem varied_possible (m : Mem) (l : List (String × Int)) :
    varied' m m l = { varied' m (varied' m m l) l with calls := (varied' m m l).calls } := by
  rw [varied_of_same (varied_same m l m fun _ => rfl)]

theorem present_but {m : Mem} {s : Storage} (h : s.present m = true) (a : Mem) (kept : List String) :
    s.present (variedBut' m a kept) = true := by
  obtain ⟨o, ho, h⟩ := Storage.present_iff.mp h
  refine Storage.present_iff.mpr ⟨left a kept s.name o, by rw [lookup_but, ho]; rfl, ?_⟩
  unfold left
  split
  · exact h
  · split
    · split
      · next hs => exact ⟨h.1, h.2.1, h.2.2.1, hs.trans h.2.2.2⟩
      · exact h
    · exact h

abbrev errno : String := "(errno)"
theorem errno_same (m : Mem) : Same (errnoFrom' m m) m := by
  unfold errnoFrom'
  split
  · exact taken_same (fun _ => rfl) errno 4
  · exact fun _ => rfl

theorem same_plain {a m : Mem} (h : Same a m) (g : String) (n : Int) :
    plain' a (at' g) n = plain' m (at' g) n := by
  simp only [plain', readable', bytes', object', Mem.block?, h g]

theorem errno_possible (m : Mem) :
    errnoFrom' m m = { errnoFrom' m (errnoFrom' m m) with calls := (errnoFrom' m m).calls } := by
  have same {a : Mem} (h : Same a m) : errnoFrom' m a = errnoFrom' m m := by
    simp only [errnoFrom', taken', same_plain h, same_bytes h]
  rw [same (errno_same m)]

-- So this call is allowed: it sets the four bytes to 1 if they are 0, and otherwise changes nothing.
def numbers (g : String) (l : List Nat) : List (String × Block) :=
  [(g, { kind := .global, align := 4, data := (l.map fun n => .val (BitVec.ofNat 8 n)).toArray })]
def start (g : String) : Mem := { glob := numbers g [0, 0, 0, 0] }
def raising (g : String) (still : Mem → Mem) : Ext := fun f _ m =>
  if f = "__errno_location" then .ok (.ptr (at' errno)) (still m)
  else .ok .unit (if m.glob = numbers g [0, 0, 0, 0] then { m with glob := numbers g [1, 0, 0, 0] } else still m)

theorem moved : MOVED.Outside (raising "retries" fun m => variedBut' m m []) := by
  intro m _
  simp only [raising, show ("log" = "__errno_location") = False from by decide, ite_false]
  split
  · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
  · exact ⟨but_possible m _, trivial⟩
example : ¬ MOVED.statement := fun h =>
  have ⟨_, h⟩ := h _ moved (start "retries") (by decide)
  absurd h (show ¬ MOVED.Holds _ 0 _ by decide)

-- A library can do the same to a variable of its own.
theorem owned : OWNED.Outside (raising "retries" fun m => varied' m m [("retries", 4)]) := by
  intro m _
  simp only [raising, show ("log" = "__errno_location") = False from by decide, ite_false]
  split
  · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
  · exact ⟨varied_possible m _, trivial⟩
example : ¬ OWNED.statement := fun h =>
  have ⟨_, h⟩ := h _ owned (start "retries") (by decide)
  absurd h (show ¬ OWNED.Holds _ 0 _ by decide)

-- To other variables only if it gets a function that it can call.
def calling : Ext := fun _ args m => match args with
  | [.ptr p] => .ok .unit (if function' [p] = true ∧ m.glob = numbers "retries" [0, 0, 0, 0] then
      { m with glob := numbers "retries" [1, 0, 0, 0] } else calledBack' m m [p] [])
  | _ => .ok .unit m
theorem called : HANDED.Outside calling := by
  intro m p _
  simp only [calling]
  split
  · next h =>
    obtain ⟨hf, h⟩ := h
    obtain ⟨d, g, c, s, p, k⟩ := m
    simp only at h; subst h
    simp only [HANDED.Answer0, calledBack', hf, ite_true]
    exact ⟨rfl, trivial⟩
  · exact ⟨back_possible m [p] [], trivial⟩
example : ¬ HANDED.statement := fun h =>
  have ⟨_, h⟩ := h _ called (start "retries") (.loc (.code "f") 0) (by decide)
  absurd h (show ¬ HANDED.Holds _ 0 _ _ by decide)
example (m a : Mem) : calledBack' m a [.null, .loc (.glob "retries") 0] [] = m := rfl

-- A pointer can lead into a variable that the statement does not name.
theorem led : LED.Outside (raising "retries" fun m => variedBut' m m []) := by
  intro m _
  simp only [raising, show ("log" = "__errno_location") = False from by decide, ite_false]
  split
  · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
  · exact ⟨but_possible m _, trivial⟩
example : ¬ LED.statement := fun h =>
  have ⟨_, h⟩ := h _ led (start "retries") (at' "retries") (by decide)
  absurd h (show ¬ LED.Holds _ 0 _ _ by decide)
example : ¬ ASIDE.Allowed (start "retries") (at' "retries") := by decide
def constant : Mem := { glob := [("k", { kind := .const, data := #[.val 7] })], dyn := #[{ kind := .new, data := #[.val 7] }] }
example : ASIDE.Allowed constant (at' "k") ∧ ASIDE.Allowed constant (.loc (.dyn 0) 0) := by decide
example (m : Mem) : notInVariable' m .null = true ∧ notInVariable' m (.loc (.code "f") 0) = true := ⟨rfl, rfl⟩

-- If it does not, what it leads to stays.
theorem access_one {x : Mem} {b : BlockId} {i : Int} {o : Block} (hx : x.block? b = some o) (hl : o.live = true)
    (h0 : 0 ≤ i) (h1 : i + 1 ≤ o.data.size) : x.access (.loc b i) 1 1 false = .ok (b, i.toNat) := by
  have h : (decide (i < 0) || decide (i + ((1 : Nat) : Int) > (o.data.size : Int))) = false := by
    rw [Bool.or_eq_false_iff, decide_eq_false_iff_not, decide_eq_false_iff_not]; omega
  unfold Mem.access
  simp only [hx]
  rw [hl, h]; rfl

theorem byte {m : Mem} {p : Ptr} (h : plain' m p 1 = true) : ∃ b i o v, p = .loc b i ∧ m.block? b = some o ∧
    ∀ x : Mem, x.block? b = some o → ∀ s, loadInt 1 p 1 s x = .ok v x := by
  cases p with
  | null => cases h
  | loc b i =>
    cases hb : m.block? b with
    | none => simp [plain', readable', object', hb] at h
    | some o =>
      cases hl : o.live with
      | false => simp [plain', readable', object', hb, hl] at h
      | true =>
        simp only [plain', readable', bytes', object', hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h
        obtain ⟨⟨⟨_, h0⟩, h1⟩, h2⟩ := h
        have h2 : ((match o.data.getD (i.toNat + 0) .undef with | .val _ => true | _ => false) && true) = true := h2
        cases hv : o.data.getD (i.toNat + 0) .undef with
        | undef => rw [hv] at h2; cases h2
        | frag => rw [hv] at h2; cases h2
        | nan => rw [hv] at h2; cases h2
        | val v =>
          refine ⟨b, i, o, BitVec.ofNat 8 (v.toNat + 256 * 0), rfl, hb, fun x hx s => ?_⟩
          have ha := access_one hx hl h0 h1
          have hr : x.bytes b i.toNat 1 = [.val v] := by
            simp only [Mem.bytes, hx]
            show [o.data.getD (i.toNat + 0) .undef] = _
            rw [hv]
          simp only [loadInt, readBytes, M.bind_apply, ha, hr, leNat, liftFault, M.pure_apply]

theorem stays {m a x : Mem} {b : BlockId} {i : Int} {kept : List String} (h : notInVariable' m (.loc b i) = true)
    (hd : x.dyn = m.dyn) (hg : x.glob = (variedBut' m a kept).glob) : x.block? b = m.block? b := by
  cases b with
  | dyn n => simp only [Mem.block?, hd]
  | code f => rfl
  | glob g =>
    simp only [Mem.block?, hg, lookup_but]
    simp only [notInVariable'] at h
    cases hb : m.glob.lookup g with
    | none => rfl
    | some o =>
      simp only [hb] at h
      simp only [Option.map_some, left, h, Bool.true_or, ite_true]

theorem aside : ASIDE.statement := by
  intro e he m p ⟨_, _, hp, hn⟩
  obtain ⟨b, i, o, v, rfl, hb, load⟩ := byte hp
  have h := he m trivial
  refine ⟨0, ?_⟩
  simp only [ASIDE.Holds, ASIDE.outcome, Model.t.aside.run, Ext.unit, M.bind_apply, load m hb, Ext.call]
  revert h
  cases e "log" [] m <;> intro h <;> try exact h.elim
  next _ a =>
  have hm : a = { variedBut' m a [] with calls := a.calls } := h.1
  have hd : a.dyn = m.dyn := by have h := congrArg Mem.dyn hm; exact h
  have hg : a.glob = (variedBut' m a []).glob := by have h := congrArg Mem.glob hm; exact h
  have ha : ({ a with calls := m.calls + 1 } : Mem).block? b = some o :=
    (stays (x := { a with calls := m.calls + 1 }) hn hd hg).trans hb
  simp only [M.pure_apply, load _ ha]
  show (v == v) = true
  simp

-- The same if it leads into the variable that the description names, but not without the description.
theorem spares {m a x : Mem} {b : BlockId} {i : Int} {g : String} {n : Nat} {kept : List String}
    (h : inVariable' m (.loc b i) g n = true) (hk : kept.contains g = true)
    (hg : x.glob = (variedBut' m a kept).glob) : x.block? b = m.block? b := by
  cases b with
  | dyn k => exact absurd h (by simp [inVariable'])
  | code f => exact absurd h (by simp [inVariable'])
  | glob k =>
    simp only [inVariable', Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨rfl, -⟩ := h
    simp only [Mem.block?, hg, lookup_but]
    cases hb : m.glob.lookup k with
    | none => rfl
    | some o => simp only [Option.map_some, left, hk, Bool.or_true, ite_true]

theorem spared : SPARED.statement := by
  intro e he m p ⟨_, _, hp, hn⟩
  obtain ⟨b, i, o, v, rfl, hb, load⟩ := byte hp
  have h := he m trivial
  refine ⟨0, ?_⟩
  simp only [SPARED.Holds, SPARED.outcome, Model.t.aside.run, Ext.unit, M.bind_apply, load m hb, Ext.call]
  revert h
  cases e "log" [] m <;> intro h <;> try exact h.elim
  next _ a =>
  have hm : a = { variedBut' m a ["retries"] with calls := a.calls } := h.1
  have hd : a.dyn = m.dyn := by have h := congrArg Mem.dyn hm; exact h
  have hg : a.glob = (variedBut' m a ["retries"]).glob := by have h := congrArg Mem.glob hm; exact h
  have there : a.block? b = m.block? b :=
    Or.elim hn (fun h => stays h hd hg) (fun h => spares (kept := ["retries"]) h (by decide) hg)
  have ha : ({ a with calls := m.calls + 1 } : Mem).block? b = some o := there.trans hb
  simp only [M.pure_apply, load _ ha]
  show (v == v) = true
  simp

theorem named : NAMED.Outside (raising "retries" fun m => variedBut' m m []) := by
  intro m _
  simp only [raising, show ("log" = "__errno_location") = False from by decide, ite_false]
  split
  · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
  · exact ⟨but_possible m _, trivial⟩
example : ¬ NAMED.statement := fun h =>
  have ⟨_, h⟩ := h _ named (start "retries") (at' "retries") (by decide)
  absurd h (show ¬ NAMED.Holds _ 0 _ _ by decide)
example : SPARED.Allowed (start "retries") (at' "retries") ∧ ¬ SPARED.Allowed (start "others") (at' "others") := by decide
example : inVariable' (start "retries") (at' "retries") "retries" 8 = false ∧
    inVariable' (start "retries") (at' "retries") "others" 4 = false ∧
    inVariable' (start "retries") .null "retries" 4 = false ∧
    inVariable' constant (at' "k") "k" 1 = false := by decide

theorem erred : ERRED.Outside (raising errno fun m => errnoFrom' m m) := by
  refine ⟨fun m _ h => ?_, fun m _ => ?_⟩
  · obtain ⟨_, a, _, r, _, _, _, hu⟩ := h
    simp only [raising, ite_true]
    have hr : unchanged' m a (at' errno) 4 = true := hu
    simp only [unchanged', Bool.and_eq_true] at hr
    exact ⟨errno_possible m, _, rfl, fun _ => same_compared (errno_same m) errno 4, rfl,
      same_unchanged (errno_same m) errno 4 hr.1.1⟩
  · simp only [raising, show ("work" = "__errno_location") = False from by decide, ite_false]
    split
    · next h => obtain ⟨d, g, c, s, p, k⟩ := m; simp only at h; subst h; exact ⟨rfl, trivial⟩
    · exact ⟨errno_possible m, trivial⟩
example : ¬ ERRED.statement := fun h =>
  have ⟨_, h⟩ := h _ erred (start errno) (by decide)
  absurd h (show ¬ ERRED.Holds _ 0 _ by decide)

-- With a description that says so, they stay.
def number (m : Mem) (g : String) : BitVec 32 :=
  BitVec.ofNat 32 (match leNat (bytes' m (at' g) 4) with | .ok v => v | .error _ => 0)
def Good (m : Mem) (g : String) : Prop :=
  Storage.present m { name := g, align := 4, size := 4 } = true ∧ plain' m (at' g) 4 = true

theorem four {m : Mem} {g : String} (h : Storage.present m { name := g, align := 4, size := 4 } = true) :
    ∃ r u b0 b1 b2 b3, m.glob.lookup g =
      some { kind := .global, align := 4, data := #[b0, b1, b2, b3], release := r, named := u } := by
  obtain ⟨⟨kind, align, live, ⟨data⟩, release, named⟩, hb, hl, hk, ha, hz⟩ := Storage.present_iff.mp h
  dsimp only at hl ha
  have hk : kind = .global := hk
  have hz : data.length = 4 := hz
  subst hl hk ha
  match data, hz with
  | [b0, b1, b2, b3], _ => exact ⟨release, named, b0, b1, b2, b3, hb⟩

section
variable {m : Mem} {g : String} {r : Ptr} {u : Bool} {b0 b1 b2 b3 : Byte}
  (hb : m.glob.lookup g = some { kind := .global, align := 4, data := #[b0, b1, b2, b3], release := r, named := u })
include hb

theorem bytes_four : bytes' m (at' g) 4 = [b0, b1, b2, b3] := by
  simp only [bytes', object', Mem.block?, hb]; rfl

theorem readable_four : readable' m (at' g) 4 = true := by
  simp only [readable', object', Mem.block?, hb]; rfl

theorem access_four (write : Bool) : m.access (at' g) 4 4 write = .ok (.glob g, 0) := by
  simp only [Mem.access, Mem.block?, hb]; cases write <;> rfl
end

theorem loaded {m : Mem} {g : String} (h : Good m g) (s : Site) : loadInt 4 (at' g) 4 s m = .ok (number m g) m := by
  obtain ⟨hs, hp⟩ := h
  obtain ⟨r, u, b0, b1, b2, b3, hb⟩ := four hs
  have val {b : Byte} (h : (match b with | .val _ => true | _ => false) = true) : ∃ v, b = .val v := by
    cases b <;> first | exact ⟨_, rfl⟩ | cases h
  simp only [plain', bytes_four hb, List.all_cons, List.all_nil, Bool.and_eq_true] at hp
  obtain ⟨_, h0, h1, h2, h3, _⟩ := hp
  obtain ⟨_, rfl⟩ := val h0
  obtain ⟨_, rfl⟩ := val h1
  obtain ⟨_, rfl⟩ := val h2
  obtain ⟨_, rfl⟩ := val h3
  have hr : m.bytes (.glob g) 0 4 = bytes' m (at' g) 4 := by
    rw [bytes_four hb]; simp only [Mem.bytes, Mem.block?, hb]; rfl
  simp only [loadInt, readBytes, M.bind_apply, access_four hb, hr, number, bytes_four hb, leNat, liftFault, M.pure_apply]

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
    (hu : unchanged' m a (at' g) 4 = true) : Good a g ∧ number a g = number m g := by
  simp only [unchanged', Bool.and_eq_true, beq_iff_eq] at hu
  have hp := hg.2
  simp only [plain', Bool.and_eq_true] at hp
  exact ⟨⟨hs, by simp only [plain', hu.1.2, ← hu.2, hp.2, Bool.and_self]⟩, by simp only [number, hu.2]⟩

theorem kept : KEPT.statement := by
  intro e he m ⟨_, _, hs, hp⟩
  have hs : Storage.present m { name := "retries", align := 4, size := 4 } = true := by
    simpa [KEPT.variables', Mem.hasState, Model.t.watch.state] using hs
  have hg : Good m "retries" := ⟨hs, hp⟩
  have same := but_same m []
  have h := he m trivial ⟨variedBut' m m [], but_possible m _, same_compared same "retries" 4,
    same_unchanged same "retries" 4 (Bool.and_eq_true_iff.mp hp).1⟩
  refine ⟨0, ?_⟩
  simp only [KEPT.Holds, KEPT.outcome, Model.t.watch.run, Ext.unit, M.bind_apply, loaded hg, Ext.call]
  revert h
  cases e "log" [] m <;> intro h <;> try exact h.elim
  next v a =>
  obtain ⟨hm, _, hu⟩ := h
  have hs' : Storage.present a { name := "retries", align := 4, size := 4 } = true := by
    have := congrArg Mem.glob hm
    simp only [Storage.present, this]
    exact present_but hs a []
  obtain ⟨ha, hn⟩ := unchanged_number hg hs' hu
  have ha : Good { a with calls := m.calls + 1 } "retries" := ha
  simp only [M.pure_apply, loaded ha]
  show (number m "retries" == number a "retries") = true
  simp [hn]

-- `errno` always holds a number, whatever a call does to it.
theorem errno_after {m a : Mem} (hg : Good m errno) (h : a = { errnoFrom' m a with calls := a.calls }) :
    Storage.present a { name := errno, align := 4, size := 4 } = true := by
  have := congrArg Mem.glob h
  unfold errnoFrom' at this
  split at this
  · simp only [Storage.present, this]; exact present_write hg.1 errno 0 _
  · simp only [Storage.present, this]; exact hg.1

theorem quiet_possible {m : Mem} (hg : Good m errno) :
    unchanged' m (errnoFrom' m m) (at' errno) 4 = true ∧
    compared' m (errnoFrom' m m) (at' errno) 4 = true := by
  exact ⟨same_unchanged (errno_same m) errno 4 (Bool.and_eq_true_iff.mp hg.2).1, same_compared (errno_same m) errno 4⟩

theorem stored {m : Mem} (hg : Good m errno) (s : Site) :
    ∃ t, storeInt 4 (at' errno) 0#32 4 s m = .ok () t ∧ Good t errno ∧ number t errno = 0#32 := by
  obtain ⟨r, u, _, _, _, _, hb⟩ := four hg.1
  have hw : (m.write (.glob errno) 0 (leBytes 4 0#32)).glob.lookup errno = some
      { kind := .global, align := 4, data := #[.val 0#8, .val 0#8, .val 0#8, .val 0#8], release := r, named := u } := by
    rw [lookup_write, ite_eq_left rfl, hb]; rfl
  refine ⟨m.write (.glob errno) 0 (leBytes 4 0#32), ?_, ⟨present_write hg.1 errno 0 _, ?_⟩, ?_⟩
  · simp only [storeInt, writeBytes, show (leBytes 4 0#32).length = 4 from rfl, access_four hb]
  · simp only [plain', readable_four hw, bytes_four hw]; rfl
  · simp only [number, bytes_four hw]; rfl

theorem quiet : QUIET.statement := by
  intro e ⟨place, work⟩ m ⟨_, _, hs⟩
  have hs : hasErrno' m = true := hs
  have hg : Good m errno := by
    simp only [hasErrno', Bool.and_eq_true] at hs
    exact ⟨by simpa [errno', Mem.hasState] using hs.1, hs.2⟩
  -- What each call for the address does.
  have find {m : Mem} (hg : Good m errno) (s : Site) : ∃ a, e.ptr "__errno_location" [] s m = .ok (at' errno) a ∧
      Good a errno ∧ number a errno = number m errno := by
    have h := place m trivial ⟨.ptr (at' errno), errnoFrom' m m, errno_possible m, _, rfl,
      fun _ => (quiet_possible hg).2, rfl, (quiet_possible hg).1⟩
    simp only [Ext.ptr, M.bind_apply, Ext.call]
    revert h
    cases e "__errno_location" [] m <;> intro h <;> try exact h.elim
    next v a =>
    obtain ⟨hm, r, rfl, _, rfl, hu⟩ := h
    have hs := errno_after hg hm
    exact ⟨{ a with calls := m.calls + 1 }, rfl, unchanged_number (a := { a with calls := m.calls + 1 }) hg hs hu⟩
  refine ⟨0, ?_⟩
  obtain ⟨a, ea, ga, _⟩ := find hg (Model.t.failed.site 0)
  obtain ⟨b, eb, gb, nb⟩ := stored ga (Model.t.failed.site 1)
  have h := work b trivial ⟨errnoFrom' b b, errno_possible b, (quiet_possible gb).2, (quiet_possible gb).1⟩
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
""".replace("POSSIBLE", POSSIBLE.strip())


def test_only_what_the_description_says_stays(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}
