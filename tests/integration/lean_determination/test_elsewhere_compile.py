"""Statements about functions during which outside code changes memory that no argument leads to, in the Lean container."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from appsec_review.lean.determination.facts import fact_statement
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.proposition import LeanStatement
from tests.integration.lean_determination.test_outside_compile import FILLED
from tests.integration.lean_determination.test_statements_compile import compiled
from tests.unit.lean_determination.scenes import NO_UB, Scene
from tests.unit.lean_determination.test_elsewhere import logging, pinned

MODELS = {name: (f"""
def Model.t.{name}.state : List Storage := [{{ name := "sent", align := 8, size := 8 }}]
def Model.t.{name}.run (ext : Ext) (this_ : Ptr) (mode : BitVec 32) : M (BitVec 8) := do
{body}""", "[]") for name, body in {
    # Logs a line, and uses the first byte as an index into four elements afterwards.
    "relay": """\
  ext.unit "log" [.int 32 mode] (site 0)
  let v ← loadInt 1 this_ 1 (site 1)
  if v.toNat < 4 then pure v else M.ub .indexOob (site 2)
""",
    # Logs a line and reads a byte that the line can't change.
    "beside": """\
  ext.unit "log" [.int 32 mode] (site 0)
  let p ← ptrAddRaw this_ 1 (site 1)
  loadInt 1 p 1 (site 2)
""",
    # The same, but the second of two slots holds a wrong value while the line is logged.
    "broken": """\
  let p ← ptrAddRaw this_ 4 (site 0)
  storeInt 1 p 200#8 1 (site 1)
  ext.unit "log" [.int 32 mode] (site 2)
  let q ← ptrAddRaw this_ 1 (site 3)
  loadInt 1 q 1 (site 4)
""",
    # Logs a line and reads the byte behind a pointer. The second one clears the pointer first.
    "follow": """\
  ext.unit "log" [.int 32 mode] (site 0)
  let p ← ptrAddRaw this_ 8 (site 1)
  loadInt 1 p 1 (site 2)
""",
    "moved": """\
  storePtr this_ .null 1 (site 0)
  ext.unit "log" [.int 32 mode] (site 1)
  let p ← ptrAddRaw this_ 8 (site 2)
  loadInt 1 p 1 (site 3)
""",
    # Logs a text of its own.
    "noted": """\
  ext.unit "log" [.int 32 mode, .ptr this_] (site 0)
  loadInt 1 this_ 1 (site 1)
""",
}.items()}
PARAMETERS = (("this_", "Connection *", "Ptr"), ("mode", "int", "BitVec 32"))
LOG = {"log": ("void (i32)", "returns; changes elsewhere")}
FACTS = {"BELOW": "every(i, 2, u8(this_ + 4 * i) < 4)", "NO-TRACE": "ptr(variable(trace)) = null"}
SLOTS = "changes every(i, 2, this_ + 4 * i, 1)"
FILE = "with f = ptr(variable(sent)); changes f, 1 if f ≠ null"


def of(model: str, row: str, *needs: str, outside: Mapping[str, tuple[str, str]] = LOG, **more: Any) -> Scene:
    return logging(row, *needs, parameters=PARAMETERS, result="BitVec 8", model=f"Model.t.{model}", outside=outside,
                   facts=FACTS, **more)


def tracing() -> Scene:
    """The line may also go to a file. Its variable and what is said about it are not in the function's code."""
    scene = of("relay", f"with f = ptr(variable(trace)); changes f, 1 if f ≠ null; {SLOTS}", *USUAL, FACTS["NO-TRACE"],
               keeps=("BELOW", "NO-TRACE"))
    row = ModelVariable("trace", "net::trace", "FILE *", 8, False)
    return replace(scene, manifest=replace(scene.manifest, named_variables=(row,)))


def about_the_fact(scene: Scene, name: str = "BELOW") -> LeanStatement:
    """That the function leaves the fact true."""
    scene, fact = pinned(scene, "read_u16"), scene.contract.assumption(name)
    assert fact is not None
    said = fact_statement(fact, "parse", scene.contract, scene.manifest, scene.graph).statement
    assert said is not None
    return said


USUAL = ("plain(this_, 8)", "writable(this_, 8)", FACTS["BELOW"])
BEHIND = ("plain(this_ + 8, 1)", "writable(this_, 8)", "writable(ptr(this_), 1)", "separate(ptr(this_), 1, this_, 16)")
SENT: dict[str, Any] = {"variables": (ModelVariable("sent", "net::sent", "FILE *", 8, False),)}
STATEMENTS = {name: scene.statement(NO_UB) for name, scene in {
    "KEPT": of("relay", SLOTS, *USUAL, keeps=("BELOW",)),
    "LOST": of("relay", "changes this_, 1", *USUAL),
    "BESIDE": of("beside", SLOTS, *USUAL),
    "BROKEN": of("broken", SLOTS, *USUAL, keeps=("BELOW",)),
    "BEHIND": of("follow", "with c = ptr(this_); changes c, 1", *BEHIND),
    "MOVED": of("moved", "with c = ptr(this_); changes c, 1", *BEHIND),
    "IDLE": of("relay", FILE, *USUAL, "ptr(variable(sent)) = null", **SENT),
    "UNSET": of("relay", FILE, *USUAL, **SENT),
    "TRACED": tracing(),
    # What a description says about the arguments and about variables stands beside the table.
    "NOTED": of("noted", f"{FILE}; {SLOTS}", *USUAL, "terminated(this_)", keeps=("BELOW",), **SENT, outside={"log": (
        "void (i32, ptr)",
        "returns; requires terminated(arg2); ensures unchanged(variable(sent), 8); changes elsewhere")}),
}.items()}
STATEMENTS["KEEPER"] = about_the_fact(of("relay", SLOTS, *USUAL, keeps=("BELOW",)))
STATEMENTS["UNTRACED"] = about_the_fact(tracing(), "NO-TRACE")
VERDICTS = """\
import CxxProof.Frame
set_option linter.unusedVariables false
set_option linter.unusedSimpArgs false
open CxxModel Determination

/-- The byte at `p` is `x`, and it can be read. -/
def At (m : Mem) (p : Ptr) (x : Byte) : Prop :=
  ∃ (b : BlockId) (i : Int) (o : Block), p = .loc b i ∧ m.block? b = some o ∧ o.live = true ∧
    0 ≤ i ∧ i < o.data.size ∧ o.data.getD i.toNat .undef = x

theorem at_of_plain {m : Mem} {p : Ptr} {n d : Int} (h : plain' m p n = true) (h0 : 0 ≤ d) (h1 : d < n) :
    ∃ v : BitVec 8, At m (moved' p d) (.val v) := by
  cases p with
  | null => simp [plain', readable', object'] at h
  | loc b i =>
    simp only [plain', readable', bytes', object', Bool.and_eq_true] at h
    cases hb : m.block? b with
    | none => simp [hb] at h
    | some o =>
      by_cases hl : o.live = true
      · simp only [hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.mem_map,
          List.mem_range] at h
        obtain ⟨⟨⟨hn, hi⟩, hs⟩, all⟩ := h
        have one := all _ ⟨d.toNat, by omega, rfl⟩
        have found : ∃ v : BitVec 8, o.data.getD (i.toNat + d.toNat) .undef = .val v := by
          revert one
          cases o.data.getD (i.toNat + d.toNat) .undef with
          | val v => intro _; exact ⟨v, rfl⟩
          | _ => intro one; exact absurd one (by simp)
        obtain ⟨v, hv⟩ := found
        refine ⟨v, b, i + d, o, rfl, hb, hl, by omega, by omega, ?_⟩
        rw [show (i + d).toNat = i.toNat + d.toNat by omega]
        exact hv
      · simp [hb, hl] at h

theorem load_at {m : Mem} {p : Ptr} {v : BitVec 8} (h : At m p (.val v)) (s : Site) :
    loadInt 1 p 1 s m = .ok (BitVec.ofNat (8 * 1) v.toNat) m := by
  obtain ⟨b, i, o, rfl, hb, hl, h0, h1, hx⟩ := h
  have ends : (decide (i < 0) || decide (i + ((1 : Nat) : Int) > (o.data.size : Int))) = false := by
    rw [Bool.or_eq_false_iff, decide_eq_false_iff_not, decide_eq_false_iff_not]; omega
  have ha : m.access (.loc b i) 1 1 false = .ok (b, i.toNat) := by
    unfold Mem.access
    simp only [hb]
    rw [hl, ends]; rfl
  have hr : m.bytes b i.toNat 1 = [.val v] := by
    simp only [Mem.bytes, hb]
    show [o.data.getD (i.toNat + 0) .undef] = _
    rw [Nat.add_zero, hx]
  simp only [loadInt, readBytes, M.bind_apply, ha, hr, leNat, liftFault, M.pure_apply]
  try rfl

theorem at_of_number {m : Mem} {p : Ptr} {k : Nat} (h : number' m p 1 = some k) :
    ∃ v : BitVec 8, At m p (.val v) ∧ v.toNat = k := by
  unfold number' at h
  split at h
  · next hr =>
    cases p with
    | null => simp [readable', object'] at hr
    | loc b i =>
      simp only [readable', object'] at hr
      cases hb : m.block? b with
      | none => simp [hb] at hr
      | some o =>
        by_cases hl : o.live = true
        · simp only [hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at hr
          obtain ⟨⟨hn, hi⟩, hs⟩ := hr
          have one : bytes' m (.loc b i) ((1 : Nat) : Int) = [o.data.getD (i.toNat + 0) .undef] := by
            simp only [bytes', object', hb, hl, ite_true]; rfl
          rw [one, Nat.add_zero] at h
          have found : ∃ v : BitVec 8, o.data.getD i.toNat .undef = .val v ∧ v.toNat = k := by
            revert h
            cases o.data.getD i.toNat .undef with
            | val v => intro h; exact ⟨v, rfl, by simpa [leNat, Except.toOption] using h⟩
            | _ => intro h; exact absurd h (by simp [leNat, Except.toOption])
          obtain ⟨v, hv, hk⟩ := found
          exact ⟨v, ⟨b, i, o, rfl, hb, hl, by omega, by omega, hv⟩, hk⟩
        · simp [hb, hl] at hr
  · cases h

theorem few (a : Mem) (p : Ptr) : (bytes' a p 1).length ≤ 1 := by
  unfold bytes'; split <;> simp

-- A byte stays if another one gets new contents.
theorem at_taken {m : Mem} {b c : BlockId} {i j : Int} {x : Byte} (h : At m (.loc b i) x) (a : Mem) (h0 : 0 ≤ j)
    (hd : c ≠ b ∨ j ≠ i) : At (taken' m a (.loc c j) 1) (.loc b i) x := by
  obtain ⟨b', i', o, hp, hb, hl, hi, hs, hx⟩ := h
  cases hp
  have len := few a (.loc c j)
  by_cases hc : c = b
  · have hj : j ≠ i := hd.resolve_left fun n => n hc
    rw [hc] at len ⊢
    refine ⟨b, i, { o with data := Mem.writeAt o.data j.toNat (bytes' a (.loc b j) 1) }, rfl, ?_, hl, hi, ?_, ?_⟩
    · exact CxxProof.block_modify_self hb _
    · simpa only [CxxProof.size_writeAt] using hs
    · show (Mem.writeAt o.data j.toNat (bytes' a (.loc b j) 1)).getD i.toNat .undef = x
      rw [CxxProof.getD_writeAt_out _ _ _ _ (by omega)]
      exact hx
  · refine ⟨b, i, o, rfl, ?_, hl, hi, hs, hx⟩
    show (m.modifyBlock c _).block? b = some o
    rw [CxxProof.block_modify, ite_eq_right (Ne.symm hc)]
    exact hb

theorem placed {m : Mem} {p : Ptr} {n : Int} (h : writable' m p n = true) : ∃ b i, p = .loc b i ∧ 0 ≤ i := by
  cases p with
  | null => simp [writable', readable', object'] at h
  | loc b i =>
    refine ⟨b, i, rfl, ?_⟩
    simp only [writable', readable', object', Bool.and_eq_true] at h
    cases hb : m.block? b with
    | none => simp [hb] at h
    | some o =>
      by_cases hl : o.live = true
      · simp only [hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h
        exact h.1.1.2
      · simp [hb, hl] at h

theorem within {m : Mem} {p : Ptr} {n d k : Int} (h : writable' m p n = true) (h0 : 0 ≤ d) (h1 : 0 ≤ k)
    (h2 : d + k ≤ n) : writable' m (moved' p d) k = true := by
  cases p with
  | null => simp [writable', readable', object'] at h
  | loc b i =>
    simp only [writable', readable', object', moved', Bool.and_eq_true] at h ⊢
    cases hb : m.block? b with
    | none => simp [hb] at h
    | some o =>
      by_cases hl : o.live = true
      · simp only [hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h ⊢
        obtain ⟨⟨⟨hn, hi⟩, hs⟩, hw⟩ := h
        exact ⟨⟨⟨h1, by omega⟩, by omega⟩, hw⟩
      · simp [hb, hl] at h

abbrev Slots (a : Mem) (t : Ptr) (m : Mem) : Mem :=
  takenEach' a (fun i'' => moved' t ((4 : Int) * (i'' : Int))) (fun _ => (1 : Int)) 2 m

theorem at_slots {m a : Mem} {t : Ptr} {x : Byte} (h : At m (moved' t 1) x) (ht : writable' m t 8 = true) :
    At (Slots a t m) (moved' t 1) x := by
  obtain ⟨b, i, rfl, hi⟩ := placed ht
  have one (y : Mem) (k : Nat) (h : At y (.loc b (i + 1)) x) :
      At (taken' y a (.loc b (i + (4 : Int) * (k : Int))) 1) (.loc b (i + 1)) x :=
    at_taken h a (by omega) (.inr (by omega))
  exact one _ 1 (one _ 0 h)

theorem reached {m : Mem} {t : Ptr} (h : writable' m t 8 = true) :
    ∀ i'' : Nat, i'' < 2 → writable' m (moved' t ((4 : Int) * (i'' : Int))) (1 : Int) = true :=
  fun _ hi => within h (by omega) (by decide) (by omega)

/-- What `BELOW` says. -/
def Below (a : Mem) (t : Ptr) : Prop :=
  (∀ i'' : Nat, i'' < 2 → (number' a (moved' t ((4 : Int) * (i'' : Int))) 1).isSome = true) ∧
  (∀ i'' : Nat, i'' < 2 → (((number' a (moved' t ((4 : Int) * (i'' : Int))) 1).getD 0 : Nat) : Int) < (4 : Int))

theorem first {a : Mem} {t : Ptr} (h : Below a t) : ∃ v : BitVec 8, At a t (.val v) ∧ v.toNat < 4 := by
  have here : moved' t ((4 : Int) * ((0 : Nat) : Int)) = t := by cases t <;> simp [moved']
  have some : (number' a (moved' t ((4 : Int) * ((0 : Nat) : Int))) 1).isSome = true := h.1 0 (by decide)
  have low : (((number' a (moved' t ((4 : Int) * ((0 : Nat) : Int))) 1).getD 0 : Nat) : Int) < (4 : Int) :=
    h.2 0 (by decide)
  rw [here] at some low
  obtain ⟨k, hk⟩ := Option.isSome_iff_exists.mp some
  rw [hk, Option.getD_some] at low
  obtain ⟨v, hv, hn⟩ := at_of_number hk
  exact ⟨v, hv, by omega⟩

theorem logged {P : Outcome Val → Prop} {e : Ext} {mode : BitVec 32} {m : Mem} (h : P (e "log" [.int 32 mode] m))
    (hp : ∀ r, P r → ∃ v a, r = .ok v a) (s : Site) :
    ∃ v a, P (.ok v a) ∧ e.unit "log" [.int 32 mode] s m = .ok () { a with calls := m.calls + 1 } := by
  obtain ⟨v, a, hr⟩ := hp _ h
  have called : e.call "log" [.int 32 mode] s m = .ok v { a with calls := m.calls + 1 } := by
    simp only [Ext.call, hr]
  refine ⟨v, a, hr ▸ h, ?_⟩
  show (e.call "log" [.int 32 mode] s >>= fun _ => pure ()) m = _
  rw [M.bind_of_ok called]
  rfl

theorem relayed {e : Ext} {t : Ptr} {mode : BitVec 32} {m x : Mem} {v : BitVec 8}
    (hr : e.unit "log" [.int 32 mode] (Model.t.relay.site 0) m = .ok () x) (hv : At x t (.val v)) (low : v.toNat < 4) :
    Model.t.relay.run e t mode m = .ok (BitVec.ofNat (8 * 1) v.toNat) x := by
  have small : (BitVec.ofNat (8 * 1) v.toNat).toNat < 4 := by
    rw [BitVec.toNat_ofNat]; exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) low
  unfold Model.t.relay.run
  rw [M.bind_of_ok hr, M.bind_of_ok (load_at hv _), ite_eq_left small]
  rfl

theorem add_raw (b : BlockId) (i d : Int) (s : Site) (m : Mem) :
    ptrAddRaw (.loc b i) d s m = .ok (.loc b (i + d)) m := rfl

-- A fact that every such call keeps can be used afterwards.
theorem kept : KEPT.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, hp, hw, hb⟩ := ha
  obtain ⟨_, a, hc, hr⟩ := logged (P := KEPT.Answer0 t mode m mode) (he m mode ⟨reached hw, hb⟩)
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.relay.site 0)
  obtain ⟨-, hk⟩ := hc
  obtain ⟨v, hv, low⟩ := first (a := a) (t := t) hk
  refine ⟨0, ?_⟩
  show returned' (Model.t.relay.run e t mode m) _
  rw [relayed (x := { a with calls := m.calls + 1 }) hr hv low]
  exact True.intro

-- The same function keeps the fact itself, and the conditions can be met.
theorem keeper : KEEPER.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, hp, hw, hb, -⟩ := ha
  obtain ⟨_, a, hc, hr⟩ := logged (P := KEEPER.Answer0 t mode m mode) (he m mode ⟨reached hw, hb⟩)
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.relay.site 0)
  obtain ⟨-, hk⟩ := hc
  obtain ⟨v, hv, low⟩ := first (a := a) (t := t) hk
  refine ⟨0, ?_⟩
  unfold KEEPER.Holds KEEPER.outcome
  rw [relayed (x := { a with calls := m.calls + 1 }) hr hv low]
  exact .inr hk

-- That also works if one of the facts is about a variable that the model doesn't name.
theorem traced : TRACED.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, hp, hw, hb, hs, hn⟩ := ha
  obtain ⟨_, a, hc, hr⟩ := logged (P := TRACED.Answer0 t mode m mode)
    (he m mode ⟨⟨⟨⟨hs, fun _ => hs⟩, fun no => absurd hn no⟩, reached hw⟩, hb, hs, hn⟩)
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.relay.site 0)
  obtain ⟨-, hk, -⟩ := hc
  obtain ⟨v, hv, low⟩ := first (a := a) (t := t) hk
  refine ⟨0, ?_⟩
  show returned' (Model.t.relay.run e t mode m) _
  rw [relayed (x := { a with calls := m.calls + 1 }) hr hv low]
  exact True.intro

theorem untraced : UNTRACED.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, hp, hw, hb, ⟨hs, hn⟩, -⟩ := ha
  obtain ⟨_, a, hc, hr⟩ := logged (P := UNTRACED.Answer0 t mode m mode)
    (he m mode ⟨⟨⟨⟨hs, fun _ => hs⟩, fun no => absurd hn no⟩, reached hw⟩, hb, hs, hn⟩)
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.relay.site 0)
  obtain ⟨-, hk, ht⟩ := hc
  obtain ⟨v, hv, low⟩ := first (a := a) (t := t) hk
  refine ⟨0, ?_⟩
  unfold UNTRACED.Holds UNTRACED.outcome
  rw [relayed (x := { a with calls := m.calls + 1 }) hr hv low]
  exact .inr ht

-- Memory outside the ranges stays.
theorem beside : BESIDE.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, hp, hw, hb⟩ := ha
  obtain ⟨_, a, hc, hr⟩ := logged (P := BESIDE.Answer0 t mode m mode) (he m mode (reached hw))
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.beside.site 0)
  obtain ⟨hm, -⟩ := hc
  obtain ⟨v, hv⟩ := at_of_plain (d := 1) hp (by decide) (by decide)
  have hv : At a (moved' t 1) (.val v) := (congrArg (fun x => At x (moved' t 1) (.val v)) hm).mpr (at_slots hv hw)
  obtain ⟨b, i, rfl, hi⟩ := placed hw
  have run : Model.t.beside.run e (.loc b i) mode m =
      .ok (BitVec.ofNat (8 * 1) v.toNat) { a with calls := m.calls + 1 } := by
    unfold Model.t.beside.run
    rw [M.bind_of_ok hr, M.bind_of_ok (add_raw b i 1 _ _)]
    exact load_at (m := { a with calls := m.calls + 1 }) hv _
  refine ⟨0, ?_⟩
  show returned' (Model.t.beside.run e (.loc b i) mode m) _
  rw [run]
  exact True.intro

-- What a pointer in the object leads to is another range than the object.
theorem behind : BEHIND.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, hp, hw, ⟨hs, hc⟩, -, hd⟩ := ha
  obtain ⟨c, h0⟩ := Option.isSome_iff_exists.mp hs
  rw [h0, Option.getD_some] at hc hd
  obtain ⟨_, a, ha, hr⟩ := logged (P := BEHIND.Answer0 t mode c m mode) (he c h0 m mode ⟨h0, hc⟩)
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.follow.site 0)
  obtain ⟨hm, -⟩ := ha
  obtain ⟨v, hv⟩ := at_of_plain (d := 0) hp (by decide) (by decide)
  obtain ⟨b, i, rfl, hi⟩ := placed hw
  obtain ⟨k, j, rfl, hj⟩ := placed hc
  have hv : At m (.loc b (i + 8)) (.val v) := by simpa [moved'] using hv
  have apart : k ≠ b ∨ j ≠ i + 8 := by
    by_cases hk : k = b
    · subst hk
      simp [separate'] at hd
      exact .inr (by omega)
    · exact .inl hk
  have hv : At a (.loc b (i + 8)) (.val v) :=
    (congrArg (fun x => At x (.loc b (i + 8)) (.val v)) hm).mpr (at_taken hv a hj apart)
  have run : Model.t.follow.run e (.loc b i) mode m =
      .ok (BitVec.ofNat (8 * 1) v.toNat) { a with calls := m.calls + 1 } := by
    unfold Model.t.follow.run
    rw [M.bind_of_ok hr, M.bind_of_ok (add_raw b i 8 _ _)]
    exact load_at (m := { a with calls := m.calls + 1 }) hv _
  refine ⟨0, ?_⟩
  show returned' (Model.t.follow.run e (.loc b i) mode m) _
  rw [run]
  exact True.intro

-- A range behind a variable that holds no pointer doesn't change.
theorem idle : IDLE.statement := by
  intro e m t mode he ha
  obtain ⟨-, -, -, hp, hw, hb, hs, hn⟩ := ha
  obtain ⟨_, a, hc, hr⟩ := logged (P := IDLE.Answer0 t mode m mode)
    (he m mode ⟨⟨hs, fun _ => hs⟩, fun no => absurd hn no⟩)
    (fun r h => by cases r with | ok v a => exact ⟨v, a, rfl⟩ | _ => exact False.elim h) (Model.t.relay.site 0)
  obtain ⟨hm, -⟩ := hc
  have same : IDLE.Elsewhere0 m t mode a = m := by
    unfold IDLE.Elsewhere0 takenIf'
    rw [hn]
    split <;> rfl
  rw [same] at hm
  have hb : Below a t := (congrArg (fun x => Below x t) hm).mpr hb
  obtain ⟨v, hv, low⟩ := first hb
  refine ⟨0, ?_⟩
  show returned' (Model.t.relay.run e t mode m) _
  rw [relayed (x := { a with calls := m.calls + 1 }) hr hv low]
  exact True.intro

""" + FILLED + """
theorem same_calls {x y : Mem} (h : y = x) : x = { y with calls := x.calls } := by subst h; rfl

def T : Ptr := .loc (.dyn 0) 0
def slots (x y : BitVec 8) : Block :=
  { kind := .malloc, data := #[.val x, .val 0, .val 0, .val 0, .val y, .val 0, .val 0, .val 0] }

-- Without the fact, the byte may hold anything after the call.
def spill : Ext := fun _ _ m => .ok .unit (filled m T 1 (.val 200#8))
example : ¬ LOST.statement := by
  intro h
  obtain ⟨_, h⟩ := h spill { dyn := #[slots 1 1] } T 0#32
    (fun m _ hc => ⟨same_calls (taken_filled _ hc), True.intro⟩) (by decide)
  exact absurd h (by simp only [LOST.Holds, LOST.outcome]; decide)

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

theorem taken_self (m : Mem) (n : Nat) (i k : Int) : taken' m m (.loc (.dyn n) i) k = m := by
  have same : m.dyn.modify n (fun bl => { bl with data := Mem.writeAt bl.data i.toNat (bytes' m (.loc (.dyn n) i) k) })
      = m.dyn := by
    apply Array.ext (by simp)
    intro j h1 h2
    rw [Array.getElem_modify]
    split
    · next hj =>
      subst hj
      have all : Mem.writeAt (m.dyn[n]).data i.toNat (bytes' m (.loc (.dyn n) i) k) = (m.dyn[n]).data := by
        simp only [bytes', object', Mem.block?, Array.getElem?_eq_getElem h2]
        by_cases hl : (m.dyn[n]).live = true
        · have all := writeAt_self k.toNat (m.dyn[n]).data i.toNat
          rw [List.range'_eq_map_range, List.map_map] at all
          simp only [hl, ite_true]
          exact all
        · simp only [hl, Bool.false_eq_true, ite_false]
          try rfl
      exact congrArg (fun d => { m.dyn[n] with data := d }) all
    · rfl
  show { m with dyn := m.dyn.modify n _ } = m
  rw [same]

theorem slots_self (m : Mem) : Slots m T m = m := by
  show taken' (taken' m m (.loc (.dyn 0) _) 1) m (.loc (.dyn 0) _) 1 = m
  rw [taken_self, taken_self]

example : TRACED.satisfiable := ⟨{ dyn := #[slots 1 1], glob :=
  [("trace", { kind := .global, align := 8, data := (List.replicate 8 (Byte.val 0)).toArray })] }, T, 0#32, by decide⟩
example : ¬ TRACED.Allowed { dyn := #[slots 1 1] } T 0#32 := by decide
example : KEEPER.satisfiable := ⟨{ dyn := #[slots 1 1] }, T, 0#32, by decide⟩
example : KEEPER.exercised := by
  intro k hk
  have hk : k = 0 := Nat.lt_one_iff.mp hk
  subst hk
  exact ⟨fun _ _ m => .ok .unit m, 0, { dyn := #[slots 1 1] }, T, 0#32,
    fun m _ hc => ⟨same_calls (slots_self m), hc.2⟩, by decide, by simp only [KEEPER.Occurs, KEEPER.outcome]; decide⟩

-- With one slot broken just before the call, nothing is known about the call. That is so even for
-- memory outside the ranges, and although the other slot is intact.
def careful : Ext := fun _ _ m => if BROKEN.Covered0 T 0#32 m 0#32 then .ok .unit m else .ub .libPrecondition ⟨"", 0⟩
example : ¬ BROKEN.statement := by
  intro h
  obtain ⟨_, h⟩ := h careful { dyn := #[slots 1 1] } T 0#32 (fun m n hc => by
    have answer : careful "log" [.int 32 n] m = .ok .unit m := ite_eq_left hc
    rw [answer]
    exact ⟨same_calls (slots_self m), hc.2⟩) (by decide)
  exact absurd h (by simp only [BROKEN.Holds, BROKEN.outcome]; decide)

-- A pointer that the function changed before the call isn't the one that the description means.
def C : Ptr := .loc (.dyn 1) 0
def away : Mem := { dyn := #[{ kind := .malloc, data := (ptrBytes C ++ List.replicate 8 (Byte.val 0)).toArray },
                             { kind := .malloc, data := #[.val 0] }] }
def strict : Ext := fun _ _ m =>
  if MOVED.Covered0 T 0#32 C m 0#32 then .ok .unit (filled m C 1 (.val 0)) else .ub .libPrecondition ⟨"", 0⟩
example : ¬ MOVED.statement := by
  intro h
  obtain ⟨_, h⟩ := h strict away T 0#32 (fun c h0 m n hc => by
    have at_first : pointer' away T = some C := by decide
    have same : c = C := Option.some.inj (h0.symm.trans at_first)
    subst same
    have answer : strict "log" [.int 32 n] m = .ok .unit (filled m C 1 (.val 0)) := ite_eq_left hc
    rw [answer]
    exact ⟨same_calls (taken_filled _ hc.2), True.intro⟩) (by decide)
  exact absurd h (by simp only [MOVED.Holds, MOVED.outcome]; decide)

-- A range behind a variable may be the object itself.
def S : Ptr := .loc (.glob "sent") 0
theorem filled_if {m : Mem} {p : Ptr} (c : Bool) (x : Byte) (hc : p ≠ .null → c = true)
    (h : p ≠ .null → writable' m p 1 = true) : takenIf' m (filled m p 1 x) c p 1 = filled m p 1 x := by
  by_cases hp : p = .null
  · subst hp; cases c <;> rfl
  · rw [hc hp]; exact taken_filled x (h hp)
def through : Ext := fun _ _ m => .ok .unit (filled m ((pointer' m S).getD .null) 1 (.val 200#8))
example : ¬ UNSET.statement := by
  intro h
  obtain ⟨_, h⟩ := h through
    { dyn := #[slots 1 1], glob := [("sent", { kind := .global, align := 8, data := (ptrBytes T).toArray })] } T 0#32
    (fun m _ hc => ⟨same_calls (filled_if _ _ (fun some => decide_eq_true ⟨hc.1.1, some⟩) hc.2), True.intro⟩) (by decide)
  exact absurd h (by simp only [UNSET.Holds, UNSET.outcome]; decide)
"""


def test_statements_about_memory_changed_elsewhere(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}
