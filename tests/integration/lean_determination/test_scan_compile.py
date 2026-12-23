"""Statements about models that call ``sscanf``, in the Lean container: what they prove and what breaks them."""
from __future__ import annotations

from pathlib import Path

from tests.integration.lean_determination.test_outside_compile import FIRST_BYTE
from tests.integration.lean_determination.test_statements_compile import compiled
from tests.unit.lean_determination.scenes import NO_UB, Scene

MODELS = {
    # Reads one number and then its first byte if there is one. The mode says what is wrong: 1 does not look at the
    # result, 2 has a format with two conversions, 3 takes its format from outside.
    "pull": ("""
def Model.t.pull.run (ext : Ext) (mode : BitVec 32) (text spot : Ptr) : M (BitVec 32) := do
  let got ← ext.int 32 "sscanf" [.ptr text,
    .ptr (if mode == 3#32 then text else .loc (.glob (if mode == 2#32 then "two" else "one")) 0), .ptr spot] (site 0)
  if mode == 1#32 || got == 1#32 then do
    let first ← loadInt 1 spot 1 (site 1)
    pure (BitVec.setWidth 32 first)
  else pure 0#32
""", '[("one", Block.ofNats 1 [37, 108, 103, 0]), ("two", Block.ofNats 1 [37, 108, 103, 32, 37, 108, 103, 0])]'),
    "pair": ("""
def Model.t.pair.run (ext : Ext) (text format a b : Ptr) : M (BitVec 32) :=
  ext.int 32 "sscanf" [.ptr text, .ptr format, .ptr a, .ptr b] (site 0)
""", "[]"),
}


def pulling(mode: int, size: int = 8) -> Scene:
    return Scene.of(f"mode.toInt = {mode}", "terminated(text)", f"writable(spot, {size})", "aligned(spot, 8)",
                    "separate(text, strlen(text) + 1, spot, 8)",
                    parameters=(("mode", "int", "BitVec 32"), ("text", "char *", "Ptr"), ("spot", "double *", "Ptr")),
                    result="BitVec 32", model="Model.t.pull",
                    outside={"sscanf": ("i32 (ptr, ptr, ptr)", "returns; scan arg2, arg1")})


# What is wrong with each of these, the mode it has and the size of the place for the number.
WRONG = {"HASTY": (1, 8), "TIGHT": (0, 4), "FEW": (2, 8), "FOREIGN": (3, 8)}
STATEMENTS = {
    "PULLED": pulling(0).statement(NO_UB),
    **{name: pulling(*row).statement(NO_UB) for name, row in WRONG.items()},
    "PAIR": Scene.of(parameters=tuple((name, "void *", "Ptr") for name in ("text", "format", "a", "b")), result="BitVec 32",
                     model="Model.t.pair", outside={
        "sscanf": ("i32 (ptr, ptr, ptr, ptr)", "returns; scan arg2, arg1")}).statement(NO_UB),
}
# A format, the places it is given, and whether it fits. ``A`` and ``B`` are next to each other.
FORMATS = (
    ("%lg", "A B", True), ("%lg", "A .null", True), ("%lg %lg", "A B", True), ("%lg %lg", "B A", True),
    ("x=%lg,\ty=%lg\n", "A B", True), ("%lg%lg", "A B", True), ("", ".null .null", True), ("5", ".null .null", True),
    ("%lg", ".null A", False), ("%lg %lg", "A .null", False), ("%lg %lg", "A A", False), ("%lg %lg %lg", "A B", False),
    ("%lg", "(.loc (.dyn 1) 4) B", False), ("%lg", "(.loc (.dyn 1) 16) B", False), ("%lg", "(.loc (.dyn 1) (-8)) B", False),
    *((text, "A B", False) for text in ("%s", "%5s", "%ms", "%[a]", "%5[a]", "%c", "%d", "%f", "%g", "%le", "%Lg", "%n", "%*lg",
                                        "%5lg", "%1$lg", "%%", "%", "%l", "lg%", "%lg %", "%lg %s", "é")),
)
VERDICTS = """
open CxxModel Determination
def block (k : Kind) (l : List Byte) : Block := { kind := k, data := l.toArray }
def chars (l : List Nat) : List Byte := l.map fun n => .val (BitVec.ofNat 8 n)
def one : Block := block .malloc (chars [49, 0])
def filled (m : Mem) (p : Ptr) (n : Nat) (x : Byte) : Mem :=
  match p with
  | .null => m
  | .loc b i => m.write b i.toNat (List.replicate n x)

-- A text, room for two numbers, and the format in a constant.
def T : Ptr := .loc (.dyn 0) 0
def A : Ptr := .loc (.dyn 1) 0
def B : Ptr := .loc (.dyn 1) 8
def F : Ptr := .loc (.glob "f") 0
def pairs (format : List Nat) (room : Block := block .malloc (List.replicate 16 .undef)) (text : Block := one) : Mem :=
  { dyn := #[text, room], glob := [("f", Block.ofNats 1 (format ++ [0]))] }
FORMATS

-- A format that the program could have made, a text without an end, constants as places, and a text in a place.
example : ¬ PAIR.Covered0 (pairs [] (text := block .malloc (chars [37, 108, 103, 0]))) T T A B := by decide
example : ¬ PAIR.Covered0 (pairs [37, 108, 103] (text := block .malloc (chars [49]))) T F A B := by decide
example : ¬ PAIR.Covered0 (pairs [37, 108, 103] (block .const (List.replicate 16 .undef))) T F A B := by decide
def zeros : Mem := pairs [37, 108, 103] (block .malloc (List.replicate 16 (.val 0#8)))
example : ¬ PAIR.Covered0 zeros A F A B := by decide
example : PAIR.Covered0 zeros B F A B := by decide

-- The result says how many of the places have changed. The others are as before, also if they were never set.
def both : Mem := pairs [37, 108, 103, 32, 37, 108, 103]
def first : Mem := filled both A 8 (.val 1#8)
def full : Mem := filled both A 16 (.val 1#8)
example : PAIR.Answer0 both T F A B (.ok (.int 32 (-1#32)) both) := ⟨_, rfl, rfl, by decide⟩
example : PAIR.Answer0 both T F A B (.ok (.int 32 (-1#32)) first) := ⟨_, rfl, rfl, by decide⟩
example : PAIR.Answer0 both T F A B (.ok (.int 32 (-1#32)) full) := ⟨_, rfl, rfl, by decide⟩
example : ¬ PAIR.Answer0 both T F A B (.ok (.int 32 (-1#32)) (filled both B 8 (.val 1#8))) := fun ⟨_, hr, h, _⟩ => by
  cases hr; exact absurd (congrArg (fun m => m.dyn[1]!.data[8]!) h) (by decide)
example : PAIR.Answer0 both T F A B (.ok (.int 32 0#32) both) := ⟨_, rfl, rfl, by decide⟩
example : ¬ PAIR.Answer0 both T F A B (.ok (.int 32 0#32) first) := fun ⟨_, hr, h, _⟩ => by
  cases hr; exact absurd (congrArg (fun m => m.dyn[1]!.data[0]!) h) (by decide)
example : PAIR.Answer0 both T F A B (.ok (.int 32 1#32) first) := ⟨_, rfl, rfl, by decide⟩
example : PAIR.Answer0 both T F A B (.ok (.int 32 2#32) full) := ⟨_, rfl, rfl, by decide⟩
example : ¬ PAIR.Answer0 both T F A B (.ok (.int 32 1#32) full) := fun ⟨_, hr, h, _⟩ => by
  cases hr; exact absurd (congrArg (fun m => m.dyn[1]!.data[8]!) h) (by decide)
example : ¬ PAIR.Returned0 both T F A B 1#32 both := by decide
example : ¬ PAIR.Returned0 both T F A B 2#32 first := by decide
example : ¬ PAIR.Returned0 both T F A B 3#32 full := by decide
example : ¬ PAIR.Returned0 both T F A B (-2#32) both := by decide
example (s : Site) : loadInt 1 A 1 s first = .ok 1#8 first := rfl
example (s : Site) : loadInt 1 B 1 s first = .ub .uninitRead s := rfl
example (m a : Mem) (p q r s : Ptr) (h : PAIR.Answer0 m p q r s (.ok (.int 32 0#32) a)) :
    a = { m with calls := a.calls } := by
  obtain ⟨_, hr, h, _⟩ := h
  cases hr
  exact h

FIRST_BYTE

theorem fits {m : Mem} {text spot : Ptr} (hc : PULLED.constants' m = true) (ht : (length' m text).isSome = true)
    (hw : writable' m spot 8 = true) (ha : aligned' m spot 8 = true)
    (hs : separate' text (((length' m text).getD 0 : Nat) + 1) spot 8 = true) :
    places' m (.loc (.glob "one") 0) [.ptr spot] = some [(spot, 8)] ∧
      PULLED.Covered0 m text (.loc (.glob "one") 0) spot := by
  have hc := List.all_eq_true.mp hc _ (List.mem_cons_self ..)
  have ho : object' m (.loc (.glob "one") 0) = some (Block.ofNats 1 [37, 108, 103, 0], 0) := by
    simp only [object', Mem.block?, eq_of_beq hc]; rfl
  have hl : length' m (.loc (.glob "one") 0) = some 3 := by simp only [length', ho]; rfl
  have hb : bytes' m (.loc (.glob "one") 0) (3 : Nat) = [37#8, 108#8, 103#8].map .val := by
    simp only [bytes', ho]; rfl
  have hp : places' m (.loc (.glob "one") 0) [.ptr spot] = some [(spot, 8)] := by
    unfold places'; rw [hl]; dsimp only; rw [hb]; rfl
  obtain ⟨n, hn⟩ := Option.isSome_iff_exists.mp ht
  simp only [hn, Option.getD_some] at hs
  refine ⟨hp, ?_⟩
  unfold PULLED.Covered0 scan'
  rw [ho, hn, hp]
  simp [disjoint', hw, ha, hs, Block.ofNats, Kind.writable]
-- The first byte is read only if the number is there.
example : PULLED.statement := by
  intro e he m mode text spot ha
  obtain ⟨hp, hc⟩ := fits ha.2.1 ha.2.2.2.1 ha.2.2.2.2.1 ha.2.2.2.2.2.1 ha.2.2.2.2.2.2.2
  obtain rfl : mode = 0#32 := BitVec.eq_of_toInt_eq ha.2.2.1
  refine ⟨0, ?_⟩
  have h := he m text _ spot hc
  simp only [PULLED.Holds, PULLED.outcome, Model.t.pull.run, Ext.int, M.bind_apply, Ext.call,
    show (0#32 == 1#32) = false from rfl, show (0#32 == 2#32) = false from rfl, show (0#32 == 3#32) = false from rfl,
    Bool.false_eq_true, ite_false, Bool.false_or]
  revert h
  cases e "sscanf" [.ptr text, .ptr (.loc (.glob "one") 0), .ptr spot] m <;> intro h <;> try exact h.elim
  rename_i v a
  obtain ⟨r, rfl, _, hr⟩ := h
  simp only [dite_true, M.pure_apply]
  split
  · rename_i h
    obtain rfl : r = 1#32 := eq_of_beq h
    have hr : plain' a spot 8 = true := by simpa [PULLED.Returned0, assigned', hp] using hr
    obtain ⟨x, hx⟩ := first_byte (Model.t.pull.site 1) (m := { a with calls := m.calls + 1 }) hr (by decide)
    rw [M.bind_of_ok hx]; trivial
  · trivial

-- This one stores a number or finds none, and fails on every call that is not covered, as the real function may.
def scans (covered : Mem → Ptr → Ptr → Ptr → Prop) [∀ m p q r, Decidable (covered m p q r)] (found : Bool) : Ext :=
  fun f args m => match args with
  | [.ptr p, .ptr q, .ptr r] =>
    if covered m p q r then if found then .ok (.int 32 1#32) (filled m r 8 (.val 0#8)) else .ok (.int 32 0#32) m
    else .ub .libPrecondition ⟨f, 0⟩
  | _ => .outOfFuel
theorem finds_none {covered : Mem → Ptr → Ptr → Ptr → Prop} [∀ m p q r, Decidable (covered m p q r)] (f : String)
    {m : Mem} {p q r : Ptr} (h : covered m p q r) :
    scans covered false f [.ptr p, .ptr q, .ptr r] m = .ok (.int 32 0#32) m := ite_eq_left h
def start (size : Nat) : Mem :=
  { dyn := #[one, block .malloc (List.replicate size .undef)], glob := Model.t.pull.globals }
example : PULLED.Holds (scans PULLED.Covered0 true) 0 (start 8) 0#32 T A := by decide
example : PULLED.Holds (scans PULLED.Covered0 false) 0 (start 8) 0#32 T A := by decide
WRONG
-- They fail where they should: at the read of a number that is not there, and at the call.
example : HASTY.outcome (scans HASTY.Covered0 false) 0 (start 8) 1#32 T A = .ub .uninitRead (Model.t.pull.site 1) := rfl
example : TIGHT.outcome (scans TIGHT.Covered0 false) 0 (start 4) 0#32 T A = .ub .libPrecondition (Model.t.pull.site 0) := rfl
""".replace("FIRST_BYTE", FIRST_BYTE.strip()).replace("FORMATS", "\n".join(
    f"example : PAIR.Covered0 (pairs {list(text.encode())}) T F {places} := by decide" if fits else
    f"example : ¬ PAIR.Covered0 (pairs {list(text.encode())}) T F {places} := by decide" for text, places, fits in FORMATS)
).replace("WRONG", "\n".join(f"""\
theorem {name.lower()} : ¬ {name}.Holds (scans {name}.Covered0 false) 0 (start {size}) {mode}#32 T A := by decide
example : ¬ {name}.statement := fun h =>
  have ⟨_, h⟩ := h (scans {name}.Covered0 false) (fun m p q r hc => by
    rw [finds_none _ hc]; exact ⟨_, rfl, rfl, by simp [{name}.Returned0, assigned']⟩) (start {size}) {mode}#32 T A (by decide)
  {name.lower()} h""" for name, (mode, size) in WRONG.items()))


def test_statements_about_scanned_text(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}
