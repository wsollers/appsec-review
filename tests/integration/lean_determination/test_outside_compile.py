"""Statements about models that call outside code, in the Lean container: what they prove and what breaks them."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from tests.integration.lean_determination.test_frame_compile import POSSIBLE
from tests.integration.lean_determination.test_statements_compile import STOPS, THROWS, compiled
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_outside import RECV, RECV_TYPE

MODELS = {
    # Receives into a buffer and reads the first byte if there is one.
    "take": ("""
def Model.t.take.run (ext : Ext) (out : Ptr) (cap : BitVec 64) : M (BitVec 64) := do
  let got ← ext.int 64 "recv" [.int 32 3#32, .ptr out, .int 64 cap, .int 32 0#32] (site 0)
  if BitVec.slt 0#64 got then do
    let first ← loadInt 1 out 1 (site 1)
    pure (BitVec.setWidth 64 first)
  else pure 0#64
""", "[]"),
    # The time that passes between two looks at the clock.
    "wait": ("""
def Model.t.wait.run (ext : Ext) : M (BitVec 64) := do
  let before ← ext.int 64 "clock" [] (site 0)
  let after ← ext.int 64 "clock" [] (site 1)
  pure (after - before)
""", "[]"),
    # Two calls of one function with different arguments, as with `printf`.
    "say": ("""
def Model.t.say.run (ext : Ext) (p : Ptr) (n : BitVec 32) : M (BitVec 32) := do
  ext.unit "log" [.ptr p] (site 0)
  ext.unit "log" [.ptr p, .int 32 n] (site 1)
  pure n
""", "[]"),
    "mixed": ("""
def Model.t.mixed.run (ext : Ext) (loud : Bool) : M Bool := do
  let made ← ext.ptr "make" [.int 64 4#64] (site 0)
  if made.isNull then pure false else do
    ext.unit "note" [.ptr made, .int 1 (b2i 1 loud)] (site 1)
    storeInt 1 made 1#8 1 (site 2)
    ext.bool "ask" [] (site 3)
""", "[]"),
    # Opens something, writes to it and closes it. The mode says what goes wrong after that.
    "shut": ("""
def Model.t.shut.run (ext : Ext) (mode : BitVec 32) : M (BitVec 32) := do
  let made ← ext.ptr "make" [] (site 0)
  if made.isNull then pure 0#32 else do
    storeInt 1 made 1#8 1 (site 1)
    ext.unit "drop" [.ptr (if mode == 1#32 then .null else made)] (site 2)
    if mode == 2#32 then storeInt 1 made 1#8 1 (site 3)
    if mode == 3#32 then ext.unit "drop" [.ptr made] (site 4)
    if mode == 4#32 then Libc.free made (site 5)
    pure 1#32
""", "[]"),
    # Starts another program in place of this one, which only comes back if that failed.
    "launch": ("""
def Model.t.launch.run (ext : Ext) (p : Ptr) : M (BitVec 32) := do
  let failed ← ext.int 32 "execv" [.ptr p] (site 0)
  pure (failed + 1#32)
""", "[]"),
    "scan": ("""
def Model.t.scan.run (ext : Ext) (p q : Ptr) : M (BitVec 64) := ext.int 64 "strtol" [.ptr p, .ptr q, .int 32 10#32] (site 0)
""", "[]"),
    # Writes a line with a number and a name. The mode picks the format: the right one, a text from outside, or
    # one whose conversions are the wrong way round.
    "note": ("""
def Model.t.note.run (ext : Ext) (mode : BitVec 32) (text name : Ptr) : M Unit :=
  ext.unit "_Z3logPKcz" [.ptr (if mode == 1#32 then text else .loc (.glob (if mode == 2#32 then "wrong" else "right")) 0),
    .int 32 7#32, .ptr name] (site 0)
""", '[("right", Block.ofNats 1 [37, 100, 58, 32, 37, 115, 0]), ("wrong", Block.ofNats 1 [37, 115, 58, 32, 37, 100, 0])]'),
    "passes": ("""
def Model.t.passes.run (ext : Ext) (p : Ptr) : M Unit := ext.unit "drop" [.ptr p] (site 0)
""", "[]"),
    # Reads a number and needs that it is one.
    "whole": ("""
def Model.t.whole.run (ext : Ext) : M (BitVec 32) := do
  let x ← ext.fp 64 "strtod" [] (site 0)
  if x.isNaN then M.ub .unreachable (site 1) else pure 1#32
""", "[]"),
    # Reads two lines into one string, then looks at the text of the second one or at where the first one was.
    "lines": ("""
def Model.t.lines.run (ext : Ext) (s : Ptr) (first : Bool) : M (BitVec 8) := do
  ext.unit "next_line" [.ptr s] (site 0)
  let old ← loadPtr s 8 (site 1)
  ext.unit "next_line" [.ptr s] (site 2)
  let new ← loadPtr s 8 (site 3)
  loadInt 1 (if first then old else new) 1 (site 4)
""", "[]"),
    # Rejects a number with a function that never returns. The compiler puts `unreachable` after that call.
    "limit": ("""
def Model.t.limit.run (ext : Ext) (n : BitVec 32) : M (BitVec 32) := do
  if BitVec.ult n 4#32 then pure n else do
    ext.unit "_ZSt20__throw_system_errori" [.int 32 22#32] (site 0)
    M.ub .unreachable (site 1)
""", "[]"),
    # The same with a destructor in the way, which frees an object if a flag in it says that this is its task.
    "undo": ("""
def Model.t.undo.run (ext : Ext) (p : Ptr) : M Unit :=
  M.invoke (ext.unit "_Z4failPh" [.ptr p] (site 0) : M Unit)
    (fun _ => M.ub .unreachable (site 1))
    (fun exn => do
      let own ← loadInt 1 p 1 (site 2)
      if own == 1#8 then Libc.free p (site 3)
      M.throwPtr exn)
""", "[]"),
    # Releases a list. Then it reads the first entry again, or releases the rest of the list again.
    "shed": ("""
def Model.t.shed.run (ext : Ext) (p : Ptr) (mode : BitVec 32) : M Unit := do
  if mode == 2#32 then
    let next ← loadPtr p 1 (site 0)
    ext.unit "drop_all" [.ptr p] (site 1)
    ext.unit "drop_all" [.ptr next] (site 2)
  else
    ext.unit "drop_all" [.ptr p] (site 1)
    if mode == 1#32 then discard <| loadInt 1 p 1 (site 3)
""", "[]"),
    # Asks for a list of addresses and gives it back.
    "resolve": ("""
def Model.t.resolve.run (ext : Ext) (name port hints out : Ptr) : M (BitVec 32) := do
  let failed ← ext.int 32 "getaddrinfo" [.ptr name, .ptr port, .ptr hints, .ptr out] (site 0)
  if failed == 0#32 then
    let first ← loadPtr out 1 (site 1)
    ext.unit "freeaddrinfo" [.ptr first] (site 2)
  pure failed
""", "[]"),
}
BUFFER = (("out", "uint8_t *", "Ptr"), ("cap", "size_t", "BitVec 64"))
CLOCK = "i64 ()"


def taking(*needs: str, text: str = RECV) -> Scene:
    return Scene.of(*needs, parameters=BUFFER, result="BitVec 64", model="Model.t.take",
                    outside={"recv": (RECV_TYPE, text)})


def waiting(text: str) -> Scene:
    return Scene.of(parameters=(), result="BitVec 64", model="Model.t.wait", outside={"clock": (CLOCK, text)})


def shutting(*needs: str) -> Scene:
    return Scene.of(*needs, parameters=(("mode", "int", "BitVec 32"),), result="BitVec 32", model="Model.t.shut", outside={
        "make": ("ptr ()", "returns; creates; ensures result = null ∨ from_heap(result) ∧ created(result) ∧ writable(result, 4)"),
        "drop": ("void (ptr)", "returns; releases arg1")})


def noting(*needs: str, **outside: tuple[str, str]) -> Scene:
    return Scene.of(*needs, parameters=(("mode", "int", "BitVec 32"), ("text", "char *", "Ptr"), ("name", "char *", "Ptr")),
                    result="Unit", model="Model.t.note",
                    outside=outside or {"_Z3logPKcz": ("void (ptr, i32, ptr)", "returns; format arg1")})


def limiting(text: str) -> Scene:
    return Scene.of(parameters=(("n", "int", "BitVec 32"),), result="BitVec 32", model="Model.t.limit",
                    outside={"_ZSt20__throw_system_errori": ("void (i32)", text)})


def undoing(text: str) -> Scene:
    return Scene.of("from_malloc(p)", "initialized(p, 1)", parameters=(("p", "uint8_t *", "Ptr"),), result="Unit",
                    model="Model.t.undo", outside={"_Z4failPh": ("void (ptr)", text)})


def shedding(*needs: str) -> Scene:
    return Scene.of("linked(x, p, ptr(x), from_heap(x))", *needs, parameters=(("p", "node *", "Ptr"), ("mode", "int", "BitVec 32")),
                    result="Unit", model="Model.t.shed", outside={
                        "drop_all": ("void (ptr)", "returns; releases linked(x, arg1, ptr(x))")})


def reading(text: str) -> Scene:
    return Scene.of(parameters=(), result="BitVec 32", model="Model.t.whole", outside={"strtod": ("double ()", text)})


LAUNCHING = Scene.of(parameters=(("p", "char *", "Ptr"),), result="BitVec 32", model="Model.t.launch", outside={
    "execv": ("i32 (ptr)", "returns or ends; ensures result.toInt = -1")})
RESOLVING = Scene.of(
    "writable(out, 8)", parameters=tuple((name, "void *", "Ptr") for name in ("name", "port", "hints", "out")),
    result="BitVec 32", model="Model.t.resolve", outside={
        "getaddrinfo": ("i32 (ptr, ptr, ptr, ptr)", """returns; requires writable(arg4, 8); changes arg4, 8; creates;
            ensures result.toInt = 0 → ptr(arg4) ≠ null ∧ linked(x, ptr(arg4), ptr(x + 40), created(x) ∧ from_heap(x) ∧
                plain(x, 20) ∧ ptr(x + 24) = x + 48 ∧ ptr(x + 32) = null ∧
                ((u32(x + 4) = 2 ∧ u32(x + 16) = 16) ∨ (u32(x + 4) = 10 ∧ u32(x + 16) = 28)) ∧
                initialized(x + 48, u32(x + 16)))"""),
        "freeaddrinfo": ("void (ptr)", """returns; requires arg1 ≠ null ∧
            linked(x, arg1, ptr(x + 40), from_heap(x) ∧ ptr(x + 32) = null); releases linked(x, arg1, ptr(x + 40))""")})
STATEMENTS = {
    "SHED": shedding().statement(NO_UB),
    "ONCE": shedding("mode.toInt = 0").statement(NO_UB),
    "RESOLVED": RESOLVING.statement(NO_UB),
    "TAKEN": taking("writable(out, cap.toNat)").statement(NO_UB),
    "WILD": taking().statement(NO_UB),
    "BLANK": taking("writable(out, cap.toNat)", text="returns; changes arg2, arg3.toNat").statement(NO_UB),
    "STILL": waiting("returns").statement(ensures("result.toInt = 0")),
    "HALTED": waiting("returns").ending("assert_failed").statement(STOPS),
    "FROZEN": waiting("returns; ensures result.toInt = 5").statement(ensures("result.toInt = 0")),
    "ABSURD": waiting("returns; ensures result.toInt > 5 ∧ result.toInt < 3").statement(NO_UB),
    "TWICE": Scene.of(parameters=(("p", "char *", "Ptr"), ("n", "int", "BitVec 32")), result="BitVec 32",
                      model="Model.t.say", outside={
        "log": ("void (ptr)", "returns"), "log/2": ("void (ptr, i32)", "returns")}).statement(NO_UB),
    "SHUT": shutting("mode.toInt = 0").statement(NO_UB),
    "REUSED": shutting().statement(NO_UB),
    "ENDED": LAUNCHING.statement(STOPS),
    "LANDED": LAUNCHING.statement(replace(ensures("result.toInt = 0"), may_abort=True)),
    "STRICT": LAUNCHING.statement(NO_UB),
    "NOTED": noting("mode.toInt = 0", "terminated(name)").statement(NO_UB),
    "GIVEN": noting("mode.toInt = 1", "terminated(text)", "terminated(name)").statement(NO_UB),
    "CROSSED": noting("mode.toInt = 2", "terminated(name)").statement(NO_UB),
    "OPEN": noting("mode.toInt = 0", "readable(name, 2)").statement(NO_UB),
    "PRINTED": noting(snprintf=("i32 (ptr, i64, ptr, i32, ptr)", "returns; format arg3; changes arg1, arg2.toNat")
                      ).statement(NO_UB),
    "PASSED": Scene.of("from_heap(p)", parameters=(("p", "void *", "Ptr"),), result="Unit", model="Model.t.passes",
                       outside={"drop": ("void (ptr)", "returns; releases arg1")}).statement(NO_UB),
    "CLOSED": Scene.of("from_heap(p)", parameters=(("p", "FILE *", "Ptr"),), result="Unit", model="Model.t.passes",
                       outside={"drop": ("void (ptr)", "returns or ends; releases arg1")}).statement(STOPS),
    "SCANNED": Scene.of("q = null ∨ writable(q, 8)", parameters=(("p", "char *", "Ptr"), ("q", "char **", "Ptr")),
                        result="BitVec 64", model="Model.t.scan", outside={
        "strtol": ("i64 (ptr, ptr, i32)", "returns; changes arg2, 8 if arg2 ≠ null")}).statement(NO_UB),
    "MIXED": Scene.of(parameters=(("loud", "bool", "Bool"),), result="Bool", model="Model.t.mixed", outside={
        "make": ("ptr (i64)", "returns; creates; ensures result = null ∨ writable(result, arg1.toNat)"),
        "note": ("void (ptr, i1)", "returns or throws; requires arg2 → writable(arg1, 4)"),
        "ask": ("i1 ()", "returns"),
    }).statement(THROWS),
    "WHOLE": reading("returns; ensures ¬ nan(result)").statement(NO_UB),
    "UNSURE": reading("returns").statement(NO_UB),
    "LINES": Scene.of("string(s)", parameters=(("s", "std::string *", "Ptr"), ("first", "bool", "Bool")), result="BitVec 8",
                      model="Model.t.lines", outside={
                          "next_line": ("void (ptr)", "returns; alters string(arg1)")}).statement(NO_UB),
    "LIMITED": limiting("throws").statement(replace(ensures("result.toNat < 4"), may_throw=True)),
    "DOUBTED": limiting("returns or throws").statement(replace(ensures("result.toNat < 4"), may_throw=True)),
    "UNDONE": undoing("throws").statement(THROWS),
    "MARRED": undoing("throws; changes arg1, 1").statement(THROWS),
    "DROPPED": undoing("throws; releases arg1").statement(THROWS),
}
# A format, the number and the bytes it is given, and whether it fits. The last four write into the object `P`.
FORMATS = (
    ("%.*s", "2#32 AB", True), ("%.*s", "3#32 AB", False), ("%.*s", "(-1#32) AB", False), ("%.*s", "(-1#32) ABZ", True),
    ("%.*s", "9#32 ABZ", True), ("%.*s", "0#32 AB .null", False), ("%*.1s%%", "9#32 AB", True), ("%*.3s", "9#32 AB", False),
    ("%-05.2x|% p", "7#32 [.undef]", True), ("%0p", "1#32 ABZ", False), ("%#p", "1#32 ABZ", False),
    ("%-5.2x|%-9p", "7#32 [.undef]", True),
    ("%c %.1s", "7#32 [.val 65#8, .undef]", True), ("%c %.2s", "7#32 [.val 65#8, .undef]", False), ("", "0#32 []", True),
    *((text, "1#32 ABZ", False) for text in ("%ld", "%s", "%d %d", "%d %s %d", "%d %n", "%d %ls", "%f", "%", "%d %", "%1$d",
                                              "%#d", "%5%", "%lc")),
    *((text, "1#32 ABZ", True) for text in ("%d", "%u", "%hhx", "%#o", "%+i", "% d", "%c %s", "%i%%%p")),
    ("%c%s", "1#32 [] P 1#64", False), ("%c%s", "1#32 [] (.loc (.dyn 0) 1) 1#64", True),
    ("%c%s", "1#32 [] (.loc (.dyn 0) 1) 2#64", False), ("%c", "1#32 [] P 1#64", True))

# A byte that holds plain data can be read.
FIRST_BYTE = """
theorem first_byte {m : Mem} {p : Ptr} {n : Int} (s : Site) (h : plain' m p n = true) (hn : 0 < n) :
    ∃ v, loadInt 1 p 1 s m = .ok v m := by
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
        have first := h.2 _ ⟨0, by omega, rfl⟩
        have fits : ¬ (i < 0 ∨ i + 1 > o.data.size) := by omega
        revert first
        cases hx : o.data.getD (i.toNat + 0) .undef <;> intro first <;> simp at first
        simp only [Nat.add_zero, Array.getD_eq_getD_getElem?] at hx
        simp [loadInt, readBytes, Mem.access, Mem.bytes, M.bind_apply, hb, hl, fits, hx, leNat, liftFault]
      · simp [hb, hl] at h
"""

FILLED = """\
-- Bytes that a function may change can be written, so an answer that changes only them exists.
def filled (m : Mem) (p : Ptr) (n : Int) (x : Byte) : Mem :=
  match p with
  | .null => m
  | .loc b i => m.write b i.toNat (List.replicate n.toNat x)

theorem size_writeAt (xs : List Byte) : ∀ (d : Array Byte) (i : Nat), (Mem.writeAt d i xs).size = d.size := by
  induction xs with
  | nil => intros; rfl
  | cons x xs ih => intro d i; simp [Mem.writeAt, ih]

theorem writeAt_before (xs : List Byte) : ∀ (d : Array Byte) (i j : Nat), j < i → (Mem.writeAt d i xs)[j]? = d[j]? := by
  induction xs with
  | nil => intros; rfl
  | cons x xs ih =>
    intro d i j h
    rw [Mem.writeAt, ih _ _ _ (by omega), Array.getElem?_setIfInBounds_ne (by omega)]

theorem writeAt_within (xs : List Byte) : ∀ (d : Array Byte) (i k : Nat), i + xs.length ≤ d.size → k < xs.length →
    (Mem.writeAt d i xs)[i + k]? = xs[k]? := by
  induction xs with
  | nil => intro _ _ _ _ h; exact absurd h (by simp)
  | cons x xs ih =>
    intro d i k h hk
    simp only [List.length_cons] at h hk
    rw [Mem.writeAt]
    cases k with
    | zero => rw [writeAt_before _ _ _ _ (by omega)]; simp [show i < d.size by omega]
    | succ k =>
      rw [show i + (k + 1) = i + 1 + k by omega, ih _ _ _ (by simp; omega) (by omega)]; simp

theorem block_write (m : Mem) (b : BlockId) (i : Nat) (xs : List Byte) :
    (m.write b i xs).block? b = (m.block? b).map fun o => { o with data := Mem.writeAt o.data i xs } := by
  cases b with
  | dyn n => simp [Mem.write, Mem.modifyBlock, Mem.block?, Array.getElem?_modify]
  | code f => rfl
  | glob g =>
    simp only [Mem.write, Mem.modifyBlock, Mem.block?]
    induction m.glob with
    | nil => rfl
    | cons row rest ih =>
      obtain ⟨k, o⟩ := row
      by_cases h : k = g
      · subst h; simp [List.lookup]
      · simp only [List.map_cons, show (k == g) = false by simp [h], Bool.false_eq_true, ite_false, List.lookup,
        show (g == k) = false by simp [Ne.symm h]]
        exact ih

theorem taken_filled {m : Mem} {p : Ptr} {n : Int} (x : Byte) (h : writable' m p n = true) :
    taken' m (filled m p n x) p n = filled m p n x := by
  cases p with
  | null => rfl
  | loc b i =>
    simp only [writable', readable', object', Bool.and_eq_true] at h
    simp only [taken', filled, bytes', object', block_write]
    cases hb : m.block? b with
    | none => simp [hb] at h
    | some o =>
      by_cases hl : o.live = true
      · simp only [hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h
        simp only [Option.map_some, hl, ite_true]
        congr 1
        apply List.ext_getElem (by simp)
        intro k h1 h2
        have hk : k < n.toNat := by simpa using h1
        have := writeAt_within (List.replicate n.toNat x) o.data i.toNat k (by rw [List.length_replicate]; omega) (by simpa using hk)
        simp [Array.getD_eq_getD_getElem?, this, hk]
      · simp [hb, hl] at h
"""

VERDICTS = """
set_option linter.unusedSimpArgs false
open CxxModel Determination
def block (k : Kind) (l : List Byte) : Block := { kind := k, data := l.toArray }
def room : Mem := { dyn := #[block .malloc [.undef, .undef]] }
def P : Ptr := .loc (.dyn 0) 0

-- Code that gets a pointer can change variables if that is the address of a function. This is a call that does not.
POSSIBLE
abbrev idle (m : Mem) (p : Ptr) : Mem := calledBack' m m [p] []
theorem idling (m : Mem) (p : Ptr) : idle m p = { calledBack' m (idle m p) [p] [] with calls := (idle m p).calls } :=
  back_possible m [p] []
def lead : List Val → Ptr
  | .ptr p :: _ => p
  | _ => .null
theorem writable_back {m : Mem} {p : Ptr} {n : Int} (a : Mem) (ps : List Ptr) (kept : List String)
    (h : writable' m p n = true) : writable' (calledBack' m a ps kept) p n = true := by
  unfold calledBack'
  split
  · cases p with
    | null => exact h
    | loc b i =>
      cases b with
      | dyn k => exact h
      | code f => exact h
      | glob g =>
        simp only [writable', readable', object', Mem.block?, lookup_but] at h ⊢
        cases hb : m.glob.lookup g with
        | none => rw [hb] at h; exact h
        | some o =>
          have hs : (left a kept g o).data.size = o.data.size ∧ (left a kept g o).kind = o.kind ∧
              (left a kept g o).live = o.live := by
            unfold left
            split
            · exact ⟨rfl, rfl, rfl⟩
            · split
              · split
                · next h => exact ⟨h, rfl, rfl⟩
                · exact ⟨rfl, rfl, rfl⟩
              · exact ⟨rfl, rfl, rfl⟩
          cases hl : o.live with
          | false => simp [hb, hl] at h
          | true =>
            simp only [hb, hl, Option.map_some, hs, ite_true] at h ⊢
            exact h
  · exact h

-- A stop in outside code would meet the statement, so an assumption that the call returns has to rule it out.
def halt : Ext := fun _ _ => M.aborted "assert_failed"
example : HALTED.Holds halt 0 {} := by decide
example : ¬ HALTED.Outside halt := by
  intro h
  exact h {} trivial

-- A range that changes only under a condition has to be writable only then, and stays as it was otherwise.
example : SCANNED.statement := by
  intro e he m p q ha
  have h := he m p q 10#32 fun hq => ha.2.2.resolve_left hq
  refine ⟨0, ?_⟩
  simp only [SCANNED.Holds, SCANNED.outcome, Model.t.scan.run, Ext.int, M.bind_apply, Ext.call]
  revert h
  cases e "strtol" [.ptr p, .ptr q, .int 32 10#32] m <;> intro h <;> try exact h.elim
  obtain ⟨_, r, rfl, _⟩ := h
  trivial
example : SCANNED.Covered0 room P .null 10#32 := by decide
example : SCANNED.Covered0 { dyn := #[block .malloc (List.replicate 8 .undef)] } .null P 10#32 := by decide
example : ¬ SCANNED.Covered0 room .null P 10#32 := by decide
example (m a : Mem) (b : BitVec 32) (v : Val) (h : SCANNED.Answer0 m P .null b (.ok v a)) :
    a = { m with calls := a.calls } := h.1
example (m a : Mem) (b : BitVec 32) (v : Val) (h : SCANNED.Answer0 m P P b (.ok v a)) :
    a = { taken' m a P 8 with calls := a.calls } := h.1

-- What `printf` prints has to fit its format.
def texts (l : List (List Nat)) : Mem :=
  { dyn := (l.map fun t => block .malloc (t.map fun n => .val (BitVec.ofNat 8 n))).toArray, glob := Model.t.note.globals }
def second : Ptr := .loc (.dyn 1) 0
theorem fits (m : Mem) (name : Ptr) (hc : NOTED.constants' m = true) (hn : (length' m name).isSome = true) :
    NOTED.Covered0 m (.loc (.glob "right") 0) 7#32 name := by
  have hc := List.all_eq_true.mp hc _ (List.mem_cons_self ..)
  have ho : object' m (.loc (.glob "right") 0) = some (Block.ofNats 1 [37, 100, 58, 32, 37, 115, 0], 0) := by
    simp only [object', Mem.block?, eq_of_beq hc]; rfl
  have hl : length' m (.loc (.glob "right") 0) = some 6 := by simp only [length', ho]; rfl
  have hb : bytes' m (.loc (.glob "right") 0) (6 : Nat) = [37#8, 100#8, 58#8, 32#8, 37#8, 115#8].map .val := by
    simp only [bytes', ho]; rfl
  obtain ⟨n, hn⟩ := Option.isSome_iff_exists.mp hn
  unfold NOTED.Covered0 format'
  rw [hl]; dsimp only; rw [hb]
  split
  · next h => cases (show some [(name, (none : Option Nat))] = none from h)
  · next reads h =>
    cases (show some [(name, (none : Option Nat))] = some reads from h)
    simp [extent', hl, hn]
example : NOTED.statement := by
  intro e he m mode text name ha
  refine ⟨0, ?_⟩
  obtain rfl : mode = 0#32 := BitVec.eq_of_toInt_eq ha.2.2.1
  have h := he m _ 7#32 name (fits m name ha.2.1 ha.2.2.2)
  simp only [NOTED.Holds, NOTED.outcome, Model.t.note.run, Ext.unit, M.bind_apply, Ext.call,
    show (0#32 == 1#32) = false from rfl, show (0#32 == 2#32) = false from rfl, Bool.false_eq_true, ite_false]
  revert h
  cases e "_Z3logPKcz" [.ptr (.loc (.glob "right") 0), .int 32 7#32, .ptr name] m <;> intro h <;>
    first | exact False.elim h | exact True.intro
-- This one prints whatever is covered and fails on anything else, as the real function would.
def prints (covered : Mem → Ptr → BitVec 32 → Ptr → Prop) [∀ m p n q, Decidable (covered m p n q)] : Ext := fun f args m =>
  match args with
  | [.ptr p, .int 32 n, .ptr q] => if covered m p n q then .ok .unit (idle m q) else .ub .libPrecondition ⟨f, 0⟩
  | _ => .outOfFuel
theorem printing {covered : Mem → Ptr → BitVec 32 → Ptr → Prop} [∀ m p n q, Decidable (covered m p n q)] (f : String)
    {m : Mem} {p : Ptr} {n : BitVec 32} {q : Ptr} (h : covered m p n q) :
    prints covered f [.ptr p, .int 32 n, .ptr q] m = .ok .unit (idle m q) := ite_eq_left h
example : NOTED.Holds (prints NOTED.Covered0) 0 (texts [[65, 0]]) 0#32 .null P := by decide
-- A text from outside with `%n` in it, two conversions the wrong way round, and a name without an end.
theorem refuted : ¬ GIVEN.Holds (prints GIVEN.Covered0) 0 (texts [[65, 0], [37, 110, 0]]) 1#32 second P := by decide
theorem crossed : ¬ CROSSED.Holds (prints CROSSED.Covered0) 0 (texts [[65, 0]]) 2#32 .null P := by decide
theorem unended : ¬ OPEN.Holds (prints OPEN.Covered0) 0 (texts [[65, 66]]) 0#32 .null P := by decide
example : ¬ GIVEN.statement := fun h =>
  have ⟨_, h⟩ := h (prints GIVEN.Covered0) (fun m p n q hc => by rw [printing _ hc]; exact ⟨idling m q, trivial⟩)
    (texts [[65, 0], [37, 110, 0]]) 1#32 second P (by decide)
  refuted h
example : ¬ CROSSED.statement := fun h =>
  have ⟨_, h⟩ := h (prints CROSSED.Covered0) (fun m p n q hc => by rw [printing _ hc]; exact ⟨idling m q, trivial⟩)
    (texts [[65, 0]]) 2#32 .null P (by decide)
  crossed h
example : ¬ OPEN.statement := fun h =>
  have ⟨_, h⟩ := h (prints OPEN.Covered0) (fun m p n q hc => by rw [printing _ hc]; exact ⟨idling m q, trivial⟩)
    (texts [[65, 66]]) 0#32 .null P (by decide)
  unended h

-- Only what the format reads has to be there, and nothing of it where the call writes.
def AB : List Byte := [.val 65#8, .val 66#8]
def ABZ : List Byte := AB ++ [.val 0#8]
def printed (format : List Nat) (limit : BitVec 32) (name : List Byte) (at' : Ptr := second) (n : BitVec 64 := 1#64) : Bool :=
  decide (PRINTED.Covered0 { dyn := #[block .malloc (List.replicate 4 (.val 0#8)), block .malloc name, block .malloc
    ((format.map fun c => .val (BitVec.ofNat 8 c)) ++ [.val 0#8])] } P n (.loc (.dyn 2) 0) limit at')
example : ¬ PRINTED.Covered0 (texts [[65, 0]]) P 1#64 P 1#32 .null := by decide
FORMATS

-- Each list of arguments has its own assumption, and the statement needs both.
example : TWICE.statement := by
  intro e ⟨one, two⟩ m p n _
  refine ⟨0, ?_⟩
  have h := one m p trivial
  simp only [TWICE.Holds, TWICE.outcome, Model.t.say.run, Ext.unit, M.bind_apply, Ext.call]
  revert h
  cases e "log" [.ptr p] m <;> intro h <;> try exact h.elim
  rename_i a
  have h := two { a with calls := m.calls + 1 } p n trivial
  simp only [M.pure_apply]
  revert h
  cases e "log" [.ptr p, .int 32 n] { a with calls := m.calls + 1 } <;> intro h <;> first | exact h.elim | trivial
example : TWICE.Outside fun _ args m => .ok .unit (idle m (lead args)) :=
  ⟨fun m p _ => ⟨idling m p, trivial⟩, fun m p _ _ => ⟨idling m p, trivial⟩⟩
def picky : Ext := fun f args m => if args.length = 1 then .ok .unit m else .ub .libPrecondition ⟨f, 0⟩
example : ¬ TWICE.Holds picky 0 {} .null 1#32 := by decide
example : ¬ TWICE.Outside picky := fun h => h.2 {} .null 1#32 trivial

-- A result that is no NaN can still be infinite. Both kinds of NaN are ruled out.
def reads (x : Fp 64) : Ext := fun _ _ m => .ok (.fp 64 x) m
example : WHOLE.statement := by
  intro e he m _
  refine ⟨0, ?_⟩
  have h := he m trivial ⟨.fp 64 (.bits 0), m, rfl, _, rfl, show ¬ Fp.isNaN (.bits 0#64) = true by decide⟩
  simp only [WHOLE.Holds, WHOLE.outcome, Model.t.whole.run, Ext.fp, M.bind_apply, Ext.call]
  revert h
  cases e "strtod" [] m <;> intro h <;> try exact h.elim
  obtain ⟨_, r, rfl, hr⟩ := h
  have hr : r.isNaN = false := Bool.eq_false_iff.mpr hr
  simp [hr]
  trivial
example : WHOLE.Outside (reads (.bits 0x7ff0000000000000#64)) := fun _ _ _ =>
  ⟨rfl, _, rfl, show ¬ Fp.isNaN (.bits 0x7ff0000000000000#64) = true by decide⟩
example : ¬ WHOLE.Answer0 {} (.ok (.fp 64 .nan) {}) ∧ ¬ WHOLE.Answer0 {} (.ok (.fp 64 (.bits 0x7ff8000000000000#64)) {}) :=
  ⟨fun ⟨_, _, h, n⟩ => by cases h; exact n rfl, fun ⟨_, _, h, n⟩ => by cases h; exact n (by decide)⟩
example : UNSURE.Outside (reads .nan) := fun _ _ => ⟨rfl, _, rfl, trivial⟩
example : ¬ UNSURE.Holds (reads .nan) 0 {} := by decide

-- A function that alters a string may put its text into a new block and release the old one. The new text can be used.
def S : Ptr := P
def holder (b : Nat) : Block := block .new
  (ptrBytes (.loc (.dyn b) 0) ++ ([1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0].map Byte.val) ++ List.replicate 8 .undef)
def letter (live : Bool) : Block := { block .new [.val 65#8, .val 0#8] with live := live }
def before : Mem := { dyn := #[holder 1, letter true] }
def between : Mem := { dyn := #[holder 2, letter false, letter true], calls := 1 }
def last : Mem := { dyn := #[holder 3, letter false, letter false, letter true], calls := 1 }
def moves : Ext := fun _ _ m => .ok .unit (if m.dyn.size = 2 then { between with calls := 0 } else last)
example : LINES.Allowed before S false := by decide
example : LINES.Holds moves 0 before S false := by decide
example : ¬ LINES.Holds moves 0 before S true := by decide
example : LINES.Answer0 before S (moves "next_line" [.ptr S] before) := ⟨rfl, by decide⟩
example : LINES.Answer0 between S (moves "next_line" [.ptr S] between) := ⟨rfl, by decide⟩
-- It may not touch a block that the string never owned, nor leave the string with one.
example : ¬ LINES.Answer0 { between with dyn := between.dyn.push (letter true) } S
    (.ok .unit { between with dyn := between.dyn.push (letter false) }) := fun h =>
  absurd (congrArg (fun m : Mem => m.dyn.toList.map (·.live)) h.1) (by decide)
example : ¬ LINES.Returned0 { between with dyn := between.dyn.push (letter true) } S
    { between with dyn := #[holder 3, letter false, letter true, letter true] } := by decide

-- Two looks at the clock may differ, unless the assumption fixes the answer.
example : ¬ STILL.statement := by
  intro h
  obtain ⟨f, h⟩ := h (fun _ _ m => .ok (.int 64 (BitVec.ofNat 64 m.calls)) m)
    (fun m _ => ⟨rfl, _, rfl, trivial⟩) {} (by decide)
  exact absurd h (by simp only [STILL.Holds, STILL.outcome]; decide)

theorem same_answer {e : Ext} (he : FROZEN.Outside e) (m : Mem) (s : Site) :
    ∃ a, e.int 64 "clock" [] s m = .ok 5#64 a := by
  have h := he m trivial ⟨.int 64 5#64, m, rfl, _, rfl, by show BitVec.toInt 5#64 = 5; decide⟩
  revert h
  simp only [Ext.int, M.bind_apply, Ext.call]
  cases e "clock" [] m <;> intro h <;> try exact h.elim
  obtain ⟨_, r, rfl, hr⟩ := h
  obtain rfl : r = 5#64 := BitVec.eq_of_toInt_eq hr
  exact ⟨_, rfl⟩

example : FROZEN.statement := by
  intro e he m _
  refine ⟨0, ?_⟩
  obtain ⟨a, ha⟩ := same_answer he m (Model.t.wait.site 0)
  obtain ⟨b, hb⟩ := same_answer he a (Model.t.wait.site 1)
  simp only [FROZEN.Holds, FROZEN.outcome, Model.t.wait.run]
  rw [M.bind_of_ok ha, M.bind_of_ok hb]
  show BitVec.toInt (5#64 - 5#64) = 0
  decide

-- An assumption that no answer can meet assumes nothing. It does not make the statement true.
example : ¬ ABSURD.statement := by
  intro h
  obtain ⟨f, h⟩ := h (fun _ _ _ => .ub .libPrecondition ⟨"", 0⟩)
    (fun m _ h => by
      obtain ⟨_, _, _, r, _, h⟩ := h
      exact absurd h.1 (by have := h.2; omega)) {} (by decide)
  exact h

FILLED

theorem answered (m : Mem) (a b : BitVec 32) (p : Ptr) (n : BitVec 64) (h : TAKEN.Covered0 m a p n b) :
    ∃ v t, TAKEN.Answer0 m a p n b (.ok v t) := by
  refine ⟨.int 64 0#64, filled m p n.toNat (.val 0), ?_, 0#64, rfl, ⟨by decide, ?_⟩, fun h => absurd h (by decide)⟩
  · rw [taken_filled _ h]
  · show (0 : Int) ≤ n.toNat; omega

FIRST_BYTE

-- The statement about receiving is true for everything that `recv` may do.
theorem taken : TAKEN.statement := by
  intro e he m p n ha
  have h := he m 3#32 p n 0#32 ha.2.2 (answered m _ _ p n ha.2.2)
  refine ⟨0, ?_⟩
  simp only [TAKEN.Holds, TAKEN.outcome, Model.t.take.run, Ext.int, M.bind_apply, Ext.call]
  revert h
  cases e "recv" [.int 32 3#32, .ptr p, .int 64 n, .int 32 0#32] m <;> intro h <;> try exact h.elim
  rename_i v a
  obtain ⟨_, r, rfl, hr⟩ := h
  simp only [dite_true, M.pure_apply]
  split
  · rename_i h
    have h : 0 < r.toInt := by simpa [BitVec.slt] using h
    obtain ⟨x, hx⟩ := first_byte (Model.t.take.site 1) (m := { a with calls := m.calls + 1 }) (hr.2 h) h
    rw [M.bind_of_ok hx]; trivial
  · trivial

-- Any interpretation can be made to follow the assumption, so the assumption can be met.
open Classical in
noncomputable def given (e : Ext) : Ext := fun f args m =>
  match args with
  | [.int 32 a, .ptr p, .int 64 n, .int 32 b] =>
    if TAKEN.Covered0 m a p n b then
      if TAKEN.Answer0 m a p n b (e f args m) then e f args m
      else if h : ∃ v t, TAKEN.Answer0 m a p n b (.ok v t) then .ok h.choose h.choose_spec.choose
      else .outOfFuel
    else .ub .libPrecondition ⟨f, 0⟩
  | _ => .outOfFuel

theorem given_outside (e : Ext) : TAKEN.Outside (given e) := by
  intro m a p n b hc h
  simp only [given, ite_eq_left hc]
  split
  · assumption
  · exact h.choose_spec.choose_spec

-- A call that breaks what the assumption requires may do anything.
example : ¬ WILD.statement := by
  intro h
  obtain ⟨_, h⟩ := h (given fun _ _ => M.outOfFuel) (given_outside _) room .null 1#64 (by decide)
  simp only [WILD.Holds, WILD.outcome, Model.t.take.run, Ext.int, M.bind_apply, Ext.call, given] at h
  rw [ite_eq_right (by decide)] at h
  exact h

-- A function that may change bytes may leave them without a value.
example : ¬ BLANK.statement := by
  intro h
  obtain ⟨_, h⟩ := h (fun _ args m => match args with
      | [_, .ptr p, .int 64 n, _] => .ok (.int 64 1#64) (filled m p n.toNat .undef)
      | _ => .outOfFuel)
    (fun m _ p n _ hc => ⟨by rw [taken_filled _ hc], 1#64, rfl, trivial⟩)
    room P 1#64 (by decide)
  revert h
  simp only [BLANK.Holds, BLANK.outcome]
  decide

-- Three functions: one makes an object, one may throw and returns nothing, one answers yes or no.
theorem stored {m : Mem} {p : Ptr} {n : Int} (v : BitVec 8) (s : Site) (h : writable' m p n = true)
    (hn : 0 < n) : ∃ t, storeInt 1 p v 1 s m = .ok () t := by
  cases p with
  | null => simp [writable', readable', object'] at h
  | loc b i =>
    simp only [writable', readable', object', Bool.and_eq_true] at h
    cases hb : m.block? b with
    | none => simp [hb] at h
    | some o =>
      by_cases hl : o.live = true
      · simp only [hb, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h
        have fits : ¬ (i < 0 ∨ i + 1 > o.data.size) := by omega
        simp [storeInt, writeBytes, Mem.access, leBytes, hb, hl, h.2, fits]
      · simp [hb, hl] at h

example : MIXED.statement := by
  intro e ⟨ask, make, note⟩ m loud _
  refine ⟨0, ?_⟩
  have h := make m 4#64 trivial ⟨.ptr .null, m, by simp [grown'], _, rfl, .inl rfl⟩
  simp only [MIXED.Holds, MIXED.outcome, Model.t.mixed.run, Ext.ptr, Ext.unit, Ext.bool, Ext.int, M.bind_apply,
    Ext.call]
  revert h
  cases e "make" [.int 64 4#64] m <;> intro h <;> try exact h.elim
  rename_i a
  obtain ⟨_, p, rfl, hp⟩ := h
  cases p with
  | null => trivial
  | loc b i =>
    have hp := hp.resolve_left (by simp)
    have h := note { a with calls := m.calls + 1 } (.loc b i) loud fun _ => hp
    simp only [M.pure_apply]
    rw [ite_eq_right (by simp [Ptr.isNull])]
    simp only [M.bind_apply, Ext.call]
    revert h
    cases e "note" [.ptr (.loc b i), .int 1 (b2i 1 loud)] { a with calls := m.calls + 1 } <;> intro h <;>
      try first | exact h.elim | trivial
    rename_i c
    obtain ⟨hc, _⟩ := h
    have hp : writable' { c with calls := m.calls + 1 + 1 } (.loc b i) 4 = true := by
      rw [hc]
      first
        | exact writable_back (m := { a with calls := m.calls + 1 }) (p := .loc b i) (n := 4) c [.loc b i] [] hp
        | have hp : writable' { a with calls := m.calls + 1 } (.loc b i) 4 = true := by
            simpa [writable', readable', object', Mem.block?] using hp
          exact writable_back (m := { a with calls := m.calls + 1 }) (p := .loc b i) (n := 4) c [.loc b i] [] hp
    obtain ⟨d, hd⟩ := stored 1#8 (Model.t.mixed.site 2) hp (by decide)
    simp only [M.pure_apply, hd]
    have h := ask d trivial
    revert h
    cases e "ask" [] d <;> intro h <;> try exact h.elim
    obtain ⟨_, r, rfl, _⟩ := h
    trivial

def silent : Ext := fun f args m =>
  if f = "make" then .ok (.ptr .null) m else if f = "note" then .ok .unit (idle m (lead args))
  else .ok (.int 1 (b2i 1 true)) m
theorem silent_outside : MIXED.Outside silent :=
  ⟨fun _ _ => ⟨rfl, true, rfl, trivial⟩, fun m _ _ _ => ⟨by simp [grown'], _, rfl, .inl rfl⟩,
    fun m p _ _ => ⟨idling m p, trivial⟩⟩
example : MIXED.exercised := by
  intro which hw
  exact ⟨silent, 0, room, true, silent_outside, by decide, Nat.lt_one_iff.mp hw, trivial⟩

-- What a function releases cannot be used or released again.
def opening (closes : Mem → Ptr → Mem) (k : Kind) : Ext := fun f args m =>
  if f = "make" then let (p, m) := m.push (block k (List.replicate 4 .undef)); .ok (.ptr p) m
  else match args with
  | [.ptr p] => if SHUT.Covered0 m p then .ok .unit (closes m p) else .ub .libPrecondition ⟨f, 0⟩
  | _ => .outOfFuel
def opens : Kind → Ext := opening released'

theorem pushed (m : Mem) (b : Block) :
    (m.push b).2 = { grown' m (m.push b).2 with calls := (m.push b).2.calls } := by
  have h (a : Array Block) : a ++ (a.push b).extract a.size (a.size + 1) = a.push b := by grind
  simp [grown', Mem.push, h]

theorem opens_outside {k : Kind} (hk : k = .malloc ∨ k = .new ∨ k = .newArray) : SHUT.Outside (opens k) := by
  constructor
  · intro m p hc
    simp only [opens, opening, ite_eq_right (show ¬ ("drop" = "make") by decide), ite_eq_left hc]
    exact ⟨rfl, trivial⟩
  · intro m _ _
    refine ⟨pushed m _, _, rfl, .inr ?_⟩
    rcases hk with rfl | rfl | rfl <;>
      exact ⟨⟨by simp [heap', owned', object', Mem.block?, block],
        by simp [created', object', Mem.block?, block]⟩,
        by simp [writable', readable', object', Mem.block?, block, Kind.writable]⟩

example : SHUT.Holds (opens .malloc) 0 {} 0#32 := by decide
example : SHUT.Holds (opens .new) 0 {} 0#32 := by decide
example : ¬ REUSED.Holds (opens .malloc) 0 {} 1#32 := by decide
example : ¬ REUSED.Holds (opens .malloc) 0 {} 2#32 := by decide
example : ¬ REUSED.Holds (opens .malloc) 0 {} 3#32 := by decide
example : ¬ REUSED.Holds (opens .malloc) 0 {} 4#32 := by decide
example : ¬ REUSED.statement := by
  intro h
  obtain ⟨f, h⟩ := h (opens .new) (opens_outside (.inr (.inl rfl))) {} 3#32 (by decide)
  exact absurd h (by simp only [REUSED.Holds, REUSED.outcome]; decide)

-- An interpretation that hands out an object the caller already has does not meet the assumption.
def again : Ext := fun f args m => if f = "make" then .ok (.ptr P) m else opens .malloc f args m
example : ¬ SHUT.Outside again := by
  intro h
  obtain ⟨_, r, hr, h⟩ := h.2 room trivial ⟨_, _, pushed room (block .malloc []), .null, rfl, .inl rfl⟩
  injection hr with hr
  subst hr
  exact absurd h (by decide)

-- An interpretation that keeps the object does not meet the assumption.
example : ¬ SHUT.Outside (opening (fun m _ => m) .malloc) := by
  intro h
  have h := (h.1 (Mem.push {} (block .malloc [.undef])).2 P (by decide)).1
  exact absurd (congrArg (fun m => (m.dyn[0]?).map (·.live)) h) (by decide)

-- Every entry of a list is released, so that none of them can be used or released again.
def node (next : Ptr) (live : Bool := true) : Block := { block .malloc (ptrBytes next) with live := live }
def two : Mem := { dyn := #[node second, node .null] }
def every (m : Mem) (p : Ptr) : Mem := releasedList' (fun x => (pointer' m x).getD .null) m.dyn.size p m
def dropping (drop : Mem → Ptr → Mem) : Ext := fun f args m => match args with
  | [.ptr p] => if SHED.Covered0 m p then .ok .unit (drop m p) else .ub .libPrecondition ⟨f, 0⟩
  | _ => .outOfFuel
theorem dropped (drop : Mem → Ptr → Mem) {m : Mem} {p : Ptr} (h : SHED.Covered0 m p) :
    dropping drop "drop_all" [.ptr p] m = .ok .unit (drop m p) := ite_eq_left h
theorem dropping_outside : SHED.Outside (dropping every) := by
  intro m p h
  rw [dropped every h]
  exact ⟨rfl, trivial⟩
theorem used : ¬ SHED.Holds (dropping every) 0 two P 1#32 := by decide
theorem repeated : ¬ SHED.Holds (dropping every) 0 two P 2#32 := by decide
example : (every two P).dyn.toList.map (·.live) = [false, false] := by decide
example : SHED.Holds (dropping every) 0 two P 0#32 := by decide
example : ¬ SHED.statement := fun h => have ⟨_, h⟩ := h _ dropping_outside two P 1#32 (by decide); used h
example : ¬ SHED.statement := fun h => have ⟨_, h⟩ := h _ dropping_outside two P 2#32 (by decide); repeated h
example : ONCE.statement := by
  intro e he m p mode ha
  refine ⟨0, ?_⟩
  obtain rfl : mode = 0#32 := BitVec.eq_of_toInt_eq ha.2.2.2
  have h := he m p ha.2.2.1
  simp only [ONCE.Holds, ONCE.outcome, Model.t.shed.run, Ext.unit, M.bind_apply, Ext.call,
    show (0#32 == 1#32) = false from rfl, show (0#32 == 2#32) = false from rfl, Bool.false_eq_true, ite_false]
  revert h
  cases e "drop_all" [.ptr p] m <;> intro h <;> first | exact False.elim h | exact True.intro
-- An interpretation that releases only the first entry does not meet the assumption.
example : ¬ SHED.Outside (dropping released') := by
  intro h
  have h := h two P (by decide)
  rw [dropped released' (by decide)] at h
  exact absurd (congrArg (fun m => (m.dyn[1]?).map (·.live)) h.1) (by decide)
-- No list, one that never ends, and entries that are no start of an object, released, or never set.
example : SHED.Covered0 two .null := by decide
example : ¬ SHED.Covered0 { dyn := #[node second, node P] } P := by decide
example : ¬ SHED.Covered0 { dyn := #[node second, node second] } P := by decide
example : ¬ SHED.Covered0 { dyn := #[node (.loc (.dyn 1) 8), block .malloc (ptrBytes .null ++ ptrBytes .null)] } P := by decide
example : ¬ SHED.Covered0 { dyn := #[node second, node .null false] } P := by decide
example : ¬ SHED.Covered0 { dyn := #[node second, block .malloc (List.replicate 8 .undef)] } P := by decide

-- A list that a call made has all that the call which releases it asks for.
def four (n : Nat) : List Byte := [n, 0, 0, 0].map fun b => .val (BitVec.ofNat 8 b)
def address (family size own : Nat) (next : Ptr) : Block := block .malloc (four 0 ++ four family ++ four 1 ++ four 6 ++ four size ++
  List.replicate 4 .undef ++ ptrBytes (.loc (.dyn own) 48) ++ ptrBytes .null ++ ptrBytes next ++ List.replicate size (.val 0#8))
def asked : Mem := { dyn := #[block .malloc (List.replicate 8 .undef)] }
def found (last : Ptr := .null) (size : Nat := 16) : Mem :=
  { dyn := #[block .malloc (ptrBytes second), address 10 28 1 (.loc (.dyn 2) 0), address 2 size 2 last] }
example : RESOLVED.Answer1 asked .null .null .null P (.ok (.int 32 0#32) found) := ⟨rfl, 0#32, rfl, by decide⟩
example : RESOLVED.Returned1 asked .null .null .null P 1#32 asked := by decide
example : ¬ RESOLVED.Returned1 asked .null .null .null P 0#32 asked := by decide
example : ¬ RESOLVED.Returned1 asked .null .null .null P 0#32 (found second) := by decide
example : ¬ RESOLVED.Returned1 asked .null .null .null P 0#32 (found .null 15) := by decide
example : ¬ RESOLVED.Returned1 found .null .null .null P 0#32 found := by decide
theorem both {next : Ptr → Ptr} {there c d : Ptr → Bool} {o : Bool} (w : ∀ x, there x = true → c x = true → d x = true) :
    ∀ n p, follow' next there true n p = true → follow' next c false n p = true → follow' next d o n p = true
  | 0, .null, _, _ => rfl
  | 0, .loc _ _, _, h => absurd h Bool.false_ne_true
  | _ + 1, .null, _, _ => rfl
  | n + 1, .loc b i, h, g => by
    simp only [follow', Bool.and_eq_true] at h g ⊢
    exact ⟨w _ h.1 g.1, both w n _ h.2 g.2⟩
theorem enough {m after : Mem} {a b c d : Ptr} (calls : Nat) (h : RESOLVED.Returned1 m a b c d 0#32 after) :
    RESOLVED.Covered0 { after with calls := calls } ((pointer' after d).getD .null) := by
  have ⟨start, list⟩ := h.2 (by decide)
  have there := ((h.1 (by decide)).2 start).2
  refine ⟨fun _ => both (fun x h g => ?_) _ _ there list, start, both (fun x h g => ?_) _ _ there list⟩ <;>
    simp only [decide_eq_true_eq] at h g ⊢
  · exact ⟨h.1, fun _ => ((h.2 g.1.1.1.1.1.1 g.1.1.1.1.1.2 g.1.1.1.1.2).2 g.1.1.1.2).1⟩
  · exact ⟨g.1.1.1.1.1.2, g.1.1.2⟩

-- A call that comes back only if it failed. Its other end is a stop, which the statement has to accept.
def ending (place : String) (a : Mem → Ptr → Mem) : Ext := fun _ args m => .aborted place (a m (lead args))
def failing : Ext := fun _ args m => .ok (.int 32 (-1#32)) (idle m (lead args))
theorem minus_one : BitVec.toInt (-1#32) = -1 := by decide
theorem ending_outside : ENDED.Outside (ending "execv" idle) := fun m p _ _ => ⟨rfl, idling m p⟩
theorem failing_outside : ENDED.Outside failing := fun m p _ _ => ⟨idling m p, _, rfl, minus_one⟩
example : ENDED.statement := by
  intro e he m p _
  refine ⟨0, ?_⟩
  have h := he m p trivial ⟨.int 32 (-1#32), idle m p, idling m p, _, rfl, minus_one⟩
  simp only [ENDED.Holds, ENDED.outcome, Model.t.launch.run, Ext.int, M.bind_apply, Ext.call]
  revert h
  cases e "execv" [.ptr p] m <;> intro h <;> try exact h.elim
  · obtain ⟨_, r, rfl, _⟩ := h
    trivial
  · exact ⟨h.1, trivial⟩
example : LANDED.statement := by
  intro e he m p _
  refine ⟨0, ?_⟩
  have h := he m p trivial ⟨.int 32 (-1#32), idle m p, idling m p, _, rfl, minus_one⟩
  simp only [LANDED.Holds, LANDED.outcome, Model.t.launch.run, Ext.int, M.bind_apply, Ext.call]
  revert h
  cases e "execv" [.ptr p] m <;> intro h <;> try exact h.elim
  · obtain ⟨_, r, rfl, hr⟩ := h
    obtain rfl : r = -1#32 := BitVec.eq_of_toInt_eq hr
    show BitVec.toInt (-1#32 + 1#32) = 0
    decide
  · exact ⟨h.1, trivial⟩
example : LANDED.exercised := by
  intro which hw
  exact ⟨failing, 0, {}, .null, failing_outside, by decide, Nat.lt_one_iff.mp hw, by decide⟩
example : ¬ STRICT.statement := by
  intro h
  obtain ⟨f, h⟩ := h (ending "execv" idle) ending_outside {} .null (by decide)
  exact h
-- A stop under another name, or one that changes memory first, is not what the assumption describes.
example : ¬ ENDED.Outside (ending "abort" idle) := fun h =>
  absurd (h {} .null trivial ⟨.int 32 (-1#32), {}, rfl, _, rfl, minus_one⟩).1 (by decide)
example : ¬ ENDED.Outside (ending "execv" fun _ _ => {}) := fun h =>
  absurd (congrArg (·.dyn.size) (h room .null trivial ⟨.int 32 (-1#32), room, rfl, _, rfl, minus_one⟩).2) (by decide)

-- A pointer that was released before, or that points inside an object, is not covered.
example : PASSED.statement := by
  intro e he m p ha
  refine ⟨0, ?_⟩
  have h := he m p ha.2.2
  simp only [PASSED.Holds, PASSED.outcome, Model.t.passes.run, Ext.unit, M.bind_apply, Ext.call]
  revert h
  cases e "drop" [.ptr p] m <;> intro h <;> first | exact h.elim | trivial
def gone : Mem := { dyn := #[{ block .malloc [.undef, .undef] with live := false }] }
example : PASSED.Covered0 room P := by decide
example : ¬ PASSED.Covered0 gone P := by decide
example : ¬ PASSED.Covered0 room (.loc (.dyn 0) 1) := by decide

-- An object is released only if the call returns. If the program ends there, it is still in use.
def tidy : Ext := fun _ _ m => .ok .unit (released' m P)
theorem closing : CLOSED.Covered0 room P := by decide
example : CLOSED.Answer0 room P (tidy "drop" [.ptr P] room) := ⟨rfl, True.intro⟩
example : CLOSED.Answer0 room P (ending "drop" (fun m _ => m) "drop" [.ptr P] room) := ⟨rfl, rfl⟩
example : ¬ CLOSED.Answer0 room P (ending "drop" released' "drop" [.ptr P] room) := fun h =>
  absurd (congrArg (fun m => m.dyn[0]!.live) h.2) (by decide)
example : ¬ CLOSED.Outside fun _ _ m => .ok .unit m := fun h =>
  absurd (congrArg (fun m => m.dyn[0]!.live) (h room P closing).1) (by decide)

-- What follows a call that always throws is never reached. If the call may also return, it is.
def leaves (a : Mem → Ptr → Mem) : Ext := fun _ args m => match args with
  | [.ptr p] => .threw .null (a m p)
  | _ => .threw .null m
def comes_back : Ext := fun _ _ m => .ok .unit m
example : LIMITED.statement := by
  intro e he m n _
  refine ⟨0, ?_⟩
  have h := he m 22#32 trivial
  simp only [LIMITED.Holds, LIMITED.outcome, Model.t.limit.run]
  split
  · rename_i hn
    show (n.toNat : Int) < 4
    have : n.toNat < 4 := by simpa [BitVec.ult] using hn
    omega
  · simp only [Ext.unit, M.bind_apply, Ext.call]
    revert h
    cases e "_ZSt20__throw_system_errori" [.int 32 22#32] m <;> intro h <;> first | exact h.elim | trivial
example : LIMITED.exercised := by
  intro which hw
  exact ⟨leaves fun m _ => m, 0, {}, 1#32, fun _ _ _ => rfl, by decide, Nat.lt_one_iff.mp hw, by decide⟩
example : ¬ LIMITED.Outside comes_back := fun h => h {} 22#32 trivial
example : ¬ LIMITED.Outside halt := fun h => h {} 22#32 trivial
example : ¬ DOUBTED.statement := by
  intro h
  obtain ⟨f, h⟩ := h comes_back (fun _ _ _ => ⟨rfl, trivial⟩) {} 9#32 (by decide)
  exact h

-- The exception leaves the object as the assumption says, and the destructor on the way out can break on that.
def owned : Mem := { dyn := #[block .malloc [.val 1#8]] }
example : UNDONE.Outside (leaves idle) := fun m p _ => idling m p
example : UNDONE.Holds (leaves idle) 0 owned P := by decide
example : ¬ MARRED.statement := by
  intro h
  obtain ⟨f, h⟩ := h (leaves fun m p => filled m p 1 .undef)
    (fun m p hc => by
      show filled m p 1 .undef = { taken' m (filled m p 1 .undef) p 1 with
        calls := (filled m p 1 .undef).calls }
      rw [taken_filled _ hc] <;> rfl) owned P (by decide)
  revert h
  simp only [MARRED.Holds, MARRED.outcome]
  decide
example : ¬ DROPPED.statement := by
  intro h
  obtain ⟨f, h⟩ := h (leaves released') (fun _ _ _ => rfl) owned P (by decide)
  revert h
  simp only [DROPPED.Holds, DROPPED.outcome]
  decide
""".replace("FIRST_BYTE", FIRST_BYTE.strip()).replace("FILLED", FILLED.strip()).replace("POSSIBLE", POSSIBLE.strip()).replace("FORMATS", "\n".join(
    f"example : printed {list(text.encode())} {given} = {str(fits).lower()} := by decide" for text, given, fits in FORMATS))


def test_statements_about_outside_code(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}
