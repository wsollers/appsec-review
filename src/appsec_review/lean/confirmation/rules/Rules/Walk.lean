import Rules.Extern
import Lean
/-!
# Rules.Walk

`walk` proves `Safe bad I x Q m` for a generated model `x` by going through it operation by operation with the rules in
`Rules.Safe` and `Rules.Extern`. What it can't prove, it leaves as goals. `walk [h]` also uses `h` for the function that
`h` is about, for example `h : ∀ p m, I m → Safe bad I (Model.….run p) (fun v _ => 0 ≤ v.toInt) m`.
-/

open Lean Meta Elab Tactic

namespace CxxModel

section
variable {bad : Bad} {I : Mem → Prop} {Q : β → Mem → Prop} {f : α → M β} {m : Mem}

theorem Safe.use {x : M α} {R : α → Mem → Prop} (h : Safe bad I x R m)
    (k : ∀ a m', I m' → R a m' → Safe bad I (f a) Q m') : Safe bad I (x >>= f) Q m := .bind (h.mono k)

theorem Safe.apart {x : M α} (h : Safe bad I x Any m) (k : ∀ a m', I m' → Safe bad I (f a) Q m') : Safe bad I (x >>= f) Q m :=
  .bind (h.mono fun a m' hI _ => k a m' hI)

theorem Safe.given {v : α} (k : ∀ a, a = v → Safe bad I (f a) Q m) : Safe bad I (f v) Q m := k v rfl

theorem IntAt.get (h : IntAt m p n P) (h' : IntIs m p n v) : P v := h.2 v h'
theorem PtrAt.get (h : PtrAt m p P) (h' : PtrIs m p q) : P q := h.2 q h'
theorem PtrRoom.get (h : PtrRoom m p n) (h' : PtrIs m p q) : q = .null ∨ Room m q n := h.2 q h'
theorem Wrote.intBack (w : Wrote m p n m') (ha : Apart p n q k) (h : IntIs m' q k v) : IntIs m q k v := (w.int_iff ha).mp h
theorem Wrote.ptrBack (w : Wrote m p n m') (ha : Apart p n q 8) (h : PtrIs m' q r) : PtrIs m q r := (w.ptr_iff ha).mp h
theorem Wrote.keepStrict (w : Wrote m p n m') (h : m.strict = true) : m'.strict = true := w.strict.trans h
theorem Room.inBounds_loc {i j : Int} {n k : Nat} (h : Room m (.loc b i) n) (hd : i ≤ j ∧ j + k ≤ i + n) : InBounds m (.loc b j) k := by
  have := h.inBounds (d := j - i) (k := k) (by omega)
  rwa [Ptr.plus_loc, show i + (j - i) = j by omega] at this
end

namespace Walk

theorem bv_eq (x y : BitVec w) : (x = y) = (x.toInt = y.toInt) := propext BitVec.toInt_inj.symm
theorem bv_ult (x y : BitVec w) : (BitVec.ult x y = true) = (x.toNat < y.toNat) := by simp [BitVec.ult]
theorem bv_ule (x y : BitVec w) : (BitVec.ule x y = true) = (x.toNat ≤ y.toNat) := by simp [BitVec.ule]
theorem bv_ult' (x y : BitVec w) : (BitVec.ult x y = false) = (y.toNat ≤ x.toNat) := by simp [BitVec.ult]
theorem bv_ule' (x y : BitVec w) : (BitVec.ule x y = false) = (y.toNat < x.toNat) := by simp [BitVec.ule]
theorem bv_slt (x y : BitVec w) : (BitVec.slt x y = true) = (x.toInt < y.toInt) := propext BitVec.slt_iff_toInt_lt
theorem bv_sle (x y : BitVec w) : (BitVec.sle x y = true) = (x.toInt ≤ y.toInt) := propext BitVec.sle_iff_toInt_le
theorem bv_slt' (x y : BitVec w) : (BitVec.slt x y = false) = (y.toInt ≤ x.toInt) := by simp [BitVec.slt]
theorem bv_sle' (x y : BitVec w) : (BitVec.sle x y = false) = (y.toInt < x.toInt) := by simp [BitVec.sle]
theorem bv_zext {x : BitVec w} (h : w < v) : (BitVec.setWidth v x).toInt = x.toNat := by
  have hx := x.isLt
  have : 2 ^ w ≤ 2 ^ (v - 1) := Nat.pow_le_pow_right (by omega) (by omega)
  have hv : 2 ^ v = 2 * 2 ^ (v - 1) := by rw [← Nat.pow_succ']; congr 1; omega
  have hs : (BitVec.setWidth v x).toNat = x.toNat := by rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
  rw [BitVec.toInt_eq_toNat_cond, hs, ite_eq_left (by omega)]
theorem ptr_null (p : Ptr) : (p.isNull = true) = (p = .null) := by cases p <;> simp [Ptr.isNull]
theorem ptr_null' (p : Ptr) : (p.isNull = false) = (p ≠ .null) := by cases p <;> simp [Ptr.isNull]

theorem newer_plus {k s : Nat} (h : There m q) (hs : m.dyn.size = s) (hk : s ≤ k) (i : Int) (a : Nat) (d : Int) (l : Nat) :
    Apart (.loc (.dyn k) i) a (q.plus d) l := (h.below hs).apart hk
theorem newer_start {k s : Nat} (h : There m q) (hs : m.dyn.size = s) (hk : s ≤ k) (i : Int) (a l : Nat) :
    Apart (.loc (.dyn k) i) a q l := (h.below hs).apart' hk

/-- A point that the walk can return to: what was known there, and what it proved about parts of the model there. -/
structure Frame where
  post : Expr
  lctx : LocalContext
  insts : LocalInstances
  known : IO.Ref (Std.HashMap Expr (Option Expr))

structure Context where
  bad : Expr
  inv : Expr
  places : List (String × Nat)
  kinds : List Name
  lemmas : Array (Name × Expr)
  norm : Simp.Context
  procs : Simp.SimprocsArray
  small : IO.Ref (Std.HashMap Name Nat)
  strict : Bool := false
  /-- How many parts are being walked in place because their general statement couldn't be proved. -/
  depth : Nat := 0
  /-- Forget what small functions do to memory when their result is only a flag. -/
  fast : Bool := false

structure State where
  left : Array MVarId := #[]
  mems : Nat := 0
  frames : Array Frame := #[]

abbrev W := ReaderT Context (StateRefT State MetaM)

def leave (g : MVarId) : W Unit := do
  if (← read).strict then throwError "walk: left over{indentExpr (← instantiateMVars (← g.getType))}"
  modify fun s => { s with left := s.left.push g }

/-- Run `act` so that nothing may be left over. If something is, undo it. -/
def attempt (act : W α) : W (Option α) := do
  let meta0 ← Meta.saveState
  let st ← get
  try
    return some (← withReader (fun c => { c with strict := true }) act)
  catch _ =>
    meta0.restore
    set st
    return none

def pushFrame (post : Expr) : W Unit := do
  let fr := { post, lctx := ← getLCtx, insts := ← getLocalInstances, known := ← IO.mkRef {} }
  modify fun s => { s with frames := s.frames.push fr }

def typeOf (g : MVarId) : MetaM Expr := return (← instantiateMVars (← g.getType)).consumeMData.headBeta

/-- The same goal, written differently. -/
def restate (g : MVarId) (t : Expr) : MetaM MVarId := g.withContext do
  let new ← mkFreshExprSyntheticOpaqueMVar t (← g.getTag)
  g.assign new
  return new.mvarId!

/-! ### Reported places -/

partial def elems (e : Expr) : MetaM (List Expr) := do
  let e ← whnf e
  match e.getAppFnArgs with
  | (``List.cons, #[_, a, t]) => return a :: (← elems t)
  | (``List.nil, _) => return []
  | _ => throwError "walk: this list isn't concrete{indentExpr e}"

def readSite (e : Expr) : MetaM (String × Nat) := do
  let e ← whnf e
  let (``Site.mk, #[f, i]) := e.getAppFnArgs | throwError "walk: this place isn't concrete{indentExpr e}"
  let .lit (.strVal f) ← whnf f | throwError "walk: this place isn't concrete{indentExpr e}"
  let some i ← (evalNat i).run | throwError "walk: this place isn't concrete{indentExpr e}"
  return (f, i)

def readKind (e : Expr) : MetaM Name := return (← whnf e).getAppFn.constName!

def isClear (s : Expr) : W Bool := do
  let s ← readSite s
  return (← read).places.all (· != s)

def isFree (s ks : Expr) : W Bool := do
  if ← isClear s then return true
  let ks ← (← elems ks).mapM (readKind ·)
  let kinds := (← read).kinds
  return ks.all (!kinds.contains ·)

def rfl : Expr := mkApp2 (mkConst ``Eq.refl [1]) (mkConst ``Bool) (mkConst ``true)

/-! ### What is known -/

/-- `8 * 4` becomes `32`, and `(8#64).toNat` becomes `8`. -/
def widths (e : Expr) : Expr := e.replace fun e =>
  if e.isAppOfArity ``BitVec.toNat 2 && e.appArg!.isAppOfArity ``BitVec.ofNat 2 then
    match (e.getArg! 0).nat?, e.appArg!.appArg!.nat? with
    | some w, some n => some (mkNatLit (n % 2 ^ w))
    | _, _ => none
  else
  if e.isAppOfArity ``HMul.hMul 6 then
    match e.appFn!.appArg!.nat?, e.appArg!.nat? with
    | some a, some b => some (mkNatLit (a * b))
    | _, _ => none
  else none

def findHyp (p : Expr → Bool) : MetaM (Option LocalDecl) := do
  (← getLCtx).findDeclRevM? fun d => do
    if d.isImplementationDetail then return none
    let t ← instantiateMVars d.type
    return if p t then some (d.setType t) else none

def invAt (m : Expr) : W Expr := return (mkApp (← read).inv m).headBeta

/-- The proof that `I` holds for `m`. -/
def findInv (m : Expr) : W (Option Expr) := do
  let t ← invAt m
  if t.isConstOf ``True then return some (mkConst ``True.intro)
  return (← findHyp (· == t)).map (·.toExpr)

def leaves : List Name := [``IntAt, ``PtrAt, ``There, ``Room, ``PtrRoom, ``Eq, ``Not, ``Or, ``Ne, ``LE.le, ``LT.lt, ``Exists]

/-- The parts of a condition that is written with `∧` and definitions. -/
partial def parts (t pr : Expr) : MetaM (Array (Expr × Expr)) := do
  let t := t.consumeMData.headBeta
  if t.isAppOfArity ``And 2 then
    return (← parts t.appFn!.appArg! (mkProj ``And 0 pr)) ++ (← parts t.appArg! (mkProj ``And 1 pr))
  let .const c _ := t.getAppFn | return #[(t, pr)]
  if leaves.contains c then return #[(t, pr)]
  match ← unfoldDefinition? t with
  | some t => parts t pr
  | none => return #[(t, pr)]

def invParts (m : Expr) : W (Array (Expr × Expr)) := do
  let some h ← findInv m | return #[]
  parts (← invAt m) h

def tactic (g : MVarId) (stx : TSyntax `tactic) : MetaM Bool := do
  let s ← Meta.saveState
  try
    let act : TermElabM (List MVarId) := Term.withSynthesize do
      Tactic.run g (Tactic.withoutRecover (evalTactic stx) *> pruneSolvedGoals)
    let (gs, _) ← act.run { errToSorry := false }
    if gs.isEmpty && !(← instantiateMVars (mkMVar g)).hasSorry then return true
    s.restore
    return false
  catch _ =>
    s.restore
    return false

/-- Simplify a new fact. `none`: it is a contradiction, so the goal is closed. -/
def normHyp (g : MVarId) (h : FVarId) : W (Option MVarId) := do
  let c ← read
  let (r, _) ← simpLocalDecl g h c.norm c.procs
  return r.map (·.2)

def normExpr (e : Expr) : W Simp.Result := do
  let c ← read
  return (← simp e c.norm c.procs).1

/-- The number of objects in `m`, with the proof. -/
partial def sizeOf (m : Expr) : MetaM (Expr × Expr) := do
  let size := mkApp2 (mkConst ``Array.size [0]) (mkConst ``Block) (mkApp (mkConst ``Mem.dyn) m)
  let some d ← findHyp fun t => (t.isAppOfArity ``Eq 3 && t.appFn!.appArg! == size) || (t.isAppOfArity ``Wrote 4 && t.appArg! == m)
    | return (size, ← mkEqRefl size)
  if d.type.isAppOf ``Wrote then
    let (n, h) ← sizeOf (d.type.getArg! 0)
    return (n, ← mkEqTrans (← mkAppM ``Wrote.size #[d.toExpr]) h)
  let n := d.type.appArg!
  if n.isAppOfArity ``Array.size 2 && n.appArg!.isAppOfArity ``Mem.dyn 1 then
    let (n, h) ← sizeOf n.appArg!.appArg!
    return (n, ← mkEqTrans d.toExpr h)
  return (n, d.toExpr)

/-- `n + 1 + 1` is `n` and 2. -/
partial def offset (e : Expr) : Expr × Nat :=
  if e.isAppOfArity ``HAdd.hAdd 6 then
    match e.appArg!.nat? with
    | some k => let (b, n) := offset e.appFn!.appArg!; (b, n + k)
    | none => (e, 0)
  else (e, 0)

/-- The proof of `s ≤ s + 1 + 1`. -/
partial def older (s i : Expr) : Option Expr :=
  if i == s then some (mkApp (mkConst ``Nat.le_refl) s)
  else if i.isAppOfArity ``HAdd.hAdd 6 then
    (older s i.appFn!.appArg!).map fun h => mkApp4 (mkConst ``Nat.le_add_right_of_le) s i.appFn!.appArg! i.appArg! h
  else none

def object (p : Expr) : Expr := if p.isAppOfArity ``Ptr.plus 2 then p.getArg! 0 else p

/-- `p` is an object that was made when `q` already existed. -/
def newer (p n q k : Expr) : W (Option Expr) := do
  unless p.isAppOfArity ``Ptr.loc 2 && p.appFn!.appArg!.isAppOfArity ``BlockId.dyn 1 do return none
  let i := p.appFn!.appArg!.appArg!
  let (b, _) := offset i
  let fits (t : Expr) : Option Name :=
    if t.isAppOfArity ``IntAt 4 || t.isAppOfArity ``PtrAt 3 || t.isAppOfArity ``PtrRoom 3 then some ``And.left
    else if t.isAppOfArity ``There 2 then some ``id
    else if t.isAppOfArity ``IntIs 4 then some ``IntIs.there
    else if t.isAppOfArity ``PtrIs 3 then some ``PtrIs.there
    else none
  let make (t pr : Expr) : W (Option Expr) := do
    let some f := fits t | return none
    let q' := t.getArg! 1
    unless object q' == object q do return none
    let (s, hs) ← sizeOf (t.getArg! 0)
    let some le := older s i | return none
    let there ← mkAppM f #[pr]
    let there ← mkExpectedTypeHint there (mkApp2 (mkConst ``There) (t.getArg! 0) q')
    let there ← if q'.isAppOfArity ``Ptr.plus 2 then mkAppM ``There.base #[there] else pure there
    let e ← if q.isAppOfArity ``Ptr.plus 2 then mkAppM ``newer_plus #[there, hs, le, p.appArg!, n, q.appArg!, k]
      else mkAppM ``newer_start #[there, hs, le, p.appArg!, n, k]
    let e ← mkExpectedTypeHint e (mkApp4 (mkConst ``Apart) p n q k)
    return some e
  if b.isAppOfArity ``Array.size 2 && b.appArg!.isAppOfArity ``Mem.dyn 1 then
    for (t, pr) in ← invParts b.appArg!.appArg! do
      if let some e ← make t pr then return some e
  for d in ← getLCtx do
    if d.isImplementationDetail then continue
    let t ← instantiateMVars d.type
    if let some e ← make t d.toExpr then return some e
  return none

def proveApart (p n q k : Expr) : W (Option Expr) := do
  let n := widths n
  let k := widths k
  if let some e ← attempt (newer p n q k) then if let some e := e then return some e
  if let some e ← attempt (newer q k p n) then if let some e := e then return some (← mkAppM ``Apart.symm #[e])
  let g ← mkFreshExprMVar (mkApp4 (mkConst ``Apart) p n q k)
  if ← tactic g.mvarId! (← `(tactic| apart)) then return some (← instantiateMVars g) else return none

/-- The memory before `m`, with the hypothesis that connects both. -/
def before (m : Expr) : MetaM (Option LocalDecl) :=
  findHyp fun t => (t.isAppOfArity ``Wrote 4 && t.appArg! == m) || (t.isAppOfArity ``Mem.Keeps 2 && t.appArg! == m)

def loaded (h : FVarId) (m p : Expr) (n? : Option Expr) : MetaM (Option LocalDecl) := do
  (← getLCtx).findDeclRevM? fun d => do
    if d.fvarId == h then return none
    let t ← instantiateMVars d.type
    let ok := match n? with
      | some n => t.isAppOfArity ``IntIs 4 && t.getArg! 0 == m && t.getArg! 1 == p && t.getArg! 2 == n
      | none => t.isAppOfArity ``PtrIs 3 && t.getArg! 0 == m && t.getArg! 1 == p
    return if ok then some d else none

/-- If this address was read or written before and is unchanged since: the proof that both values are equal. -/
partial def sameAsBefore (h : FVarId) (m p : Expr) (n? : Option Expr) : W (Option Expr) := do
  let rec seen (m : Expr) (fuel : Nat) : MetaM Bool := do
    if (← loaded h m p n?).isSome then return true
    if fuel == 0 then return false
    let some d ← before m | return false
    seen (d.type.getArg! 0) (fuel - 1)
  unless ← seen m 30 do return none
  let rec go (m pr : Expr) : W (Option Expr) := do
    if let some d ← loaded h m p n? then
      return some (← mkAppM (if n?.isSome then ``IntIs.same else ``PtrIs.same) #[pr, d.toExpr])
    let some d ← before m | return none
    let m0 := d.type.getArg! 0
    if d.type.isAppOf ``Mem.Keeps then
      let pr ← match n? with
        | some n => do
          let pos ← mkDecideProof (← mkAppM ``LT.lt #[mkNatLit 0, n])
          mkAppM ``Mem.Keeps.int #[d.toExpr, pos, pr]
        | none => mkAppM ``Mem.Keeps.ptr #[d.toExpr, pr]
      go m0 pr
    else
      let some ap ← proveApart (d.type.getArg! 1) (d.type.getArg! 2) p (n?.getD (mkNatLit 8)) | return none
      go m0 (← mkAppM (if n?.isSome then ``Wrote.intBack else ``Wrote.ptrBack) #[d.toExpr, ap, pr])
  go m (mkFVar h)

/-- Use what `I` and earlier reads say about a value that was just loaded. -/
def learnLoad (g : MVarId) (h : FVarId) : W (Option MVarId) := g.withContext do
  let t ← instantiateMVars (← h.getType)
  let isInt := t.isAppOf ``IntIs
  let m := t.getArg! 0
  let p := t.getArg! 1
  let n? := if isInt then some (t.getArg! 2) else none
  let v := t.appArg!
  let mut g := g
  for (part, pr) in ← invParts m do
    let fact? ← g.withContext do
      if isInt && part.isAppOfArity ``IntAt 4 then
        if part.getArg! 2 == n?.get! && (← withReducible (isDefEq (part.getArg! 1) p)) then
          return some ((mkApp (part.getArg! 3) v).headBeta, ← mkAppM ``IntAt.get #[pr, mkFVar h])
      if !isInt && part.isAppOfArity ``PtrAt 3 then
        if ← withReducible (isDefEq (part.getArg! 1) p) then
          return some ((mkApp (part.getArg! 2) v).headBeta, ← mkAppM ``PtrAt.get #[pr, mkFVar h])
      if !isInt && part.isAppOfArity ``PtrRoom 3 then
        if ← withReducible (isDefEq (part.getArg! 1) p) then
          let e ← mkAppM ``PtrRoom.get #[pr, mkFVar h]
          return some (← inferType e, e)
      return none
    if let some (fact, e) := fact? then
      let (f, g') ← g.note ((← v.fvarId!.getUserName).appendBefore "at_") e (some (widths fact))
      let some g' ← normHyp g' f | return none
      g := g'
  g.withContext do
    let some e ← sameAsBefore h m p n? | return some g
    let (e, g) ← g.note `same e
    -- `v = w`: replace the new name by the old one
    for symm in [false, true] do
      let r : Option (FVarSubst × MVarId) ← (observing? (substCore g e (symm := symm) (tryToSkip := true)) : MetaM _)
      if let some (_, g) := r then return some g
    return some g

def silent : List Name := [``Wrote, ``Mem.Keeps, ``Room, ``There, ``Below, ``Safe, ``Ext.Fine, ``Ext.Leaves, ``InBounds, ``Apart, ``IntAt, ``PtrAt]

/-- Take over the hypotheses of a goal. `val`: the model's name for the value. -/
partial def enter (g : MVarId) (val : Name) (mem : Option Expr := none) : W (Option MVarId) := do
  let t ← typeOf g
  let .forallE n d b bi := t | return some g
  if !(← g.withContext (isProp d)) then
    let isMem := d.isConstOf ``Mem
    let name ← if isMem then do
        modify fun s => { s with mems := s.mems + 1 }
        pure (Name.mkSimple s!"m{(← get).mems}")
      else pure (if val.isAnonymous then n.eraseMacroScopes else val)
    let g ← restate g (.forallE n (widths d) b bi)
    let (v, g) ← g.intro name
    enter g val (if isMem then some (mkFVar v) else mem)
  else
    let isInv ← match mem with
      | some m => pure (d == (← invAt m))
      | none => pure false
    let (h, g) ← g.intro (if isInv then `hI else ((`h).appendAfter (toString (if val.isAnonymous then n.eraseMacroScopes else val))))
    if isInv then return ← enter g val mem
    let head := d.getAppFn.constName?.getD .anonymous
    if head == ``IntIs || head == ``PtrIs then
      let some g ← learnLoad g h | return none
      enter g val mem
    else if silent.contains head || d.isForall || (d.find? (·.isConstOf ``Mem.dyn)).isSome then enter g val mem
    else
      let some g ← normHyp g h | return none
      enter g val mem

/-! ### Side conditions -/

def simple (g : MVarId) : W (Option MVarId) := g.withContext do
  let c ← read
  return (← simpTarget g c.norm c.procs).1

/-- Find the object that an access stays within. -/
def inBounds (g : MVarId) : W Bool := g.withContext do
  let t ← typeOf g
  let m := t.getArg! 0
  let mut rooms : Array Expr := #[]
  for (part, pr) in ← invParts m do
    if part.isAppOfArity ``Room 3 then rooms := rooms.push pr
  for d in ← getLCtx do
    if d.isImplementationDetail then continue
    let t ← instantiateMVars d.type
    if t.isAppOfArity ``Room 3 && t.getArg! 0 == m then rooms := rooms.push d.toExpr
  for r in rooms do
    for l in [``Room.inBounds, ``Room.inBounds', ``Room.inBounds_loc] do
      let done ← attempt do
        let e ← mkAppM l #[r]
        for s in ← withReducible (g.apply e) do
          let some s ← simple s | continue
          unless ← tactic s (← `(tactic| omega)) do throwError "no"
      if done.isSome then return true
  return false

def side (g : MVarId) : W Unit := g.withContext do
  if ← g.assumptionCore then return
  let t ← typeOf g
  if t.isAppOf ``InBounds then
    if ← inBounds g then return
    return ← leave g
  let done ← attempt do
    let some g ← simple g | return
    if ← g.assumptionCore then return
    unless ← tactic g (← `(tactic| omega)) do throwError "no"
  if done.isNone then leave g

/-- `∀ m', Wrote m p n m' → I m'`: writing there doesn't touch what `I` is about. -/
partial def stays (g : MVarId) : W Unit := do
  let (m', g) ← g.intro `m'
  let (w, g) ← g.intro `w
  g.withContext do
    let t ← instantiateMVars (← w.getType)
    let some hI ← findInv (t.getArg! 0) | leave g
    let goal ← invAt (mkFVar m')
    let rec go (now later pr : Expr) : W Expr := do
      let now := now.consumeMData.headBeta
      let later := later.consumeMData.headBeta
      if now == later then return pr
      if now.isAppOfArity ``And 2 then
        return mkApp4 (mkConst ``And.intro) later.appFn!.appArg! later.appArg!
          (← go now.appFn!.appArg! later.appFn!.appArg! (mkProj ``And 0 pr)) (← go now.appArg! later.appArg! (mkProj ``And 1 pr))
      if let .forallE n d b bi := now then
        let .forallE _ _ b' _ := later | failure
        return ← withLocalDecl n bi d fun x => do
          mkLambdaFVars #[x] (← go (b.instantiate1 x) (b'.instantiate1 x) (mkApp pr x))
      let rule? := match now.getAppFn.constName? with
        | some ``IntAt => some ``IntAt.wrote
        | some ``PtrAt => some ``PtrAt.wrote
        | some ``PtrRoom => some ``PtrRoom.wrote
        | _ => none
      if let some rule := rule? then
        let k := if now.isAppOf ``IntAt then now.getArg! 2 else mkNatLit 8
        let ap ← match ← proveApart (t.getArg! 1) (t.getArg! 2) (now.getArg! 1) k with
          | some ap => pure ap
          | none =>
            let ap ← mkFreshExprSyntheticOpaqueMVar (mkApp4 (mkConst ``Apart) (t.getArg! 1) (t.getArg! 2) (now.getArg! 1) k) `apart
            leave ap.mvarId!
            pure ap
        return ← mkAppM rule #[pr, mkFVar w, ap]
      if now.isAppOf ``There then return ← mkAppM ``Wrote.there #[mkFVar w, pr]
      if now.isAppOf ``Room then return ← mkAppM ``Wrote.room #[mkFVar w, pr]
      if now.isAppOf ``Eq then return ← mkAppM ``Wrote.keepStrict #[mkFVar w, pr]
      match ← unfoldDefinition? now, ← unfoldDefinition? later with
      | some now, some later => go now later pr
      | _, _ =>
        let rest ← mkFreshExprSyntheticOpaqueMVar later `keeps
        leave rest.mvarId!
        return rest
    g.assign (← go (← invAt (t.getArg! 0)) goal hI)

/-- `∀ k, … → ¬ bad.At k s`: this operation is not reported, or it can't fail in the reported way. -/
def harmless (g : MVarId) : W Unit := do
  let .forallE _ _ (.forallE _ d _ _) _ ← typeOf g | leave g
  let names := match d.getAppFn.constName? with
    | some ``ReadFails => some (``ReadFails.free, ``ReadFails.bounds)
    | some ``AccessFails => some (``WriteFails.free, ``WriteFails.bounds)
    | some ``CopyFails => some (``CopyFails.free, ``CopyFails.bounds)
    | some ``FillFails => some (``FillFails.free, ``FillFails.bounds)
    | _ => none
  let some (free, bounds) := names | leave g
  let s ← Meta.saveState
  let isFreeGoal (s : MVarId) : W Bool := do
    let t ← typeOf s
    let e := t.appFn!.appArg!
    if ← isFree (e.getArg! 1) (e.getArg! 2) then s.assign rfl; return true else return false
  let [h] ← g.apply (mkConst free) | throwError "walk: {free}"
  if ← isFreeGoal h then return
  s.restore
  for h in ← g.apply (mkConst bounds) do
    let t ← typeOf h
    if t.isAppOf ``Eq && (t.find? (·.isConstOf ``Bad.free)).isSome then
      unless ← isFreeGoal h do leave h
    else match ← enter h .anonymous with
      | some h => side h
      | none => pure ()

partial def conclusion : Expr → Expr
  | .forallE _ _ b _ => conclusion b
  | .mdata _ e => conclusion e
  | e => e

/-- Settle the side conditions of a rule, and return the goals for the rest of the model. -/
def settle (gs : List MVarId) (val : Name) (pr? : Option Expr := none) : W (List MVarId) := do
  let mut later := []
  let mut have? := pr?
  for s in gs do
    if ← s.isAssigned then continue
    let t ← typeOf s
    if let some e := have? then
      if ← isProp t then
        s.assign e
        have? := none
        continue
    if t.isAppOfArity ``Eq 3 && t.appFn!.appArg!.isAppOf ``Ptr.plus then
      let r ← normExpr t.appFn!.appArg!
      discard <| isDefEq t.appArg! r.expr
      s.assign (← r.getProof)
    else if t.isAppOfArity ``Eq 3 && t.appFn!.appArg!.isAppOf ``Array.size then
      let (n, h) ← sizeOf t.appFn!.appArg!.appArg!.appArg!
      discard <| isDefEq t.appArg! n
      s.assign h
    else later := later ++ [s]
  let mut next := []
  for s in later do
    if ← s.isAssigned then continue
    let t ← typeOf s
    if !(← isProp t) then continue
    let c := conclusion t
    if c.isAppOf ``Safe then
      if let some s ← enter s val then next := next ++ [s]
    else if c.isAppOf ``Not && c.appArg!.isAppOf ``Bad.At then harmless s
    else if t.isForall then stays s
    else if t.isAppOf ``Eq && t.appFn!.appArg!.isAppOf ``Bad.free then
      let e := t.appFn!.appArg!
      if ← isFree (e.getArg! 1) (e.getArg! 2) then s.assign rfl else leave s
    else if t.isAppOf ``Eq && t.appFn!.appArg!.isAppOf ``Bad.clear then
      if ← isClear (t.appFn!.appArg!.getArg! 1) then s.assign rfl else leave s
    else side s
  return next

/-- Apply one rule. -/
def rule (g : MVarId) (r : Expr) (val : Name) (pr? : Option Expr := none) : W (List MVarId) := g.withContext do
  settle (← g.apply r) val pr?

def table : Std.HashMap Name Name := .ofList [
  (``loadInt, ``Safe.loadInt), (``loadPtr, ``Safe.loadPtr), (``loadFp, ``Safe.loadFp), (``loadHeld, ``Safe.loadHeld),
  (``storeInt, ``Safe.storeInt), (``storePtr, ``Safe.storePtr), (``storeFp, ``Safe.storeFp), (``storeHeld, ``Safe.storeHeld),
  (``ptrIndex, ``Safe.ptrIndex), (``ptrAdd, ``Safe.ptrAdd), (``ptrAddRaw, ``Safe.ptrAddRaw), (``ptrField, ``Safe.ptrField),
  (``checkRef, ``Safe.checkRef), (``ptrDiff, ``Safe.ptrDiff), (``ptrRel, ``Safe.ptrRel), (``ptrEq, ``Safe.ptrEq),
  (``addS, ``Safe.addS), (``subS, ``Safe.subS), (``mulS, ``Safe.mulS), (``fpToSigned, ``Safe.fpToSigned),
  (``checkBool, ``Safe.checkBool), (``alloca, ``Safe.alloca), (``lifetimeStart, ``Safe.lifetimeStart),
  (``lifetimeEnd, ``Safe.lifetimeEnd), (``Libc.memcpy, ``Safe.memcpy), (``Libc.memmove, ``Safe.memmove),
  (``Libc.memset, ``Safe.memset), (``guardUB, ``Safe.guardUB), (``M.ub, ``Safe.ub_bind), (``M.stuck, ``Safe.stuck_bind),
  (``M.aborted, ``Safe.aborted_bind), (``M.outOfFuel, ``Safe.outOfFuel_bind), (``M.throwPtr, ``Safe.throwPtr_bind),
  (``Libc.throwStd, ``Safe.throwStd_bind), (``Ext.call, ``Safe.extCall), (``Ext.int, ``Safe.extInt), (``Ext.fp, ``Safe.extFp),
  (``Ext.bool, ``Safe.extBool), (``Ext.ptr, ``Safe.extPtr), (``Ext.unit, ``Safe.extUnit), (``Ext.pair, ``Safe.extPair),
  (``Ext.through, ``Safe.through), (``Libc.alloc, ``Safe.alloc), (``Libc.malloc, ``Safe.malloc), (``Libc.opNew, ``Safe.opNew),
  (``Libc.release, ``Safe.release), (``liftFault, ``Safe.liftFault), (``readBytes, ``Safe.readBytes), (``writeBytes, ``Safe.writeBytes),
  (``Pure.pure, ``Safe.pure_bind), (``Bind.bind, ``Safe.assoc), (``ite, ``Safe.ite_bind)]

/-! ### Calls and join points -/

def isModel (c : Name) : Bool := c.getRoot == `Model

/-- The number of operations of a function without branches, or 1000. -/
partial def cost (c : Name) (depth : Nat := 0) : W Nat := do
  let memo := (← read).small
  if let some n := (← memo.get)[c]? then return n
  let some v := (← getConstInfo c).value? | return 1000
  let mut n := 0
  if depth > 4 then n := 1000
  else if (v.find? fun e => match e with
      | .const d _ => d == ``ite || d == ``M.loop || d == ``M.invoke || (isModel d && d != c && isMatcherCore' d)
      | _ => false).isSome then n := 1000
  else
    for d in calls v do
      if isModel d then n := n + (← cost d (depth + 1)) else n := n + 1
  memo.modify (·.insert c n)
  return n
where
  isMatcherCore' (d : Name) : Bool := match d with
    | .str _ s => s.startsWith "match_"
    | _ => false
  calls (e : Expr) : Array Name := Id.run do
    let mut out := #[]
    let mut todo := #[e]
    while !todo.isEmpty do
      let e := todo.back!
      todo := todo.pop
      match e with
      | .app .. =>
        if e.isAppOfArity ``Bind.bind 6 then
          todo := (todo.push (e.getArg! 4)).push (e.getArg! 5)
        else match e.getAppFn with
          | .const d _ => out := out.push d
          | _ => pure ()
      | .lam _ _ b _ => todo := todo.push b
      | .letE _ _ _ b _ => todo := todo.push b
      | .mdata _ b => todo := todo.push b
      | .const d _ => out := out.push d
      | _ => pure ()
    return out

/-- Operations after which memory can be different, or that repeat. -/
def changes : List Name := [``storeInt, ``storePtr, ``storeFp, ``storeHeld, ``writeBytes, ``alloca, ``lifetimeStart, ``lifetimeEnd,
  ``withFrame, ``M.loop, ``M.invoke, ``copyParam]

/-- A small function that leaves memory as it is. After such a call everything that was known still holds. -/
partial def readsOnly (c : Name) (depth : Nat := 0) : W Bool := do
  if depth > 4 then return false
  let some v := (← getConstInfo c).value? | return false
  for d in v.getUsedConstants do
    if changes.contains d || (``Ext).isPrefixOf d || (`CxxModel.Libc).isPrefixOf d then return false
    if isModel d && d != c && !(← isMatcher d) && !(← readsOnly d (depth + 1)) then return false
  return true

def within (lctx : LocalContext) (e : Expr) : Bool := !e.hasExprMVar && !e.hasAnyFVar fun f => !lctx.contains f

mutual

/-- Prove `∀ m, I m → Safe bad I x Q m` with no more than what was known at `fr`: arguments that are newer can be
anything. The result is remembered, so each part of a model is walked once. -/
partial def general (fr : Frame) (x Q : Expr) : W (Option Expr) := do
  let c ← read
  let args := x.getAppArgs
  let now ← getLCtx
  unless within fr.lctx Q do return none
  let new := args.filter (!within fr.lctx ·)
  let types ← new.mapM fun a => return (← instantiateMVars (← inferType a))
  unless types.all (within fr.lctx) do return none
  let names := new.map fun a => match a with
    | .fvar f => (now.find? f).map (·.userName) |>.getD `x
    | _ => `x
  let decls := (names.zip types).map fun (n, t) => (n, fun _ => pure t)
  let pr? ← withLCtx fr.lctx fr.insts do
    let stmt ← withLocalDeclsD decls fun xs => do
      let mut j := 0
      let mut args' := #[]
      for a in args do
        if within fr.lctx a then args' := args'.push a
        else
          args' := args'.push xs[j]!
          j := j + 1
      let x' := mkAppN x.getAppFn args'
      let body ← withLocalDeclD `m (mkConst ``Mem) fun m => do
        let ty := (← inferType x').getAppArgs.back!
        mkForallFVars #[m] (← mkArrow (← invAt m) (mkAppN (mkConst ``Safe) #[ty, c.bad, c.inv, x', Q, m]))
      mkForallFVars xs body
    if let some r := (← fr.known.get)[stmt]? then return r
    let mv ← mkFreshExprSyntheticOpaqueMVar stmt
    let done ← attempt <| withReader (fun c => { c with depth := 0 }) do
      let some g ← enter mv.mvarId! .anonymous | return
      -- walk the part itself, not again its general statement
      let g ← unfoldPart g
      walk g
    let r ← if done.isSome then pure (some (← instantiateMVars mv)) else pure none
    fr.known.modify (·.insert stmt r)
    return r
  let some pr := pr? | return none
  unless within now pr do return none
  return some (mkAppN pr new)

partial def unfoldPart (g : MVarId) : W MVarId := g.withContext do
  let t ← typeOf g
  let x := t.getArg! 3
  let some x' ← delta? x | throwError "walk: no definition{indentExpr x}"
  restate g (mkAppN t.getAppFn (t.getAppArgs.set! 3 x'.headBeta))
where
  delta? (x : Expr) : MetaM (Option Expr) := do
    let .const c us := x.getAppFn | return none
    let some v := (← getConstInfo c).value? | return none
    return some ((v.instantiateLevelParams (← getConstInfo c).levelParams us).beta x.getAppArgs)

/-- Go into a call with everything that is known. -/
partial def inline (g : MVarId) : W (List MVarId) := g.withContext do
  let [g] ← g.apply (mkConst ``Safe.bind) | throwError "walk: Safe.bind"
  g.withContext do
    pushFrame ((← typeOf g).getArg! 4)
    return [← unfoldPart g]

partial def call (g : MVarId) (y : Expr) (val : Name) : W (List MVarId) := g.withContext do
  let c := y.getAppFn.constName!
  for (n, l) in (← read).lemmas do
    if n == c then
      let gs ← g.apply (mkConst ``Safe.use)
      let mut next := []
      for s in gs do
        if ← s.isAssigned then continue
        let t ← typeOf s
        unless ← isProp t do continue
        if t.isForall then next := next ++ [s]
        else for u in ← s.apply l do
          if ← u.isAssigned then continue
          if ← isProp (← typeOf u) then side u
      return ← next.filterMapM fun s => enter s val
  let n ← cost c
  let σ := (← inferType y).getAppArgs.back!
  if n ≤ (if (← read).fast then 3 else 14) || (← readsOnly c) then return ← inline g
  let some any := (← get).frames[0]? | inline g
  match ← general any y (mkApp (mkConst ``Any) σ) with
  | some pr => rule g (mkConst ``Safe.call) val pr
  | none =>
    if n ≤ 14 then return ← inline g
    let gs ← g.apply (mkConst ``Safe.apart)
    let gs ← gs.filterM fun s => return !(← s.isAssigned) && (← isProp (← typeOf s))
    let [h, k] := gs | throwError "walk: Safe.apart"
    discard <| h.withContext do
      pushFrame (mkApp (mkConst ``Any) σ)
      inPlace h do return [← unfoldPart h]
    match ← enter k val with
    | some k => return [k]
    | none => return []

/-- Walk a part again with everything that is known here. This is limited, because it repeats work on every path. -/
partial def inPlace (g : MVarId) (act : W (List MVarId)) : W (List MVarId) := do
  if (← read).depth ≥ 2 then leave g; return []
  withReader (fun c => { c with depth := c.depth + 1 }) do
    for g in ← act do walk g
  return []

/-- A part of the same function. -/
partial def part (g : MVarId) (x Q m : Expr) : W (List MVarId) := g.withContext do
  let c := x.getAppFn.constName!
  if (← cost c) > 5 then
    let lctx ← getLCtx
    let steps ← x.getAppArgs.filterM fun a => return (← whnfR (← inferType a)).isForall && a.isFVar
    for fr in (← get).frames do
      if fr.post == Q && steps.all (within fr.lctx) && fr.lctx.decls.all fun d => d.all fun d => lctx.contains d.fvarId then
        if let some pr ← general fr x Q then
          if let some hI ← findInv m then
            g.assign (mkApp2 pr m hI)
            return []
        return ← inPlace g do return [← unfoldPart g]
  return [← unfoldPart g]

partial def loop (g : MVarId) (x : Expr) : W (List MVarId) := g.withContext do
  let body (r : Expr) (inv : Option Expr) : W Unit := do
    let gs ← g.apply r
    if let some inv := inv then
      for s in gs do
        let t ← typeOf s
        if t.isForall && !(← isProp t) then discard <| isDefEq (mkMVar s) inv
    for s in gs do
      if ← s.isAssigned then continue
      let t ← typeOf s
      if conclusion t |>.isAppOf ``Safe then
        let some s ← enter s .anonymous | continue
        s.withContext do pushFrame ((← typeOf s).getArg! 4)
        walk s
      else if ← isProp t then side s
  if (← attempt (body (mkConst ``Safe.loop_any [← mkFreshLevelMVar]) none)).isSome then return []
  -- a counter that starts at a value and grows
  let x0 := x.appArg!
  let σ ← whnfR (← inferType x0)
  if σ.isAppOf ``BitVec then
    let inv ← withLocalDeclD `x σ fun x => withLocalDeclD `m (mkConst ``Mem) fun m => do
      mkLambdaFVars #[x, m] (← mkAppM ``LE.le #[← mkAppM ``BitVec.toInt #[x0], ← mkAppM ``BitVec.toInt #[x]])
    if (← attempt (body (← mkConstWithFreshMVarLevels ``Safe.loop) (some inv))).isSome then return []
  leave g
  return []

partial def safe (g : MVarId) (t : Expr) : W (List MVarId) := g.withContext do
  let args := t.getAppArgs
  let x := args[3]!
  let put (x : Expr) := restate g (mkAppN t.getAppFn (args.set! 3 x))
  if x.isMData || x.isHeadBetaTarget then return [← put x.consumeMData.headBeta]
  if let .letE n ty v b _ := x then
    if small v then return [← put (b.instantiate1 v)]
    let r ← mkConstWithFreshMVarLevels ``Safe.given
    let (ms, _, t') ← forallMetaTelescope (← inferType r)
    let e := t'.getArg! 3
    unless (← isDefEq e.appFn! (.lam n ty b .default)) && (← isDefEq e.appArg! v) && (← isDefEq t' t) do
      throwError "walk: Safe.given"
    g.assign (mkAppN r ms)
    return ← settle [ms.back!.mvarId!] n
  match x.getAppFn with
  | .fvar _ =>
    -- the next iteration of a loop
    let some d ← findHyp fun h => h.isForall && (conclusion h).isAppOf ``Safe && ((conclusion h).getArg! 3).getAppFn == x.getAppFn
      | leave g; return []
    for s in ← g.apply d.toExpr do
      if ← s.isAssigned then continue
      if ← isProp (← typeOf s) then side s
    return []
  | .const c us =>
    if c == ``Bind.bind && x.getAppNumArgs == 6 then
      let y := x.getArg! 4
      let f := x.getArg! 5
      let putY (y : Expr) := put (mkAppN x.getAppFn (x.getAppArgs.set! 4 y))
      if y.isMData || y.isHeadBetaTarget then return [← putY y.consumeMData.headBeta]
      if let .letE _ _ v b _ := y then return [← putY (b.instantiate1 v)]
      let val := match f with
        | .lam n .. => if n.hasMacroScopes || n.isAnonymous then .anonymous else n
        | _ => .anonymous
      let .const c _ := y.getAppFn | leave g; return []
      if c == ``checkIndex then return ← index g y
      if let some r := table[c]? then return ← rule g (← mkConstWithFreshMVarLevels r) val
      if c == ``M.loop || c == ``withFrame || c == ``M.invoke then
        let [g] ← g.apply (mkConst ``Safe.bind) | throwError "walk: Safe.bind"
        g.withContext do pushFrame ((← typeOf g).getArg! 4)
        return [g]
      if isModel c then return ← call g y val
      if (← isMatcher c) then return ← split g
      let some y' ← unfoldDefinition? y | leave g; return []
      if y'.headBeta.isLambda then leave g; return []
      return [← putY y'.headBeta]
    if c == ``Pure.pure then
      let [h, q] ← g.apply (mkConst ``Safe.pure) | throwError "walk: Safe.pure"
      side h
      return [q]
    if c == ``ite then return ← rule g (mkConst ``Safe.ite) .anonymous
    if c == ``M.loop then return ← loop g x
    if c == ``withFrame then
      let gs ← rule g (mkConst ``Safe.withFrame) .anonymous
      for g in gs do g.withContext do pushFrame ((← typeOf g).getArg! 4)
      return gs
    if c == ``M.invoke then
      let gs ← rule g (mkConst ``Safe.invoke) .anonymous
      for g in gs do g.withContext do pushFrame ((← typeOf g).getArg! 4)
      return gs
    if isModel c && !(table.contains c) then
      if let .str _ s := c then
        if !s.startsWith "run" && !(← isMatcher c) then return ← part g x args[4]! args[5]!
    if (← isMatcher c) then return ← split g
    discard <| pure us
    g.apply (mkConst ``Safe.tail)
  | _ => leave g; return []
where
  small (v : Expr) : Bool := (count v 60) > 0
  count (v : Expr) (n : Nat) : Nat := if n == 0 then 0 else match v with
    | .app f a => count a (count f (n - 1))
    | .lam _ _ b _ => count b (n - 1)
    | .mdata _ b => count b n
    | _ => n - 1
  split (g : MVarId) : W (List MVarId) := do
    let r : Option (Option (List MVarId)) ← (observing? (splitTarget? g) : MetaM _)
    if let some (some gs) := r then return gs
    leave g
    return []

partial def index (g : MVarId) (y : Expr) : W (List MVarId) := do
  let s := y.getArg! 3
  if ← isFree s (toExpr' [``UB.indexOob]) then return ← rule g (mkConst ``Safe.checkIndex) .anonymous
  let past := (y.getArg! 2).isConstOf ``true
  rule g (mkConst (if past then ``Safe.checkIndex_past else ``Safe.checkIndex_here)) .anonymous
where
  toExpr' (ks : List Name) : Expr :=
    ks.foldr (fun k l => mkApp3 (mkConst ``List.cons [0]) (mkConst ``UB) (mkConst k) l) (mkApp (mkConst ``List.nil [0]) (mkConst ``UB))

partial def step (g : MVarId) : W (List MVarId) := g.withContext do
  let t ← typeOf g
  if t.isAppOf ``Safe then return ← safe g (← restateIfNeeded t)
  if t.isAppOf ``Any || t.isConstOf ``True then g.assign (mkConst ``True.intro); return []
  if t.isForall then
    match ← enter g .anonymous with
    | some g => return [g]
    | none => return []
  if t.isAppOf ``And then return ← g.apply (mkConst ``And.intro)
  side g
  return []
where restateIfNeeded (t : Expr) : W Expr := pure t

partial def walk (g : MVarId) : W Unit := do
  let mut todo := [g]
  while !todo.isEmpty do
    let g := todo.head!
    todo := todo.tail!
    if ← g.isAssigned then continue
    todo := (← step g) ++ todo

end

def normLemmas : Array Name := #[``bne_iff_ne, ``beq_iff_eq, ``Bool.not_eq_true', ``Bool.not_eq_true, ``Bool.not_eq_false',
  ``Bool.not_eq_false, ``Bool.and_eq_true, ``Bool.or_eq_true, ``decide_eq_true_eq, ``decide_eq_false_iff_not, ``bne_eq_false_iff_eq,
  ``beq_eq_false_iff_ne, ``bv_eq, ``bv_ult, ``bv_ule, ``bv_ult', ``bv_ule', ``bv_slt, ``bv_sle, ``bv_slt', ``bv_sle', ``bv_zext,
  ``BitVec.toInt_signExtend_of_le, ``BitVec.toNat_ofNat, ``ptr_null, ``ptr_null', ``Ptr.plus_loc, ``Ptr.plus_null, ``Ptr.plus_plus,
  ``Int.zero_add, ``Int.add_zero, ``Int.mul_zero, ``Int.zero_mul, ``Int.mul_one, ``Int.cast_ofNat_Int, ``ne_eq, ``not_true_eq_false,
  ``not_false_eq_true, ``and_true, ``true_and, ``and_false, ``false_and, ``or_true, ``true_or, ``or_false, ``false_or, ``eq_self,
  ``Nat.le_refl, ``Int.le_refl, ``reduceCtorEq]

syntax (name := walkTac) "walk" (" [" term,* "]")? : tactic

@[tactic walkTac] def evalWalk : Tactic := fun stx => do
  let ls ← match stx with
    | `(tactic| walk [$ls,*]) => pure ls.getElems
    | _ => pure #[]
  withMainContext do
    let lemmas ← ls.mapM fun l => do
      let e ← elabTerm l none
      let (_, _, t) ← forallMetaTelescopeReducing (← inferType e)
      unless t.isAppOf ``Safe do throwErrorAt l "walk: this isn't about `Safe`"
      let .const c _ := (t.getArg! 3).getAppFn | throwErrorAt l "walk: this isn't about a function"
      return (c, e)
    let mut thms : SimpTheorems := {}
    for l in normLemmas do
      if l == ``reduceCtorEq then continue
      thms ← thms.addConst l
    let norm ← Simp.mkContext (config := { maxSteps := 1000000 }) #[thms] (← getSimpCongrTheorems)
    let procs := #[← Simp.getSimprocs]
    let mut g ← getMainGoal
    repeat
      if (← typeOf g).isForall then g := (← g.intro1P).2 else break
    for d in ← g.withContext getLCtx do
      unless d.isImplementationDetail do g := ← g.replaceLocalDeclDefEq d.fvarId (← Core.betaReduce (← instantiateMVars d.type))
    g := ← g.replaceTargetDefEq (← Core.betaReduce (← instantiateMVars (← g.getType)))
    let (bad, inv, post) ← g.withContext do
      let t ← typeOf g
      unless t.isAppOf ``Safe do throwError "walk: the goal isn't `Safe …`{indentExpr t}"
      return (t.getArg! 1, t.getArg! 2, t.getArg! 4)
    let (places, kinds) ← g.withContext do
      let b ← whnf bad
      let (``Bad.mk, #[ps, ks]) := b.getAppFnArgs | throwError "walk: `bad` isn't concrete"
      let read : MetaM (List (String × Nat) × List Name) := do
        return (← (← elems ps).mapM fun e => readSite e, ← (← elems ks).mapM fun e => readKind e)
      read
    let small ← IO.mkRef {}
    let ctx : Context := { bad, inv, places, kinds, lemmas, norm, procs, small }
    let go : W Unit := do
      let mut g := g
      for d in ← g.withContext getLCtx do
        if d.isImplementationDetail then continue
        let t ← instantiateMVars d.type
        unless ← g.withContext (isProp t) do continue
        if t.isForall || silent.contains (t.getAppFn.constName?.getD .anonymous) || (t.find? (·.isConstOf ``Mem)).isSome
          || (t.find? (·.isConstOf ``Mem.dyn)).isSome then continue
        if (t.find? fun e => e.isConstOf ``BitVec || e.isConstOf ``Int).isNone then continue
        let some g' ← normHyp g d.fvarId | return
        g := g'
      g.withContext do
        pushFrame (mkConst ``Any)
        pushFrame post
      walk g
    let run (ctx : Context) := withTheReader Core.Context (fun c => { c with maxHeartbeats := 0, maxRecDepth := 1000000 })
      ((go.run ctx).run {})
    let s ← Meta.saveState
    let quick ← try discard <| run { ctx with fast := true, strict := true }; pure true
      catch _ => s.restore; pure false
    if quick then return ← replaceMainGoal []
    let (_, st) ← run ctx
    let left ← st.left.filterM fun g => return !(← g.isAssigned)
    replaceMainGoal left.toList

end Walk
end CxxModel
