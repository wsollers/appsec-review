import AppsecReviewProof.Maps.Keys
import CxxProof.Calls
/-
The functions of libstdc++ behind `find` in a `std::map`, each written once for every type of key and value.

`X.run` is the text of a function as a model has it. The functions it calls and its `site` are parameters. `X.ok` proves the
rule about it from rules about the called functions. `shapes.py` reads this file: it looks for the shape of each function of
a model and writes the theorem that puts the parts together. Lean then checks that the function really has that shape.
-/

namespace CxxMaps.Shape
open CxxModel CxxProof CxxMaps

section
variable {m m' : Mem} {E : Ends} {b n fuel size : Nat} {c d e r r' : BlockId} {i j l : Int} {ns : List Nat} {x y : Ptr} {o o' : Option Nat}
  {K : Mem → BlockId → Int → Prop}

/- The rules. `K m d j` says that a key can be read at `d`, `j`. -/

/- A fact about a key stays true when nothing that was there changes. -/
def Stays (K : Mem → BlockId → Int → Prop) : Prop := ∀ ⦃m m' d j⦄, K m d j → Quiet m m' → K m' d j

/- From a node to its entry. -/
def Entry (f : Ptr → M Ptr) : Prop := ∀ ⦃m E b n⦄, Blk m (.dyn b) .new 16 n → 32 ≤ n →
  wp (f (start b)) (fun x m' => x = .loc (.dyn b) 32 ∧ Quiet m m') E m

/- From an entry to its key, which is where the entry is. -/
def Select (f : Ptr → Ptr → M Ptr) : Prop := ∀ ⦃m E t x⦄, wp (f t x) (fun y m' => y = x ∧ Quiet m m') E m

/- Compares two keys. -/
def Less (K : Mem → BlockId → Int → Prop) (f : Ptr → Ptr → Ptr → M Bool) : Prop := ∀ ⦃m E t d j e l⦄, K m d j → K m e l →
  wp (f t (.loc d j) (.loc e l)) (fun _ m' => Quiet m m') E m

/- Reads the link at offset `k` of a node. -/
def Child (k : Int) (f : Ptr → M Ptr) : Prop := ∀ ⦃m E b n x⦄, Blk m (.dyn b) .new 16 n → CxxObjects.pointer m (.loc (.dyn b) k) = some x →
  wp (f (start b)) (fun y m' => y = x ∧ Quiet m m') E m

/- Makes an iterator from a pointer to a node. -/
def Make (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E r x⦄, Blk m r .stack 8 8 →
  wp (f (.loc r 0) x) (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m

/- Reads the root. -/
def Root (f : Ptr → M Ptr) : Prop := ∀ ⦃m E size c i ns x⦄, nodes m size (.loc c i) = some ns →
  CxxObjects.pointer m (.loc c (i + 16)) = some x → wp (f (.loc c i)) (fun y m' => y = x ∧ Quiet m m') E m

/- `end()` -/
def End (f : Ptr → M Ptr) : Prop := ∀ ⦃m E size c i ns⦄, nodes m size (.loc c i) = some ns →
  wp (f (.loc c i)) (fun x m' => x = .loc c (i + 8) ∧ Quiet m m') E m

/- `==` of two iterators. -/
def Equal (f : Ptr → Ptr → M Bool) : Prop := ∀ ⦃m E size c i ns r r' o o'⦄, nodes m size (.loc c i) = some ns →
  (∀ b, o = some b → b ∈ ns) → (∀ b, o' = some b → b ∈ ns) → Blk m r .stack 8 8 → Blk m r' .stack 8 8 →
  Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o)) → Has m r' 0 (ptrBytes (startOr (.loc c (i + 8)) o')) →
  wp (f (.loc r 0) (.loc r' 0)) (fun x m' => x = decide (o = o') ∧ m' = m) E m

/- `!=` of two iterators. -/
def Differ (f : Ptr → Ptr → M Bool) : Prop := ∀ ⦃m E size c i ns r r' o o'⦄, nodes m size (.loc c i) = some ns →
  (∀ b, o = some b → b ∈ ns) → (∀ b, o' = some b → b ∈ ns) → Blk m r .stack 8 8 → Blk m r' .stack 8 8 →
  Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o)) → Has m r' 0 (ptrBytes (startOr (.loc c (i + 8)) o')) →
  wp (f (.loc r 0) (.loc r' 0)) (fun x m' => x = !decide (o = o') ∧ m' = m) E m

/- `*it` and `it->` -/
def Arrow (f : Ptr → M Ptr) : Prop := ∀ ⦃m E r b n⦄, Blk m r .stack 8 8 → Has m r 0 (ptrBytes (start b)) →
  Blk m (.dyn b) .new 16 n → 32 ≤ n → wp (f (.loc r 0)) (fun x m' => x = .loc (.dyn b) 32 ∧ Quiet m m') E m

/- Walks down from the node `x`. -/
def Lower (K : Mem → BlockId → Int → Prop) (f : Nat → Ptr → Ptr → Ptr → Ptr → M Ptr) : Prop :=
  ∀ ⦃m E fuel size t x ns c i d j⦄, (∀ b ∈ ns, K m (.dyn b) 32) → Sub m size x ns → K m d j → ns.length < fuel →
  wp (f fuel t x (.loc c i) (.loc d j)) (fun y m' => (∃ o, y = startOr (.loc c i) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m

/- `find` -/
def Find (K : Mem → BlockId → Int → Prop) (f : Nat → Ptr → Ptr → M Ptr) : Prop :=
  ∀ ⦃m E fuel size ns c i d j⦄, nodes m size (.loc c i) = some ns → (∀ b ∈ ns, K m (.dyn b) 32) → K m d j → ns.length < fuel →
  wp (f fuel (.loc c i) (.loc d j)) (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m

theorem node_wide (size : Nat) : 32 ≤ nodeSize size := by unfold nodeSize; omega

/- ## From a node to its key -/

def addr.run (_site : Nat → Site) (this_ : Ptr) : M Ptr := do
  pure this_

def Itself (f : Ptr → M Ptr) : Prop := ∀ ⦃m E x⦄, wp (f x) (fun y m' => y = x ∧ m' = m) E m

theorem addr.ok (site : Nat → Site) : Itself (addr.run site) := fun _ _ _ => ⟨rfl, rfl⟩

def buffer_ptr.run (_site : Nat → Site) (addr : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  let call : Ptr ← addr this_
  pure call

theorem buffer_ptr.ok (site : Nat → Site) {addr} (h1 : Itself addr) : Itself (buffer_ptr.run site addr) := by
  intro m E x
  unfold buffer_ptr.run
  cxx_step wp_imp (@h1 _ _ _) with y _ ⟨rfl, rfl⟩
  exact ⟨rfl, rfl⟩

def valptr.run (site : Nat → Site) (ptr : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  StdTree.checkElement this_ (site 0)
  let M_storage : Ptr ← ptrAdd this_ 32 (site 1)
  let call : Ptr ← ptr M_storage
  pure call

theorem valptr.ok (site : Nat → Site) {ptr} (h1 : Itself ptr) : Entry (valptr.run site ptr) := by
  intro m E b n hn hs
  unfold valptr.run
  cxx_step wp_checkElement
  cxx_step wp_ptrAdd hn
  cxx_step wp_imp (@h1 _ _ _) with y _ ⟨rfl, rfl⟩
  exact ⟨rfl, .refl _ _⟩

def select.run (_site : Nat → Site) (_this : Ptr) (x : Ptr) : M Ptr := do
  pure x

theorem select.ok (site : Nat → Site) : Select (select.run site) := fun _ _ _ _ => ⟨rfl, .refl _ _⟩

def key_of_node.run (site : Nat → Site) (valptr : Ptr → M Ptr) (select : Ptr → Ptr → M Ptr) (x : Ptr) : M Ptr :=
  withFrame do
    let ref_tmp : Ptr ← alloca 1 1
    lifetimeStart ref_tmp (site 0)
    checkRef x (site 1)
    let call : Ptr ← valptr x
    checkRef call (site 2)
    let call1 : Ptr ← select ref_tmp call
    lifetimeEnd ref_tmp (site 3)
    checkRef call1 (site 4)
    pure call1

theorem key_of_node.ok (site : Nat → Site) {valptr select} (h1 : Entry valptr) (h2 : Select select) :
    Entry (key_of_node.run site valptr select) := by
  intro m E b n hn hs
  unfold key_of_node.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_lifetimeStart hb.local with m2 hb s2
  have q : Quiet m m2 := quiet_then s1 s2
  cxx_keep q at hn
  cxx_step wp_checkRef
  cxx_step wp_imp (h1 hn hs) with x m3 ⟨rfl, s3⟩
  cxx_keep s3 at hb
  cxx_step wp_checkRef
  cxx_step wp_imp (@h2 _ _ _ _) with y m4 ⟨rfl, s4⟩
  cxx_keep s4 at hb
  cxx_step wp_lifetimeEnd hb.local with m5 _ s5
  cxx_step wp_checkRef
  have q : Quiet m m5 := quiet_then (quiet_then (quiet_then q s3) s4) s5
  exact ⟨rfl, q.pop⟩

def key_of_link.run (site : Nat → Site) (key : Ptr → M Ptr) (x : Ptr) : M Ptr := do
  let call : Ptr ← key x
  checkRef call (site 0)
  pure call

theorem key_of_link.ok (site : Nat → Site) {key} (h1 : Entry key) : Entry (key_of_link.run site key) := by
  intro m E b n hn hs
  unfold key_of_link.run
  cxx_step wp_imp (h1 hn hs) with x m1 ⟨rfl, q⟩
  cxx_step wp_checkRef
  exact ⟨rfl, q⟩

/- ## Comparing keys -/

def text_less.run (site : Nat → Site) (lhs : Ptr) (rhs : Ptr) : M Bool := do
  M.invoke (StdString.compareStr lhs rhs (site 0) : M (BitVec 32))
    (fun call => do
      pure (BitVec.slt call 0#32))
    (fun _exn => do
      Libc.terminate (site 1))

def TextLess (f : Ptr → Ptr → M Bool) : Prop := ∀ ⦃m E d j e l⦄, Readable m d j → Readable m e l →
  wp (f (.loc d j) (.loc e l)) (fun _ m' => Quiet m m') E m

theorem text_less.ok (site : Nat → Site) : TextLess (text_less.run site) := by
  intro m E d j e l h h'
  unfold text_less.run
  rw [wp_invoke]
  exact h.compare h' fun _ _ s => s

def less_text.run (_site : Nat → Site) (less : Ptr → Ptr → M Bool) (_this : Ptr) (x : Ptr) (y : Ptr) : M Bool := do
  let call : Bool ← less x y
  pure call

theorem less_text.ok (site : Nat → Site) {less} (h1 : TextLess less) : Less Readable (less_text.run site less) := by
  intro m E t d j e l h h'
  unfold less_text.run
  cxx_step wp_imp (h1 h h') with x m1 q
  exact q

theorem readable_stays : Stays Readable := fun _ _ _ _ h q => h.quiet q

def less_u32.run (site : Nat → Site) (_this : Ptr) (x : Ptr) (y : Ptr) : M Bool := do
  let x1 : BitVec 32 ← loadInt 4 x 4 (site 0)
  let x3 : BitVec 32 ← loadInt 4 y 4 (site 1)
  pure (BitVec.ult x1 x3)

theorem less_u32.ok (site : Nat → Site) : Less (Number 4) (less_u32.run site) := by
  intro m E t d j e l ⟨_, _, _, hb, _, _, hv⟩ ⟨_, _, _, hc, _, _, hw⟩
  unfold less_u32.run
  cxx_step wp_loadNum hb hv with v -
  cxx_step wp_loadNum hc hw with w -
  exact .refl _ _

def less_u64.run (site : Nat → Site) (_this : Ptr) (x : Ptr) (y : Ptr) : M Bool := do
  let x1 : BitVec 64 ← loadInt 8 x 8 (site 0)
  let x3 : BitVec 64 ← loadInt 8 y 8 (site 1)
  pure (BitVec.ult x1 x3)

theorem less_u64.ok (site : Nat → Site) : Less (Number 8) (less_u64.run site) := by
  intro m E t d j e l ⟨_, _, _, hb, _, _, hv⟩ ⟨_, _, _, hc, _, _, hw⟩
  unfold less_u64.run
  cxx_step wp_loadNum hb hv with v -
  cxx_step wp_loadNum hc hw with w -
  exact .refl _ _

def less_i32.run (site : Nat → Site) (_this : Ptr) (x : Ptr) (y : Ptr) : M Bool := do
  let x1 : BitVec 32 ← loadInt 4 x 4 (site 0)
  let x3 : BitVec 32 ← loadInt 4 y 4 (site 1)
  pure (BitVec.slt x1 x3)

theorem less_i32.ok (site : Nat → Site) : Less (Number 4) (less_i32.run site) := by
  intro m E t d j e l ⟨_, _, _, hb, _, _, hv⟩ ⟨_, _, _, hc, _, _, hw⟩
  unfold less_i32.run
  cxx_step wp_loadNum hb hv with v -
  cxx_step wp_loadNum hc hw with w -
  exact .refl _ _

def less_i64.run (site : Nat → Site) (_this : Ptr) (x : Ptr) (y : Ptr) : M Bool := do
  let x1 : BitVec 64 ← loadInt 8 x 8 (site 0)
  let x3 : BitVec 64 ← loadInt 8 y 8 (site 1)
  pure (BitVec.slt x1 x3)

theorem less_i64.ok (site : Nat → Site) : Less (Number 8) (less_i64.run site) := by
  intro m E t d j e l ⟨_, _, _, hb, _, _, hv⟩ ⟨_, _, _, hc, _, _, hw⟩
  unfold less_i64.run
  cxx_step wp_loadNum hb hv with v -
  cxx_step wp_loadNum hc hw with w -
  exact .refl _ _

theorem number_stays {k : Nat} : Stays (Number k) := fun _ _ _ _ h q => h.quiet q

/- ## Links -/

def left.run (site : Nat → Site) (x : Ptr) : M Ptr := do
  let M_left : Ptr ← ptrIndex x 16 (site 0)
  let x1 : Ptr ← loadPtr M_left 8 (site 1)
  pure x1

theorem left.ok (site : Nat → Site) : Child 16 (left.run site) := by
  intro m E b n x hn hx
  unfold left.run
  cxx_step wp_ptrIndex
  cxx_step wp_child hn hx
  exact ⟨rfl, .refl _ _⟩

def right.run (site : Nat → Site) (x : Ptr) : M Ptr := do
  let M_right : Ptr ← ptrIndex x 24 (site 0)
  let x1 : Ptr ← loadPtr M_right 8 (site 1)
  pure x1

theorem right.ok (site : Nat → Site) : Child 24 (right.run site) := by
  intro m E b n x hn hx
  unfold right.run
  cxx_step wp_ptrIndex
  cxx_step wp_child hn hx
  exact ⟨rfl, .refl _ _⟩

def make.run (site : Nat → Site) (this_ : Ptr) (x : Ptr) : M Unit := do
  storePtr this_ x 8 (site 0)
  pure ()

theorem make.ok (site : Nat → Site) : Make (make.run site) := by
  intro m E r x hb
  unfold make.run
  cxx_step wp_storePtr hb with m1 h1 s1
  exact ⟨h1, s1⟩

def root.run (site : Nat → Site) (this_ : Ptr) : M Ptr := do
  let add_ptr : Ptr ← ptrIndex this_ 8 (site 0)
  let M_parent : Ptr ← ptrField add_ptr 8 (site 1)
  let x0 : Ptr ← loadPtr M_parent 8 (site 2)
  pure x0

theorem root.ok (site : Nat → Site) : Root (root.run site) := by
  intro m E size c i ns x h hp
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold root.run
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  rw [show i + 8 + ((8 : Nat) : Int) = i + 16 by omega]
  cxx_step wp_pointer hp (header_aligned h (o := 16) (by decide))
  exact ⟨rfl, .refl _ _⟩

def root_of.run (_site : Nat → Site) (mbegin : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  let call : Ptr ← mbegin this_
  pure call

theorem root_of.ok (site : Nat → Site) {mbegin} (h1 : Root mbegin) : Root (root_of.run site mbegin) := by
  intro m E size c i ns x h hp
  unfold root_of.run
  cxx_step wp_imp (h1 h hp) with y m1 ⟨rfl, q⟩
  exact ⟨rfl, q⟩

/- ## `end()` and comparing iterators -/

def header.run (site : Nat → Site) (this_ : Ptr) : M Ptr := do
  let add_ptr : Ptr ← ptrAdd this_ 8 (site 0)
  pure add_ptr

theorem header.ok (site : Nat → Site) : End (header.run site) := by
  intro m E size c i ns h
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold header.run
  cxx_step wp_ptrAdd hc
  exact ⟨rfl, .refl _ _⟩

def tree_end.run (site : Nat → Site) (make : Ptr → Ptr → M Unit) (this_ : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    let add_ptr : Ptr ← ptrAdd this_ 8 (site 0)
    make retval add_ptr
    let x0 : Ptr ← loadPtr retval 8 (site 1)
    pure x0

theorem tree_end.ok (site : Nat → Site) {make} (h1 : Make make) : End (tree_end.run site make) := by
  intro m E size c i ns h
  obtain ⟨_, _, _, _, _, e, hc, h0, h2, _⟩ := map_block h
  cases e
  unfold tree_end.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_keep s1 at hc
  cxx_step wp_ptrAdd hc
  cxx_step wp_imp (h1 hb) with - m2 ⟨v, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m2 := quiet_then s1 s2
  exact ⟨rfl, q.pop⟩

def map_end.run (site : Nat → Site) (tree_end : Ptr → M Ptr) (this_ : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    let call : Ptr ← tree_end this_
    storePtr retval call 8 (site 0)
    let x0 : Ptr ← loadPtr retval 8 (site 1)
    pure x0

theorem map_end.ok (site : Nat → Site) {tree_end} (h1 : End tree_end) : End (map_end.run site tree_end) := by
  intro m E size c i ns h
  unfold map_end.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_imp (h1 (nodes_quiet h s1)) with x m2 ⟨rfl, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_storePtr hb with m3 v s3
  cxx_keep s3 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨rfl, q.pop⟩

theorem equal_at {Q : Bool → Mem → Prop} {s : Site} (h : nodes m size (.loc c i) = some ns) (ho : ∀ b, o = some b → b ∈ ns)
    (ho' : ∀ b, o' = some b → b ∈ ns) (q : Q (decide (o = o')) m) :
    wp (ptrEq (startOr (.loc c (i + 8)) o) (startOr (.loc c (i + 8)) o') s) Q E m := by
  cases o with
  | none =>
    cases o' with
    | none => exact CxxProof.wp_ptrEq (by simpa using q)
    | some b => exact wp_end_node h (ho' b rfl) q
  | some a =>
    cases o' with
    | none => exact wp_node_end h (ho a rfl) q
    | some b =>
      have e : decide (some a = some b) = (a == b) := by by_cases e : a = b <;> simp [e]
      exact wp_node_node h (ho a rfl) (ho' b rfl) (e ▸ q)

def equal.run (site : Nat → Site) (x : Ptr) (y : Ptr) : M Bool := do
  let x1 : Ptr ← loadPtr x 8 (site 0)
  let x3 : Ptr ← loadPtr y 8 (site 1)
  let cmp : Bool ← ptrEq x1 x3 (site 2)
  pure cmp

theorem equal.ok (site : Nat → Site) : Equal (equal.run site) := by
  intro m E size c i ns r r' o o' h ho ho' hb hb' v v'
  unfold equal.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_loadPtr hb' v'
  cxx_step equal_at h ho ho'
  exact ⟨rfl, rfl⟩

def differ.run (site : Nat → Site) (x : Ptr) (y : Ptr) : M Bool := do
  let x1 : Ptr ← loadPtr x 8 (site 0)
  let x3 : Ptr ← loadPtr y 8 (site 1)
  let cmp : Bool ← ptrEq x1 x3 (site 2)
  pure (!cmp)

theorem differ.ok (site : Nat → Site) : Differ (differ.run site) := by
  intro m E size c i ns r r' o o' h ho ho' hb hb' v v'
  unfold differ.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_loadPtr hb' v'
  cxx_step equal_at h ho ho'
  exact ⟨rfl, rfl⟩

def arrow.run (site : Nat → Site) (valptr : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  let x0 : Ptr ← loadPtr this_ 8 (site 0)
  checkRef x0 (site 1)
  let call : Ptr ← valptr x0
  pure call

theorem arrow.ok (site : Nat → Site) {valptr} (h1 : Entry valptr) : Arrow (arrow.run site valptr) := by
  intro m E r b n hb v hn hs
  unfold arrow.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  cxx_step wp_imp (h1 hn hs) with x m1 ⟨rfl, q⟩
  exact ⟨rfl, q⟩

def arrow_noexcept.run (site : Nat → Site) (valptr : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  let x0 : Ptr ← loadPtr this_ 8 (site 0)
  checkRef x0 (site 1)
  M.invoke (valptr x0 : M Ptr)
    (fun call => do
      pure call)
    (fun _exn => do
      Libc.terminate (site 2))

theorem arrow_noexcept.ok (site : Nat → Site) {valptr} (h1 : Entry valptr) : Arrow (arrow_noexcept.run site valptr) := by
  intro m E r b n hb v hn hs
  unfold arrow_noexcept.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  rw [wp_invoke]
  exact h1 hn hs

def star.run (site : Nat → Site) (valptr : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  let x0 : Ptr ← loadPtr this_ 8 (site 0)
  checkRef x0 (site 1)
  let call : Ptr ← valptr x0
  checkRef call (site 2)
  pure call

theorem star.ok (site : Nat → Site) {valptr} (h1 : Entry valptr) : Arrow (star.run site valptr) := by
  intro m E r b n hb v hn hs
  unfold star.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  cxx_step wp_imp (h1 hn hs) with x m1 ⟨rfl, q⟩
  cxx_step wp_checkRef
  exact ⟨rfl, q⟩

def star_noexcept.run (site : Nat → Site) (valptr : Ptr → M Ptr) (this_ : Ptr) : M Ptr := do
  let x0 : Ptr ← loadPtr this_ 8 (site 0)
  checkRef x0 (site 1)
  M.invoke (valptr x0 : M Ptr)
    (fun call => do
      checkRef call (site 2)
      pure call)
    (fun _exn => do
      Libc.terminate (site 3))

theorem star_noexcept.ok (site : Nat → Site) {valptr} (h1 : Entry valptr) : Arrow (star_noexcept.run site valptr) := by
  intro m E r b n hb v hn hs
  unfold star_noexcept.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  rw [wp_invoke]
  refine wp_imp (h1 hn hs) ?_
  rintro x m1 ⟨rfl, q⟩
  cxx_step wp_checkRef
  exact ⟨rfl, q⟩

/- ## `find` -/

def lower.loop_while_cond (site : Nat → Site) (key : Ptr → M Ptr) (less : Ptr → Ptr → Ptr → M Bool) (right : Ptr → M Ptr)
    (left : Ptr → M Ptr) (make : Ptr → Ptr → M Unit) (this_ : Ptr) (k : Ptr) (retval : Ptr)
    (loop_while_cond_next : (Ptr × Ptr) → M Ptr) : (Ptr × Ptr) → M Ptr :=
  fun (x_2, y_2) => do
    if (!(Ptr.isNull x_2)) then do
      let call : Ptr ← key x_2
      checkRef call (site 0)
      let call2 : Bool ← less this_ call k
      if call2 then do
        let call4 : Ptr ← right x_2
        loop_while_cond_next (call4, y_2)
      else do
        let call3 : Ptr ← left x_2
        loop_while_cond_next (call3, x_2)
    else do
      make retval y_2
      let x7 : Ptr ← loadPtr retval 8 (site 1)
      pure x7

def lower.run (site : Nat → Site) (key : Ptr → M Ptr) (less : Ptr → Ptr → Ptr → M Bool) (right : Ptr → M Ptr)
    (left : Ptr → M Ptr) (make : Ptr → Ptr → M Unit) (fuel : Nat) (this_ : Ptr) (x : Ptr) (y : Ptr) (k : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    M.loop (lower.loop_while_cond site key less right left make this_ k retval) fuel (x, y)

theorem lower.ok (site : Nat → Site) (keep : Stays K) {key less right left make} (h1 : Entry key) (h2 : Less K less)
    (h3 : Child 24 right) (h4 : Child 16 left) (h5 : Make make) : Lower K (lower.run site key less right left make) := by
  intro m E fuel size t x ns c i d j vals hx key0 hf
  unfold lower.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  refine wp_loop (fun k (s : Ptr × Ptr) m' => ∃ xs o, k = xs.length ∧ Sub m size s.1 xs ∧ (∀ b ∈ xs, b ∈ ns) ∧
    s.2 = startOr (.loc c i) o ∧ (∀ b, o = some b → b ∈ ns) ∧ Quiet m m' ∧ Blk m' r1 .stack 8 8)
    ?_ _ ns.length _ _ ?_ hf
  · rintro _ next ⟨x, y⟩ m' ⟨xs, o, rfl, hx, hs, ey, ho, q, b1⟩ ih
    unfold lower.loop_while_cond
    dsimp only at hx ey ⊢
    subst ey
    rcases hx.cases with ⟨rfl, rfl⟩ | ⟨b, l, r', ls, rs, rfl, rfl, hn, hl, hr', sl, sr⟩
    · refine wp_if (fun e => nomatch e) fun _ => ?_
      cxx_step wp_imp (h5 b1) with - m2 ⟨v, s2⟩
      cxx_keep s2 at b1
      cxx_step wp_loadPtr b1 v
      have q : Quiet m m2 := quiet_then q s2
      exact ⟨⟨o, rfl, ho⟩, q.pop⟩
    · have hm : b ∈ ns := hs b (by simp)
      refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
      cxx_step wp_imp (h1 (hn.same q) (node_wide size)) with w m2 ⟨rfl, s2⟩
      cxx_keep s2 at b1
      have q : Quiet m m2 := quiet_then q s2
      cxx_step wp_checkRef
      cxx_step wp_imp (h2 (keep (vals b hm) q) (keep key0 q)) with t m3 s3
      cxx_keep s3 at b1
      have q : Quiet m m3 := quiet_then q s3
      refine wp_if (fun _ => ?_) fun _ => ?_
      · cxx_step wp_imp (h3 (hn.same q) (pointer_quiet hr' q)) with y m4 ⟨rfl, s4⟩
        cxx_keep s4 at b1
        have q : Quiet m m4 := quiet_then q s4
        exact ih _ _ _ (by simp; omega) ⟨rs, o, rfl, sr, fun a ha => hs a (by simp [ha]), rfl, ho, q, b1⟩
      · cxx_step wp_imp (h4 (hn.same q) (pointer_quiet hl q)) with y m4 ⟨rfl, s4⟩
        cxx_keep s4 at b1
        have q : Quiet m m4 := quiet_then q s4
        exact ih _ _ _ (by simp <;> omega)
          ⟨ls, some b, rfl, sl, fun a ha => hs a (by simp [ha]), rfl, fun a ha => by cases ha; exact hm, q, b1⟩
  · exact ⟨ns, none, rfl, hx, fun _ h => h, rfl, nofun, s1, b1⟩

def tree_find.at_cond_end (site : Nat → Site) (ref_tmp : Ptr) (j : Ptr) (retval : Ptr) : M Ptr := do
  lifetimeEnd ref_tmp (site 0)
  lifetimeEnd j (site 1)
  let x3 : Ptr ← loadPtr retval 8 (site 2)
  pure x3

def tree_find.at_cond_true (site : Nat → Site) (tree_end : Ptr → M Ptr) (this_ : Ptr) (retval : Ptr) (ref_tmp : Ptr) (j : Ptr) :
    M Ptr := do
  let call9 : Ptr ← tree_end this_
  storePtr retval call9 8 (site 3)
  tree_find.at_cond_end site ref_tmp j retval

def tree_find.run (site : Nat → Site) (root : Ptr → M Ptr) (header : Ptr → M Ptr) (lower : Nat → Ptr → Ptr → Ptr → Ptr → M Ptr)
    (tree_end : Ptr → M Ptr) (equal : Ptr → Ptr → M Bool) (key : Ptr → M Ptr) (less : Ptr → Ptr → Ptr → M Bool)
    (fuel : Nat) (this_ : Ptr) (k : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    let j : Ptr ← alloca 8 8
    let ref_tmp : Ptr ← alloca 8 8
    lifetimeStart j (site 4)
    let call : Ptr ← root this_
    let call2 : Ptr ← header this_
    let call3 : Ptr ← lower fuel this_ call call2 k
    storePtr j call3 8 (site 5)
    lifetimeStart ref_tmp (site 6)
    let call4 : Ptr ← tree_end this_
    storePtr ref_tmp call4 8 (site 7)
    let call6 : Bool ← equal j ref_tmp
    if call6 then do
      tree_find.at_cond_true site tree_end this_ retval ref_tmp j
    else do
      let x2 : Ptr ← loadPtr j 8 (site 8)
      let call7 : Ptr ← key x2
      checkRef call7 (site 9)
      let call8 : Bool ← less this_ k call7
      if call8 then do
        tree_find.at_cond_true site tree_end this_ retval ref_tmp j
      else do
        Libc.memcpy retval j 8#64 none none (site 10)
        tree_find.at_cond_end site ref_tmp j retval

theorem tree_find.ok (site : Nat → Site) (keep : Stays K) {root header lower tree_end equal key less} (h1 : Root root)
    (h2 : End header) (h3 : Lower K lower) (h4 : End tree_end) (h5 : Equal equal) (h6 : Entry key) (h7 : Less K less) :
    Find K (tree_find.run site root header lower tree_end equal key less) := by
  intro m E fuel size ns c i d j h vals key0 hf
  unfold tree_find.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_lifetimeStart b2.local with m4 b2 s4
  cxx_keep s4 at b1 b3
  have q : Quiet m m4 := quiet_then (quiet_then (quiet_then s1 s2) s3) s4
  obtain ⟨x, hx, sub⟩ := root_sub (nodes_quiet h q)
  cxx_step wp_imp (h1 (nodes_quiet h q) hx) with x m5 ⟨rfl, s5⟩
  cxx_keep s5 at b1 b2 b3
  replace sub := sub.keep s5 fun _ _ _ _ _ => trivial
  have q : Quiet m m5 := quiet_then q s5
  cxx_step wp_imp (h2 (nodes_quiet h q)) with y m6 ⟨rfl, s6⟩
  cxx_keep s6 at b1 b2 b3
  replace sub := sub.keep s6 fun _ _ _ _ _ => trivial
  have q : Quiet m m6 := quiet_then q s6
  cxx_step wp_imp (h3 (fun b hb => keep (vals b hb) q) sub (keep key0 q) hf) with y m7 ⟨⟨o, rfl, ho⟩, s7⟩
  cxx_keep s7 at b1 b2 b3
  cxx_step wp_storePtr b2 with m8 v2 s8
  cxx_keep s8 at b1 b2 b3
  cxx_step wp_lifetimeStart b3.local with m9 b3 s9
  cxx_keep s9 at b1 b2 v2
  have q : Quiet m m9 := quiet_then (quiet_then (quiet_then q s7) s8) s9
  cxx_step wp_imp (h4 (nodes_quiet h q)) with y m10 ⟨rfl, s10⟩
  cxx_keep s10 at b1 b2 b3 v2
  cxx_step wp_storePtr b3 with m11 v3 s11
  cxx_keep s11 at b1 b2 b3 v2
  have q : Quiet m m11 := quiet_then (quiet_then q s10) s11
  have done : ∀ {m'} {o : Option Nat}, Quiet m m' → Blk m' r1 .stack 8 8 → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 →
      Has m' r1 0 (ptrBytes (startOr (.loc c (i + 8)) o)) → (∀ b, o = some b → b ∈ ns) →
      wp (tree_find.at_cond_end site (.loc r3 0) (.loc r2 0) (.loc r1 0)) (fun a m' =>
        (∃ o, a = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' o q b1 b2 b3 v1 ho
    unfold tree_find.at_cond_end
    cxx_step wp_lifetimeEnd b3.local with m2 _ s2
    cxx_keep s2 at b1 b2 v1
    cxx_step wp_lifetimeEnd b2.local with m3 _ s3
    cxx_keep s3 at b1 v1
    cxx_step wp_loadPtr b1 v1
    have q : Quiet m m3 := quiet_then (quiet_then q s2) s3
    exact ⟨⟨o, rfl, ho⟩, q.pop⟩
  have miss : ∀ {m'}, Quiet m m' → Blk m' r1 .stack 8 8 → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 →
      wp (tree_find.at_cond_true site tree_end (.loc c i) (.loc r1 0) (.loc r3 0) (.loc r2 0)) (fun a m' =>
        (∃ o, a = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' q b1 b2 b3
    unfold tree_find.at_cond_true
    cxx_step wp_imp (h4 (nodes_quiet h q)) with y m2 ⟨rfl, s2⟩
    cxx_keep s2 at b1 b2 b3
    cxx_step wp_storePtr b1 with m3 v1 s3
    cxx_keep s3 at b1 b2 b3
    exact done (o := none) (quiet_then (quiet_then q s2) s3) b1 b2 b3 v1 nofun
  cxx_step wp_imp (h5 (o' := none) (nodes_quiet h q) ho nofun b2 b3 v2 v3) with t _ ⟨rfl, rfl⟩
  refine wp_if (fun _ => miss q b1 b2 b3) fun e => ?_
  cases o with
  | none => exact absurd (by simp) e
  | some b =>
    have hm := ho b rfl
    cxx_step wp_loadPtr b2 v2
    cxx_step wp_imp (h6 (node_block (nodes_quiet h q) hm) (node_wide size)) with w m12 ⟨rfl, s12⟩
    cxx_keep s12 at b1 b2 b3 v2
    have q : Quiet m m12 := quiet_then q s12
    cxx_step wp_checkRef
    cxx_step wp_imp (h7 (keep key0 q) (keep (vals b hm) q)) with t m13 s13
    cxx_keep s13 at b1 b2 b3 v2
    have q : Quiet m m13 := quiet_then q s13
    refine wp_if (fun _ => miss q b1 b2 b3) fun _ => ?_
    cxx_step wp_memcpy b1 b2 with m14 c1 s14
    have v1 := c1.has v2 (by rw [length_ptrBytes]; decide)
    cxx_keep s14 at b1 b2 b3
    exact done (quiet_then q s14) b1 b2 b3 v1 ho

def map_find.run (site : Nat → Site) (tree_find : Nat → Ptr → Ptr → M Ptr) (fuel : Nat) (this_ : Ptr) (x : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    let call : Ptr ← tree_find fuel this_ x
    storePtr retval call 8 (site 0)
    let x1 : Ptr ← loadPtr retval 8 (site 1)
    pure x1

theorem map_find.ok (site : Nat → Site) (keep : Stays K) {tree_find} (h1 : Find K tree_find) :
    Find K (map_find.run site tree_find) := by
  intro m E fuel size ns c i d j h vals key0 hf
  unfold map_find.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_imp (h1 (nodes_quiet h s1) (fun b hb => keep (vals b hb) s1) (keep key0 s1) hf) with y m2 ⟨hy, s2⟩
  cxx_keep s2 at b1
  cxx_step wp_storePtr b1 with m3 v1 s3
  cxx_keep s3 at b1
  cxx_step wp_loadPtr b1 v1
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨hy, q.pop⟩

end

end CxxMaps.Shape
