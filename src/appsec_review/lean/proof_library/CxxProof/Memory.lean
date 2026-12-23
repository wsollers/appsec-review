import CxxProof.Frame

/-!
One rule for each operation on memory and pointers, for `cxx_step`: first the facts it needs, then the
names of what it gives for the rest of the function. Side conditions about ranges and alignment are closed
on their own when `omega` can do it. If not, give them as last arguments.
-/

namespace CxxProof
open CxxModel

/-- Moves facts to the memory after a step: `cxx_keep s at h1 h2` is `replace h1 := h1.same s` and so
on. Works for `Blk`, `Local`, `Has` and `Nums`. Also tells `omega` that the number of blocks did not
get smaller, which `cxx_side` needs to tell new blocks apart. -/
scoped syntax "cxx_keep " ident " at" (ppSpace colGt ident)+ : tactic
macro_rules
  | `(tactic| cxx_keep $s at $h) => `(tactic| (have := Same.size $s; replace $h := ($h).same $s))
  | `(tactic| cxx_keep $s at $h $hs*) => `(tactic| (replace $h := ($h).same $s; cxx_keep $s at $hs*))

variable {m : Mem} {b : BlockId} {o o' : Int} {K : Kind} {A n k al : Nat} {xs : List Byte} {E : Ends}

/-! ## Accesses -/

theorem access_ok (hb : Blk m b K A n) (h : 0 ≤ o ∧ o + k ≤ n)
    (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0) (hw : w = true → K.writable = true) :
    m.access (.loc b o) k al w = .ok (b, o.toNat) := by
  obtain ⟨bl, h1, h2, rfl, rfl, rfl⟩ := hb
  have e1 : (decide (al > 1) && !(bl.align % al == 0 && o % al == 0)) = false := by
    rcases ha with ha | ⟨ha, ho⟩
    · simp; omega
    · simp [ha, ho]
  have e2 : (decide (o < 0) || decide (o + k > bl.data.size)) = false := by simp; omega
  have e3 : (w && !bl.kind.writable) = false := by cases w <;> simp_all
  simp only [Mem.access, h1, h2, e1, e2, e3]; rfl

theorem readBytes_ok (hb : Blk m b K A n) (h : Has m b o xs) (hr : 0 ≤ o ∧ o + xs.length ≤ n)
    (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0) : readBytes (.loc b o) xs.length al s m = .ok xs m := by
  simp only [readBytes, access_ok hb hr ha (w := false) nofun]
  obtain ⟨bl, h1, _⟩ := hb
  rw [h.bytes h1 hr.1]

/-- Reads bytes as they are. -/
theorem wp_readBytes {Q} (hb : Blk m b K A n) (h : Has m b o' xs) (q : Q xs m)
    (e : o' = o ∧ xs.length = k := by cxx_side) (hr : 0 ≤ o ∧ o + k ≤ n := by cxx_side)
    (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side) : wp (readBytes (.loc b o) k al s) Q E m := by
  obtain ⟨rfl, rfl⟩ := e
  exact wp_of_ok (readBytes_ok hb h hr ha) q

theorem wp_writeBytes_ok {Q} (hb : Blk m b K A n)
    (q : ∀ m', Has m' b o xs → Same (outside b o xs.length) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + xs.length ≤ n) (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0) (hw : K.writable = true) :
    wp (writeBytes (.loc b o) al xs s) Q E m := by
  have e : writeBytes (.loc b o) al xs s m = .ok () (m.write b o.toNat xs) := by
    simp only [writeBytes, access_ok hb hr ha fun _ => hw]
  have eo : ((o.toNat : Nat) : Int) = o := by omega
  have h1 := has_write (o := o.toNat) (xs := xs) hb (by omega)
  have h2 := same_write m b o.toNat xs
  rw [eo] at h1 h2
  exact wp_of_ok e (q _ h1 h2)

/-- Writes bytes as they are. -/
theorem wp_writeBytes {Q} (hb : Blk m b K A n)
    (q : ∀ m', Has m' b o xs → Same (outside b o xs.length) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + xs.length ≤ n := by cxx_side) (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side)
    (hw : K.writable = true := by first | rfl | assumption) :
    wp (writeBytes (.loc b o) al xs s) Q E m := wp_writeBytes_ok hb q hr ha hw

/-- Reads a stored number whose value is known. -/
theorem wp_loadInt {v : BitVec (8 * k)} {Q} (hb : Blk m b K A n)
    (h : Has m b o' (leBytes k v)) (q : Q v m) (e : o' = o := by cxx_side)
    (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side) (hk : 0 < k := by omega) :
    wp (loadInt k (.loc b o) al s) Q E m := by
  subst e
  have hr := h.bound hb (fun x hx => by obtain ⟨u, rfl⟩ := leBytes_val x hx; nofun) (by rwa [length_leBytes])
  rw [length_leBytes] at hr
  rw [loadInt, wp_bind]
  refine wp_readBytes hb h ?_ ⟨rfl, length_leBytes⟩ hr ha
  rw [leNat_leBytes, Nat.mod_eq_of_lt v.isLt]
  show Q (BitVec.ofNat _ v.toNat) m
  rwa [BitVec.ofNat_toNat, BitVec.setWidth_eq]

/-- Reads a number of which only is known that it is initialized. The value gets a name and a fact, so
that a second read gives the same. -/
theorem wp_loadNum {k' : Nat} {Q} (hb : Blk m b K A n) (h : Nums m b o' k')
    (q : ∀ v : BitVec (8 * k), Has m b o (leBytes k v) → Q v m) (e : o' ≤ o ∧ o + k ≤ o' + k' := by cxx_side)
    (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side) (hk : 0 < k := by omega) :
    wp (loadInt k (.loc b o) al s) Q E m := by
  obtain ⟨v, hv⟩ := (h.sub e.1 e.2).value
  exact wp_loadInt hb hv (q v hv) rfl ha hk

/-- Reads a stored pointer. -/
theorem wp_loadPtr {Q} (hb : Blk m b K A n) (h : Has m b o' (ptrBytes p)) (q : Q p m)
    (e : o' = o := by cxx_side) (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side) :
    wp (loadPtr (.loc b o) al s) Q E m := by
  subst e
  have hr := h.bound hb ptrBytes_ne (by rw [length_ptrBytes]; omega)
  rw [length_ptrBytes] at hr
  rw [loadPtr, wp_bind]
  refine wp_readBytes hb h ?_ ⟨rfl, length_ptrBytes⟩ hr ha
  rw [decode_ptrBytes]; exact q

/-- Stores a number. -/
theorem wp_storeInt {v : BitVec (8 * k)} {Q} (hb : Blk m b K A n)
    (q : ∀ m', Has m' b o (leBytes k v) → Same (outside b o k) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + k ≤ n := by cxx_side) (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side)
    (hw : K.writable = true := by first | rfl | assumption) :
    wp (storeInt k (.loc b o) v al s) Q E m :=
  wp_writeBytes_ok hb (fun m' h1 h2 => q m' h1 (by rwa [length_leBytes] at h2)) (by rwa [length_leBytes]) ha hw

/-- Stores a pointer. -/
theorem wp_storePtr {Q} (hb : Blk m b K A n)
    (q : ∀ m', Has m' b o (ptrBytes p) → Same (outside b o 8) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + 8 ≤ n := by cxx_side) (ha : al ≤ 1 ∨ A % al = 0 ∧ o % al = 0 := by cxx_side)
    (hw : K.writable = true := by first | rfl | assumption) :
    wp (storePtr (.loc b o) p al s) Q E m :=
  wp_writeBytes_ok hb (fun m' h1 h2 => q m' h1 (by rwa [length_ptrBytes] at h2)) (by rwa [length_ptrBytes]) ha hw

/-! ## Local variables -/

/-- A new local variable. It is alive, and nothing is known about its bytes. -/
theorem wp_alloca {Q : Ptr → Mem → Prop}
    (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b .stack al n →
      Quiet m m' → Q (.loc b 0) m') : wp (alloca n al) Q E m := by
  have h := blk_push m (bl := { kind := .stack, align := al, data := Array.replicate n .undef }) rfl
  rw [show (Array.replicate n Byte.undef).size = n from Array.size_replicate] at h
  exact q (.dyn m.dyn.size) _ ⟨rfl, size_push ..⟩ h (same_push ..)

/-- The lifetime of a local variable begins. Its bytes are indeterminate afterwards. -/
theorem wp_lifetimeStart {Q} (h : Local m b A n)
    (q : ∀ m', Blk m' b .stack A n → Same (fun b' _ => b' ≠ b) m m' → Q () m') :
    wp (lifetimeStart (.loc b o) s) Q E m := by
  obtain ⟨bl, h1, h2, h3, h4⟩ := h
  exact q _ ⟨_, block_modify_self h1 _, rfl, h2, h3, by simp [h4]⟩ (same_modify ..)

/-- The lifetime of a local variable ends. -/
theorem wp_lifetimeEnd {Q} (h : Local m b A n)
    (q : ∀ m', Local m' b A n → Same (fun b' _ => b' ≠ b) m m' → Q () m') :
    wp (lifetimeEnd (.loc b o) s) Q E m := by
  obtain ⟨bl, h1, h2, h3, h4⟩ := h
  exact q _ ⟨_, block_modify_self h1 _, h2, h3, h4⟩ (same_modify ..)

/-! ## Pointers -/

/-- A pointer that stays in its object or right behind it. -/
theorem wp_ptrAdd {Q} (hb : Blk m b K A n) (q : Q (.loc b (o + d)) m)
    (h : 0 ≤ o + d ∧ o + d ≤ n := by cxx_side) : wp (ptrAdd (.loc b o) d s) Q E m := by
  obtain ⟨bl, h1, _, _, _, rfl⟩ := hb
  refine wp_of_ok ?_ q
  have : (m.strict && (decide (o + d < 0) || decide (o + d > bl.data.size))) = false := by
    cases m.strict <;> simp; omega
  simp only [ptrAdd, h1, this]; rfl

/-- The address of an element. The access that follows checks the range. -/
theorem wp_ptrIndex {Q} (q : Q (.loc b (o + d)) m) : wp (ptrIndex (.loc b o) d s) Q E m := q

theorem wp_ptrAddRaw {Q} (q : Q (.loc b (o + d)) m) : wp (ptrAddRaw (.loc b o) d s) Q E m := q

/-- The address of a member. -/
theorem wp_ptrField {d : Nat} {Q} (q : Q (.loc b (o + d)) m) (h : 0 ≤ o := by cxx_side) :
    wp (ptrField (.loc b o) d s) Q E m := by
  rw [ptrField, wp_ite, ite_eq_right (by omega)]; exact q

/-- An index into an array object. -/
theorem wp_checkIndex {i : Int} {Q} (q : Q () m) (h : 0 ≤ i ∧ i < n := by cxx_side) :
    wp (checkIndex i n false s) Q E m := by
  refine wp_of_ok ?_ q
  have : (m.strict && (decide (i < 0) || decide (i ≥ n))) = false := by cases m.strict <;> simp; omega
  simp only [checkIndex, Bool.false_eq_true, ite_false, this]

/-- An index into an array object that may also be the one behind the last element. -/
theorem wp_checkIndexEnd {i : Int} {Q} (q : Q () m) (h : 0 ≤ i ∧ i ≤ n := by cxx_side) :
    wp (checkIndex i n true s) Q E m := by
  refine wp_of_ok ?_ q
  have : (m.strict && (decide (i < 0) || decide (i > n))) = false := by cases m.strict <;> simp; omega
  simp only [checkIndex, ite_true, this, Bool.false_eq_true, ite_false]

/-- A reference that is not null. -/
theorem wp_checkRef {Q} (q : Q () m) : wp (checkRef (.loc b o) s) Q E m := q

/-- A stored `bool`. -/
theorem wp_checkBool {v : BitVec 8} (q : Q () m) (h : v.toNat < 2 := by cxx_side) : wp (checkBool v s) Q E m :=
  wp_guardUB (by simp; omega) q

/-- The distance of two pointers into one object. -/
theorem wp_ptrDiff {Q} (q : ∀ r, r = BitVec.ofInt 64 (i - j) →
      (-2 ^ 63 ≤ i - j ∧ i - j < 2 ^ 63 → r.toInt = i - j) → Q r m) :
    wp (ptrDiff (.loc b i) (.loc b j) s) Q E m := by
  simp only [ptrDiff, BEq.rfl, ite_true]
  refine q _ rfl fun h => ?_
  rw [BitVec.toInt_ofInt]; exact Int.bmod_eq_of_le (by omega) (by omega)

/-- An order comparison of two pointers into one object. -/
theorem wp_ptrRel {Q} (q : Q (r i j) m) : wp (ptrRel r (.loc b i) (.loc b j) s) Q E m := by
  simp only [ptrRel, BEq.rfl, ite_true]; exact q

/-- Equality of two pointers into one object. -/
theorem wp_ptrEq {Q} (q : Q (i == j) m) : wp (ptrEq (.loc b i) (.loc b j) s) Q E m :=
  wp_of_ok (by simp only [CxxModel.ptrEq, BEq.rfl, ite_true]) q

/-- Equality of a pointer with null. -/
theorem wp_ptrEq_null {Q} (q : Q p.isNull m) : wp (ptrEq p .null s) Q E m := by cases p <;> exact q

@[inherit_doc wp_ptrEq_null]
theorem wp_null_ptrEq {Q} (q : Q p.isNull m) : wp (ptrEq .null p s) Q E m := by cases p <;> exact q

end CxxProof
