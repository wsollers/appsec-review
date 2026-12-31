import AppsecReviewProof.Objects.Rules
import AppsecReviewProof.Objects.Store
/-! What stand-ins need to show that their answers are the described ones. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace CxxObjects.Store
open CxxModel CxxObjects
variable {n k : Nat}

theorem put_kept (m : Mem) (p : Ptr) (free : List Nat) (kind c : Nat) (table : List Byte) (hn : 3 ≤ n)
    (hr : room m p n k = true) (hf : (⟨free, []⟩ : Owns).has p = false) :
    put n m p free kind c table = { grown (privately (taken m (put n m p free kind c table) p n)
      (put n m p free kind c table) ⟨free, []⟩) (put n m p free kind c table) with
      calls := (put n m p free kind c table).calls } := by
  have hlen := length_bytes ⟨m.dyn.size + 1, c, 2, kind⟩ n hn
  have h := change_kept m p ((⟨m.dyn.size + 1, c, 2, kind⟩ : Head).bytes n) free
    #[{ kind := .new, data := #[] }, { kind := .new, data :=
      ((List.replicate c ((⟨m.dyn.size, 0, 1, 0⟩ : Head).bytes n)).flatten ++ table).toArray }] k (by rw [hlen]; exact hr) hf
  simp only [hlen] at h
  exact h

theorem change_size (m : Mem) (p : Ptr) (xs : List Byte) (bs : List Nat) : (change m p xs bs #[]).dyn.size = m.dyn.size := by
  cases p with
  | null => rfl
  | loc b i => simp [change, write_dyn_size]

theorem ended_kept (m : Mem) (p : Ptr) (xs : List Byte) (bs : List Nat) (hl : xs.length = n)
    (hr : room m p n k = true) (hf : (⟨bs, []⟩ : Owns).has p = false) :
    change m p xs bs #[] = { privately (taken m (change m p xs bs #[]) p n) (change m p xs bs #[]) ⟨bs, []⟩ with
      calls := (change m p xs bs #[]).calls } := by
  have h := change_kept m p xs bs #[] k (by rw [hl]; exact hr) hf
  simp only [hl] at h
  have hs : (change m p xs bs #[]).dyn.size ≤
      (privately (taken m (change m p xs bs #[]) p n) (change m p xs bs #[]) ⟨bs, []⟩).dyn.size := by
    rw [change_size]
    have : (taken m (change m p xs bs #[]) p n).dyn.size = m.dyn.size := by
      cases p with
      | null => rfl
      | loc b i => exact write_dyn_size m b _ _
    simp [privately, this]
  rw [grown_none hs] at h
  exact h

theorem owned_valid {d : Nat} {m : Mem} {p : Ptr} {bs : List Nat} (h : owned n k d m p = some bs) :
    stored n k m p = some ⟨bs, []⟩ := by
  cases d with
  | zero => simp [owned] at h
  | succ d =>
    obtain ⟨hd, x, hh, -, -, he, -⟩ := owned_iff.mp h
    exact valid_iff.mpr ⟨hd, bs, hh, by rw [he]; exact h, rfl⟩

/-- An element of a stored object is a stored object in its private memory. -/
theorem valid_elem {m : Mem} {p : Ptr} {o : Owns} (h : stored n k m p = some o) {i : Nat}
    (hi : i < (data (n := n) m p).1.count) : ∃ r, stored n k m (elem n (data (n := n) m p).1.block i) = some r ∧
      o.has (elem n (data (n := n) m p).1.block i) = true ∧ ∀ b ∈ r.blocks, b ∈ o.blocks := by
  obtain ⟨hd, bs, hh, ho, rfl⟩ := valid_iff.mp h
  have hdata : (data (n := n) m p).1 = hd := by simp [data, hh]
  rw [hdata] at hi ⊢
  cases e : hd.depth with
  | zero => rw [e] at ho; simp [owned] at ho
  | succ d =>
    rw [e] at ho
    obtain ⟨hd', x, hh', -, -, -, -, -, kids, rfl, -⟩ := owned_iff.mp ho
    rw [hh] at hh'
    cases hh'
    obtain ⟨cs, hcs⟩ := Option.isSome_iff_exists.mp (kids i hi)
    refine ⟨_, owned_valid hcs, by simp [Owns.has, elem], fun b hb => ?_⟩
    exact List.mem_cons_of_mem _ (List.mem_flatMap.mpr ⟨i, List.mem_range.mpr hi, by rw [hcs]; exact hb⟩)

/-- The table of keys of an object. -/
def table (n : Nat) (m : Mem) (p : Ptr) : List Byte :=
  (data (n := n) m p).2.drop (n * (data (n := n) m p).1.count)

theorem put_table {n k : Nat} (m : Mem) (p : Ptr) (free : List Nat) (kind c : Nat) (t : List Byte) (hn : 3 ≤ n)
    (h : data (n := n) (put n m p free kind c t) p = (⟨m.dyn.size + 1, c, 2, kind⟩,
      (List.replicate c ((⟨m.dyn.size, 0, 1, 0⟩ : Head).bytes n)).flatten ++ t)) : table n (put n m p free kind c t) p = t := by
  rw [table, h]
  apply List.drop_left'
  simp [length_bytes _ n hn, Nat.mul_comm]

/-- Where the table puts the key `t`, or `c` if it has none. -/
def search (c t : Nat) : List Byte → Nat
  | .frag (.loc _ i) k :: rest => if k = t then i.toNat else search c t rest
  | _ => c

def entry (r : Nat × Nat) : Byte := .frag (.loc (.dyn 0) (r.2 : Nat)) r.1

theorem search_entry (c : Nat) (ks : List (Nat × Nat)) (h : (ks.map Prod.fst).Nodup) (r : Nat × Nat) (hr : r ∈ ks) :
    search c r.1 (ks.map entry) = r.2 := by
  induction ks with
  | nil => cases hr
  | cons s rest ih =>
    simp only [List.map_cons, List.nodup_cons] at h
    simp only [List.map_cons, entry, search]
    rcases List.mem_cons.mp hr with rfl | hr
    · simp
    · have : s.1 ≠ r.1 := fun e => h.1 (by rw [e]; exact List.mem_map_of_mem hr)
      rw [ite_eq_right this]
      exact ih h.2 hr

/-- The element a position names: the allocation and the index. -/
def first : List Byte → Option (Nat × Int)
  | .frag (.loc (.dyn b) i) _ :: _ => some (b, i)
  | _ => none

/-- A position is a pointer with the index of an element. Positions of other objects are past the end. -/
def spot (h : Head) (bs : List Byte) : Nat :=
  match first bs with
  | some (b, i) => if b = h.block ∧ 0 ≤ i then i.toNat else h.count + 1
  | none => h.count + 1

theorem spot_ptr (h : Head) (i : Nat) : spot h (ptrBytes (.loc (.dyn h.block) (i : Nat))) = i := by
  have : first (ptrBytes (.loc (.dyn h.block) (i : Nat))) = some (h.block, (i : Int)) := rfl
  simp [spot, this]

theorem spot_first {h : Head} {bs : List Byte} (hs : spot h bs ≤ h.count) :
    first bs = some (h.block, (spot h bs : Int)) := by
  unfold spot at hs ⊢
  cases e : first bs with
  | none =>
    rw [e] at hs
    change h.count + 1 ≤ h.count at hs
    omega
  | some r =>
    obtain ⟨b, i⟩ := r
    rw [e] at hs
    simp only at hs ⊢
    split at hs
    · next c => rw [ite_eq_left c, c.1, Int.toNat_of_nonneg c.2]
    · omega

end CxxObjects.Store
