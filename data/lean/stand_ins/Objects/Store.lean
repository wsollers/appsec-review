import AppsecReviewProof.Objects.Steps
/-! A stand-in for libraries of objects with contents. The first bytes of an object name its private
allocation, which holds its elements one after the other and then a table of keys. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace CxxObjects
open CxxModel

theorem object_live {m : Mem} {b : BlockId} {i : Int} {x : Block} (h : m.block? b = some x) (hl : x.live = true) :
    object m (.loc b i) = some (x, i) := by simp [object, h, hl]

theorem room_iff {m : Mem} {p : Ptr} {n k : Int} : room m p n k = true ↔ ∃ b i x, p = .loc b i ∧ m.block? b = some x ∧
    x.live = true ∧ x.kind.writable = true ∧ 0 ≤ n ∧ 0 ≤ i ∧ i + n ≤ x.data.size ∧ (x.align : Int) % k = 0 ∧ i % k = 0 := by
  cases p with
  | null => simp [room, writable, readable, object]
  | loc b i =>
    cases h : m.block? b with
    | none => simp [room, writable, readable, object, h]
    | some x =>
      cases hl : x.live with
      | false => simp [room, writable, readable, object, h, hl]
      | true =>
        simp only [room, writable, readable, aligned, object, h, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq,
          beq_iff_eq, Ptr.loc.injEq]
        constructor
        · rintro ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5, h6⟩
          exact ⟨b, i, x, ⟨rfl, rfl⟩, h, hl, h4, h1, h2, h3, h5, h6⟩
        · rintro ⟨c, j, y, ⟨rfl, rfl⟩, h', hl', h4, h1, h2, h3, h5, h6⟩
          rw [h] at h'
          cases h'
          exact ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5, h6⟩

theorem writeAt_in (d : Array Byte) (off : Nat) (xs : List Byte) (j : Nat) (hj : j < xs.length)
    (h : off + xs.length ≤ d.size) : (Mem.writeAt d off xs)[off + j]? = xs[j]? := by
  induction xs generalizing d off j with
  | nil => simp at hj
  | cons x xs ih =>
    simp only [List.length_cons] at hj h
    rw [Mem.writeAt]
    cases j with
    | zero => rw [Nat.add_zero, writeAt_get _ _ _ _ (by omega)]; simp [show off < d.size by omega]
    | succ j =>
      have := ih (d.setIfInBounds off x) (off + 1) j (by omega) (by simp; omega)
      rw [show off + (j + 1) = off + 1 + j by omega, this]; simp

theorem bytes_eq (m : Mem) (b : BlockId) (i : Int) (x : Block) (h : m.block? b = some x) (hl : x.live = true) (n : Int) :
    bytes m (.loc b i) n = (List.range n.toNat).map fun k => x.data.getD (i.toNat + k) .undef := by
  simp [bytes, object, h, hl]

theorem read_back (x : Block) (off : Nat) (xs : List Byte) (h : off + xs.length ≤ x.data.size) :
    ((List.range xs.length).map fun k => (Mem.writeAt x.data off xs).getD (off + k) .undef) = xs := by
  apply List.ext_getElem (by simp)
  intro j h1 h2
  simp only [List.getElem_map, List.getElem_range, Array.getD_eq_getD_getElem?]
  rw [writeAt_in _ _ _ _ h2 h]
  simp [h2]

/-- `m` with `xs` at `p`, the allocations `bs` released and `new` added. -/
def change (m : Mem) (p : Ptr) (xs : List Byte) (bs : List Nat) (new : Array Block) : Mem :=
  match p with
  | .null => m
  | .loc b i =>
    let w := m.write b i.toNat xs
    { w with dyn := (w.dyn.mapIdx fun j x => if j ∈ bs then { x with live := false } else x) ++ new }

theorem write_dyn_size (m : Mem) (b : BlockId) (i : Nat) (xs : List Byte) : (m.write b i xs).dyn.size = m.dyn.size := by
  cases b <;> simp [Mem.write, Mem.modifyBlock]

theorem change_new (m : Mem) (p : Ptr) (xs : List Byte) (bs : List Nat) (new : Array Block) (hp : p ≠ .null) (j : Nat) :
    (change m p xs bs new).dyn[m.dyn.size + j]? = new[j]? := by
  cases p with
  | null => exact absurd rfl hp
  | loc b i => simp [change, Array.getElem?_append, write_dyn_size]; omega

theorem change_block (m : Mem) (b : BlockId) (i : Int) (xs : List Byte) (bs : List Nat) (new : Array Block) (x : Block)
    (h : m.block? b = some x) (hb : ∀ n, b = .dyn n → n ∉ bs) :
    (change m (.loc b i) xs bs new).block? b = some { x with data := Mem.writeAt x.data i.toNat xs } := by
  have hw : (m.write b i.toNat xs).block? b = some { x with data := Mem.writeAt x.data i.toNat xs } := by
    rw [Mem.write, block_modify, h]; simp
  cases b with
  | dyn n =>
    simp only [Mem.block?] at hw ⊢
    have hn : n < (m.write (.dyn n) i.toNat xs).dyn.size := (Array.getElem?_eq_some_iff.mp hw).1
    rw [Array.getElem?_eq_getElem hn] at hw
    simp [change, Array.getElem?_append, hn, hb n rfl]
    exact Option.some.inj hw
  | glob g => exact hw
  | code f => simp [Mem.block?] at h

theorem change_bytes (m : Mem) (p : Ptr) (xs : List Byte) (bs : List Nat) (new : Array Block) (k : Int)
    (h : room m p xs.length k = true) (hb : (⟨bs, []⟩ : Owns).has p = false) :
    bytes (change m p xs bs new) p xs.length = xs ∧ room (change m p xs bs new) p xs.length k = true := by
  obtain ⟨b, i, x, rfl, hx, hl, hw, h1, h2, h3, h4, h5⟩ := room_iff.mp h
  have hc := change_block m b i xs bs new x hx fun n e => by subst e; simpa [Owns.has] using hb
  constructor
  · rw [bytes_eq _ _ _ _ hc hl]
    simp only [Int.toNat_natCast]
    exact read_back x i.toNat xs (by omega)
  · exact room_iff.mpr ⟨b, i, _, rfl, hc, hl, hw, h1, h2, by simp only [writeAt_size]; exact h3, h4, h5⟩

/-- What a described call may do to memory covers `change`. -/
theorem change_kept (m : Mem) (p : Ptr) (xs : List Byte) (bs : List Nat) (new : Array Block) (k : Int)
    (h : room m p xs.length k = true) (hb : (⟨bs, []⟩ : Owns).has p = false) :
    let a := change m p xs bs new
    a = { grown (privately (taken m a p xs.length) a ⟨bs, []⟩) a with calls := a.calls } := by
  intro a
  have hbytes := (change_bytes m p xs bs new k h hb).1
  obtain ⟨b, i, x, rfl, -⟩ := room_iff.mp h
  have ht : taken m a (.loc b i) xs.length = m.write b i.toNat xs := by
    show m.write b i.toNat (bytes a (.loc b i) xs.length) = _
    rw [hbytes]
  rw [ht]
  generalize hwm : m.write b i.toNat xs = w at *
  have ha : a = { w with dyn := (w.dyn.mapIdx fun j x => if j ∈ bs then { x with live := false } else x) ++ new } := by
    rw [← hwm]; rfl
  have hd : a.dyn = (w.dyn.mapIdx fun j x => if j ∈ bs then { x with live := false } else x) ++ new := by rw [ha]
  have hs : (w.dyn.mapIdx fun b x => if b ∈ bs then (⟨bs, []⟩ : Owns).keep b x (a.dyn.getD b x) else x) ++
      a.dyn.extract w.dyn.size a.dyn.size = a.dyn := by
    apply Array.ext_getElem?
    intro j
    by_cases hj : j < w.dyn.size
    · by_cases hm : j ∈ bs <;>
        simp [hd, Array.getElem?_append, hj, Array.getElem?_mapIdx, hm, Owns.keep, Array.getD_eq_getD_getElem?]
    · simp [hd, Array.getElem?_append, hj]
  have hs' : (privately w a ⟨bs, []⟩).dyn.size = w.dyn.size := by simp [privately]
  show a = { grown (privately w a ⟨bs, []⟩) a with calls := a.calls }
  have : (grown (privately w a ⟨bs, []⟩) a).dyn = a.dyn := by
    show (privately w a ⟨bs, []⟩).dyn ++ a.dyn.extract (privately w a ⟨bs, []⟩).dyn.size a.dyn.size = a.dyn
    rw [hs']; exact hs
  calc a = { w with dyn := a.dyn } := by rw [hd]; exact ha
    _ = { grown (privately w a ⟨bs, []⟩) a with calls := a.calls } := by
      rw [← this]
      have hc : a.calls = w.calls := by rw [ha]
      rw [hc]; rfl

namespace Store

structure Head where
  block : Nat
  count : Nat
  depth : Nat
  kind : Nat
deriving DecidableEq, Repr, Inhabited

def head (bs : List Byte) : Option Head :=
  match bs with
  | .frag (.loc (.dyn b) _) c :: .frag _ d :: .frag _ t :: _ => some ⟨b, c, d, t⟩
  | _ => none

def Head.bytes (h : Head) (n : Nat) : List Byte :=
  .frag (.loc (.dyn h.block) 0) h.count :: .frag .null h.depth :: .frag .null h.kind :: List.replicate (n - 3) (.val 0)

section
variable (n k : Nat)

def elem (b i : Nat) : Ptr := .loc (.dyn b) (n * i : Nat)

/-- What the object of depth `d` at `p` owns, if there is one. -/
def owned : Nat → Mem → Ptr → Option (List Nat)
  | 0, _, _ => none
  | d + 1, m, p =>
    match head (bytes m p n), room m p n k with
    | some h, true =>
      match m.dyn[h.block]? with
      | some x =>
        let kids := (List.range h.count).map fun i => owned d m (elem n h.block i)
        let all := h.block :: kids.flatMap (·.getD [])
        if h.depth = d + 1 ∧ x.live = true ∧ x.kind = .new ∧ (∀ o ∈ kids, o.isSome = true) ∧ (⟨all, []⟩ : Owns).has p = false
        then some all else none
      | none => none
    | _, _ => none

def stored (m : Mem) (p : Ptr) : Option Owns :=
  match head (bytes m p n) with
  | some h => (owned n k h.depth m p).map (⟨·, []⟩)
  | none => none

variable {n k}

theorem owned_iff {d : Nat} {m : Mem} {p : Ptr} {bs : List Nat} : owned n k (d + 1) m p = some bs ↔
    ∃ h x, head (bytes m p n) = some h ∧ room m p n k = true ∧ m.dyn[h.block]? = some x ∧ h.depth = d + 1 ∧
      x.live = true ∧ x.kind = .new ∧ (∀ i < h.count, (owned n k d m (elem n h.block i)).isSome = true) ∧
      bs = h.block :: (List.range h.count).flatMap (fun i => (owned n k d m (elem n h.block i)).getD []) ∧
      (⟨bs, []⟩ : Owns).has p = false := by
  rw [owned]
  cases hh : head (bytes m p n) with
  | none => simp
  | some h =>
    cases hr : room m p n k with
    | false => simp
    | true =>
      cases hx : m.dyn[h.block]? with
      | none => simp [hx]
      | some x =>
        simp only [hx, Option.some.injEq, List.flatMap_map, List.mem_map, List.mem_range, forall_exists_index, and_imp,
          forall_apply_eq_imp_iff₂]
        constructor
        · intro hs
          split at hs
          · next c =>
            obtain ⟨c1, c2, c3, c4, c5⟩ := c
            cases hs
            exact ⟨h, x, rfl, trivial, hx, c1, c2, c3, c4, rfl, c5⟩
          · cases hs
        · rintro ⟨h', x', rfl, -, hx', c1, c2, c3, c4, rfl, c5⟩
          rw [hx] at hx'
          cases hx'
          rw [ite_eq_left ⟨c1, c2, c3, c4, c5⟩]

theorem owned_live {d : Nat} {m : Mem} {p : Ptr} {bs : List Nat} (h : owned n k d m p = some bs) :
    ∀ b ∈ bs, ∃ x, m.dyn[b]? = some x ∧ x.live = true ∧ x.kind = .new := by
  induction d generalizing p bs with
  | zero => simp [owned] at h
  | succ d ih =>
    obtain ⟨h, x, -, -, hx, -, hl, hk, hkids, rfl, -⟩ := owned_iff.mp h
    intro b hb
    rcases List.mem_cons.mp hb with rfl | hb
    · exact ⟨x, hx, hl, hk⟩
    · obtain ⟨i, hi, hb⟩ := List.mem_flatMap.mp hb
      obtain ⟨cs, hcs⟩ := Option.isSome_iff_exists.mp (hkids i (List.mem_range.mp hi))
      rw [hcs] at hb
      exact ih hcs b hb

theorem object_same {m a : Mem} {b : Nat} (h : a.dyn[b]? = m.dyn[b]?) (i : Int) :
    object a (.loc (.dyn b) i) = object m (.loc (.dyn b) i) := by simp [object, Mem.block?, h]

theorem owned_same {d : Nat} {m a : Mem} {p : Ptr} {bs : List Nat} (h : owned n k d m p = some bs)
    (hr : room a p n k = true) (hb : bytes a p n = bytes m p n) (hs : ∀ b ∈ bs, a.dyn[b]? = m.dyn[b]?) :
    owned n k d a p = some bs := by
  induction d generalizing p bs with
  | zero => simp [owned] at h
  | succ d ih =>
    obtain ⟨h, x, hh, hr', hx, hd, hl, hk, hkids, hbs, hp⟩ := owned_iff.mp h
    have hin : h.block ∈ bs := by rw [hbs]; exact List.mem_cons_self
    have hB := hs _ hin
    have hkid : ∀ i < h.count, owned n k d a (elem n h.block i) = owned n k d m (elem n h.block i) := by
      intro i hi
      obtain ⟨cs, hcs⟩ := Option.isSome_iff_exists.mp (hkids i hi)
      rw [hcs]
      have ho := object_same hB ((n * i : Nat) : Int)
      refine ih hcs ?_ ?_ fun b hb => hs b ?_
      · have : room m (elem n h.block i) n k = true := by
          cases d with
          | zero => simp [owned] at hcs
          | succ d => obtain ⟨_, _, _, h', _⟩ := owned_iff.mp hcs; exact h'
        simpa only [room, writable, readable, aligned, elem, ho] using this
      · simp only [bytes, elem, ho]
      · rw [hbs]
        exact List.mem_cons_of_mem _ (List.mem_flatMap.mpr ⟨i, List.mem_range.mpr hi, by rw [hcs]; exact hb⟩)
    refine owned_iff.mpr ⟨h, x, hb ▸ hh, hr, hB ▸ hx, hd, hl, hk, fun i hi => by rw [hkid i hi]; exact hkids i hi, ?_, hp⟩
    rw [hbs]
    congr 1
    simp only [List.flatMap_def]
    congr 1
    exact List.map_congr_left fun i hi => by rw [hkid i (List.mem_range.mp hi)]

theorem valid_iff {m : Mem} {p : Ptr} {o : Owns} : stored n k m p = some o ↔
    ∃ h bs, head (bytes m p n) = some h ∧ owned n k h.depth m p = some bs ∧ o = ⟨bs, []⟩ := by
  unfold stored
  cases head (bytes m p n) with
  | none => simp
  | some h =>
    simp only [Option.map_eq_some_iff, Option.some.injEq]
    constructor
    · rintro ⟨bs, hb, rfl⟩
      exact ⟨h, bs, rfl, hb, rfl⟩
    · rintro ⟨h', bs, rfl, hb, rfl⟩
      exact ⟨bs, hb, rfl⟩

theorem valid_solid {m : Mem} {p : Ptr} {o : Owns} (h : stored n k m p = some o) : Solid m p n k o := by
  obtain ⟨e, bs, hh, ho, rfl⟩ := valid_iff.mp h
  cases hd : e.depth with
  | zero => rw [hd] at ho; simp [owned] at ho
  | succ d =>
    rw [hd] at ho
    obtain ⟨_, _, _, hr, _, _, _, _, _, _, hp⟩ := owned_iff.mp ho
    refine ⟨hr, hp, fun b hb => ?_⟩
    obtain ⟨x, h1, h2, h3⟩ := owned_live ho b hb
    exact ⟨x, h1, h2, .inl h3⟩

theorem mask_plain (bs : List Nat) (b : Nat) : (⟨bs, []⟩ : Owns).mask b = id := by
  funext x; simp [Owns.mask]

theorem held_same {m a : Mem} {bs : List Nat} (h : held a ⟨bs, []⟩ = held m ⟨bs, []⟩) : ∀ b ∈ bs, a.dyn[b]? = m.dyn[b]? := by
  have := List.map_inj_left.mp h
  intro b hb
  have := this b hb
  simpa [mask_plain] using this

/-- The table of keys in the allocation of an object, and the elements in front of it. -/
def data (m : Mem) (p : Ptr) : Head × List Byte :=
  match head (bytes m p n) with
  | some h => (h, ((m.dyn[h.block]?).map (·.data.toList)).getD [])
  | none => (default, [])

theorem valid_same {m a : Mem} {p : Ptr} {o : Owns} (h : stored n k m p = some o) (s : Same m a p n k o) :
    stored n k a p = some o ∧ data (n := n) a p = data (n := n) m p := by
  obtain ⟨hr, hb, hh⟩ := s
  obtain ⟨g, bs, hd, ho, rfl⟩ := valid_iff.mp h
  have hs := held_same hh
  refine ⟨valid_iff.mpr ⟨g, bs, hb ▸ hd, owned_same ho hr hb hs, rfl⟩, ?_⟩
  have : g.block ∈ bs := by
    cases e : g.depth with
    | zero => rw [e] at ho; simp [owned] at ho
    | succ d =>
      rw [e] at ho
      obtain ⟨h', _, hh', _, _, _, _, _, _, rfl, _⟩ := owned_iff.mp ho
      rw [hd] at hh'
      cases hh'
      exact List.mem_cons_self
  simp only [data, hb, hd, hs _ this]

/-- A new object at `p` with `c` empty elements. `free` lists the allocations that it no longer needs. -/
def put (n : Nat) (m : Mem) (p : Ptr) (free : List Nat) (kind c : Nat) (table : List Byte) : Mem :=
  let e := m.dyn.size
  change m p ((⟨e + 1, c, 2, kind⟩ : Head).bytes n) free #[{ kind := .new, data := #[] }, { kind := .new, data :=
    ((List.replicate c ((⟨e, 0, 1, 0⟩ : Head).bytes n)).flatten ++ table).toArray }]

theorem head_bytes (h : Head) (n : Nat) : head (h.bytes n) = some h := rfl

theorem length_bytes (h : Head) (n : Nat) (hn : 3 ≤ n) : (h.bytes n).length = n := by
  simp [Head.bytes]; omega

theorem flatten_get (c n : Nat) (xs t : List Byte) (hx : xs.length = n) (i j : Nat) (hi : i < c) (hj : j < n) :
    ((List.replicate c xs).flatten ++ t)[n * i + j]? = xs[j]? := by
  induction c generalizing i with
  | zero => omega
  | succ c ih =>
    rw [List.replicate_succ, List.flatten_cons, List.append_assoc]
    cases i with
    | zero => rw [Nat.mul_zero, Nat.zero_add, List.getElem?_append_left (by omega)]
    | succ i =>
      rw [List.getElem?_append_right (by rw [hx, Nat.mul_succ]; omega), hx,
        show n * (i + 1) + j - n = n * i + j by rw [Nat.mul_succ]; omega]
      exact ih i (by omega)

theorem put_valid (m : Mem) (p : Ptr) (free : List Nat) (kind c : Nat) (table : List Byte) (hn : 3 ≤ n) (hk : 16 % k = 0)
    (hnk : n % k = 0) (hr : room m p n k = true) (hf : (⟨free, []⟩ : Owns).has p = false) :
    ∃ bs, stored n k (put n m p free kind c table) p = some ⟨bs, []⟩ ∧ (∀ b ∈ bs, m.dyn.size ≤ b) ∧
      data (n := n) (put n m p free kind c table) p = (⟨m.dyn.size + 1, c, 2, kind⟩,
        (List.replicate c ((⟨m.dyn.size, 0, 1, 0⟩ : Head).bytes n)).flatten ++ table) := by
  have hlen := length_bytes ⟨m.dyn.size + 1, c, 2, kind⟩ n hn
  have hleaf := length_bytes ⟨m.dyn.size, 0, 1, 0⟩ n hn
  have hp : p ≠ .null := by rintro rfl; simp [room, writable, readable, object] at hr
  have hold : ∀ b < m.dyn.size + 0, True := fun _ _ => trivial
  obtain ⟨hb, hr'⟩ := change_bytes m p ((⟨m.dyn.size + 1, c, 2, kind⟩ : Head).bytes n) free
    #[{ kind := .new, data := #[] }, { kind := .new, data :=
      ((List.replicate c ((⟨m.dyn.size, 0, 1, 0⟩ : Head).bytes n)).flatten ++ table).toArray }] k (by rw [hlen]; exact hr) hf
  rw [hlen] at hb hr'
  change bytes (put n m p free kind c table) p n = _ at hb
  change room (put n m p free kind c table) p n k = _ at hr'
  have hE : (put n m p free kind c table).dyn[m.dyn.size]? = some { kind := .new, data := #[] } :=
    change_new m p _ free _ hp 0
  have hB : (put n m p free kind c table).dyn[m.dyn.size + 1]? = some { kind := .new, data :=
      ((List.replicate c ((⟨m.dyn.size, 0, 1, 0⟩ : Head).bytes n)).flatten ++ table).toArray } := change_new m p _ free _ hp 1
  generalize hM : put n m p free kind c table = M at *
  have hpb : ∀ b, m.dyn.size ≤ b → ∀ i, p ≠ .loc (.dyn b) i := by
    rintro b hb i rfl
    obtain ⟨_, _, x, e, hx, _⟩ := room_iff.mp hr
    cases e
    have := (Array.getElem?_eq_some_iff.mp hx).1
    omega
  have hkid : ∀ i < c, owned n k 1 M (elem n (m.dyn.size + 1) i) = some [m.dyn.size] := by
    intro i hi
    have hmul : n * i + n ≤ n * c := by rw [← Nat.mul_succ]; exact Nat.mul_le_mul_left n hi
    have hbytes : bytes M (elem n (m.dyn.size + 1) i) n = (⟨m.dyn.size, 0, 1, 0⟩ : Head).bytes n := by
      rw [elem, bytes_eq M (.dyn (m.dyn.size + 1)) _ _ hB rfl]
      apply List.ext_getElem (by simp [hleaf])
      intro j h1 h2
      have hj : j < n := by simpa using h1
      simp only [List.getElem_map, List.getElem_range, Array.getD_eq_getD_getElem?, Int.toNat_natCast,
        List.getElem?_toArray]
      rw [flatten_get c n _ table hleaf i j hi hj]
      simp [h2]
    refine owned_iff.mpr ⟨⟨m.dyn.size, 0, 1, 0⟩, _, by rw [hbytes]; rfl, ?_, hE, rfl, rfl, rfl, by simp, by simp, ?_⟩
    · refine room_iff.mpr ⟨_, _, _, rfl, hB, rfl, rfl, by omega, by omega, ?_, ?_, ?_⟩
      · simp only [List.size_toArray, List.length_append, List.length_flatten, List.map_replicate, hleaf,
          List.sum_replicate_nat]
        have : c * n = n * c := Nat.mul_comm c n
        omega
      · exact_mod_cast hk
      · have : n * i % k = 0 := by rw [Nat.mul_mod, hnk, Nat.zero_mul, Nat.zero_mod]
        exact_mod_cast this
    · simp [Owns.has, elem]
  refine ⟨_, valid_iff.mpr ⟨⟨m.dyn.size + 1, c, 2, kind⟩, _, by rw [hb]; rfl, owned_iff.mpr ⟨⟨m.dyn.size + 1, c, 2, kind⟩, _,
    by rw [hb]; rfl, hr', hB, rfl, rfl, rfl, fun i hi => by rw [hkid i hi]; rfl, rfl, ?_⟩, rfl⟩, ?_, ?_⟩
  · cases p with
    | null => rfl
    | loc b i =>
      cases b with
      | dyn b =>
        simp only [Owns.has, List.contains_eq_mem, decide_eq_false_iff_not, List.mem_cons, List.mem_flatMap,
          List.mem_range, not_or, not_exists, not_and]
        refine ⟨fun e => hpb b (by omega) i rfl, fun j hj hb' => ?_⟩
        rw [hkid j hj] at hb'
        simp at hb'
        exact hpb b (by omega) i rfl
      | glob g => rfl
      | code f => rfl
  · intro b hb'
    rcases List.mem_cons.mp hb' with rfl | hb'
    · exact Nat.le_succ _
    · obtain ⟨j, hj, hb'⟩ := List.mem_flatMap.mp hb'
      rw [hkid j (List.mem_range.mp hj)] at hb'
      simp at hb'
      omega
  · simp only [data, hb, head_bytes, hB]
    simp

end

end Store
end CxxObjects
