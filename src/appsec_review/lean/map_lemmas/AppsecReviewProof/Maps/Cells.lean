import CxxMaps
import CxxModel.StdTree
import CxxProof.Memory
import AppsecReviewProof.Maps.Walk
/-! The members of tree nodes in memory, and `Runs`, which tells what an operation of the library makes of them. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)

/-! ### What stays when other bytes are written -/

theorem kept {P : BlockId → Int → Prop} {m m' : Mem} {p : Ptr} {n : Int} (s : CxxProof.Same P m m')
    (hp : ∀ b i, p = .loc b i → ∀ j, i ≤ j → j < i + n → P b j) (h0 : 0 < n) (hr : readable m p n = true) :
    readable m' p n = true ∧ bytes m' p n = bytes m p n ∧ writable m' p n = writable m p n ∧
      ∀ k, aligned m' p k = aligned m p k := by
  obtain ⟨b, i, x, rfl, hx, hl, hn, hi, hs⟩ := readable_block hr
  have hP := hp b i rfl
  obtain ⟨x', hx', e, hz⟩ := s.block b i x (hP i (by omega) (by omega)) hx
  have el : x'.live = x.live := (congrArg Block.live e :)
  have ek : x'.kind = x.kind := (congrArg Block.kind e :)
  have ea : x'.align = x.align := (congrArg Block.align e :)
  rw [hl] at el
  have hb : ∀ k : Nat, k < n.toNat → x'.data.getD (i.toNat + k) .undef = x.data.getD (i.toNat + k) .undef := by
    intro k hk
    have h := s.byte b (i + k) (hP _ (by omega) (by omega)) (CxxProof.old_of hx)
    rw [CxxProof.byteAt_of hx' (by omega), CxxProof.byteAt_of hx (by omega)] at h
    rwa [show (i + (k : Int)).toNat = i.toNat + k by omega] at h
  have hr' : readable m' (.loc b i) n = true := by
    simp only [readable, object, hx', el, ite_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  refine ⟨hr', ?_, ?_, fun k => ?_⟩
  · simp only [bytes, object, hx', hx, el, hl, ite_true]
    exact List.map_congr_left fun k hk => hb k (List.mem_range.1 hk)
  · simp only [writable, hr', hr, object, hx', hx, el, hl, ite_true, ek]
  · simp only [aligned, object, hx', hx, el, hl, ite_true, ea]

theorem of_moved {x : Ptr} {o i : Int} {b : BlockId} (h : moved x o = .loc b i) : x = .loc b (i - o) := by
  cases x with
  | null => cases h
  | loc c j =>
    simp only [moved, Ptr.loc.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    simp only [Ptr.loc.injEq, true_and]
    omega

theorem pointer_keep {P : BlockId → Int → Prop} {m m' : Mem} {p v : Ptr} (s : CxxProof.Same P m m')
    (hp : ∀ b i, p = .loc b i → ∀ j, i ≤ j → j < i + 8 → P b j) (h : pointer m p = some v) : pointer m' p = some v := by
  have hr := (pointer_loads h).1
  have k := kept s hp (by decide) hr
  unfold pointer at h ⊢
  rw [k.1, k.2.1]
  rwa [hr] at h

theorem number_keep {P : BlockId → Int → Prop} {m m' : Mem} {p : Ptr} {v n : Nat} (s : CxxProof.Same P m m')
    (hp : ∀ b i, p = .loc b i → ∀ j, i ≤ j → j < i + n → P b j) (h0 : 0 < n) (h : number m p n = some v) :
    number m' p n = some v := by
  have hr : readable m p n = true := by
    unfold number at h
    split at h
    · assumption
    · cases h
  have k := kept s hp (by omega) hr
  unfold number at h ⊢
  rw [k.1, k.2.1]
  rwa [hr] at h

theorem room_keep {P : BlockId → Int → Prop} {m m' : Mem} {p : Ptr} {n k : Int} (s : CxxProof.Same P m m')
    (hp : ∀ b i, p = .loc b i → ∀ j, i ≤ j → j < i + n → P b j) (h0 : 0 < n) (h : room m p n k = true) :
    room m' p n k = true := by
  have hr : readable m p n = true := by
    simp only [room, writable, Bool.and_eq_true] at h
    exact h.1.1
  have e := kept s hp h0 hr
  unfold room at h ⊢
  rw [e.2.2.1, e.2.2.2]
  exact h

/-! ### Writing a member -/

/-- One write into the 32 bytes at `x`. What was there before does not matter. -/
theorem put {m : Mem} {x : Ptr} {o : Int} {al : Nat} {xs : List Byte} (hx : room m x 32 8 = true) (h0 : 0 ≤ o)
    (h8 : o % 8 = 0) (hal : al = 4 ∨ al = 8) (hs : o + xs.length ≤ 32) (s : Site) :
    ∃ m' b i, x = .loc b i ∧ (StdTree.field x o s >>= fun q => writeBytes q al xs s) m = .ok () m' ∧
      readable m' (moved x o) xs.length = true ∧ bytes m' (moved x o) xs.length = xs ∧ room m' x 32 8 = true ∧
      CxxProof.Same (CxxProof.outside b (i + o) xs.length) m m' := by
  simp only [room, writable, Bool.and_eq_true] at hx
  obtain ⟨⟨hr, hw⟩, ha⟩ := hx
  obtain ⟨b, i, y, rfl, hy, hl, _, hi, hz⟩ := readable_block hr
  simp only [object, hy, hl, ite_true] at hw
  simp only [aligned, object, hy, hl, ite_true, Bool.and_eq_true, beq_iff_eq] at ha
  have hB := CxxProof.Blk.of hy hl
  have hro : readable m (moved (.loc b i) o) xs.length = true := by
    simp only [readable, object, moved, hy, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  have hacc : m.access (.loc b (i + o)) xs.length al true = .ok (b, (i + o).toNat) :=
    CxxProof.access_ok hB (by omega) (.inr (by rcases hal with rfl | rfl <;> omega)) (fun _ => hw)
  have e : (((i + o).toNat : Nat) : Int) = i + o := by omega
  have hh := CxxProof.has_write (o := (i + o).toNat) (xs := xs) hB (by omega)
  have hsm := CxxProof.same_write m b (i + o).toNat xs
  rw [e] at hh hsm
  obtain ⟨y', hy', ye, yz⟩ := hsm.block b (i + o - 1) y (.inr (.inl (by omega))) hy
  have el : y'.live = y.live := (congrArg Block.live ye :)
  have ek : y'.kind = y.kind := (congrArg Block.kind ye :)
  have ea : y'.align = y.align := (congrArg Block.align ye :)
  rw [hl] at el
  refine ⟨m.write b (i + o).toNat xs, b, i, rfl, ?_, ?_, ?_, ?_, hsm⟩
  · rw [M.bind_apply, field_ok hro]
    simp only [moved, writeBytes, hacc]
  · simp only [readable, object, moved, hy', el, ite_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  · have hb := hh.bytes hy' (by omega)
    simpa [Mem.bytes, bytes, object, moved, hy', el] using hb
  · have hr' : readable (m.write b (i + o).toNat xs) (.loc b i) 32 = true := by
      simp only [readable, object, hy', el, ite_true, Bool.and_eq_true, decide_eq_true_eq]
      omega
    simp only [room, writable, hr', aligned, object, hy', el, ek, ea, hw, ite_true, Bool.true_and, Bool.and_eq_true, beq_iff_eq]
    exact ha

theorem put_pointer {m : Mem} {x : Ptr} {o : Int} (v : Ptr) (hx : room m x 32 8 = true) (h0 : 0 ≤ o) (h8 : o % 8 = 0)
    (hs : o + 8 ≤ 32) (s : Site) :
    ∃ m' b i, x = .loc b i ∧ (StdTree.field x o s >>= fun q => storePtr q v 8 s) m = .ok () m' ∧
      pointer m' (moved x o) = some v ∧ room m' x 32 8 = true ∧ CxxProof.Same (CxxProof.outside b (i + o) 8) m m' := by
  have hl : (ptrBytes v).length = 8 := CxxProof.length_ptrBytes
  obtain ⟨m', b, i, e, hrun, hr, hb, hroom, hsm⟩ :=
    put (al := 8) (xs := ptrBytes v) hx h0 h8 (.inr rfl) (by rw [hl]; exact hs) s
  rw [hl] at hr hb hsm
  refine ⟨m', b, i, e, hrun, ?_, hroom, hsm⟩
  have hr' : readable m' (moved x o) 8 = true := hr
  have hb' : bytes m' (moved x o) 8 = ptrBytes v := hb
  simp only [pointer, hr', hb', CxxProof.decode_ptrBytes, ite_true, Except.toOption]

theorem put_number {m : Mem} {x : Ptr} (c : BitVec 32) (hx : room m x 32 8 = true) (s : Site) :
    ∃ m' b i, x = .loc b i ∧ (StdTree.field x 0 s >>= fun q => storeInt 4 q c 4 s) m = .ok () m' ∧
      number m' (moved x 0) 4 = some c.toNat ∧ room m' x 32 8 = true ∧
      CxxProof.Same (CxxProof.outside b (i + 0) 4) m m' := by
  have hl : (leBytes 4 c).length = 4 := CxxProof.length_leBytes
  obtain ⟨m', b, i, e, hrun, hr, hb, hroom, hsm⟩ :=
    put (o := 0) (al := 4) (xs := leBytes 4 c) hx (by decide) (by decide) (.inl rfl) (by rw [hl]; decide) s
  rw [hl] at hr hb hsm
  refine ⟨m', b, i, e, hrun, ?_, hroom, hsm⟩
  have hc : c.toNat % 2 ^ (8 * 4) = c.toNat := Nat.mod_eq_of_lt c.isLt
  simp only [number, hr, hb, CxxProof.leNat_leBytes, ite_true, Except.toOption, hc]

/-! ### Cells -/

/-- The members of a node or of the header. -/
structure Cell where
  dark : Bool
  up : Ptr
  kid : Side → Ptr

structure Holds (m : Mem) (x : Ptr) (c : Cell) : Prop where
  space : room m x 32 8 = true
  dark : number m (moved x 0) 4 = some c.dark.toNat
  up : pointer m (moved x 8) = some c.up
  kid : ∀ d : Side, pointer m (moved x d.offset) = some (c.kid d)

theorem offset_is (d : Side) : d.offset = 16 ∨ d.offset = 24 := by cases d <;> simp [Side.offset]

theorem offset_ne {d e : Side} (h : e ≠ d) : e.offset + 8 ≤ d.offset ∨ d.offset + 8 ≤ e.offset := by
  cases d <;> cases e <;> simp [Side.offset] at h ⊢

theorem Holds.keep {P : BlockId → Int → Prop} {m m' : Mem} {x : Ptr} {c : Cell} (h : Holds m x c)
    (s : CxxProof.Same P m m') (hp : ∀ b i, x = .loc b i → ∀ j, i ≤ j → j < i + 32 → P b j) : Holds m' x c := by
  have part : ∀ {o : Int} {n : Int}, 0 ≤ o → o + n ≤ 32 →
      ∀ b i, moved x o = .loc b i → ∀ j, i ≤ j → j < i + n → P b j :=
    fun h0 h1 b i e j h2 h3 => hp b _ (of_moved e) j (by omega) (by omega)
  refine ⟨room_keep s hp (by decide) h.space, number_keep s (part (by decide) (by decide)) (by decide) h.dark,
    pointer_keep s (part (by decide) (by decide)) h.up, fun d => pointer_keep s (part ?_ ?_) (h.kid d)⟩
  · rcases offset_is d with e | e <;> omega
  · rcases offset_is d with e | e <;> omega

/-- The bytes of the node or header at `x` are left alone. -/
def beside (x : Ptr) : BlockId → Int → Prop := fun b j => ∀ i, x = .loc b i → j < i ∨ i + 32 ≤ j

theorem beside_of {b : BlockId} {i o : Int} {k : Nat} (h0 : 0 ≤ o) (h1 : o + k ≤ 32) {c : BlockId} {j : Int}
    (h : beside (.loc b i) c j) : CxxProof.outside b (i + o) k c j := by
  by_cases e : c = b
  · subst e
    have := h i rfl
    simp only [CxxProof.outside]
    omega
  · exact .inl e

/-- Another member of the same cell lies outside of the bytes that were written. -/
theorem apart_members {x : Ptr} {b : BlockId} {i o o' : Int} {k : Nat} {n : Int} (e : x = .loc b i)
    (h : o' + n ≤ o ∨ o + k ≤ o') : ∀ c l, moved x o' = .loc c l → ∀ j, l ≤ j → j < l + n →
      CxxProof.outside b (i + o) k c j := by
  intro c l hm j h1 h2
  have := of_moved hm
  rw [e] at this
  simp only [Ptr.loc.injEq] at this
  obtain ⟨rfl, hl⟩ := this
  simp only [CxxProof.outside]
  omega

theorem Holds.setUp {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) (v : Ptr) (s : Site) :
    ∃ m', StdTree.setParent x v s m = .ok () m' ∧ Holds m' x { c with up := v } ∧ CxxProof.Same (beside x) m m' := by
  obtain ⟨m', b, i, e, hrun, hp, hroom, hs⟩ := put_pointer (o := 8) v h.space (by decide) (by decide) (by decide) s
  refine ⟨m', hrun, ⟨hroom, number_keep hs (apart_members e (.inl (by decide))) (by decide) h.dark, hp,
    fun d => pointer_keep hs (apart_members e (.inr ?_)) (h.kid d)⟩, hs.mono fun c j _ hc => ?_⟩
  · rcases offset_is d with e | e <;> rw [e] <;> decide
  · subst e
    exact beside_of (by decide) (by decide) hc

theorem Holds.setKid {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) (d : Side) (v : Ptr) (s : Site) :
    ∃ m', StdTree.setChild d x v s m = .ok () m' ∧ Holds m' x { c with kid := fun e => if e = d then v else c.kid e } ∧
      CxxProof.Same (beside x) m m' := by
  have hd := offset_is d
  obtain ⟨m', b, i, e, hrun, hp, hroom, hs⟩ :=
    put_pointer (o := d.offset) v h.space (by omega) (by omega) (by omega) s
  refine ⟨m', hrun, ⟨hroom, number_keep hs (apart_members e (.inl ?_)) (by decide) h.dark,
    pointer_keep hs (apart_members e (.inl ?_)) h.up, fun f => ?_⟩, hs.mono fun c j _ hc => ?_⟩
  · show (0 : Int) + ((4 : Nat) : Int) ≤ d.offset
    omega
  · omega
  · by_cases hf : f = d
    · subst hf
      simpa using hp
    · simp only [hf, ite_false]
      exact pointer_keep hs (apart_members e (offset_ne hf)) (h.kid f)
  · subst e
    exact beside_of (by omega) (by omega) hc

theorem Holds.setDark {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) {v : BitVec 32} {k : Bool} (hv : v.toNat = k.toNat)
    (s : Site) : ∃ m', StdTree.setColor x v s m = .ok () m' ∧ Holds m' x { c with dark := k } ∧
      CxxProof.Same (beside x) m m' := by
  obtain ⟨m', b, i, e, hrun, hp, hroom, hs⟩ := put_number v h.space s
  refine ⟨m', hrun, ⟨hroom, by rw [hp, hv], pointer_keep hs (apart_members e (.inr (by decide))) h.up,
    fun d => pointer_keep hs (apart_members e (.inr ?_)) (h.kid d)⟩, hs.mono fun c j _ hc => ?_⟩
  · rcases offset_is d with e | e <;> rw [e] <;> decide
  · subst e
    exact beside_of (by decide) (by decide) hc

/-- The first four writes of an insertion give the new node its members. -/
theorem fresh {m : Mem} {x : Ptr} (h : room m x 32 8 = true) (p : Ptr) (s : Site) :
    ∃ m', (∀ rest : M Unit, (StdTree.setParent x p s >>= fun _ => StdTree.setChild .left x .null s >>= fun _ =>
        StdTree.setChild .right x .null s >>= fun _ => StdTree.setColor x StdTree.red s >>= fun _ => rest) m = rest m') ∧
      Holds m' x ⟨false, p, fun _ => .null⟩ ∧ CxxProof.Same (beside x) m m' := by
  obtain ⟨m1, b, i, e, r1, p1, h1, s1⟩ := put_pointer (o := 8) p h (by decide) (by decide) (by decide) s
  obtain ⟨m2, b2, i2, e2, r2, p2, h2, s2⟩ := put_pointer (o := 16) .null h1 (by decide) (by decide) (by decide) s
  obtain ⟨m3, b3, i3, e3, r3, p3, h3, s3⟩ := put_pointer (o := 24) .null h2 (by decide) (by decide) (by decide) s
  obtain ⟨m4, b4, i4, e4, r4, p4, h4, s4⟩ := put_number StdTree.red h3 s
  subst e
  cases e2
  cases e3
  cases e4
  have q1 := pointer_keep s4 (apart_members rfl (.inr (by decide)))
    (pointer_keep s3 (apart_members rfl (.inl (by decide))) (pointer_keep s2 (apart_members rfl (.inl (by decide))) p1))
  have q2 := pointer_keep s4 (apart_members rfl (.inr (by decide))) (pointer_keep s3 (apart_members rfl (.inl (by decide))) p2)
  have q3 := pointer_keep s4 (apart_members rfl (.inr (by decide))) p3
  refine ⟨m4, fun rest => ?_, ⟨h4, p4, q1, fun d => ?_⟩, ?_⟩
  · have r1' : StdTree.setParent (.loc b i) p s m = .ok () m1 := r1
    have r2' : StdTree.setChild .left (.loc b i) .null s m1 = .ok () m2 := r2
    have r3' : StdTree.setChild .right (.loc b i) .null s m2 = .ok () m3 := r3
    have r4' : StdTree.setColor (.loc b i) StdTree.red s m3 = .ok () m4 := r4
    simp only [M.bind_apply, r1', r2', r3', r4']
  · cases d
    · exact q2
    · exact q3
  · have t1 := s1.mono fun c j _ (hc : beside (.loc b i) c j) => beside_of (by decide) (by decide) hc
    have t2 := s2.mono fun c j _ (hc : beside (.loc b i) c j) => beside_of (by decide) (by decide) hc
    have t3 := s3.mono fun c j _ (hc : beside (.loc b i) c j) => beside_of (by decide) (by decide) hc
    have t4 := s4.mono fun c j _ (hc : beside (.loc b i) c j) => beside_of (by decide) (by decide) hc
    exact (((t1.trans t2 (fun _ _ _ p => p) (fun _ _ _ p => p)).trans t3 (fun _ _ _ p => p) (fun _ _ _ p => p)).trans t4
      (fun _ _ _ p => p) (fun _ _ _ p => p))

theorem Holds.links {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) : Links m x c.dark.toNat c.up c.kid := by
  have e : c.kid = kids (c.kid .left) (c.kid .right) := by
    funext d
    cases d <;> rfl
  have ha : aligned m x 8 = true := by
    have := h.space
    simp only [room, Bool.and_eq_true] at this
    exact this.2
  have l := links_of ha h.dark h.up (h.kid .left) (h.kid .right)
  rwa [← e] at l

theorem Holds.place {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) : Place m x := by
  have hs := h.space
  simp only [room, writable, Bool.and_eq_true] at hs
  obtain ⟨b, i, y, rfl, hy, hl, _, hi, hz⟩ := readable_block hs.1.1
  refine .inr ⟨b, i, y, rfl, hy, hl, fun hk => ?_, hi, by omega⟩
  have := hs.1.2
  simp [object, hy, hl, hk, Kind.writable] at this

theorem Holds.ne {m : Mem} {x : Ptr} {c : Cell} (h : Holds m x c) : x ≠ .null := by
  rintro rfl
  have := h.space
  simp [room, writable, readable, object] at this

/-! ### Operations on a set of cells -/

/-- `cs` are the addresses of cells in different blocks, and `V` tells what they hold. -/
structure Sees (m : Mem) (cs : List Ptr) (V : Ptr → Cell) : Prop where
  holds : ∀ x ∈ cs, Holds m x (V x)
  far : ∀ x ∈ cs, ∀ y ∈ cs, x ≠ y → ∀ b i j, x = .loc b i → y ≠ .loc b j

/-- Everything except the cells. -/
def around (cs : List Ptr) : BlockId → Int → Prop := fun b j => ∀ x ∈ cs, beside x b j

/-- `V` with other members for `x`. -/
def put' (V : Ptr → Cell) (x : Ptr) (c : Cell) : Ptr → Cell := fun z => if z = x then c else V z

@[scoped simp] theorem put_self (V : Ptr → Cell) (x : Ptr) (c : Cell) : put' V x c x = c := by simp [put']
theorem put_other {V : Ptr → Cell} {x z : Ptr} {c : Cell} (h : z ≠ x) : put' V x c z = V z := by simp [put', h]

/-- `op` returns, changes only cells, and `Q` holds for the result and for what the cells hold then. -/
def Runs {α : Type} (cs : List Ptr) (V : Ptr → Cell) (op : M α) (Q : α → (Ptr → Cell) → Prop) : Prop :=
  ∀ m, Sees m cs V → ∃ r m' W, op m = .ok r m' ∧ Sees m' cs W ∧ CxxProof.Same (around cs) m m' ∧ Q r W

section
variable {α β : Type} {cs : List Ptr} {V : Ptr → Cell}

theorem Runs.bind {op : M α} {f : α → M β} {Q : β → (Ptr → Cell) → Prop}
    (h : Runs cs V op fun r W => Runs cs W (f r) Q) : Runs cs V (op >>= f) Q := by
  intro m hm
  obtain ⟨r, m1, W, e1, h1, s1, h2⟩ := h m hm
  obtain ⟨r2, m2, W2, e2, h3, s2, q⟩ := h2 m1 h1
  exact ⟨r2, m2, W2, by rw [M.bind_apply, e1]; exact e2, h3, s1.trans s2 (fun _ _ _ p => p) (fun _ _ _ p => p), q⟩

theorem Runs.mono {op : M α} {Q Q' : α → (Ptr → Cell) → Prop} (h : Runs cs V op Q) (hq : ∀ r W, Q r W → Q' r W) :
    Runs cs V op Q' := by
  intro m hm
  obtain ⟨r, m', W, e, h1, s, q⟩ := h m hm
  exact ⟨r, m', W, e, h1, s, hq r W q⟩

/-- An operation that only reads. -/
theorem Runs.read {op : M α} {a : α} {Q : α → (Ptr → Cell) → Prop} (h : ∀ m, Sees m cs V → op m = .ok a m) (q : Q a V) :
    Runs cs V op Q :=
  fun m hm => ⟨a, m, V, h m hm, hm, CxxProof.Same.refl _ m, q⟩

theorem Runs.pure {a : α} {Q : α → (Ptr → Cell) → Prop} (q : Q a V) : Runs cs V (pure a) Q := .read (fun _ _ => rfl) q

theorem Runs.parent {x : Ptr} {s : Site} {Q : Ptr → (Ptr → Cell) → Prop} (hx : x ∈ cs) (q : Q (V x).up V) :
    Runs cs V (StdTree.parent x s) Q :=
  .read (fun _ hm => (hm.holds x hx).links.parent s) q

theorem Runs.child {x : Ptr} {d : Side} {s : Site} {Q : Ptr → (Ptr → Cell) → Prop} (hx : x ∈ cs) (q : Q ((V x).kid d) V) :
    Runs cs V (StdTree.child d x s) Q :=
  .read (fun _ hm => (hm.holds x hx).links.child d s) q

/-- A colour as the library stores it. -/
def paint (k : Bool) : BitVec 32 := BitVec.ofNat 32 k.toNat

@[scoped simp] theorem paint_eq (k : Bool) : (paint k == StdTree.red) = !k := by cases k <;> decide
@[scoped simp] theorem paint_ne (k : Bool) : (paint k != StdTree.red) = k := by cases k <;> decide

theorem Runs.color {x : Ptr} {s : Site} {Q : BitVec 32 → (Ptr → Cell) → Prop} (hx : x ∈ cs) (q : Q (paint (V x).dark) V) :
    Runs cs V (StdTree.color x s) Q :=
  .read (fun _ hm => (hm.holds x hx).links.color s) q

theorem Runs.write {op : M Unit} {x : Ptr} {c : Cell} {Q : Unit → (Ptr → Cell) → Prop} (hx : x ∈ cs)
    (h : ∀ m, Holds m x (V x) → ∃ m', op m = .ok () m' ∧ Holds m' x c ∧ CxxProof.Same (beside x) m m')
    (q : Q () (put' V x c)) : Runs cs V op Q := by
  intro m hm
  obtain ⟨m', e, hc, hs⟩ := h m (hm.holds x hx)
  refine ⟨(), m', put' V x c, e, ⟨fun y hy => ?_, hm.far⟩, hs.mono fun b j _ hb => hb x hx, q⟩
  by_cases hxy : y = x
  · subst hxy
    rwa [put_self]
  · rw [put_other hxy]
    refine (hm.holds y hy).keep hs fun b i e1 j _ _ i' e2 => ?_
    exact absurd e1 (hm.far x hx y hy (Ne.symm hxy) b i' i e2)

theorem Runs.setParent {x v : Ptr} {s : Site} {Q : Unit → (Ptr → Cell) → Prop} (hx : x ∈ cs)
    (q : Q () (put' V x { V x with up := v })) : Runs cs V (StdTree.setParent x v s) Q :=
  .write hx (fun _ h => h.setUp v s) q

theorem Runs.setChild {x v : Ptr} {d : Side} {s : Site} {Q : Unit → (Ptr → Cell) → Prop} (hx : x ∈ cs)
    (q : Q () (put' V x { V x with kid := fun e => if e = d then v else (V x).kid e })) :
    Runs cs V (StdTree.setChild d x v s) Q :=
  .write hx (fun _ h => h.setKid d v s) q

theorem Runs.setBlack {x : Ptr} {s : Site} {Q : Unit → (Ptr → Cell) → Prop} (hx : x ∈ cs)
    (q : Q () (put' V x { V x with dark := true })) : Runs cs V (StdTree.setColor x StdTree.black s) Q :=
  .write hx (fun _ h => h.setDark (by decide) s) q

theorem Runs.setRed {x : Ptr} {s : Site} {Q : Unit → (Ptr → Cell) → Prop} (hx : x ∈ cs)
    (q : Q () (put' V x { V x with dark := false })) : Runs cs V (StdTree.setColor x StdTree.red s) Q :=
  .write hx (fun _ h => h.setDark (by decide) s) q

theorem Sees.place {m : Mem} {x : Ptr} (h : Sees m cs V) (hx : x = .null ∨ x ∈ cs) : Place m x := by
  rcases hx with rfl | hx
  · exact .inl rfl
  · exact (h.holds x hx).place

theorem Runs.eq {x y : Ptr} {s : Site} {Q : Bool → (Ptr → Cell) → Prop} (hx : x = .null ∨ x ∈ cs)
    (hy : y = .null ∨ y ∈ cs) (q : Q (decide (x = y)) V) : Runs cs V (ptrEq x y s) Q :=
  .read (fun _ hm => compares (hm.place hx) (hm.place hy) s) q

/-- The library's limit for its loops is larger than the number of nodes. -/
theorem Runs.nodes {ns : List Nat} {Q : Nat → (Ptr → Cell) → Prop} (hd : ns.Nodup) (hc : ∀ b ∈ ns, start b ∈ cs)
    (q : ∀ n, 4 * ns.length < n → Q n V) : Runs cs V StdTree.nodes Q := by
  intro m hm
  obtain ⟨n, e, hn⟩ := steps (m := m) hd fun b hb => by
    have hs := (hm.holds _ (hc b hb)).space
    simp only [room, writable, Bool.and_eq_true] at hs
    obtain ⟨c, i, y, e, hy, _, _, hi, hz⟩ := readable_block hs.1.1
    simp only [start, Ptr.loc.injEq] at e
    obtain ⟨rfl, rfl⟩ := e
    exact ⟨y, hy, by omega⟩
  exact ⟨n, m, V, e, hm, CxxProof.Same.refl _ m, q n hn⟩

end

namespace Rules

/-- The next operation, by one of the rules above. -/
scoped syntax "step " "." noWs ident (ppSpace colGt term:max)* : tactic
macro_rules
  | `(tactic| step .$f $args*) => do
    let rule := Lean.mkIdent (`CxxMaps.Runs ++ f.getId)
    `(tactic| (refine Runs.bind ($rule $args* ?_); try dsimp only))

end Rules

end CxxMaps
