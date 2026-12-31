import CxxProof
/-!
`REGROWN` for every memory: an object that gets a larger buffer keeps it as another object.

`test_statements_compile.py` puts the import of the statement in front.
-/
open CxxModel CxxProof Determination
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false

/-- The bytes that a block has. -/
theorem has_all (h : Blk m b K A n) (o : Int) (k : Nat) :
    Has m b o ((List.range k).map fun i : Nat => byteAt m b (o + i)) :=
  ⟨fun _ => h.old, fun i hi => by
    have hi : i < k := by simpa using hi
    simp [List.getD_eq_getElem?_getD, hi]⟩

/-- A buffer that is made larger or smaller: a new block, and the old one is gone. -/
theorem wp_realloc {N : BitVec 64} {Q : Ptr → Mem → Prop} (hb : Blk m c .malloc A k) (hn : N ≠ 0#64)
    (q : ∀ d m', (rank d = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' d .malloc 16 N.toNat →
      Same (fun b _ => b ≠ c) m m' → Q (.loc d 0) m')
    (f : m.oom ≠ (fun _ _ => false) → ∀ m', Quiet m m' → Q .null m') :
    wp (Libc.realloc (.loc c 0) N s) Q E m := by
  have hr := hb.rank
  have hn : (N == 0#64) = false := by simpa using hn
  obtain ⟨bl, h1, h2, h3, h4, h5⟩ := id hb
  have e : Libc.realloc (.loc c 0) N s m = (Libc.alloc .malloc N.toNat >>= fun
      | none => pure Ptr.null
      | some q => (do
        let bs ← readBytes (.loc c 0) (min N.toNat k) 1 s
        writeBytes q 1 bs s
        Libc.free (.loc c 0) s
        pure q) : M Ptr) m := by
    simp only [Libc.realloc, h1, h2, h3, h5, hn, bne_self_eq_false, Bool.not_true, Bool.false_eq_true, ite_false]
    try rfl
  unfold wp
  rw [e]
  change wp _ Q E m
  rw [wp_bind]
  refine wp_alloc (fun d m1 hd h s1 => ?_) (fun m1 h s1 => f h m1 s1)
  have hd1 := hd.1
  have hcd : c ≠ d := ne_of_rank (by omega)
  have hc1 := hb.same s1
  obtain ⟨xs, hx, hl⟩ : ∃ xs, Has m1 c 0 xs ∧ xs.length = min N.toNat k := ⟨_, has_all hc1 0 (min N.toNat k), by simp⟩
  show wp (readBytes (.loc c 0) (min N.toNat k) 1 s >>= fun bs => writeBytes (.loc d 0) 1 bs s >>= fun _ =>
    Libc.free (.loc c 0) s >>= fun _ => pure (Ptr.loc d 0)) Q E m1
  refine wp_then (wp_readBytes hc1 hx ?_ ⟨rfl, hl⟩ (by omega) (.inl (Nat.le_refl 1)))
  refine wp_then (wp_writeBytes h (fun m2 _ s2 => ?_) (by rw [hl]; omega) (.inl (Nat.le_refl 1)) rfl)
  have hc2 := hc1.same s2
  have h := h.same s2
  refine wp_then (wp_free hc2 fun m3 s3 => ?_)
  have h := h.same s3
  have z2 := s2.size
  have z3 := s3.size
  have s12 : Quiet m m2 := s1.trans s2
  exact q d m3 ⟨hd1, by omega⟩ h (s12.trans s3)

/-- What `writable'` says about the block. -/
theorem block_of {m : Mem} {r : Ptr} {k : Nat} (h : writable' m r k = true) :
    ∃ b o K A n, r = .loc b o ∧ Blk m b K A n ∧ K.writable = true ∧ 0 ≤ o ∧ o + k ≤ n := by
  cases r with
  | null => simp [writable', readable', object'] at h
  | loc b o =>
    cases h1 : m.block? b with
    | none => simp [writable', readable', object', h1] at h
    | some bl =>
      cases h2 : bl.live with
      | false => simp [writable', readable', object', h1, h2] at h
      | true =>
        simp [writable', readable', object', h1, h2] at h
        exact ⟨b, o, bl.kind, bl.align, bl.data.size, rfl, .of h1 h2, h.2, h.1.1, h.1.2⟩

/-- What `owned'` says about the block. -/
theorem buffer_of {m : Mem} {p : Ptr} (h : owned' .malloc m p = true) :
    ∃ c A n, p = .loc c 0 ∧ Blk m c .malloc A n := by
  cases p with
  | null => simp [owned', object'] at h
  | loc c o =>
    cases h1 : m.block? c with
    | none => simp [owned', object', h1] at h
    | some bl =>
      cases h2 : bl.live with
      | false => simp [owned', object', h1, h2] at h
      | true =>
        simp [owned', object', h1, h2] at h
        obtain ⟨h3, rfl⟩ := h
        exact ⟨c, bl.align, bl.data.size, rfl, bl, h1, h2, h3, rfl, rfl⟩

theorem readable_of {m : Mem} {o : Int} (hb : Blk m b K A n) {k : Nat} (h0 : 0 ≤ o) (hk : o + k ≤ n) :
    readable' m (.loc b o) k = true := by
  obtain ⟨bl, h1, h2, _, _, rfl⟩ := hb
  simp [readable', object', h1, h2, h0, hk] <;> omega

theorem writable_of {m : Mem} {o : Int} (hb : Blk m b K A n) (hw : K.writable = true) {k : Nat} (h0 : 0 ≤ o) (hk : o + k ≤ n) :
    writable' m (.loc b o) k = true := by
  have h := readable_of hb h0 hk
  obtain ⟨bl, h1, h2, rfl, _, _⟩ := hb
  simp [writable', h, object', h1, h2, hw]

theorem owned_of {m : Mem} (hb : Blk m b .malloc A n) : owned' .malloc m (.loc b 0) = true := by
  obtain ⟨bl, h1, h2, h3, _, _⟩ := hb
  simp [owned', object', h1, h2, h3]

/-- The pointer that `pointer'` finds is the one that the program loads. -/
theorem loads {m : Mem} {o : Int} {p : Ptr} {s : Site} (hb : Blk m b K A n) (h0 : 0 ≤ o) (hk : o + 8 ≤ n) (h : pointer' m (.loc b o) = some p) :
    loadPtr (.loc b o) 1 s m = .ok p m := by
  have hr : readable' m (.loc b o) 8 = true := readable_of hb (k := 8) h0 (by omega)
  have ha := access_ok hb (k := 8) (al := 1) (w := false) ⟨h0, by omega⟩ (.inl (Nat.le_refl 1)) nofun
  obtain ⟨bl, h1, h2, _, _, _⟩ := hb
  have e : bytes' m (.loc b o) 8 = m.bytes b o.toNat 8 := by simp [bytes', object', h1, h2, Mem.bytes]
  simp only [pointer', hr, ite_true, e] at h
  have hd : decodePtr (m.bytes b o.toNat 8) = .ok p := by
    cases hd : decodePtr (m.bytes b o.toNat 8) with
    | error e => simp [hd, Except.toOption] at h
    | ok q => simp [hd, Except.toOption] at h; rw [h]
  have hb : readBytes (.loc b o) 8 1 s m = .ok (m.bytes b o.toNat 8) m := by simp only [readBytes, ha]
  rw [loadPtr, M.bind_of_ok hb, hd]
  rfl

/-- A pointer that was just stored is the one that `pointer'` finds. -/
theorem finds {m : Mem} {o : Int} {p : Ptr} (hb : Blk m b K A n) (h0 : 0 ≤ o) (hk : o + 8 ≤ n) (h : Has m b o (ptrBytes p)) :
    pointer' m (.loc b o) = some p := by
  have hr : readable' m (.loc b o) 8 = true := readable_of hb (k := 8) h0 (by omega)
  obtain ⟨bl, h1, h2, _, _, _⟩ := hb
  have e : bytes' m (.loc b o) 8 = m.bytes b o.toNat 8 := by simp [bytes', object', h1, h2, Mem.bytes]
  have hs := h.bytes h1 h0
  rw [length_ptrBytes] at hs
  simp only [pointer', hr, ite_true, e, hs, decode_ptrBytes, Except.toOption]

/-- The statement itself. -/
theorem grows : REGROWN.statement := by
  intro m r ha
  obtain ⟨_, _, hw, ⟨hi, ho⟩, _, _, _, hd⟩ := ha
  obtain ⟨p, hp⟩ := Option.isSome_iff_exists.mp hi
  simp only [hp, Option.getD_some] at ho hd
  obtain ⟨b, o, K, A, n, rfl, hb, hK, h0, h8⟩ := block_of (k := 8) hw
  obtain ⟨c, A', n', rfl, hc⟩ := buffer_of ho
  have hne : b ≠ c := by simpa [differentObjects'] using hd
  have run : wp (Model.t.regrown.run (.loc b o)) (fun _ a => ∃ d, b ≠ d ∧ Blk a b K A n ∧ Blk a d .malloc 16 32 ∧
      Has a b o (ptrBytes (.loc d 0))) {} { m with oom := fun _ _ => false } := by
    have hb : Blk { m with oom := fun _ _ => false } b K A n := hb
    have hc : Blk { m with oom := fun _ _ => false } c .malloc A' n' := hc
    have hp : pointer' { m with oom := fun _ _ => false } (.loc b o) = some (.loc c 0) := hp
    have hr := hb.rank
    unfold Model.t.regrown.run
    have l := fun s => loads (s := s) hb h0 (by omega) hp
    refine wp_then (wp_of_ok (l _) ?_)
    refine wp_then (wp_realloc hc (by decide) (fun d m1 hn h1 s1 => ?_) fun h => (h rfl).elim)
    have hn1 := hn.1
    have hb := hb.same s1
    have hd : b ≠ d := ne_of_rank (by omega)
    refine wp_storePtr hb (fun m2 h2 s2 => ?_)
    exact ⟨d, hd, hb.same s2, h1.same s2, h2⟩
  obtain ⟨_, a, e, d, hd, hb, hc, h⟩ := wp_returns run
  refine ⟨0, ?_⟩
  unfold REGROWN.Holds REGROWN.outcome
  rw [e]
  have w1 : writable' a (.loc b o) (8 : Int) = true := by simpa using writable_of hb hK (k := 8) h0 h8
  have w2 : writable' a (.loc d 0) (16 : Int) = true := by simpa using writable_of hc rfl (k := 16) (by omega) (by omega)
  simp [returned', REGROWN.Claimed, finds hb h0 (by omega) h, owned_of hc, w1, w2, separate', differentObjects', hd]
