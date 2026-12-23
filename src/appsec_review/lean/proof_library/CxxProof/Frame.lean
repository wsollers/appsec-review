import CxxProof.Numbers

/-!
What a proof has to know about memory, and what an operation leaves as it was. The facts are about
single blocks and ranges of bytes, so two objects that share a block need nothing special.

* `Blk m b K A n`: the block `b` is alive, of kind `K`, aligned to `A`, `n` bytes long.
* `Local m b A n`: `b` is a local variable, alive or not.
* `Has m b o xs`: from offset `o` on, `b` holds the bytes `xs`. A stored number `v` of `k` bytes is
  `leBytes k v`, a stored pointer `p` is `ptrBytes p`.
* `Nums m b o k`: the `k` bytes from `o` on are initialized and no parts of a pointer.
* `Same P m m'`: every block of `m` still has all properties and bytes for which `P` holds.
* `rank b`: blocks are numbered in the order of their creation, so `omega` can tell them apart.
-/

namespace CxxProof
open CxxModel

/-! ## Definitions -/

/-- The number of a block, or -1 for global storage. A new block gets `m.dyn.size`. -/
def rank : BlockId → Int
  | .dyn n => n
  | _ => -1

/-- `m` has the block `b`. -/
def Old (m : Mem) (b : BlockId) : Prop := m.block? b ≠ none

/-- The byte at offset `i` of the block `b`, and `.undef` outside it. -/
def byteAt (m : Mem) (b : BlockId) (i : Int) : Byte :=
  match m.block? b with
  | some bl => if i < 0 then .undef else bl.data.getD i.toNat .undef
  | none => .undef

/-- `b` is a live block of kind `K`, aligned to `A`, with `n` bytes. -/
def Blk (m : Mem) (b : BlockId) (K : Kind) (A n : Nat) : Prop :=
  ∃ bl, m.block? b = some bl ∧ bl.live = true ∧ bl.kind = K ∧ bl.align = A ∧ bl.data.size = n

/-- `b` is a local variable, whether or not its lifetime has begun. -/
def Local (m : Mem) (b : BlockId) (A n : Nat) : Prop :=
  ∃ bl, m.block? b = some bl ∧ bl.kind = .stack ∧ bl.align = A ∧ bl.data.size = n

/-- From offset `o` on, the block `b` holds the bytes `xs`. -/
structure Has (m : Mem) (b : BlockId) (o : Int) (xs : List Byte) : Prop where
  old : 0 < xs.length → Old m b
  byte : ∀ i : Nat, i < xs.length → byteAt m b (o + i) = xs.getD i .undef

/-- The `k` bytes from offset `o` on are numbers. -/
structure Nums (m : Mem) (b : BlockId) (o : Int) (k : Nat) : Prop where
  old : 0 < k → Old m b
  byte : ∀ i : Nat, i < k → ∃ v, byteAt m b (o + i) = .val v

/-- Every byte except the `k` bytes from offset `o` of `b` on. -/
@[reducible] def outside (b : BlockId) (o : Int) (k : Nat) : BlockId → Int → Prop :=
  fun b' i => b' ≠ b ∨ i < o ∨ o + k ≤ i

/-- The blocks of `m` are still there in `m'`, and each byte `i` of a block `b` with `P b i` is the
same. The other properties of `b` are the same if `P b i` holds for any `i`. -/
structure Same (P : BlockId → Int → Prop) (m m' : Mem) : Prop where
  block : ∀ b i bl, P b i → m.block? b = some bl → ∃ bl', m'.block? b = some bl' ∧
    { bl' with data := #[] } = { bl with data := #[] } ∧ bl'.data.size = bl.data.size
  byte : ∀ b i, P b i → Old m b → byteAt m' b i = byteAt m b i
  size : m.dyn.size ≤ m'.dyn.size
  oom : m'.oom = m.oom
  strict : m'.strict = m.strict

/-- Everything that `m` holds is unchanged in `m'`. There may be new blocks. -/
@[reducible] def Quiet (m m' : Mem) : Prop := Same (fun _ _ => True) m m'

theorem length_leBytes {v : BitVec w} : (leBytes n v).length = n := by simp [leBytes]
theorem length_ptrBytes : (ptrBytes p).length = 8 := by cases p <;> simp [ptrBytes]

theorem ne_of_rank (h : rank b ≠ rank c) : b ≠ c := fun e => h (e ▸ rfl)

/-- Closes the side conditions of the rules: ranges and alignment by `omega` or `cxx_num`, different
blocks by a hypothesis `b ≠ c` or by their `rank`. -/
scoped syntax "cxx_side" : tactic
macro_rules
  | `(tactic| cxx_side) => `(tactic| (
      try intros
      first
        | trivial
        | omega
        | (apply Or.inl
           first
             | assumption
             | exact Ne.symm (by assumption)
             | exact ne_of_rank (by omega)
             | (intro h; contradiction))
        | exact ⟨by cxx_side, by cxx_side⟩
        | (simp only [length_leBytes, length_ptrBytes, List.length_replicate, List.length_cons,
             List.length_nil] at *
           first | done | omega | cxx_side)
        | cxx_num
        | grind [ne_of_rank]))

/-! ## Memory after one operation -/

theorem block_push (m : Mem) (bl : Block) (b : BlockId) :
    (m.push bl).2.block? b = if b = .dyn m.dyn.size then some bl else m.block? b := by
  cases b with
  | dyn n => simp only [Mem.push, Mem.block?, BlockId.dyn.injEq, Array.getElem?_push]
  | glob g => simp [Mem.push, Mem.block?]
  | code f => simp [Mem.block?]

theorem lookup_modify (g g' : String) (f : Block → Block) (l : List (String × Block)) :
    (l.map fun (k, bl) => if k == g then (k, f bl) else (k, bl)).lookup g' =
      if g' = g then (l.lookup g').map f else l.lookup g' := by
  induction l with
  | nil => simp
  | cons kv rest ih =>
    obtain ⟨k, bl⟩ := kv
    simp only [List.map_cons, List.lookup_cons]
    by_cases hg : g' = k
    · subst hg
      by_cases hk : g' = g
      · subst hk; simp
      · simp [hk]
    · have h1 : (g' == k) = false := by simpa using hg
      by_cases hk : k = g
      · subst hk; simp only [beq_self_eq_true, ite_true, List.lookup_cons, h1]; exact ih
      · have h2 : (k == g) = false := by simpa using hk
        simp only [h2, Bool.false_eq_true, ite_false, List.lookup_cons, h1]; exact ih

theorem block_modify (m : Mem) (b b' : BlockId) (f : Block → Block) :
    (m.modifyBlock b f).block? b' = if b' = b then (m.block? b').map f else m.block? b' := by
  cases b with
  | dyn n =>
    cases b' with
    | dyn k =>
      simp only [Mem.modifyBlock, Mem.block?, BlockId.dyn.injEq, Array.getElem?_modify]
      by_cases h : n = k
      · subst h; simp
      · simp [h, Ne.symm h]
    | glob g => simp [Mem.modifyBlock, Mem.block?]
    | code g => simp [Mem.block?]
  | glob g =>
    cases b' with
    | glob k => simp only [Mem.modifyBlock, Mem.block?, BlockId.glob.injEq]; exact lookup_modify ..
    | dyn k => simp [Mem.modifyBlock, Mem.block?]
    | code k => simp [Mem.block?]
  | code g => cases b' <;> simp [Mem.modifyBlock, Mem.block?]

theorem size_modify (m : Mem) (b : BlockId) (f : Block → Block) :
    (m.modifyBlock b f).dyn.size = m.dyn.size := by cases b <;> simp [Mem.modifyBlock]

theorem block_modify_self {m : Mem} {bl : Block} (h : m.block? b = some bl) (f : Block → Block) :
    (m.modifyBlock b f).block? b = some (f bl) := by rw [block_modify, ite_eq_left rfl, h]; rfl

theorem size_writeAt : ∀ (xs : List Byte) (d : Array Byte) (o : Nat), (Mem.writeAt d o xs).size = d.size := by
  intro xs
  induction xs with
  | nil => intros; rfl
  | cons x xs ih => intro d o; simp [Mem.writeAt, ih]

theorem getD_writeAt_out : ∀ (xs : List Byte) (d : Array Byte) (o i : Nat), ¬(o ≤ i ∧ i < o + xs.length) →
    (Mem.writeAt d o xs).getD i .undef = d.getD i .undef := by
  intro xs
  induction xs with
  | nil => intros; rfl
  | cons x xs ih =>
    intro d o i h
    simp only [List.length_cons] at h
    rw [Mem.writeAt, ih _ _ _ (by omega)]
    have : o ≠ i := by omega
    simp [Array.getD_eq_getD_getElem?, this]

theorem getD_writeAt_in : ∀ (xs : List Byte) (d : Array Byte) (o i : Nat), o + xs.length ≤ d.size → i < xs.length →
    (Mem.writeAt d o xs).getD (o + i) .undef = xs.getD i .undef := by
  intro xs
  induction xs with
  | nil => intro d o i _ h; simp at h
  | cons x xs ih =>
    intro d o i h hi
    simp only [List.length_cons] at h hi
    rw [Mem.writeAt]
    cases i with
    | zero =>
      rw [getD_writeAt_out _ _ _ _ (by omega)]
      have : o < d.size := by omega
      simp [Array.getD_eq_getD_getElem?, this]
    | succ i =>
      rw [show o + (i + 1) = o + 1 + i by omega, ih _ _ _ (by simp; omega) (by omega), List.getD_cons_succ]

theorem byteAt_of {m : Mem} {bl : Block} (h : m.block? b = some bl) (h0 : 0 ≤ i) :
    byteAt m b i = bl.data.getD i.toNat .undef := by
  simp only [byteAt, h]; rw [ite_eq_right (by omega)]

theorem byteAt_congr {m m' : Mem} (h : m'.block? b = m.block? b) : byteAt m' b i = byteAt m b i := by
  simp only [byteAt, h]

theorem byteAt_bound {m : Mem} {bl : Block} (h : m.block? b = some bl) (hv : byteAt m b i ≠ .undef) :
    0 ≤ i ∧ i < bl.data.size := by
  by_cases h0 : 0 ≤ i
  · rw [byteAt_of h h0] at hv
    refine ⟨h0, Int.not_le.mp fun hs => hv ?_⟩
    have : bl.data.size ≤ i.toNat := by omega
    simp [Array.getD_eq_getD_getElem?, Array.getElem?_eq_none this]
  · exfalso; apply hv; simp only [byteAt, h]; rw [ite_eq_left (by omega)]

/-! ## Facts about blocks -/

theorem old_of {m : Mem} {bl : Block} (h : m.block? b = some bl) : Old m b := by simp [Old, h]

theorem Old.rank (h : Old m b) : rank b < m.dyn.size := by
  cases b with
  | dyn n => simp only [Old, Mem.block?, ne_eq, Array.getElem?_eq_none_iff] at h; simp only [CxxProof.rank]; omega
  | glob g => simp only [CxxProof.rank]; omega
  | code g => simp [Old, Mem.block?] at h

/-- A block that the claim describes: turns what is known about it into `Blk`. -/
theorem Blk.of {m : Mem} {bl : Block} (h : m.block? b = some bl) (hl : bl.live = true) :
    Blk m b bl.kind bl.align bl.data.size := ⟨bl, h, hl, rfl, rfl, rfl⟩

theorem blk_push (m : Mem) {bl : Block} (hl : bl.live = true) :
    Blk (m.push bl).2 (.dyn m.dyn.size) bl.kind bl.align bl.data.size :=
  .of (by rw [block_push, ite_eq_left rfl]) hl

theorem size_push (m : Mem) (bl : Block) : m.dyn.size < (m.push bl).2.dyn.size := by simp [Mem.push]

theorem Blk.old (h : Blk m b K A n) : Old m b := by obtain ⟨bl, h, _⟩ := h; exact old_of h
theorem Local.old (h : Local m b A n) : Old m b := by obtain ⟨bl, h, _⟩ := h; exact old_of h

/-- The number of a block that exists is below `m.dyn.size`. Put it into the context for `omega`. -/
theorem Blk.rank (h : Blk m b K A n) : rank b < m.dyn.size := h.old.rank
@[inherit_doc Blk.rank]
theorem Local.rank (h : Local m b A n) : CxxProof.rank b < m.dyn.size := h.old.rank

/-- A live local variable, for the end of its lifetime. -/
theorem Blk.local (h : Blk m b .stack A n) : Local m b A n := by
  obtain ⟨bl, h1, _, h3⟩ := h; exact ⟨bl, h1, h3⟩

/-! ## What stays the same -/

theorem Same.refl (P) (m : Mem) : Same P m m :=
  ⟨fun _ _ bl _ h => ⟨bl, h, rfl, rfl⟩, fun _ _ _ _ => rfl, Nat.le_refl _, rfl, rfl⟩

theorem Same.old (s : Same P m m') (hp : P b i) (h : Old m b) : Old m' b := by
  cases hb : m.block? b with
  | none => exact absurd hb h
  | some bl => obtain ⟨bl', h', _⟩ := s.block b i bl hp hb; exact old_of h'

/-- Two steps after another. What stays the same is `P`, which has to be left alone by both steps. A
block that did not exist in `m` is no concern. -/
theorem Same.trans {P P1 P2} {m m1 m2 : Mem} (s : Same P1 m m1) (s' : Same P2 m1 m2)
    (h1 : ∀ b i, rank b < m.dyn.size → P b i → P1 b i := by cxx_side)
    (h2 : ∀ b i, rank b < m.dyn.size → P b i → P2 b i := by cxx_side) : Same P m m2 := by
  refine ⟨fun b i bl hp hb => ?_, fun b i hp ho => ?_, Nat.le_trans s.size s'.size, s'.oom.trans s.oom,
    s'.strict.trans s.strict⟩
  · have hr := (old_of hb).rank
    obtain ⟨bl1, e1, e2, e3⟩ := s.block b i bl (h1 b i hr hp) hb
    obtain ⟨bl2, g1, g2, g3⟩ := s'.block b i bl1 (h2 b i hr hp) e1
    exact ⟨bl2, g1, g2.trans e2, g3.trans e3⟩
  · have hr := ho.rank
    rw [s'.byte b i (h2 b i hr hp) (s.old (h1 b i hr hp) ho), s.byte b i (h1 b i hr hp) ho]

/-- States less than is known. -/
theorem Same.mono {P P1} {m m' : Mem} (s : Same P1 m m')
    (h : ∀ b i, rank b < m.dyn.size → P b i → P1 b i := by cxx_side) : Same P m m' :=
  s.trans (Same.refl P m') h fun _ _ _ hp => hp

theorem same_of_blocks {m m' : Mem} (h : ∀ b, m'.block? b = m.block? b) (hs : m'.dyn.size = m.dyn.size)
    (ho : m'.oom = m.oom) (ht : m'.strict = m.strict) : Same P m m' :=
  ⟨fun b _ bl _ hb => ⟨bl, by rw [h, hb], rfl, rfl⟩, fun b _ _ _ => byteAt_congr (h b), by omega, ho, ht⟩

theorem same_push (m : Mem) (bl : Block) : Quiet m (m.push bl).2 := by
  have h : ∀ b, Old m b → (m.push bl).2.block? b = m.block? b := fun b hb => by
    rw [block_push, ite_eq_right]; rintro rfl; have := hb.rank; simp only [CxxProof.rank] at this; omega
  refine ⟨fun b _ bl' _ hb => ⟨bl', by rw [h b (old_of hb), hb], rfl, rfl⟩,
    fun b _ _ hb => byteAt_congr (h b hb), ?_, rfl, rfl⟩
  simp [Mem.push]

/-- For an operation that changes one block as a whole. -/
theorem same_modify (m : Mem) (b : BlockId) (f : Block → Block) :
    Same (fun b' _ => b' ≠ b) m (m.modifyBlock b f) := by
  refine ⟨fun b' _ bl hb h => ⟨bl, by rw [block_modify, ite_eq_right hb, h], rfl, rfl⟩,
    fun b' _ hb _ => byteAt_congr (by rw [block_modify, ite_eq_right hb]), Nat.le_of_eq (size_modify ..).symm, ?_, ?_⟩ <;>
    cases b <;> rfl

/-- A write leaves all bytes outside its range alone, also those of the same block. -/
theorem same_write (m : Mem) (b : BlockId) (o : Nat) (xs : List Byte) :
    Same (outside b o xs.length) m (m.write b o xs) := by
  refine ⟨fun b' i bl _ h => ?_, fun b' i hp _ => ?_, Nat.le_of_eq (size_modify ..).symm, ?_, ?_⟩
  · rw [Mem.write, block_modify, h]
    split
    · exact ⟨_, rfl, rfl, size_writeAt ..⟩
    · exact ⟨_, rfl, rfl, rfl⟩
  · by_cases hb : b' = b
    · subst hb
      simp only [byteAt, Mem.write, block_modify]
      cases m.block? b' with
      | none => rfl
      | some bl =>
        simp only [ite_true, Option.map_some]
        split
        · rfl
        · rw [getD_writeAt_out _ _ _ _ (by rcases hp with hp | hp | hp; exact absurd rfl hp; all_goals omega)]
    · exact byteAt_congr (by rw [Mem.write, block_modify, ite_eq_right hb])
  all_goals rw [Mem.write]; cases b <;> rfl

theorem Blk.same_at {P} (h : Blk m b K A n) (s : Same P m m') (hp : P b i) : Blk m' b K A n := by
  obtain ⟨bl, h1, h2, h3, h4, h5⟩ := h
  obtain ⟨bl', e1, e2, e3⟩ := s.block b i bl hp h1
  have a1 := congrArg Block.live e2; have a2 := congrArg Block.kind e2; have a3 := congrArg Block.align e2
  exact ⟨bl', e1, a1.trans h2, a2.trans h3, a3.trans h4, e3.trans h5⟩

/-- Carries a fact about a block over a step. The step may change bytes of the block: the condition is
about the offset -1, which no write touches. -/
theorem Blk.same {P} (h : Blk m b K A n) (s : Same P m m') (hp : P b (-1) := by cxx_side) :
    Blk m' b K A n := h.same_at s hp

@[inherit_doc Blk.same]
theorem Local.same {P} (h : Local m b A n) (s : Same P m m') (hp : P b (-1) := by cxx_side) :
    Local m' b A n := by
  obtain ⟨bl, h1, h3, h4, h5⟩ := h
  obtain ⟨bl', e1, e2, e3⟩ := s.block b _ bl hp h1
  have a2 := congrArg Block.kind e2; have a3 := congrArg Block.align e2
  exact ⟨bl', e1, a2.trans h3, a3.trans h4, e3.trans h5⟩

/-- Carries known bytes over a step that does not write to them. -/
theorem Has.same {P} (h : Has m b o xs) (s : Same P m m')
    (hp : ∀ i, o ≤ i → i < o + xs.length → P b i := by cxx_side) : Has m' b o xs :=
  ⟨fun hx => s.old (hp o (by omega) (by omega)) (h.old hx), fun i hi => by
    rw [s.byte b _ (hp _ (by omega) (by omega)) (h.old (by omega))]; exact h.byte i hi⟩

/-- Carries initialized bytes over a step that does not write to them. -/
theorem Nums.same {P} (h : Nums m b o k) (s : Same P m m')
    (hp : ∀ i, o ≤ i → i < o + k → P b i := by cxx_side) : Nums m' b o k :=
  ⟨fun hx => s.old (hp o (by omega) (by omega)) (h.old hx), fun i hi => by
    rw [s.byte b _ (hp _ (by omega) (by omega)) (h.old (by omega))]; exact h.byte i hi⟩

/-! ## Bytes -/

/-- Writes the offset in another way. -/
theorem Has.at (h : Has m b o xs) (e : o' = o := by omega) : Has m b o' xs := e ▸ h

/-- Writes the range in another way. -/
theorem Nums.at {k k' : Nat} (h : Nums m b o k) (e : o' = o := by omega) (e' : k' = k := by omega) : Nums m b o' k' :=
  e ▸ e' ▸ h

/-- A part of an initialized range. -/
theorem Nums.sub {k k' : Nat} (h : Nums m b o k) (h0 : o ≤ o' := by omega) (h1 : o' + k' ≤ o + k := by omega) :
    Nums m b o' k' :=
  ⟨fun hk => h.old (by omega), fun i hi => by
    have := h.byte (o' - o + i).toNat (by omega)
    rwa [show o + ((o' - o + i).toNat : Int) = o' + i by omega] at this⟩

/-- Two initialized ranges, one after the other. -/
theorem Nums.join (h : Nums m b o k) (h' : Nums m b o' k') (e : o' = o + k := by omega) : Nums m b o (k + k') :=
  ⟨fun hk => by by_cases h0 : 0 < k; exact h.old h0; exact h'.old (by omega), fun i hi => by
    by_cases hk : i < k
    · exact h.byte i hk
    · have := h'.byte (i - k) (by omega)
      rwa [show o' + ((i - k : Nat) : Int) = o + i by omega] at this⟩

theorem nums_nil : Nums m b o 0 := ⟨fun h => by omega, fun i h => by omega⟩

theorem Has.nums_of (h : Has m b o xs) (hx : ∀ x ∈ xs, ∃ v, x = .val v) : Nums m b o xs.length :=
  ⟨h.old, fun i hi => by
    rw [h.byte i hi, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi]
    exact hx _ (List.getElem_mem hi)⟩

theorem leBytes_val {v : BitVec w} : ∀ x ∈ leBytes n v, ∃ u, x = .val u := by
  intro x hx; simp only [leBytes, List.mem_map] at hx; obtain ⟨i, _, rfl⟩ := hx; exact ⟨_, rfl⟩

/-- A stored number is initialized. -/
theorem Has.nums {v : BitVec w} (h : Has m b o (leBytes k v)) : Nums m b o k := by
  have := h.nums_of leBytes_val; rwa [length_leBytes] at this

theorem leBytes_succ (n : Nat) (v : BitVec w) :
    leBytes (n + 1) v = .val (v.setWidth 8) :: leBytes n (v >>> 8) := by
  simp only [leBytes, List.range_succ_eq_map, List.map_cons, List.map_map]
  congr 1
  apply List.map_congr_left
  intro i _
  simp only [Function.comp, ← BitVec.shiftRight_add]
  rw [show 8 * i.succ = 8 + 8 * i by omega]

theorem leBytes_congr {v : BitVec w} {u : BitVec w'} (h : v.toNat = u.toNat) (n : Nat) :
    leBytes n v = leBytes n u := by
  simp only [leBytes]
  apply List.map_congr_left
  intro i _
  congr 1
  apply BitVec.eq_of_toNat_eq
  simp [h]

/-- Reading back a stored number. -/
theorem leNat_leBytes : ∀ (n : Nat) {w : Nat} (v : BitVec w), leNat (leBytes n v) = .ok (v.toNat % 2 ^ (8 * n)) := by
  intro n
  induction n with
  | zero => intro w v; simp [leBytes, leNat, Nat.mod_one]
  | succ n ih =>
    intro w v
    rw [leBytes_succ, leNat, ih]
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    rw [show 8 * (n + 1) = 8 + 8 * n by omega, Nat.pow_add, Nat.mod_mul]

theorem leBytes_of_vals : ∀ (xs : List Byte), (∀ x ∈ xs, ∃ v, x = .val v) →
    ∃ v : BitVec (8 * xs.length), xs = leBytes xs.length v := by
  intro xs
  induction xs with
  | nil => intro _; exact ⟨0#0, rfl⟩
  | cons x xs ih =>
    intro h
    obtain ⟨u, rfl⟩ := h x (by simp)
    obtain ⟨v, hv⟩ := ih fun y hy => h y (by simp [hy])
    have hu := u.isLt; have hv' := v.isLt
    have hp : 2 ^ (8 * (xs.length + 1)) = 256 * 2 ^ (8 * xs.length) := by
      rw [show 8 * (xs.length + 1) = 8 + 8 * xs.length by omega, Nat.pow_add]
    have hn : (BitVec.ofNat (8 * (xs.length + 1)) (u.toNat + 256 * v.toNat)).toNat = u.toNat + 256 * v.toNat := by
      rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
    refine ⟨BitVec.ofNat _ (u.toNat + 256 * v.toNat), ?_⟩
    rw [List.length_cons, leBytes_succ]
    congr 1
    · congr 1
      apply BitVec.eq_of_toNat_eq
      rw [BitVec.toNat_setWidth, hn]; omega
    · conv => lhs; rw [hv]
      apply leBytes_congr
      rw [BitVec.toNat_ushiftRight, hn, Nat.shiftRight_eq_div_pow]; omega

theorem leBytes_of_bytes (f : Nat → Byte) (k : Nat) (h : ∀ i, i < k → ∃ v, f i = .val v) :
    ∃ v : BitVec (8 * k), (List.range k).map f = leBytes k v := by
  obtain ⟨v, hv⟩ := leBytes_of_vals ((List.range k).map f) (by
    intro x hx
    simp only [List.mem_map, List.mem_range] at hx
    obtain ⟨i, hi, rfl⟩ := hx
    exact h i hi)
  have hl : ((List.range k).map f).length = k := by simp
  refine ⟨v.setWidth _, hv.trans ?_⟩
  refine (congrArg (leBytes · v) hl).trans (leBytes_congr ?_ _)
  have := v.isLt
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_of_lt_of_eq this (by rw [hl]))]

/-- Gives the number that initialized bytes hold a name. -/
theorem Nums.value (h : Nums m b o k) : ∃ v : BitVec (8 * k), Has m b o (leBytes k v) := by
  obtain ⟨v, hv⟩ := leBytes_of_bytes (fun i => byteAt m b (o + (i : Int))) k h.byte
  refine ⟨v, fun hx => h.old (by rwa [length_leBytes] at hx), fun i hi => ?_⟩
  have hi : i < k := by rwa [length_leBytes] at hi
  rw [← hv, List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hi]
  rfl

theorem decode_ptrBytes (p : Ptr) : decodePtr (ptrBytes p) = .ok p := by
  cases p with
  | null => rfl
  | loc b o => simp [decodePtr, ptrBytes, List.range, List.range.loop]

theorem ptrBytes_ne : ∀ x ∈ ptrBytes p, x ≠ .undef := by
  intro x hx; cases p <;> simp [ptrBytes] at hx <;> grind

theorem Has.bytes {bl : Block} (h : Has m b o xs) (hb : m.block? b = some bl) (h0 : 0 ≤ o) :
    m.bytes b o.toNat xs.length = xs := by
  simp only [Mem.bytes, hb]
  apply List.ext_getElem (by simp)
  intro i h1 h2
  have := h.byte i h2
  rw [byteAt_of hb (by omega), List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2] at this
  simpa [show o.toNat + i = (o + i).toNat by omega] using this

/-- Bytes that are not indeterminate lie inside their block. -/
theorem Has.bound (h : Has m b o xs) (hb : Blk m b K A n) (hx : ∀ x ∈ xs, x ≠ .undef) (hl : 0 < xs.length) :
    0 ≤ o ∧ o + xs.length ≤ n := by
  obtain ⟨bl, hb, _, _, _, rfl⟩ := hb
  have a (i : Nat) (hi : i < xs.length) : 0 ≤ o + i ∧ o + i < bl.data.size := by
    refine byteAt_bound hb ?_
    rw [h.byte i hi, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hi]
    exact hx _ (List.getElem_mem hi)
  have := a 0 hl; have := a (xs.length - 1) (by omega)
  omega

/-- Initialized bytes lie inside their block. -/
theorem Nums.bound (h : Nums m b o k) (hb : Blk m b K A n) (hk : 0 < k := by omega) : 0 ≤ o ∧ o + k ≤ n := by
  obtain ⟨v, hv⟩ := h.value
  have := hv.bound hb (fun x hx => by obtain ⟨u, rfl⟩ := leBytes_val x hx; nofun) (by rwa [length_leBytes])
  rwa [length_leBytes] at this

/-- Carries an initialized range over a step that writes numbers to a part of it. -/
theorem Nums.write {k k' : Nat} (h : Nums m b o k) (s : Same (outside b o' k') m m') (h' : Nums m' b o' k') :
    Nums m' b o k :=
  ⟨fun hk => s.old (i := o' - 1) (.inr (.inl (by omega))) (h.old hk), fun i hi => by
    by_cases hr : o' ≤ o + i ∧ o + i < o' + k'
    · have := h'.byte (o + i - o').toNat (by omega)
      rwa [show o' + ((o + i - o').toNat : Int) = o + i by omega] at this
    · rw [s.byte b _ (.inr (by omega)) (h.old (by omega))]; exact h.byte i hi⟩

/-- The bytes that were written. -/
theorem has_write {m : Mem} {o : Nat} (h : Blk m b K A n) (hn : o + xs.length ≤ n) : Has (m.write b o xs) b o xs := by
  obtain ⟨bl, hb, _, _, _, rfl⟩ := h
  have hb' : (m.write b o xs).block? b = some { bl with data := Mem.writeAt bl.data o xs } := by
    rw [Mem.write, block_modify_self hb]
  refine ⟨fun _ => old_of hb', fun i hi => ?_⟩
  rw [byteAt_of hb' (by omega), show ((o : Int) + i).toNat = o + i by omega]
  exact getD_writeAt_in _ _ _ _ hn hi

/-! ## Leaving a function -/

theorem pop_get (base : Nat) : ∀ (l : List Nat) (d : Array Block) (j : Nat),
    ((l.foldl (fun d i => d.modify (base + i) fun b => if b.kind == .stack then { b with live := false } else b) d)[j]?).map
      (fun bl => { bl with live := true }) = d[j]?.map fun bl => { bl with live := true } := by
  intro l
  induction l with
  | nil => intros; rfl
  | cons i l ih =>
    intro d j
    rw [List.foldl_cons, ih, Array.getElem?_modify]
    split
    · cases d[j]? <;> simp only [Option.map_none, Option.map_some]
      split <;> rfl
    · rfl

theorem pop_get_eq (base : Nat) : ∀ (l : List Nat) (d : Array Block) (j : Nat),
    (j < base ∨ ∃ bl, d[j]? = some bl ∧ bl.kind ≠ .stack) →
    (l.foldl (fun d i => d.modify (base + i) fun b => if b.kind == .stack then { b with live := false } else b) d)[j]? = d[j]? := by
  intro l
  induction l with
  | nil => intros; rfl
  | cons i l ih =>
    intro d j h
    have e : (d.modify (base + i) fun b => if b.kind == .stack then { b with live := false } else b)[j]? = d[j]? := by
      rw [Array.getElem?_modify]
      split
      · next hj =>
        rcases h with h | ⟨bl, h, hk⟩
        · omega
        · rw [h]; simp [hk]
      · rfl
    rw [List.foldl_cons, ih _ _ (by rw [e]; exact h), e]

theorem pop_size (m : Mem) (base : Nat) : (m.popFrame base).dyn.size = m.dyn.size := by
  have (l : List Nat) : ∀ d : Array Block, (l.foldl (fun d i => d.modify (base + i) fun b =>
      if b.kind == .stack then { b with live := false } else b) d).size = d.size := by
    induction l with
    | nil => intros; rfl
    | cons i l ih => intro d; rw [List.foldl_cons, ih]; simp
  exact this _ _

theorem pop_block {m : Mem} {base : Nat} (h : rank b < base ∨ ∃ bl, m.block? b = some bl ∧ bl.kind ≠ .stack) :
    (m.popFrame base).block? b = m.block? b := by
  cases b with
  | dyn j => exact pop_get_eq _ _ _ _ (h.imp (by simp only [rank]; omega) id)
  | glob g => rfl
  | code g => rfl

theorem pop_byte (m : Mem) (base : Nat) (b : BlockId) (i : Int) : byteAt (m.popFrame base) b i = byteAt m b i := by
  cases b with
  | dyn j =>
    have := pop_get base (List.range (m.dyn.size - base)) m.dyn j
    simp only [byteAt, Mem.block?, Mem.popFrame]
    revert this
    generalize (List.foldl _ m.dyn (List.range (m.dyn.size - base)))[j]? = x
    cases x <;> cases m.dyn[j]? <;> simp <;> grind
  | glob g => rfl
  | code g => rfl

theorem pop_isOld {m : Mem} {base : Nat} : Old (m.popFrame base) b ↔ Old m b := by
  cases b with
  | dyn j => simp only [Old, Mem.block?, ne_eq, Array.getElem?_eq_none_iff]; have := pop_size m base; omega
  | glob g => rfl
  | code g => rfl

/-- What a function body leaves as it was, the function leaves as it was. -/
theorem Same.pop {P} (s : Same P m m') : Same P m (m'.popFrame m.dyn.size) := by
  refine ⟨fun b i bl hp hb => ?_, fun b i hp ho => (pop_byte ..).trans (s.byte b i hp ho), ?_, s.oom, s.strict⟩
  · rw [pop_block (.inl (old_of hb).rank)]; exact s.block b i bl hp hb
  · rw [pop_size]; exact s.size

/-- A block after its function has been left: one of the caller, or one that is not on the stack. -/
theorem Blk.pop {base : Nat} (h : Blk m b K A n)
    (hk : CxxProof.rank b < base ∨ K ≠ .stack := by first | (apply Or.inl; omega) | (apply Or.inr; first | assumption | nofun)) :
    Blk (m.popFrame base) b K A n := by
  obtain ⟨bl, h1, h2, h3, h4⟩ := h
  exact ⟨bl, by rw [pop_block (hk.imp id fun hk => ⟨bl, h1, by rw [h3]; exact hk⟩), h1], h2, h3, h4⟩

/-- Known bytes after a function has been left. -/
theorem Has.pop {base : Nat} (h : Has m b o xs) : Has (m.popFrame base) b o xs :=
  ⟨fun hx => pop_isOld.mpr (h.old hx), fun i hi => (pop_byte ..).trans (h.byte i hi)⟩

/-- Initialized bytes after a function has been left. -/
theorem Nums.pop {base : Nat} (h : Nums m b o k) : Nums (m.popFrame base) b o k :=
  ⟨fun hx => pop_isOld.mpr (h.old hx), fun i hi => by rw [pop_byte]; exact h.byte i hi⟩

end CxxProof
