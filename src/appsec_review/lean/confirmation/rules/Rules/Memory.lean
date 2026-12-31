import CxxModel
/-!
# Rules.Memory

What a store or a call leaves unchanged in memory, for proofs about generated models. Nothing here is about one program.
-/

namespace CxxModel

/-! ## Pointers -/

/-- Pointer arithmetic without the checks. `ptrAdd`, `ptrIndex` and `ptrField` give this when they succeed. -/
def Ptr.plus : Ptr → Int → Ptr
  | .null, _ => .null
  | .loc b i, d => .loc b (i + d)

@[simp] theorem Ptr.plus_loc : (Ptr.loc b i).plus d = .loc b (i + d) := rfl
@[simp] theorem Ptr.plus_null : Ptr.null.plus d = .null := rfl

@[simp] theorem Ptr.plus_plus (p : Ptr) (d e : Int) : (p.plus d).plus e = p.plus (d + e) := by
  cases p <;> simp [Ptr.plus, Int.add_assoc]

/-- The `n` bytes at `p` and the `k` bytes at `q` don't overlap. -/
def Apart (p : Ptr) (n : Nat) (q : Ptr) (k : Nat) : Prop :=
  ∀ b i c j, p = .loc b i → q = .loc c j → b ≠ c ∨ i + n ≤ j ∨ j + k ≤ i

theorem Apart.symm (h : Apart p n q k) : Apart q k p n := fun b i c j hp hq => by
  rcases h c j b i hq hp with h | h | h
  · exact .inl (Ne.symm h)
  · exact .inr (.inr h)
  · exact .inr (.inl h)

/-- Two fields of one object. -/
theorem Apart.fields {p : Ptr} {d e : Int} {n k : Nat} (h : d + n ≤ e ∨ e + k ≤ d) : Apart (p.plus d) n (p.plus e) k := by
  intro b i c j hp hq
  cases p with
  | null => cases hp
  | loc a o =>
    simp only [Ptr.plus_loc, Ptr.loc.injEq] at hp hq
    omega

/-- A field of an object and its start. -/
theorem Apart.start {p : Ptr} {d : Int} {n k : Nat} (h : d + n ≤ 0 ∨ (k : Int) ≤ d) : Apart (p.plus d) n p k := by
  intro b i c j hp hq
  cases p with
  | null => cases hp
  | loc a o =>
    simp only [Ptr.plus_loc, Ptr.loc.injEq] at hp hq
    omega

theorem Apart.blocks (h : b ≠ c) : Apart (.loc b i) n (.loc c j) k := by
  intro _ _ _ _ hp hq; cases hp; cases hq; exact .inl h

theorem Apart.offsets {i j : Int} {n k : Nat} (h : i + n ≤ j ∨ j + k ≤ i) : Apart (.loc b i) n (.loc c j) k := by
  intro _ _ _ _ hp hq; cases hp; cases hq; exact .inr h

/-! ## What memory holds -/

/-- The bytes `i` to `i + n` of a block. -/
def Block.read (bl : Block) (i n : Nat) : List Byte := (List.range n).map fun j => bl.data.getD (i + j) .undef

theorem Mem.bytes_eq {m : Mem} (h : m.block? b = some bl) : m.bytes b i n = bl.read i n := by simp [Mem.bytes, Block.read, h]

/-- The `n` bytes at `p` hold the integer `v`. A load of `p` that succeeds gives this. -/
def IntIs (m : Mem) (p : Ptr) (n : Nat) (v : BitVec (8 * n)) : Prop :=
  ∃ b, ∃ i : Nat, ∃ bl x, p = .loc b i ∧ m.block? b = some bl ∧ i + n ≤ bl.data.size ∧ leNat (bl.read i n) = .ok x ∧
    v = BitVec.ofNat (8 * n) x

/-- The 8 bytes at `p` hold the pointer `q`. -/
def PtrIs (m : Mem) (p q : Ptr) : Prop :=
  ∃ b, ∃ i : Nat, ∃ bl, p = .loc b i ∧ m.block? b = some bl ∧ i + 8 ≤ bl.data.size ∧ decodePtr (bl.read i 8) = .ok q

/-- `p` points to an object that memory describes, whatever its offset. -/
def There (m : Mem) (p : Ptr) : Prop := ∃ b i bl, p = .loc b i ∧ m.block? b = some bl

/-- If the `n` bytes at `p` hold an integer, it fulfils `P`. This survives calls that end the lifetime of `p`. -/
def IntAt (m : Mem) (p : Ptr) (n : Nat) (P : BitVec (8 * n) → Prop) : Prop := There m p ∧ ∀ v, IntIs m p n v → P v

/-- If the 8 bytes at `p` hold a pointer, it fulfils `P`. -/
def PtrAt (m : Mem) (p : Ptr) (P : Ptr → Prop) : Prop := There m p ∧ ∀ q, PtrIs m p q → P q

/-- `p` points to an object with room for `n` bytes from there on. -/
def Room (m : Mem) (p : Ptr) (n : Nat) : Prop :=
  ∃ b i bl, p = .loc b i ∧ m.block? b = some bl ∧ 0 ≤ i ∧ i + n ≤ bl.data.size

/-- If the 8 bytes at `p` hold a pointer, it is null or points to an object with room for `n` bytes. -/
def PtrRoom (m : Mem) (p : Ptr) (n : Nat) : Prop := There m p ∧ ∀ q, PtrIs m p q → q = .null ∨ Room m q n

/-- Two loads of the same integer, with nothing in between, give the same value. -/
theorem IntIs.same (h : IntIs m p n v) (h' : IntIs m p n w) : v = w := by
  obtain ⟨b, i, bl, x, rfl, hb, -, hx, rfl⟩ := h
  obtain ⟨c, j, cl, y, hp, hc, -, hy, rfl⟩ := h'
  simp only [Ptr.loc.injEq] at hp
  obtain ⟨rfl, hij⟩ := hp
  have hij : i = j := by omega
  subst hij
  rw [hb] at hc; cases hc
  rw [hx] at hy; cases hy; rfl

theorem PtrIs.same (h : PtrIs m p q) (h' : PtrIs m p r) : q = r := by
  obtain ⟨b, i, bl, rfl, hb, -, hx⟩ := h
  obtain ⟨c, j, cl, hp, hc, -, hy⟩ := h'
  simp only [Ptr.loc.injEq] at hp
  obtain ⟨rfl, hij⟩ := hp
  have hij : i = j := by omega
  subst hij
  rw [hb] at hc; cases hc
  rw [hx] at hy; cases hy; rfl

theorem IntIs.there (h : IntIs m p n v) : There m p := let ⟨b, i, bl, _, hp, hb, _⟩ := h; ⟨b, i, bl, hp, hb⟩
theorem PtrIs.there (h : PtrIs m p q) : There m p := let ⟨b, i, bl, hp, hb, _⟩ := h; ⟨b, i, bl, hp, hb⟩
theorem There.plus (h : There m p) : There m (p.plus d) := let ⟨b, i, bl, hp, hb⟩ := h; ⟨b, i + d, bl, by rw [hp]; rfl, hb⟩
theorem There.base (h : There m (p.plus d)) : There m p := by
  obtain ⟨b, i, bl, hp, hb⟩ := h
  cases p with
  | null => cases hp
  | loc c j => cases hp; exact ⟨_, j, bl, rfl, hb⟩

theorem IntIs.at (h : IntIs m p n v) (hv : P v) : IntAt m p n P := ⟨h.there, fun _ h' => h.same h' ▸ hv⟩
theorem PtrIs.at (h : PtrIs m p q) (hq : P q) : PtrAt m p P := ⟨h.there, fun _ h' => h.same h' ▸ hq⟩

/-! ## Changes that are no store -/

/-- From `m` to `m'` nothing was stored: every block keeps its bytes or loses all of them, and new blocks have no values.
Local variables, allocation, `free` and the end of a function change memory in this way. -/
def Mem.Keeps (m m' : Mem) : Prop :=
  m'.strict = m.strict ∧ (∀ b bl', m'.block? b = some bl' → (∀ i, bl'.data.getD i .undef = .undef) ∨
    ∃ bl, m.block? b = some bl ∧ bl'.data = bl.data) ∧ ∀ b bl, m.block? b = some bl → ∃ bl', m'.block? b = some bl' ∧ bl'.data.size = bl.data.size

theorem Mem.Keeps.refl (m : Mem) : m.Keeps m := ⟨rfl, fun _ bl h => .inr ⟨bl, h, rfl⟩, fun _ bl h => ⟨bl, h, rfl⟩⟩

theorem Mem.Keeps.trans (h : Mem.Keeps m m') (h' : Mem.Keeps m' m'') : Mem.Keeps m m'' := by
  refine ⟨h'.1.trans h.1, fun b bl hb => ?_, fun b bl hb => 
    let ⟨bl', hb', hs⟩ := h.2.2 b bl hb; let ⟨bl2, h2, hs2⟩ := h'.2.2 b bl' hb'; ⟨bl2, h2, hs2.trans hs⟩⟩
  rcases h'.2.1 b bl hb with hu | ⟨bl', hb', hd⟩
  · exact .inl hu
  · rcases h.2.1 b bl' hb' with hu | ⟨bl'', hb'', hd'⟩
    · exact .inl (by rw [hd]; exact hu)
    · exact .inr ⟨bl'', hb'', hd.trans hd'⟩

theorem leNat_undef {bl : Block} (h : ∀ i, bl.data.getD i .undef = .undef) (hn : 0 < n) : leNat (bl.read i n) ≠ .ok x := by
  cases n with
  | zero => omega
  | succ n =>
    simp only [Block.read, List.range_succ_eq_map, List.map_cons, h]
    simp [leNat]

theorem decodePtr_undef {bl : Block} (h : ∀ i, bl.data.getD i .undef = .undef) : decodePtr (bl.read i 8) ≠ .ok q := by
  simp [Block.read, List.range_succ_eq_map, h, decodePtr]

theorem Block.read_congr {a b : Block} (h : a.data = b.data) : a.read i n = b.read i n := by simp [Block.read, h]

theorem Mem.Keeps.int (h : Mem.Keeps m m') (hn : 0 < n) (hv : IntIs m' p n v) : IntIs m p n v := by
  obtain ⟨b, i, bl', x, rfl, hb, hi, hx, rfl⟩ := hv
  rcases h.2.1 b bl' hb with hu | ⟨bl, hb', hd⟩
  · exact absurd hx (leNat_undef hu hn)
  · exact ⟨b, i, bl, x, rfl, hb', by rw [← hd]; exact hi, by rw [← Block.read_congr hd]; exact hx, rfl⟩

theorem Mem.Keeps.ptr (h : Mem.Keeps m m') (hq : PtrIs m' p q) : PtrIs m p q := by
  obtain ⟨b, i, bl', rfl, hb, hi, hx⟩ := hq
  rcases h.2.1 b bl' hb with hu | ⟨bl, hb', hd⟩
  · exact absurd hx (decodePtr_undef hu)
  · exact ⟨b, i, bl, rfl, hb', by rw [← hd]; exact hi, by rw [← Block.read_congr hd]; exact hx⟩

theorem Mem.Keeps.there (h : Mem.Keeps m m') (hp : There m p) : There m' p :=
  let ⟨b, i, bl, hp, hb⟩ := hp; let ⟨bl', hb', _⟩ := h.2.2 b bl hb; ⟨b, i, bl', hp, hb'⟩

theorem Mem.Keeps.room (h : Mem.Keeps m m') (hp : Room m p n) : Room m' p n :=
  let ⟨b, i, bl, hp, hb, h0, hs⟩ := hp; let ⟨bl', hb', hs'⟩ := h.2.2 b bl hb; ⟨b, i, bl', hp, hb', h0, by omega⟩

/-- A condition on memory that only a store can break. -/
class Stable (I : Mem → Prop) : Prop where
  keep : ∀ {m m' : Mem}, m.Keeps m' → I m → I m'

instance (P : Prop) : Stable (fun _ => P) := ⟨fun _ h => h⟩
instance [NeZero n] : Stable (fun m => IntAt m p n P) :=
  ⟨fun k h => ⟨k.there h.1, fun v hv => h.2 v (k.int (Nat.pos_of_ne_zero (NeZero.ne n)) hv)⟩⟩
instance : Stable (fun m => PtrAt m p P) := ⟨fun k h => ⟨k.there h.1, fun q hq => h.2 q (k.ptr hq)⟩⟩
instance : Stable (fun m => There m p) := ⟨fun k h => k.there h⟩
instance : Stable (fun m => Room m p n) := ⟨fun k h => k.room h⟩
instance : Stable (fun m => PtrRoom m p n) := ⟨fun k h => ⟨k.there h.1, fun q hq => (h.2 q (k.ptr hq)).imp_right k.room⟩⟩
instance [Stable I] [Stable J] : Stable (fun m => I m ∧ J m) := ⟨fun k h => ⟨Stable.keep k h.1, Stable.keep k h.2⟩⟩
instance {I : σ → Mem → Prop} [∀ x, Stable (I x)] : Stable (fun m => ∀ x, I x m) := ⟨fun k h x => Stable.keep k (h x)⟩
instance {I : σ → Mem → Prop} [∀ x, Stable (I x)] : Stable (fun m => ∃ x, I x m) :=
  ⟨fun k ⟨x, h⟩ => ⟨x, Stable.keep k h⟩⟩
instance {P : Prop} [Stable I] : Stable (fun m => P → I m) := ⟨fun k h p => Stable.keep k (h p)⟩
instance : Stable (fun m => m.strict = true) := ⟨fun k h => k.1.trans h⟩

/-! ## Lists and arrays -/

theorem getD_writeAt (xs : List Byte) (d : Array Byte) (i j : Nat) :
    (Mem.writeAt d i xs).getD j .undef =
      if i ≤ j ∧ j < i + xs.length ∧ j < d.size then xs.getD (j - i) .undef else d.getD j .undef := by
  induction xs generalizing d i with
  | nil => simp [Mem.writeAt]; omega
  | cons x xs ih =>
    rw [Mem.writeAt, ih]
    simp only [Array.size_setIfInBounds, List.length_cons]
    by_cases hj : i + 1 ≤ j ∧ j < i + 1 + xs.length ∧ j < d.size
    · rw [ite_eq_left hj, ite_eq_left (by omega)]
      obtain ⟨k, hk⟩ : ∃ k, j - i = k + 1 := ⟨j - i - 1, by omega⟩
      rw [hk, show j - (i + 1) = k by omega]; simp
    · rw [ite_eq_right hj]
      by_cases h : j = i
      · subst h
        by_cases hd : j < d.size
        · rw [ite_eq_left (by omega)]; simp [Array.getD_eq_getD_getElem?, hd]
        · rw [ite_eq_right (by omega)]; simp [Array.getD_eq_getD_getElem?, hd]
      · rw [ite_eq_right (by omega)]
        simp only [Array.getD_eq_getD_getElem?, Array.getElem?_setIfInBounds]
        rw [ite_eq_right (Ne.symm h)]

@[simp] theorem size_writeAt (xs : List Byte) (d : Array Byte) (i : Nat) : (Mem.writeAt d i xs).size = d.size := by
  induction xs generalizing d i with
  | nil => rfl
  | cons x xs ih => rw [Mem.writeAt, ih]; simp

theorem lookup_modify (l : List (String × Block)) (g h : String) (f : Block → Block) :
    (l.map fun (k, bl) => if k == g then (k, f bl) else (k, bl)).lookup h =
      if h = g then (l.lookup h).map f else l.lookup h := by
  induction l with
  | nil => simp
  | cons e l ih =>
    obtain ⟨k, bl⟩ := e
    simp only [List.map_cons]
    by_cases hk : k = g
    · subst hk
      simp only [beq_self_eq_true, ite_true, List.lookup_cons]
      by_cases hh : h = k
      · subst hh; simp
      · simp only [beq_eq_false_iff_ne.2 hh]; rw [ih]
    · simp only [beq_eq_false_iff_ne.2 hk, Bool.false_eq_true, ite_false, List.lookup_cons]
      by_cases hh : h = k
      · subst hh; simp [hk]
      · simp only [beq_eq_false_iff_ne.2 hh]; rw [ih]

/-- What one block looks like after a change of block `b`. -/
theorem Mem.block?_modifyBlock (m : Mem) (b c : BlockId) (f : Block → Block) :
    (m.modifyBlock b f).block? c = if c = b then (m.block? c).map f else m.block? c := by
  cases b with
  | dyn n =>
    cases c with
    | dyn k =>
      simp only [Mem.modifyBlock, Mem.block?, Array.getElem?_modify, BlockId.dyn.injEq]
      by_cases h : n = k
      · subst h; simp
      · rw [ite_eq_right h, ite_eq_right (Ne.symm h)]
    | glob g => rw [ite_eq_right (by simp)]; rfl
    | code g => rfl
  | glob g =>
    cases c with
    | dyn k => rw [ite_eq_right (by simp)]; rfl
    | glob h => simp only [Mem.modifyBlock, Mem.block?, BlockId.glob.injEq]; exact lookup_modify _ _ _ _
    | code h => rfl
  | code g => cases c <;> simp [Mem.modifyBlock, Mem.block?]

@[simp] theorem Mem.strict_modifyBlock (m : Mem) (b : BlockId) (f : Block → Block) : (m.modifyBlock b f).strict = m.strict := by
  cases b <;> rfl

/-! ## Stores -/

/-- From `m` to `m'` at most the `n` bytes at `p` were stored. -/
def Wrote (m : Mem) (p : Ptr) (n : Nat) (m' : Mem) : Prop :=
  m' = m ∨ ∃ b, ∃ i : Nat, ∃ bl xs, p = .loc b i ∧ m.block? b = some bl ∧ xs.length = n ∧ i + n ≤ bl.data.size ∧
    m' = m.write b i xs

theorem Wrote.strict (h : Wrote m p n m') : m'.strict = m.strict := by
  rcases h with rfl | ⟨b, i, bl, xs, -, -, -, -, rfl⟩
  · rfl
  · simp [Mem.write]

theorem Block.read_writeAt {bl : Block} {xs : List Byte} (h : i + xs.length ≤ j ∨ j + k ≤ i) :
    ({ bl with data := Mem.writeAt bl.data i xs } : Block).read j k = bl.read j k := by
  unfold Block.read
  apply List.map_congr_left
  intro a ha
  have := List.mem_range.1 ha
  simp only [getD_writeAt]
  rw [ite_eq_right (by omega)]

theorem Block.read_writeAt_same {bl : Block} {xs : List Byte} (h : i + xs.length ≤ bl.data.size) :
    ({ bl with data := Mem.writeAt bl.data i xs } : Block).read i xs.length = xs := by
  unfold Block.read
  apply List.ext_getElem (by simp)
  intro a h1 h2
  simp only [List.getElem_map, List.getElem_range, getD_writeAt]
  rw [ite_eq_left (by omega), show i + a - i = a by omega]
  simp [h2]

/-- Bytes that a store doesn't reach are read as before. -/
theorem Wrote.block (h : Wrote m p n m') (ha : Apart p n (.loc c j) k) (hc : m.block? c = some cl) :
    ∃ cl', m'.block? c = some cl' ∧ cl'.data.size = cl.data.size ∧ cl'.live = cl.live ∧ cl'.kind = cl.kind ∧
      cl'.align = cl.align ∧ ∀ j' : Nat, j = j' → cl'.read j' k = cl.read j' k := by
  rcases h with rfl | ⟨b, i, bl, xs, rfl, hb, rfl, hi, rfl⟩
  · exact ⟨cl, hc, rfl, rfl, rfl, rfl, fun _ _ => rfl⟩
  · simp only [Mem.write, Mem.block?_modifyBlock]
    by_cases hbc : c = b
    · subst hbc
      rw [ite_eq_left rfl, hc]
      refine ⟨_, rfl, by simp, rfl, rfl, rfl, fun j' hj => Block.read_writeAt ?_⟩
      rcases ha c i c j rfl rfl with h | h | h
      · exact absurd rfl h
      · omega
      · omega
    · rw [ite_eq_right hbc]; exact ⟨cl, hc, rfl, rfl, rfl, rfl, fun _ _ => rfl⟩

theorem Wrote.block_back (h : Wrote m p n m') (hc : m'.block? c = some cl) : ∃ cl', m.block? c = some cl' := by
  rcases h with rfl | ⟨b, i, bl, xs, rfl, hb, rfl, hi, rfl⟩
  · exact ⟨cl, hc⟩
  · simp only [Mem.write, Mem.block?_modifyBlock] at hc
    by_cases hbc : c = b
    · subst hbc; exact ⟨bl, hb⟩
    · rw [ite_eq_right hbc] at hc; exact ⟨cl, hc⟩

theorem Wrote.there (h : Wrote m p n m') (hq : There m q) : There m' q := by
  obtain ⟨c, j, cl, rfl, hc⟩ := hq
  rcases h with rfl | ⟨b, i, bl, xs, rfl, hb, rfl, hi, rfl⟩
  · exact ⟨c, j, cl, rfl, hc⟩
  · refine ⟨c, j, ?_⟩
    rw [Mem.write, Mem.block?_modifyBlock, hc]
    split <;> exact ⟨_, rfl, rfl⟩

/-- A store to one place leaves an integer at another place as it was. -/
theorem Wrote.int_iff (h : Wrote m p n m') (ha : Apart p n q k) : IntIs m' q k v ↔ IntIs m q k v := by
  constructor
  · rintro ⟨c, j, cl', x, rfl, hc', hj, hx, rfl⟩
    obtain ⟨cl, hc⟩ := h.block_back hc'
    obtain ⟨cl2, h2, hs, -, -, -, hr⟩ := h.block ha hc
    rw [h2] at hc'; cases hc'
    exact ⟨c, j, cl, x, rfl, hc, by omega, by rw [← hr j rfl]; exact hx, rfl⟩
  · rintro ⟨c, j, cl, x, rfl, hc, hj, hx, rfl⟩
    obtain ⟨cl2, h2, hs, -, -, -, hr⟩ := h.block ha hc
    exact ⟨c, j, cl2, x, rfl, h2, by omega, by rw [hr j rfl]; exact hx, rfl⟩

/-- A store to one place leaves a pointer at another place as it was. -/
theorem Wrote.ptr_iff (h : Wrote m p n m') (ha : Apart p n q 8) : PtrIs m' q r ↔ PtrIs m q r := by
  constructor
  · rintro ⟨c, j, cl', rfl, hc', hj, hx⟩
    obtain ⟨cl, hc⟩ := h.block_back hc'
    obtain ⟨cl2, h2, hs, -, -, -, hr⟩ := h.block ha hc
    rw [h2] at hc'; cases hc'
    exact ⟨c, j, cl, rfl, hc, by omega, by rw [← hr j rfl]; exact hx⟩
  · rintro ⟨c, j, cl, rfl, hc, hj, hx⟩
    obtain ⟨cl2, h2, hs, -, -, -, hr⟩ := h.block ha hc
    exact ⟨c, j, cl2, rfl, h2, by omega, by rw [hr j rfl]; exact hx⟩

theorem IntIs.wrote (h : IntIs m q k v) (w : Wrote m p n m') (ha : Apart p n q k) : IntIs m' q k v := (w.int_iff ha).2 h
theorem PtrIs.wrote (h : PtrIs m q r) (w : Wrote m p n m') (ha : Apart p n q 8) : PtrIs m' q r := (w.ptr_iff ha).2 h
theorem IntAt.wrote (h : IntAt m q k P) (w : Wrote m p n m') (ha : Apart p n q k) : IntAt m' q k P :=
  ⟨w.there h.1, fun v hv => h.2 v ((w.int_iff ha).1 hv)⟩
theorem PtrAt.wrote (h : PtrAt m q P) (w : Wrote m p n m') (ha : Apart p n q 8) : PtrAt m' q P :=
  ⟨w.there h.1, fun r hr => h.2 r ((w.ptr_iff ha).1 hr)⟩

theorem Wrote.room (h : Wrote m p n m') (hq : Room m q k) : Room m' q k := by
  obtain ⟨c, j, cl, rfl, hc, h0, hs⟩ := hq
  rcases h with rfl | ⟨b, i, bl, xs, rfl, hb, rfl, hi, rfl⟩
  · exact ⟨c, j, cl, rfl, hc, h0, hs⟩
  · refine ⟨c, j, ?_⟩
    rw [Mem.write, Mem.block?_modifyBlock, hc]
    split
    · exact ⟨_, rfl, rfl, h0, by simpa using hs⟩
    · exact ⟨_, rfl, rfl, h0, hs⟩

theorem PtrRoom.wrote (h : PtrRoom m q k) (w : Wrote m p n m') (ha : Apart p n q 8) : PtrRoom m' q k :=
  ⟨w.there h.1, fun r hr => (h.2 r ((w.ptr_iff ha).1 hr)).imp_right w.room⟩

/-! ## Encoding and decoding -/

theorem leNat_leBytes (n : Nat) (v : BitVec w) : leNat (leBytes n v) = .ok (v.toNat % 256 ^ n) := by
  induction n generalizing v with
  | zero => simp [leBytes, leNat, Nat.mod_one]
  | succ n ih =>
    have hs : leBytes (n + 1) v = .val (v.setWidth 8) :: leBytes n (v >>> 8) := by
      simp only [leBytes, List.range_succ_eq_map, List.map_cons, List.map_map, Nat.mul_zero, BitVec.ushiftRight_zero]
      congr 1
      apply List.map_congr_left
      intro i _
      simp only [Function.comp]
      have : v >>> (8 * (i + 1)) = v >>> 8 >>> (8 * i) := by
        apply BitVec.eq_of_toNat_eq
        simp only [BitVec.toNat_ushiftRight, ← Nat.shiftRight_add]
        rw [show 8 * (i + 1) = 8 + 8 * i by omega]
      exact congrArg _ (congrArg _ this)
    rw [hs, leNat, ih]
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    rw [show (2 : Nat) ^ 8 = 256 from rfl, Nat.pow_succ, Nat.mul_comm (256 ^ n) 256, Nat.mod_mul]

theorem ofNat_leBytes (v : BitVec (8 * n)) : BitVec.ofNat (8 * n) (v.toNat % 256 ^ n) = v := by
  apply BitVec.eq_of_toNat_eq
  have : (256 : Nat) ^ n = 2 ^ (8 * n) := by rw [Nat.pow_mul]
  simp [this]

@[simp] theorem length_leBytes (n : Nat) (v : BitVec w) : (leBytes n v).length = n := by simp [leBytes]
@[simp] theorem length_ptrBytes (p : Ptr) : (ptrBytes p).length = 8 := by cases p <;> simp [ptrBytes]

theorem decodePtr_ptrBytes (p : Ptr) : decodePtr (ptrBytes p) = .ok p := by
  cases p with
  | null => rfl
  | loc b i => simp [decodePtr, ptrBytes, List.range_succ_eq_map]

/-! ## Accesses -/

theorem access_ok {m : Mem} (h : m.access p n al w = .ok (b, i)) :
    ∃ bl, p = .loc b i ∧ m.block? b = some bl ∧ i + n ≤ bl.data.size ∧ bl.live = true := by
  unfold Mem.access at h
  split at h
  · cases h
  · rename_i c off
    split at h
    · cases h
    · rename_i bl hb
      split at h
      · cases h
      · split at h
        · cases h
        · rename_i hl
          split at h
          · cases h
          · rename_i ho
            split at h
            · cases h
            · cases h
              simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Int.not_lt] at ho
              exact ⟨bl, by rw [Int.toNat_of_nonneg ho.1], hb, by omega, by simpa using hl⟩

/-- `n` bytes at `p` that may be read, and written if `w`. -/
def Fits (m : Mem) (p : Ptr) (n : Nat) (w : Bool) : Prop :=
  ∃ b, ∃ i : Nat, ∃ bl, p = .loc b i ∧ m.block? b = some bl ∧ bl.live = true ∧ i + n ≤ bl.data.size ∧ (w = true → bl.kind.writable = true)

theorem Fits.access (h : Fits m p n w) (e : m.access p n al w = .error f) : f = .ub .misaligned := by
  obtain ⟨b, i, bl, rfl, hb, hl, hi, hw⟩ := h
  simp only [Mem.access, hb, hl] at e
  split at e
  · cases e; rfl
  · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at e
    rw [ite_eq_right (by simp; omega)] at e
    split at e
    · rename_i h; simp at h; rw [hw h.1] at h; simp at h
    · cases e

/-! ## The operations that change memory without a store -/

theorem getD_replicate_undef (n i : Nat) : (Array.replicate n Byte.undef).getD i .undef = .undef := by
  simp only [Array.getD_eq_getD_getElem?, Array.getElem?_replicate]; split <;> rfl

theorem Mem.keeps_push (m : Mem) (bl : Block) (h : ∀ i, bl.data.getD i .undef = .undef) : m.Keeps (m.push bl).2 := by
  refine ⟨rfl, fun b bl' hb => ?_, fun b bl' hb => ?_⟩
  rotate_left
  · cases b with
    | dyn n =>
      simp only [Mem.push, Mem.block?, Array.getElem?_push] at hb ⊢
      split
      · rename_i hn; subst hn; simp at hb
      · exact ⟨bl', hb, rfl⟩
    | glob g => exact ⟨bl', hb, rfl⟩
    | code f => cases hb
  cases b with
  | dyn n =>
    simp only [Mem.push, Mem.block?, Array.getElem?_push] at hb ⊢
    split at hb
    · cases hb; exact .inl h
    · exact .inr ⟨bl', hb, rfl⟩
  | glob g => exact .inr ⟨bl', hb, rfl⟩
  | code f => cases hb

theorem Mem.keeps_modify (m : Mem) (b : BlockId) (f : Block → Block)
    (h : ∀ bl, (f bl).data = bl.data ∨ ∀ i, (f bl).data.getD i .undef = .undef) (hs : ∀ bl, (f bl).data.size = bl.data.size) : m.Keeps (m.modifyBlock b f) := by
  refine ⟨by simp, fun c bl' hc => ?_, fun c bl' hc => ?_⟩
  rotate_left
  · rw [Mem.block?_modifyBlock, hc]; split
    · exact ⟨_, rfl, hs _⟩
    · exact ⟨_, rfl, rfl⟩
  rw [Mem.block?_modifyBlock] at hc
  split at hc
  · cases hb : m.block? c with
    | none => rw [hb] at hc; cases hc
    | some bl =>
      rw [hb] at hc; cases hc
      rcases h bl with h | h
      · exact .inr ⟨bl, rfl, h⟩
      · exact .inl h
  · exact .inr ⟨bl', hc, rfl⟩

theorem Mem.keeps_of_eq {m m' : Mem} (hd : m'.dyn = m.dyn) (hg : m'.glob = m.glob) (hs : m'.strict = m.strict) : m.Keeps m' := by
  have h : ∀ b, m'.block? b = m.block? b := fun b => by cases b <;> simp [Mem.block?, hd, hg]
  exact ⟨hs, fun b bl hb => .inr ⟨bl, by rw [← h]; exact hb, rfl⟩, fun b bl hb => ⟨bl, by rw [h]; exact hb, rfl⟩⟩

theorem Mem.keeps_popFrame (m : Mem) (base : Nat) : m.Keeps (m.popFrame base) := by
  unfold Mem.popFrame
  generalize List.range (m.dyn.size - base) = l
  suffices h : ∀ d : Array Block, ({ m with dyn := d } : Mem).Keeps { m with dyn := l.foldl (fun d i =>
      d.modify (base + i) fun b => if b.kind == .stack then { b with live := false } else b) d } from h m.dyn
  induction l with
  | nil => intro d; exact Mem.Keeps.refl _
  | cons i l ih =>
    intro d
    refine Mem.Keeps.trans ?_ (ih _)
    exact Mem.keeps_modify { m with dyn := d } (.dyn (base + i)) (fun b => if b.kind == .stack then { b with live := false } else b)
      (fun bl => .inl (by split <;> rfl)) fun bl => by split <;> rfl

/-! ## New storage -/

/-- `q` doesn't point to a block that was made when memory already had `n` of them. -/
def Below (n : Nat) (q : Ptr) : Prop := ∀ k j, q = .loc (.dyn k) j → k < n

theorem There.below (h : There m q) (hn : m.dyn.size = n) : Below n q := by
  rintro k j rfl
  obtain ⟨b, i, bl, hp, hb⟩ := h
  cases hp
  simp only [Mem.block?] at hb
  exact hn ▸ (Array.getElem?_eq_some_iff.1 hb).1

theorem Below.apart {n k : Nat} (h : Below n q) (hk : n ≤ k) : Apart (.loc (.dyn k) i) a (q.plus d) l := by
  intro b i' c j hp hq
  cases q with
  | null => cases hq
  | loc e o => cases hp; cases hq; exact .inl fun he => by subst he; exact absurd (h _ _ rfl) (by omega)

theorem Below.apart' {n k : Nat} (h : Below n q) (hk : n ≤ k) : Apart (.loc (.dyn k) i) a q l := by
  rintro b i' c j hp rfl; cases hp; exact .inl fun he => by subst he; exact absurd (h _ _ rfl) (by omega)

/-- Close `Apart ..`: two fields of one object, or a new block and an older one. -/
macro "apart" : tactic => `(tactic| first
  | assumption
  | exact Apart.symm (by assumption)
  | exact Apart.offsets (by omega)
  | exact Apart.fields (by omega)
  | exact Apart.start (by omega)
  | exact Apart.symm (Apart.start (by omega))
  | exact Apart.blocks (by first | decide | (simp; omega) | (simp; done) | exact Ne.symm (by assumption) | assumption)
  | exact Below.apart (by assumption) (by omega)
  | exact Below.apart' (by assumption) (by omega)
  | exact Apart.symm (Below.apart (by assumption) (by omega))
  | exact Apart.symm (Below.apart' (by assumption) (by omega)))

end CxxModel
