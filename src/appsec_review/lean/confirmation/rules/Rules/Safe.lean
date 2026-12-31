import CxxModel
import Rules.Memory
/-!
# Rules.Safe

One rule for each operation that generated models use, for proofs that a reported operation never fails in the reported
way. `Safe bad I x Q m` says that the model `x`, started in memory `m`, never does that; that `I` still holds when `x`
returns or throws; and that `Q` holds for what it returns. `walk` in `Rules.Walk` applies these rules.
-/

namespace CxxModel

/-- What a proof excludes: these kinds of failure at these places. -/
structure Bad where
  places : List Site
  kinds : List UB

def Bad.At (bad : Bad) (k : UB) (s : Site) : Prop := k ∈ bad.kinds ∧ s ∈ bad.places

/-- `s` is not a reported place, or none of `ks` is a reported kind. -/
def Bad.free (bad : Bad) (s : Site) (ks : List UB) : Bool :=
  bad.places.all (fun t => !(t.id == s.id && t.fn == s.fn)) || ks.all fun k => !bad.kinds.contains k

/-- `s` is not a reported place. -/
def Bad.clear (bad : Bad) (s : Site) : Bool := bad.places.all fun t => !(t.id == s.id && t.fn == s.fn)

theorem Bad.not_at_of_clear {bad : Bad} (h : bad.clear s = true) : ¬ bad.At k s := by
  intro ⟨_, hs⟩
  have := List.all_eq_true.1 h s hs
  simp at this

theorem Bad.not_at {bad : Bad} (h : bad.free s ks = true) (hk : k ∈ ks) : ¬ bad.At k s := by
  rcases Bool.or_eq_true_iff.1 h with h | h
  · exact Bad.not_at_of_clear h
  · intro ⟨hb, _⟩
    have := List.all_eq_true.1 h k hk
    simp [hb] at this

/-- `x`, started in `m`, never fails in the reported way, keeps `I`, and returns what `Q` says. -/
def Safe (bad : Bad) (I : Mem → Prop) (x : M α) (Q : α → Mem → Prop) (m : Mem) : Prop :=
  match x m with
  | .ok a m' => I m' ∧ Q a m'
  | .threw _ m' => I m'
  | .ub k s => ¬ bad.At k s
  | _ => True

/-- For calls whose result doesn't matter. -/
def Any {α : Type} : α → Mem → Prop := fun _ _ => True

/-- What one operation at `s` can do: return with `P`, or fail with a kind that fulfils `B`. -/
def Does (x : M α) (m : Mem) (P : α → Mem → Prop) (B : UB → Prop) (s : Site) : Prop :=
  match x m with
  | .ok a m' => P a m'
  | .ub k t => t = s ∧ B k
  | .threw _ _ => False
  | _ => True

/-! ## Putting steps together -/

section
variable {bad : Bad} {I : Mem → Prop} {Q : β → Mem → Prop} {f : α → M β} {m : Mem}

theorem Safe.bind {x : M α} (h : Safe bad I x (fun a m' => Safe bad I (f a) Q m') m) : Safe bad I (x >>= f) Q m := by
  unfold Safe at *; rw [M.bind_apply]
  cases hx : x m <;> simp only [hx] at h ⊢ <;> first | exact h.2 | exact h

theorem Safe.mono {x : M β} {Q' : β → Mem → Prop} (h : Safe bad I x Q' m) (hq : ∀ a m', I m' → Q' a m' → Q a m') :
    Safe bad I x Q m := by
  unfold Safe at *
  cases hx : x m <;> simp only [hx] at h ⊢ <;> first | exact ⟨h.1, hq _ _ h.1 h.2⟩ | exact h

/-- A call for which only this is known: whatever memory fulfils `I`, it is safe. -/
theorem Safe.call {x : M α} (h : ∀ m, I m → Safe bad I x Any m) (hI : I m)
    (k : ∀ a m', I m' → Safe bad I (f a) Q m') : Safe bad I (x >>= f) Q m :=
  .bind ((h m hI).mono fun a m' hm _ => k a m' hm)

theorem Safe.tail {x : M β} (h : Safe bad I (x >>= pure) Q m) : Safe bad I x Q m := by rwa [bind_pure] at h
theorem Safe.assoc {x : M γ} {g : γ → M α} (h : Safe bad I (x >>= fun a => g a >>= f) Q m) :
    Safe bad I ((x >>= g) >>= f) Q m := by rwa [bind_assoc]
theorem Safe.pure {a : β} (hI : I m) (hq : Q a m) : Safe bad I (pure a) Q m := ⟨hI, hq⟩
theorem Safe.pure_bind {a : α} (h : Safe bad I (f a) Q m) : Safe bad I (Pure.pure a >>= f) Q m := h
theorem Safe.ite {c : Prop} [Decidable c] {x y : M β} (hx : c → Safe bad I x Q m) (hy : ¬ c → Safe bad I y Q m) :
    Safe bad I (if c then x else y) Q m := by
  split
  · exact hx ‹_›
  · exact hy ‹_›
theorem Safe.ite_bind {c : Prop} [Decidable c] {x y : M α} (hx : c → Safe bad I (x >>= f) Q m)
    (hy : ¬ c → Safe bad I (y >>= f) Q m) : Safe bad I ((if c then x else y) >>= f) Q m := by
  split
  · exact hx ‹_›
  · exact hy ‹_›
theorem Safe.stuck : Safe bad I (M.stuck w s : M β) Q m := trivial
theorem Safe.aborted : Safe bad I (M.aborted w : M β) Q m := trivial
theorem Safe.outOfFuel : Safe bad I (M.outOfFuel : M β) Q m := trivial
theorem Safe.throwPtr (hI : I m) : Safe bad I (M.throwPtr p : M β) Q m := hI
theorem Safe.ub (h : ¬ bad.At k s) : Safe bad I (M.ub k s : M β) Q m := h
theorem Safe.ub_free (h : bad.free s [k] = true) : Safe bad I (M.ub k s : M β) Q m := Bad.not_at h (by simp)

/-- One operation, then the rest. -/
theorem Safe.step {x : M α} (h : Does x m P B s) (hb : ∀ k, B k → ¬ bad.At k s)
    (k : ∀ a m', P a m' → Safe bad I (f a) Q m') : Safe bad I (x >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]
  unfold Does at h
  cases hx : x m <;> simp only [hx] at h ⊢
  · exact k _ _ h
  · obtain ⟨rfl, h⟩ := h; exact hb _ h

theorem Safe.invoke {x : M α} {ok : α → M β} {unwind : Ptr → M β}
    (h : Safe bad I x (fun a m' => Safe bad I (ok a) Q m') m) (hu : ∀ p m', I m' → Safe bad I (unwind p) Q m') :
    Safe bad I (M.invoke x ok unwind) Q m := by
  unfold Safe M.invoke at *
  cases hx : x m <;> simp only [hx] at h ⊢ <;> first | exact h.2 | exact hu _ _ h | exact h

/-- A function body with its own local variables. What is known about memory at its end has to survive the end of
their lifetime. -/
theorem Safe.withFrame [Stable I] {x : M β} (h : Safe bad I x (fun a m' => ∀ m'', m'.Keeps m'' → I m'' → Q a m'') m) :
    Safe bad I (CxxModel.withFrame x) Q m := by
  unfold Safe CxxModel.withFrame at *
  cases hx : x m <;> simp only [hx] at h ⊢
  · have hi := Stable.keep (Mem.keeps_popFrame _ m.dyn.size) h.1
    exact ⟨hi, h.2 _ (Mem.keeps_popFrame _ _) hi⟩
  · exact Stable.keep (Mem.keeps_popFrame _ m.dyn.size) h
  · exact h

/-- A loop. `Inv x m` has to hold for the start value and for each value that the next iteration gets. -/
theorem Safe.loop {step : (σ → M β) → σ → M β} {fuel : Nat} {x0 : σ} (Inv : σ → Mem → Prop) (hI : I m) (h0 : Inv x0 m)
    (h : ∀ next x m, (∀ y m', I m' → Inv y m' → Safe bad I (next y) Q m') → I m → Inv x m → Safe bad I (step next x) Q m) :
    Safe bad I (M.loop step fuel x0) Q m := by
  induction fuel generalizing x0 m with
  | zero => trivial
  | succ n ih => exact h _ _ _ (fun y m' hm hy => ih hm hy) hI h0

/-- A loop whose variables may have any value. -/
theorem Safe.loop_any {step : (σ → M β) → σ → M β} {fuel : Nat} {x0 : σ} (hI : I m)
    (h : ∀ next, (∀ y m', I m' → Safe bad I (next y) Q m') → ∀ x m, I m → Safe bad I (step next x) Q m) :
    Safe bad I (M.loop step fuel x0) Q m :=
  .loop (fun _ _ => True) hI trivial fun next x m hn hm _ => h next (fun y m' hm => hn y m' hm trivial) x m hm

/-- Carry one more condition through `x`, and drop it afterwards. -/
theorem Safe.also {x : M β} {J : Mem → Prop} (h : Safe bad (fun m => I m ∧ J m) x Q m) : Safe bad I x Q m := by
  unfold Safe at *
  cases hx : x m <;> simp only [hx] at h ⊢ <;> first | exact ⟨h.1.1, h.2⟩ | exact h.1 | exact h

end

/-! ## Accesses -/

/-- An access of `n` bytes at `p` stays inside its object, if `p` points to one. -/
def InBounds (m : Mem) (p : Ptr) (n : Nat) : Prop :=
  ∀ b i bl, p = .loc b i → m.block? b = some bl → 0 ≤ i ∧ i + n ≤ bl.data.size

theorem Room.inBounds {d : Int} {k n : Nat} (h : Room m p n) (hd : 0 ≤ d ∧ d + k ≤ n) : InBounds m (p.plus d) k := by
  obtain ⟨c, j, cl, rfl, hc, h0, hs⟩ := h
  intro b i bl hp hb
  cases hp; rw [hc] at hb; cases hb; omega

theorem Room.inBounds' (h : Room m p n) (hk : k ≤ n) : InBounds m p k := by
  have := h.inBounds (d := 0) (k := k) (by omega)
  obtain ⟨c, j, cl, rfl, -⟩ := h
  simpa using this

/-- Why an access of `n` bytes at `p` can fail. -/
def AccessFails (m : Mem) (p : Ptr) (n al : Nat) (w : Bool) (k : UB) : Prop := m.access p n al w = .error (.ub k)

theorem AccessFails.kind (h : AccessFails m p n al w k) :
    k = .nullDeref ∧ p = .null ∨ k = .misaligned ∨ k = .useAfterScope ∨ k = .useAfterFree ∨
      k = (if w then .oobWrite else .oobRead) ∧ ¬ InBounds m p n ∨ k = .writeConst := by
  unfold AccessFails Mem.access at h
  split at h
  · cases h; exact .inl ⟨rfl, rfl⟩
  · split at h
    · cases h
    · rename_i bl hb
      split at h
      · cases h; simp
      · split at h
        · split at h <;> cases h <;> simp
        · split at h
          · rename_i hi
            cases h
            refine .inr (.inr (.inr (.inr (.inl ⟨by cases w <;> rfl, fun hin => ?_⟩))))
            have := hin _ _ _ rfl hb
            simp at hi; omega
          · split at h
            · cases h; simp
            · cases h

abbrev rest : List UB := [.nullDeref, .misaligned, .useAfterScope, .useAfterFree, .writeConst, .uninitRead, .nonnullArg, .overlap]

def ReadFails (m : Mem) (p : Ptr) (n al : Nat) (k : UB) : Prop := AccessFails m p n al false k ∨ k = .uninitRead

theorem ReadFails.free {bad : Bad} (h : bad.free s (.oobRead :: rest) = true) :
    ∀ k, ReadFails m p n al k → ¬ bad.At k s := by
  intro k hk
  refine Bad.not_at h ?_
  rcases hk with hk | rfl
  · rcases hk.kind with h | h | h | h | h | h <;> simp [h]
  · simp

theorem ReadFails.bounds {bad : Bad} (h : bad.free s rest = true) (hin : InBounds m p n) :
    ∀ k, ReadFails m p n al k → ¬ bad.At k s := by
  intro k hk
  refine Bad.not_at h ?_
  rcases hk with hk | rfl
  · rcases hk.kind with h | h | h | h | h | h
    · simp [h]
    · simp [h]
    · simp [h]
    · simp [h]
    · exact absurd hin h.2
    · simp [h]
  · simp

theorem WriteFails.free {bad : Bad} (h : bad.free s (.oobWrite :: rest) = true) :
    ∀ k, AccessFails m p n al true k → ¬ bad.At k s := by
  intro k hk
  refine Bad.not_at h ?_
  rcases hk.kind with h | h | h | h | h | h <;> simp [h]

theorem WriteFails.bounds {bad : Bad} (h : bad.free s rest = true) (hin : InBounds m p n) :
    ∀ k, AccessFails m p n al true k → ¬ bad.At k s := by
  intro k hk
  refine Bad.not_at h ?_
  rcases hk.kind with h | h | h | h | h | h
  · simp [h]
  · simp [h]
  · simp [h]
  · simp [h]
  · exact absurd hin h.2
  · simp [h]

theorem leNat_error (h : leNat bs = .error (.ub k)) : k = .uninitRead := by
  induction bs with
  | nil => cases h
  | cons b bs ih =>
    cases b with
    | val v => simp only [leNat] at h; split at h <;> cases h; exact ih ‹_›
    | undef => cases h; rfl
    | frag _ _ => cases h
    | nan _ _ => cases h

theorem decodePtr_error (h : decodePtr bs = .error (.ub k)) : k = .uninitRead := by
  unfold decodePtr at h
  split at h
  · cases h; rfl
  · split at h
    · cases h
    · split at h
      · split at h <;> cases h
      · cases h

section
variable {bad : Bad} {I : Mem → Prop} {Q : β → Mem → Prop} {m : Mem}

theorem Safe.readBlock {f : List Byte → M β} (hb : ∀ k, ReadFails m p n al k → ¬ bad.At k s)
    (k : ∀ b (i : Nat) bl, p = .loc b i → m.block? b = some bl → i + n ≤ bl.data.size → Safe bad I (f (bl.read i n)) Q m) :
    Safe bad I (readBytes p n al s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]; unfold CxxModel.readBytes
  cases ha : m.access p n al false with
  | ok r =>
    obtain ⟨bl, hp, hbl, hs, -⟩ := access_ok ha
    simp only [Mem.bytes_eq hbl]
    exact k _ _ _ hp hbl hs
  | error e =>
    cases e with
    | ub u => exact hb _ (.inl ha)
    | stuck => trivial

theorem Safe.readBytes {f : List Byte → M β} (hb : ∀ k, ReadFails m p n al k → ¬ bad.At k s)
    (k : ∀ bs, Safe bad I (f bs) Q m) : Safe bad I (readBytes p n al s >>= f) Q m :=
  .readBlock hb fun _ _ _ _ _ _ => k _

theorem Safe.liftFault {x : Except Mem.Fault α} {f : α → M β} (hb : ∀ k, x = .error (.ub k) → ¬ bad.At k s)
    (k : ∀ a, x = .ok a → Safe bad I (f a) Q m) : Safe bad I (liftFault x s >>= f) Q m := by
  cases x with
  | ok a => exact k a rfl
  | error e =>
    cases e with
    | ub u => exact hb u rfl
    | stuck => trivial

theorem Safe.loadInt {f : BitVec (8 * n) → M β} (hb : ∀ k, ReadFails m p n al k → ¬ bad.At k s)
    (k : ∀ v, IntIs m p n v → Safe bad I (f v) Q m) : Safe bad I (loadInt n p al s >>= f) Q m :=
  .assoc (.readBlock hb fun _ _ bl hp hbl hs => .assoc (.liftFault (fun _ h => hb _ (.inr (leNat_error h)))
    fun x hv => k _ ⟨_, _, bl, x, hp, hbl, hs, hv, rfl⟩))

theorem Safe.loadPtr {f : Ptr → M β} (hb : ∀ k, ReadFails m p 8 al k → ¬ bad.At k s)
    (k : ∀ q, PtrIs m p q → Safe bad I (f q) Q m) : Safe bad I (loadPtr p al s >>= f) Q m :=
  .assoc (.readBlock hb fun _ _ bl hp hbl hs => .liftFault (fun _ h => hb _ (.inr (decodePtr_error h)))
    fun _ hv => k _ ⟨_, _, bl, hp, hbl, hs, hv⟩)

theorem decodeFp_error (h : decodeFp n bs = .error (.ub k)) : k = .uninitRead := by
  unfold decodeFp at h
  split at h
  · cases h
  · cases hv : leNat bs with
    | ok x => simp [hv] at h
    | error e =>
      cases e with
      | ub u => simp only [hv, Except.error.injEq, Mem.Fault.ub.injEq] at h; exact h ▸ leNat_error hv
      | stuck => simp [hv] at h

theorem Safe.loadFp {f : Fp (8 * n) → M β} (hb : ∀ k, ReadFails m p n al k → ¬ bad.At k s)
    (k : ∀ v, Safe bad I (f v) Q m) : Safe bad I (loadFp n p al s >>= f) Q m :=
  .assoc (.readBytes hb fun _ => .liftFault (fun _ h => hb _ (.inr (decodeFp_error h))) fun v _ => k v)

theorem Safe.loadHeld {f : Held n → M β} (hb : ∀ k, ReadFails m p n al k → ¬ bad.At k s)
    (k : ∀ v, Safe bad I (f v) Q m) : Safe bad I (loadHeld n used p al s >>= f) Q m :=
  Safe.assoc (Safe.readBytes hb fun _ => k _)

theorem Safe.writeBytes {f : Unit → M β} (hb : ∀ k, AccessFails m p xs.length al true k → ¬ bad.At k s)
    (k : ∀ m', Wrote m p xs.length m' → Safe bad I (f ()) Q m') : Safe bad I (writeBytes p al xs s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]; unfold CxxModel.writeBytes
  cases ha : m.access p xs.length al true with
  | ok r =>
    obtain ⟨bl, hp, hbl, hs, -⟩ := access_ok ha
    exact k _ (.inr ⟨_, _, bl, xs, hp, hbl, rfl, hs, rfl⟩)
  | error e =>
    cases e with
    | ub u => exact hb _ ha
    | stuck => trivial

/-- After a store, memory is as before except for the `n` bytes at `p`, which hold `v`. -/
theorem Safe.storeInt {f : Unit → M β} (hb : ∀ k, AccessFails m p n al true k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m p n m' → I m')
    (k : ∀ m', Wrote m p n m' → IntIs m' p n v → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (storeInt n p v al s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]; unfold CxxModel.storeInt CxxModel.writeBytes
  cases ha : m.access p (leBytes n v).length al true with
  | ok r =>
    obtain ⟨bl, hp, hbl, hs, -⟩ := access_ok ha
    have hw : Wrote m p n (m.write r.1 r.2 (leBytes n v)) :=
      .inr ⟨_, _, bl, _, hp, hbl, length_leBytes _ _, by simpa using hs, rfl⟩
    refine k _ hw ⟨r.1, r.2, { bl with data := Mem.writeAt bl.data r.2 (leBytes n v) }, v.toNat % 256 ^ n, hp, ?_, ?_, ?_, ?_⟩ (hi _ hw)
    · simp [Mem.write, Mem.block?_modifyBlock, hbl]
    · simpa using hs
    · have := Block.read_writeAt_same hs
      rw [length_leBytes] at this
      rw [this]; exact leNat_leBytes n v
    · exact (ofNat_leBytes v).symm
  | error e =>
    cases e with
    | ub u => rw [length_leBytes] at ha; exact hb _ ha
    | stuck => trivial

theorem Safe.storePtr {f : Unit → M β} (hb : ∀ k, AccessFails m p 8 al true k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m p 8 m' → I m')
    (k : ∀ m', Wrote m p 8 m' → PtrIs m' p q → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (storePtr p q al s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]; unfold CxxModel.storePtr CxxModel.writeBytes
  cases ha : m.access p (ptrBytes q).length al true with
  | ok r =>
    obtain ⟨bl, hp, hbl, hs, -⟩ := access_ok ha
    have hw : Wrote m p 8 (m.write r.1 r.2 (ptrBytes q)) :=
      .inr ⟨_, _, bl, _, hp, hbl, length_ptrBytes _, by simpa using hs, rfl⟩
    refine k _ hw ⟨r.1, r.2, { bl with data := Mem.writeAt bl.data r.2 (ptrBytes q) }, hp, ?_, ?_, ?_⟩ (hi _ hw)
    · simp [Mem.write, Mem.block?_modifyBlock, hbl]
    · simpa using hs
    · have := Block.read_writeAt_same hs
      rw [length_ptrBytes] at this
      rw [this]; exact decodePtr_ptrBytes q
  | error e =>
    cases e with
    | ub u => rw [length_ptrBytes] at ha; exact hb _ ha
    | stuck => trivial

theorem length_fpBytes (n : Nat) (v : Fp (8 * n)) : (fpBytes n v).length = n := by
  unfold fpBytes; split <;> simp [nanBytes]

theorem Safe.storeFp {f : Unit → M β} (hb : ∀ k, AccessFails m p n al true k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m p n m' → I m') (k : ∀ m', Wrote m p n m' → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (storeFp n p v al s >>= f) Q m := by
  refine Safe.writeBytes ?_ fun m' hw => ?_ <;> rw [length_fpBytes] at *
  · exact hb
  · exact k m' hw (hi m' hw)

theorem Safe.storeHeld {f : Unit → M β} {h : Held n} (hb : ∀ k, AccessFails m p n al true k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m p n m' → I m') (k : ∀ m', Wrote m p n m' → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (storeHeld n p h al s >>= f) Q m := by
  refine Safe.writeBytes ?_ fun m' hw => ?_ <;> rw [Vector.length_toList] at *
  · exact hb
  · exact k m' hw (hi m' hw)

/-! ## Pointers -/

/-- `q` is the resulting address, written with one offset. -/
theorem Safe.ptrIndex {f : Ptr → M β} (hq : p.plus d = q) (free : bad.free s [.nullArith] = true) (k : Safe bad I (f q) Q m) :
    Safe bad I (ptrIndex p d s >>= f) Q m := by
  subst hq
  cases p with
  | null => exact Safe.ite_bind (fun _ => k) fun _ => Bad.not_at free (by simp)
  | loc b i => exact k

theorem Safe.ptrAddRaw {f : Ptr → M β} (hq : p.plus d = q) (k : Safe bad I (f q) Q m) : Safe bad I (ptrAddRaw p d s >>= f) Q m := by
  subst hq
  cases p with
  | null => exact Safe.ite_bind (fun _ => k) fun _ => trivial
  | loc b i => exact k

theorem Safe.ptrAdd {f : Ptr → M β} (hq : p.plus d = q) (free : bad.free s [.nullArith, .ptrArith] = true)
    (k : Safe bad I (f q) Q m) : Safe bad I (ptrAdd p d s >>= f) Q m := by
  subst hq
  refine Safe.step (P := fun a m' => a = p.plus d ∧ m' = m) (B := (· ∈ [UB.nullArith, .ptrArith])) (s := s) ?_
    (fun _ h => Bad.not_at free h) fun a m' h => h.1 ▸ h.2 ▸ k
  unfold Does CxxModel.ptrAdd
  cases p with
  | null => by_cases h : (d == 0) = true <;> simp [h]
  | loc b i =>
    cases hb : m.block? b with
    | none => simp [hb]
    | some bl =>
      by_cases h : (m.strict && (decide (i + d < 0) || decide (i + d > bl.data.size))) = true
      · simp only [hb, h]; simp
      · simp only [hb, h]; simp

theorem Safe.ptrField {d : Nat} {f : Ptr → M β} (hq : p.plus d = q) (free : bad.free s [.nullDeref, .ptrArith] = true)
    (k : p ≠ .null → Safe bad I (f q) Q m) : Safe bad I (ptrField p d s >>= f) Q m := by
  subst hq
  cases p with
  | null => exact Bad.not_at free (by simp)
  | loc b i => exact Safe.ite_bind (fun _ => Bad.not_at free (by simp)) fun _ => k (by simp)

theorem Safe.checkRef {f : Unit → M β} (free : bad.free s [.nullDeref] = true) (k : p ≠ .null → Safe bad I (f ()) Q m) :
    Safe bad I (CxxModel.checkRef p s >>= f) Q m := by
  cases p with
  | null => exact Bad.not_at free (by simp)
  | loc b i => exact k (by simp)

theorem Safe.checkRef_here {f : Unit → M β} (hp : p ≠ .null) (k : p ≠ .null → Safe bad I (f ()) Q m) :
    Safe bad I (CxxModel.checkRef p s >>= f) Q m := by
  cases p with
  | null => exact absurd rfl hp
  | loc b i => exact k (by simp)

theorem checkIndex_eq (i : Int) (n : Nat) (past : Bool) (s : Site) (m : Mem) :
    CxxModel.checkIndex i n past s m = .ok () m ∨ CxxModel.checkIndex i n past s m = .ub .indexOob s := by
  unfold CxxModel.checkIndex
  by_cases h : (m.strict && (decide (i < 0) || (if past then decide (i > n) else decide (i ≥ n)))) = true
  · right; simp only [h]; rfl
  · left; simp only [h]; rfl

/-- The rest of the proof doesn't learn that the index is in range: a reported failure must not be called impossible only
because the program fails earlier with the same index. -/
theorem Safe.checkIndex {f : Unit → M β} (free : bad.free s [.indexOob] = true) (k : Safe bad I (f ()) Q m) :
    Safe bad I (CxxModel.checkIndex i n past s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]
  rcases checkIndex_eq i n past s m with h | h <;> rw [h]
  · exact k
  · exact Bad.not_at free (by simp)

/-- At a reported place the index has to be in range. -/
theorem Safe.checkIndex_here {i : Int} {n : Nat} {f : Unit → M β} (hi : 0 ≤ i ∧ i < n) (k : Safe bad I (f ()) Q m) :
    Safe bad I (CxxModel.checkIndex i n past s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]
  have h : CxxModel.checkIndex i n past s m = .ok () m := by
    unfold CxxModel.checkIndex
    exact ite_eq_right (by cases past <;> simp <;> omega)
  rw [h]; exact k

theorem Safe.checkIndex_past {i : Int} {n : Nat} {f : Unit → M β} (hi : 0 ≤ i ∧ i ≤ n) (k : Safe bad I (f ()) Q m) :
    Safe bad I (CxxModel.checkIndex i n true s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]
  have h : CxxModel.checkIndex i n true s m = .ok () m := by
    unfold CxxModel.checkIndex
    exact ite_eq_right (by simp; omega)
  rw [h]; exact k

/-- Any operation that leaves memory alone and can fail only with `ks`. -/
theorem Safe.quiet {x : M α} {f : α → M β} (ks : List UB) (h : Does x m (fun _ m1 => m1 = m) (· ∈ ks) s)
    (free : bad.free s ks = true) (k : ∀ a, Safe bad I (f a) Q m) : Safe bad I (x >>= f) Q m :=
  Safe.step h (fun _ h => Bad.not_at free h) fun a _ h => h ▸ k a

theorem Safe.ptrDiff {f : BitVec 64 → M β} (free : bad.free s [.ptrCompare] = true) (k : ∀ v, Safe bad I (f v) Q m) :
    Safe bad I (ptrDiff p q s >>= f) Q m := by
  have hn : ¬ bad.At .ptrCompare s := Bad.not_at free (by simp)
  cases p <;> cases q <;> first | exact k _ | exact hn | exact Safe.ite_bind (fun _ => k _) fun _ => hn

theorem Safe.ptrRel {f : Bool → M β} (free : bad.free s [.ptrCompare] = true) (k : ∀ v, Safe bad I (f v) Q m) :
    Safe bad I (ptrRel r p q s >>= f) Q m := by
  have hn : ¬ bad.At .ptrCompare s := Bad.not_at free (by simp)
  cases p <;> cases q <;> first | exact k _ | exact hn | exact Safe.ite_bind (fun _ => k _) fun _ => hn

theorem Safe.ptrEq [Stable I] {f : Bool → M β} (hI : I m)
    (k : ∀ v m', m.Keeps m' → m'.dyn.size = m.dyn.size → I m' → (q = .null → v = p.isNull) → (p = .null → v = q.isNull) →
      Safe bad I (f v) Q m') :
    Safe bad I (ptrEq p q s >>= f) Q m := by
  refine Safe.step (P := fun v m' => m.Keeps m' ∧ m'.dyn.size = m.dyn.size ∧ (q = .null → v = p.isNull) ∧ (p = .null → v = q.isNull))
    (B := fun _ => False) (s := s) ?_ (fun _ h => h.elim) fun v m' h => k v m' h.1 h.2.1 (Stable.keep h.1 hI) h.2.2.1 h.2.2.2
  unfold Does CxxModel.ptrEq
  have hr := Mem.Keeps.refl m
  cases p with
  | null => cases q <;> simp [Ptr.isNull, hr]
  | loc b i =>
    cases q with
    | null => simp [Ptr.isNull, hr]
    | loc c j =>
      by_cases h : (b == c) = true
      · simp [h, hr]
      · simp only [h]
        cases m.extent? b <;> cases m.extent? c <;> simp
        rename_i x y
        by_cases h : m.mayMeet b i x c j y = true
        · simp only [h]
          exact ⟨Mem.keeps_of_eq rfl rfl rfl, rfl⟩
        · simp [h, hr]

/-! ## Numbers -/

theorem Safe.addS {x y : BitVec w} {f : BitVec w → M β} (free : bad.free s [.signedOverflow] = true)
    (k : (x + y).toInt = x.toInt + y.toInt → Safe bad I (f (x + y)) Q m) : Safe bad I (addS x y s >>= f) Q m := by
  unfold CxxModel.addS
  exact Safe.ite_bind (fun _ => Bad.not_at free (by simp)) fun h => k (BitVec.toInt_add_of_not_saddOverflow h)

theorem Safe.subS {x y : BitVec w} {f : BitVec w → M β} (free : bad.free s [.signedOverflow] = true)
    (k : (x - y).toInt = x.toInt - y.toInt → Safe bad I (f (x - y)) Q m) : Safe bad I (subS x y s >>= f) Q m := by
  unfold CxxModel.subS
  exact Safe.ite_bind (fun _ => Bad.not_at free (by simp)) fun h => k (BitVec.toInt_sub_of_not_ssubOverflow h)

theorem Safe.mulS {x y : BitVec w} {f : BitVec w → M β} (free : bad.free s [.signedOverflow] = true)
    (k : (x * y).toInt = x.toInt * y.toInt → Safe bad I (f (x * y)) Q m) : Safe bad I (mulS x y s >>= f) Q m := by
  unfold CxxModel.mulS
  exact Safe.ite_bind (fun _ => Bad.not_at free (by simp)) fun h => k (BitVec.toInt_mul_of_not_smulOverflow h)

theorem Safe.fpToSigned {x : Fp w} {f : BitVec n → M β} (free : bad.free s [.floatCast] = true)
    (k : ∀ v, Safe bad I (f v) Q m) : Safe bad I (fpToSigned n x s >>= f) Q m := by
  have hn : ¬ bad.At .floatCast s := Bad.not_at free (by simp)
  unfold CxxModel.fpToSigned
  cases x.trunc with
  | none => exact hn
  | some i => exact Safe.ite_bind (fun _ => k _) fun _ => hn

theorem Safe.checkBool {f : Unit → M β} (free : bad.free s [.badBool] = true) (k : Safe bad I (f ()) Q m) :
    Safe bad I (checkBool v s >>= f) Q m := by
  unfold CxxModel.checkBool guardUB
  split
  · exact Bad.not_at free (by simp)
  · exact k

/-! ## Local variables and allocation -/

/-- A new local variable is the next block of memory. -/
theorem Safe.alloca [Stable I] {f : Ptr → M β} (hs : m.dyn.size = N) (hI : I m)
    (k : ∀ m', m.Keeps m' → m'.dyn.size = N + 1 → Room m' (.loc (.dyn N) 0) n → I m' → Safe bad I (f (.loc (.dyn N) 0)) Q m') :
    Safe bad I (alloca n al >>= f) Q m := by
  subst hs
  have h : m.Keeps (m.push { kind := .stack, align := al, data := Array.replicate n .undef }).2 :=
    Mem.keeps_push _ _ (getD_replicate_undef n)
  have hr : Room (m.push { kind := .stack, align := al, data := Array.replicate n .undef }).2 (.loc (.dyn m.dyn.size) 0) n :=
    ⟨_, _, { kind := .stack, align := al, data := Array.replicate n .undef }, rfl, by simp [Mem.push, Mem.block?], by omega, by simp⟩
  exact k _ h (by simp) hr (Stable.keep h hI)

theorem Mem.size_modifyBlock (m : Mem) (b : BlockId) (f : Block → Block) : (m.modifyBlock b f).dyn.size = m.dyn.size := by
  cases b <;> simp [Mem.modifyBlock]

theorem Wrote.size (h : Wrote m p n m') : m'.dyn.size = m.dyn.size := by
  rcases h with rfl | ⟨b, i, bl, xs, -, -, -, -, rfl⟩
  · rfl
  · exact Mem.size_modifyBlock ..

theorem Safe.lifetimeStart [Stable I] {f : Unit → M β} (hI : I m)
    (k : ∀ m', m.Keeps m' → m'.dyn.size = m.dyn.size → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (lifetimeStart p s >>= f) Q m := by
  cases p with
  | null => trivial
  | loc b i =>
    have h := Mem.keeps_modify m b (fun bl => { bl with live := true, data := Array.replicate bl.data.size .undef })
      (fun bl => .inr (getD_replicate_undef _)) (by simp)
    exact k _ h (Mem.size_modifyBlock ..) (Stable.keep h hI)

theorem Safe.lifetimeEnd [Stable I] {f : Unit → M β} (hI : I m)
    (k : ∀ m', m.Keeps m' → m'.dyn.size = m.dyn.size → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (lifetimeEnd p s >>= f) Q m := by
  cases p with
  | null => trivial
  | loc b i =>
    have h := Mem.keeps_modify m b (fun bl => { bl with live := false }) (fun bl => .inl rfl) (by simp)
    exact k _ h (Mem.size_modifyBlock ..) (Stable.keep h hI)

/-! ## Copying -/

theorem region_does (p : Ptr) (n : Nat) (lim : Option Nat) (w : Bool) (s : Site) (m : Mem) :
    Does (Libc.region p n lim w s) m (fun _ m' => m' = m)
      (fun k => k = .nonnullArg ∨ AccessFails m p n 1 w k ∨ k = .subobjectOob ∧ ∃ l, lim = some l ∧ l < n) s := by
  unfold Does Libc.region AccessFails
  by_cases hp : p.isNull = true
  · simp [hp]
  · by_cases hn : (n == 0) = true
    · simp only [hp, hn]; rfl
    · simp only [hp, hn]
      cases ha : m.access p n 1 w with
      | error e => cases e <;> simp
      | ok r =>
        cases lim with
        | none => simp
        | some l =>
          by_cases h : (m.strict && decide (n > l)) = true
          · simp only [h]; simp at h; simp [h.2]
          · simp only [h]; rfl

/-- Why copying `n` bytes can fail. -/
def CopyFails (m : Mem) (d src : Ptr) (n : Nat) (dlim slim : Option Nat) (k : UB) : Prop :=
  k = .nonnullArg ∨ k = .overlap ∨ AccessFails m src n 1 false k ∨ AccessFails m d n 1 true k ∨
    k = .subobjectOob ∧ ((∃ l, slim = some l ∧ l < n) ∨ ∃ l, dlim = some l ∧ l < n)

theorem CopyFails.free {bad : Bad} (h : bad.free s (.oobRead :: .oobWrite :: .subobjectOob :: rest) = true) :
    ∀ k, CopyFails m d src n dlim slim k → ¬ bad.At k s := by
  intro k hk
  refine Bad.not_at h ?_
  rcases hk with rfl | rfl | hk | hk | ⟨rfl, -⟩
  · simp
  · simp
  · rcases hk.kind with h | h | h | h | h | h <;> simp [h]
  · rcases hk.kind with h | h | h | h | h | h <;> simp [h]
  · simp

theorem CopyFails.bounds {bad : Bad} (h : bad.free s rest = true) (hsrc : InBounds m src n) (hd : InBounds m d n)
    (hsl : ∀ l, slim = some l → n ≤ l) (hdl : ∀ l, dlim = some l → n ≤ l) :
    ∀ k, CopyFails m d src n dlim slim k → ¬ bad.At k s := by
  intro k hk
  rcases hk with rfl | rfl | hk | hk | ⟨rfl, ⟨l, hl, h'⟩ | ⟨l, hl, h'⟩⟩
  · exact Bad.not_at h (by simp)
  · exact Bad.not_at h (by simp)
  · exact ReadFails.bounds h hsrc k (.inl hk)
  · exact WriteFails.bounds h hd k hk
  · have := hsl l hl; omega
  · have := hdl l hl; omega

theorem nonnull_step {f : Unit → M β} (hb : ¬ bad.At .nonnullArg s) (k : Safe bad I (f ()) Q m) :
    Safe bad I (Libc.nonnull p s >>= f) Q m := by
  unfold Libc.nonnull
  split
  · exact hb
  · exact k

theorem copy_step {f : Unit → M β} (hb : ∀ k, CopyFails m d src n dlim slim k → ¬ bad.At k s)
    (k : ∀ m', Wrote m d n m' → Safe bad I (f ()) Q m') :
    Safe bad I ((readBytes src n 1 s >>= fun bs => writeBytes d 1 bs s) >>= f) Q m := by
  apply Safe.assoc
  unfold Safe; rw [M.bind_apply]
  unfold CxxModel.readBytes
  cases ha : m.access src n 1 false with
  | ok r =>
    obtain ⟨bl, hp, hbl, hs, -⟩ := access_ok ha
    have hl : (m.bytes r.1 r.2 n).length = n := by simp [Mem.bytes_eq hbl, Block.read]
    refine Safe.writeBytes ?_ fun m' hw => ?_
    · rw [hl]; exact fun k h => hb k (.inr (.inr (.inr (.inl h))))
    · rw [hl] at hw; exact k m' hw
  | error e =>
    cases e with
    | ub u => exact hb _ (.inr (.inr (.inl ha)))
    | stuck => trivial

theorem Safe.memcpy {n : BitVec 64} {f : Unit → M β} (hb : ∀ k, CopyFails m d src n.toNat dlim slim k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m d n.toNat m' → I m') (k : ∀ m', Wrote m d n.toNat m' → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (Libc.memcpy d src n dlim slim s >>= f) Q m := by
  unfold Libc.memcpy
  refine .assoc (nonnull_step (hb _ (.inl rfl)) (.assoc (nonnull_step (hb _ (.inl rfl)) (.assoc
    (.step (region_does ..) ?_ fun _ _ h => h ▸ .assoc (.step (region_does ..) ?_ fun _ _ h => h ▸ ?_))))))
  · rintro k (h | h | ⟨h, l⟩)
    · exact hb _ (.inl h)
    · exact hb _ (.inr (.inr (.inl h)))
    · exact hb _ (.inr (.inr (.inr (.inr ⟨h, .inl l⟩))))
  · rintro k (h | h | ⟨h, l⟩)
    · exact hb _ (.inl h)
    · exact hb _ (.inr (.inr (.inr (.inl h))))
    · exact hb _ (.inr (.inr (.inr (.inr ⟨h, .inr l⟩))))
  · refine .ite_bind (fun _ => k m (.inl rfl) (hi m (.inl rfl))) fun _ => .ite_bind (fun _ => hb _ (.inr (.inl rfl))) fun _ => ?_
    exact copy_step hb fun m' hw => k m' hw (hi m' hw)

theorem Safe.memmove {n : BitVec 64} {f : Unit → M β} (hb : ∀ k, CopyFails m d src n.toNat dlim slim k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m d n.toNat m' → I m') (k : ∀ m', Wrote m d n.toNat m' → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (Libc.memmove d src n dlim slim s >>= f) Q m := by
  unfold Libc.memmove
  refine .assoc (nonnull_step (hb _ (.inl rfl)) (.assoc (nonnull_step (hb _ (.inl rfl)) (.assoc
    (.step (region_does ..) ?_ fun _ _ h => h ▸ .assoc (.step (region_does ..) ?_ fun _ _ h => h ▸ ?_))))))
  · rintro k (h | h | ⟨h, l⟩)
    · exact hb _ (.inl h)
    · exact hb _ (.inr (.inr (.inl h)))
    · exact hb _ (.inr (.inr (.inr (.inr ⟨h, .inl l⟩))))
  · rintro k (h | h | ⟨h, l⟩)
    · exact hb _ (.inl h)
    · exact hb _ (.inr (.inr (.inr (.inl h))))
    · exact hb _ (.inr (.inr (.inr (.inr ⟨h, .inr l⟩))))
  · refine .ite_bind (fun _ => k m (.inl rfl) (hi m (.inl rfl))) fun _ => ?_
    exact copy_step hb fun m' hw => k m' hw (hi m' hw)

/-- Why filling `n` bytes can fail. -/
def FillFails (m : Mem) (d : Ptr) (n : Nat) (dlim : Option Nat) (k : UB) : Prop :=
  k = .nonnullArg ∨ AccessFails m d n 1 true k ∨ k = .subobjectOob ∧ ∃ l, dlim = some l ∧ l < n

theorem FillFails.free {bad : Bad} (h : bad.free s (.oobWrite :: .subobjectOob :: rest) = true) :
    ∀ k, FillFails m d n dlim k → ¬ bad.At k s := by
  intro k hk
  refine Bad.not_at h ?_
  rcases hk with rfl | hk | ⟨rfl, -⟩
  · simp
  · rcases hk.kind with h | h | h | h | h | h <;> simp [h]
  · simp

theorem FillFails.bounds {bad : Bad} (h : bad.free s rest = true) (hd : InBounds m d n) (hdl : ∀ l, dlim = some l → n ≤ l) :
    ∀ k, FillFails m d n dlim k → ¬ bad.At k s := by
  intro k hk
  rcases hk with rfl | hk | ⟨rfl, l, hl, h'⟩
  · exact Bad.not_at h (by simp)
  · exact WriteFails.bounds h hd k hk
  · have := hdl l hl; omega

theorem Safe.memset {n : BitVec 64} {f : Unit → M β} (hb : ∀ k, FillFails m d n.toNat dlim k → ¬ bad.At k s)
    (hi : ∀ m', Wrote m d n.toNat m' → I m') (k : ∀ m', Wrote m d n.toNat m' → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (Libc.memset d c n dlim s >>= f) Q m := by
  unfold Libc.memset
  refine .assoc (.step (region_does ..) hb fun _ _ h => h ▸ ?_)
  refine .ite_bind (fun _ => k m (.inl rfl) (hi m (.inl rfl))) fun hz => .writeBytes ?_ fun m' hw => ?_
  · rw [List.length_replicate]; exact fun k h => hb k (.inr (.inl h))
  · rw [List.length_replicate] at hw; exact k m' hw (hi m' hw)

end

end CxxModel
