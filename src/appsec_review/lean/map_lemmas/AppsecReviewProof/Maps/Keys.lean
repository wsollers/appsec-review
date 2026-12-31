import AppsecReviewProof.Maps.Use
import AppsecReviewProof.Maps.Strings
/-
What a function needs to know about the key of a map entry, or about a key it is given, so that two of them can be compared.
-/

namespace CxxMaps
open CxxModel CxxProof

section
variable {m m' : Mem} {E : Ends} {b c d : BlockId} {i j o : Int} {q : Ptr} {N : BitVec 64} {own : List Nat} {k : Nat} {s : Site}

/-- At `b`, `o` is a `std::string` that can be read. -/
def Readable (m : Mem) (b : BlockId) (o : Int) : Prop := ∃ (K : Kind) (A n : Nat) (c : BlockId) (i : Int) (N : BitVec 64) (K' : Kind) (A' n' : Nat),
  Blk m b K A n ∧ (A % 8 = 0 ∧ o % 8 = 0) ∧ Str m b o (.loc c i) N ∧ Blk m c K' A' n' ∧ (0 ≤ i ∧ i + N.toNat ≤ n') ∧ Nums m c i N.toNat

/-- For a string that is only known in parts, such as a parameter that the function only reads. -/
theorem Readable.of {K K' : Kind} {A A' n n' : Nat} (hb : Blk m b K A n) (ha : A % 8 = 0 ∧ o % 8 = 0) (hs : Str m b o (.loc c i) N)
    (hc : Blk m c K' A' n') (hi : 0 ≤ i ∧ i + N.toNat ≤ n') (hv : Nums m c i N.toNat) : Readable m b o :=
  ⟨K, A, n, c, i, N, K', A', n', hb, ha, hs, hc, hi, hv⟩

/-- A string can still be read when nothing that was there has changed. -/
theorem Readable.quiet (h : Readable m b o) (q : Quiet m m') : Readable m' b o := by
  obtain ⟨K, A, n, c, i, N, K', A', n', hb, ha, hs, hc, hi, hv⟩ := h
  exact ⟨K, A, n, c, i, N, K', A', n', hb.same q, ha, hs.same q, hc.same q, hi, hv.same q⟩

theorem Readable.compare {Q : BitVec 32 → Mem → Prop} (h : Readable m b o) (h' : Readable m c i) (q : ∀ v m', Quiet m m' → Q v m') :
    wp (StdString.compareStr (.loc b o) (.loc c i) s) Q E m := by
  obtain ⟨_, _, _, _, _, _, _, _, _, hb, ha, hs, hc, hi, hv⟩ := h
  obtain ⟨_, _, _, _, _, _, _, _, _, hb', ha', hs', hc', hi', hv'⟩ := h'
  exact wp_string_compare hb hs hc hv hb' hs' hc' hv' q hi hi' ha ha'

/-- From what `string_at` gives. -/
theorem StringAt.readable (h : StringAt m b o q N own) : Readable m b o := by
  obtain ⟨⟨K, A, n, hb, hw, h0, ha, ho⟩, hs, hpl, ⟨c, i, rfl, hc, hz⟩⟩ := h
  obtain ⟨K', A', n', hc', hin⟩ : ∃ K' A' n', Blk m c K' A' n' ∧ 0 ≤ i ∧ i + N.toNat ≤ n' := by
    rcases hpl with ⟨e, hN, _⟩ | ⟨d, A', C, e, _, hd, _, hN, _⟩
    · cases e; exact ⟨_, _, _, hb, by omega⟩
    · cases e; exact ⟨_, _, _, hd, by omega⟩
  exact ⟨K, A, n, c, i, N, K', A', n', hb, ⟨ha, ho⟩, hs, hc', hin, hc⟩

/-- At `b`, `o` is an aligned number of `k` bytes that can be read. -/
def Number (k : Nat) (m : Mem) (b : BlockId) (o : Int) : Prop := ∃ (K : Kind) (A n : Nat),
  Blk m b K A n ∧ (0 ≤ o ∧ o + k ≤ n) ∧ (A % k = 0 ∧ o % k = 0) ∧ Nums m b o k

@[inherit_doc Readable.quiet]
theorem Number.quiet (h : Number k m b o) (q : Quiet m m') : Number k m' b o := by
  obtain ⟨K, A, n, hb, hr, ha, hv⟩ := h
  exact ⟨K, A, n, hb.same q, hr, ha, hv.same q⟩

/-- The blocks of a string were there when it was. -/
theorem text_old (t : StringAt m b o q N own) : ∀ e ∈ own, e < m.dyn.size := by
  intro e he
  rcases t.place with ⟨_, _, rfl⟩ | ⟨d, _, _, _, rfl, hd, _⟩
  · cases he
  · cases List.mem_singleton.1 he
    have : ((e : Nat) : Int) < m.dyn.size := hd.rank
    omega

end

end CxxMaps
