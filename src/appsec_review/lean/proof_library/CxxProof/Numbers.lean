import CxxProof.Exec

/-!
Integer operations and the arithmetic of `BitVec`. Every rule names the result `r` and gives two
equations: what it is, and its `toNat` or `toInt`, which `omega` can use. `with r _ h` keeps the goal
small in a long function, `with _ rfl h` keeps the expression. Keep larger calculations in lemmas of their own: they are
much faster in a small context than in the middle of a function.
-/

namespace CxxProof
open CxxModel

theorem toNat_signExtend (x : BitVec w) (v : Nat) : (x.signExtend v).toNat = (x.toInt % (2 ^ v : Nat)).toNat :=
  BitVec.toNat_ofInt _

/-- Proves a goal about machine integers from the facts in the context: comparisons, `toNat`, `toInt`,
sums, differences, changes of width and literals. The widths have to be numbers, not variables.
It does not know products of two variables, bit operations or shifts by a variable. -/
scoped syntax "cxx_num" : tactic
macro_rules
  | `(tactic| cxx_num) => `(tactic| (
      try simp (disch := omega) only [Bool.not_eq_true', Bool.not_eq_true, Bool.not_eq_false, Bool.and_eq_true, Bool.or_eq_true,
        Bool.not_true, Bool.not_false, Bool.and_eq_false_iff, Bool.or_eq_false_iff,
        Bool.not_eq_false', beq_iff_eq, bne_iff_ne, ne_eq, beq_eq_false_iff_ne, bne_eq_false_iff_eq,
        BitVec.ult, BitVec.ule, BitVec.slt, BitVec.sle, decide_eq_true_eq, decide_eq_false_iff_not,
        BitVec.toInt_signExtend_of_le, BitVec.lt_def, BitVec.le_def, BitVec.reduceToNat, BitVec.reduceToInt] at *
      try simp only [BitVec.toNat_eq] at *
      try simp only [BitVec.toInt_eq_toNat_cond, BitVec.toNat_ofNat, BitVec.toNat_add, BitVec.toNat_sub,
        BitVec.toNat_mul, BitVec.toNat_setWidth, toNat_signExtend, BitVec.toNat_udiv, BitVec.toNat_umod, BitVec.toNat_neg,
        BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, BitVec.reduceToNat, Nat.reducePow, Nat.reduceMod,
        Nat.reduceMul] at *
      first | done | omega))

variable {m : Mem} {w : Nat} {x y : BitVec w} {E : Ends}

/-! ## Operations with undefined behavior -/

/-- Signed addition. -/
theorem wp_addS {Q} (q : ∀ r, r = x + y → r.toInt = x.toInt + y.toInt → Q r m)
    (h : -2 ^ (w - 1) ≤ x.toInt + y.toInt ∧ x.toInt + y.toInt < 2 ^ (w - 1) := by first | omega | cxx_num) :
    wp (addS x y s) Q E m := by
  have e : x.saddOverflow y = false := by simp [BitVec.saddOverflow]; omega
  rw [addS, wp_ite, ite_eq_right (by simp [e])]
  exact q _ rfl (BitVec.toInt_add_of_not_saddOverflow (by simp [e]))

/-- Signed subtraction. -/
theorem wp_subS {Q} (q : ∀ r, r = x - y → r.toInt = x.toInt - y.toInt → Q r m)
    (h : -2 ^ (w - 1) ≤ x.toInt - y.toInt ∧ x.toInt - y.toInt < 2 ^ (w - 1) := by first | omega | cxx_num) :
    wp (subS x y s) Q E m := by
  have e : x.ssubOverflow y = false := by simp [BitVec.ssubOverflow]; omega
  rw [subS, wp_ite, ite_eq_right (by simp [e])]
  exact q _ rfl (BitVec.toInt_sub_of_not_ssubOverflow (by simp [e]))

/-- Signed multiplication. -/
theorem wp_mulS {Q} (q : ∀ r, r = x * y → r.toInt = x.toInt * y.toInt → Q r m)
    (h : -2 ^ (w - 1) ≤ x.toInt * y.toInt ∧ x.toInt * y.toInt < 2 ^ (w - 1) := by first | omega | cxx_num) :
    wp (mulS x y s) Q E m := by
  have e : x.smulOverflow y = false := by simp [BitVec.smulOverflow]; omega
  rw [mulS, wp_ite, ite_eq_right (by simp [e])]
  exact q _ rfl (BitVec.toInt_mul_of_not_smulOverflow (by simp [e]))

/-- Unsigned addition that may not wrap. -/
theorem wp_addU {Q} (q : ∀ r, r = x + y → r.toNat = x.toNat + y.toNat → Q r m)
    (h : x.toNat + y.toNat < 2 ^ w := by first | omega | cxx_num) : wp (addU x y s) Q E m := by
  have e : x.uaddOverflow y = false := by simp [BitVec.uaddOverflow]; omega
  rw [addU, wp_ite, ite_eq_right (by simp [e])]
  exact q _ rfl (BitVec.toNat_add_of_not_uaddOverflow (by simp [e]))

/-- Unsigned subtraction that may not wrap. -/
theorem wp_subU {Q} (q : ∀ r, r = x - y → r.toNat = x.toNat - y.toNat → Q r m)
    (h : y.toNat ≤ x.toNat := by first | omega | cxx_num) : wp (subU x y s) Q E m := by
  have e : x.usubOverflow y = false := by simp [BitVec.usubOverflow]; omega
  rw [subU, wp_ite, ite_eq_right (by simp [e])]
  exact q _ rfl (BitVec.toNat_sub_of_not_usubOverflow (by simp [e]))

/-- Unsigned multiplication that may not wrap. -/
theorem wp_mulU {Q} (q : ∀ r, r = x * y → r.toNat = x.toNat * y.toNat → Q r m)
    (h : x.toNat * y.toNat < 2 ^ w := by first | omega | cxx_num) : wp (mulU x y s) Q E m := by
  have e : x.umulOverflow y = false := by simp [BitVec.umulOverflow]; omega
  rw [mulU, wp_ite, ite_eq_right (by simp [e])]
  exact q _ rfl (BitVec.toNat_mul_of_not_umulOverflow (by simp [e]))

theorem beq_zero (h : y.toNat ≠ 0) : (y == 0#w) = false := by
  simp only [beq_eq_false_iff_ne]; rintro rfl; simp at h

theorem beq_zero_int (h : y.toInt ≠ 0) : (y == 0#w) = false := by
  simp only [beq_eq_false_iff_ne]; rintro rfl; simp at h

/-- Unsigned division. -/
theorem wp_udivC {Q} (q : ∀ r, r = x / y → r.toNat = x.toNat / y.toNat → Q r m)
    (h : y.toNat ≠ 0 := by first | omega | cxx_num) : wp (udivC x y s) Q E m := by
  rw [udivC, wp_ite, ite_eq_right (by simp only [beq_zero h, Bool.false_eq_true, not_false_eq_true])]
  exact q _ rfl BitVec.toNat_udiv

/-- Unsigned remainder. -/
theorem wp_uremC {Q} (q : ∀ r, r = x % y → r.toNat = x.toNat % y.toNat → Q r m)
    (h : y.toNat ≠ 0 := by first | omega | cxx_num) : wp (uremC x y s) Q E m := by
  rw [uremC, wp_ite, ite_eq_right (by simp only [beq_zero h, Bool.false_eq_true, not_false_eq_true])]
  exact q _ rfl BitVec.toNat_umod

theorem no_divOverflow (h0 : y.toInt ≠ 0) (h : -2 ^ (w - 1) < x.toInt ∨ y.toInt ≠ -1) :
    x ≠ BitVec.intMin w ∨ y ≠ BitVec.allOnes w := by
  by_cases hw : w = 0
  · subst hw; have := BitVec.eq_nil y; subst_vars; simp at h0
  · rcases h with h | h
    · left; rintro rfl; rw [BitVec.toInt_intMin_of_pos (by omega)] at h; omega
    · right; rintro rfl; rw [BitVec.toInt_allOnes, ite_eq_left (by omega)] at h; exact h rfl

/-- Signed division. `Int.tdiv` rounds to zero, as C++ does. -/
theorem wp_sdivC {Q} (q : ∀ r, r = x.sdiv y → r.toInt = x.toInt.tdiv y.toInt → Q r m)
    (h : y.toInt ≠ 0 := by first | omega | cxx_num)
    (h' : -2 ^ (w - 1) < x.toInt ∨ y.toInt ≠ -1 := by first | omega | cxx_num) : wp (sdivC x y s) Q E m := by
  have n := no_divOverflow h h'
  rw [sdivC, wp_ite, ite_eq_right (by simp only [beq_zero_int h, Bool.false_eq_true, not_false_eq_true]), wp_ite,
    ite_eq_right (by simp only [Bool.and_eq_true, beq_iff_eq]; rintro ⟨rfl, rfl⟩; simp at n)]
  exact q _ rfl (BitVec.toInt_sdiv_of_ne_or_ne _ _ (by rwa [BitVec.neg_one_eq_allOnes]))

/-- Signed remainder. It has the sign of `x`. -/
theorem wp_sremC {Q} (q : ∀ r, r = x.srem y → r.toInt = x.toInt.tmod y.toInt → Q r m)
    (h : y.toInt ≠ 0 := by first | omega | cxx_num)
    (h' : -2 ^ (w - 1) < x.toInt ∨ y.toInt ≠ -1 := by first | omega | cxx_num) : wp (sremC x y s) Q E m := by
  have n := no_divOverflow h h'
  rw [sremC, wp_ite, ite_eq_right (by simp only [beq_zero_int h, Bool.false_eq_true, not_false_eq_true]), wp_ite,
    ite_eq_right (by simp only [Bool.and_eq_true, beq_iff_eq]; rintro ⟨rfl, rfl⟩; simp at n)]
  exact q _ rfl (BitVec.toInt_srem ..)

/-- The number of elements between two pointers: `x` bytes, `y` bytes for each element. -/
theorem wp_sdivExact {Q} (k : Int) (q : ∀ r, r = x.sdiv y → r.toInt = k → Q r m)
    (h : x.toInt = k * y.toInt := by first | omega | cxx_num) (hy : 1 < y.toInt := by first | omega | cxx_num) :
    wp (sdivExact x y s) Q E m := by
  have r : x.srem y = 0#w := BitVec.eq_of_toInt_eq (by rw [BitVec.toInt_srem, h]; simp)
  rw [sdivExact, wp_ite, ite_eq_right (by simp only [beq_zero_int (y := y) (by omega), Bool.false_eq_true, not_false_eq_true]),
    wp_ite, ite_eq_right (by simp [r])]
  refine q _ rfl ?_
  rw [BitVec.toInt_sdiv_of_ne_or_ne _ _ (by
    have := no_divOverflow (x := x) (y := y) (by omega) (.inr (by omega)); rwa [BitVec.neg_one_eq_allOnes]), h]
  exact Int.mul_tdiv_cancel _ (by omega)

/-- Shift to the left. -/
theorem wp_shlC {Q} (q : ∀ r, r = x <<< y.toNat → r.toNat = x.toNat * 2 ^ y.toNat % 2 ^ w → Q r m)
    (h : y.toNat < w := by first | omega | cxx_num) : wp (shlC x y s) Q E m := by
  rw [shlC, wp_ite, ite_eq_left h]
  exact q _ rfl (by rw [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq])

/-- Shift to the right, filled with zeros. -/
theorem wp_lshrC {Q} (q : ∀ r, r = x >>> y.toNat → r.toNat = x.toNat / 2 ^ y.toNat → Q r m)
    (h : y.toNat < w := by first | omega | cxx_num) : wp (lshrC x y s) Q E m := by
  rw [lshrC, wp_ite, ite_eq_left h]
  exact q _ rfl (by rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow])

/-- Shift to the right that keeps the sign. The quotient is rounded down. -/
theorem wp_ashrC {Q} (q : ∀ r, r = x.sshiftRight y.toNat → r.toInt = x.toInt / 2 ^ y.toNat → Q r m)
    (h : y.toNat < w := by first | omega | cxx_num) : wp (ashrC x y s) Q E m := by
  rw [ashrC, wp_ite, ite_eq_left h]
  exact q _ rfl (by rw [BitVec.toInt_sshiftRight, Int.shiftRight_eq_div_pow]; simp)

/-! ## Values -/

/-- Masking makes a number no larger than the mask. -/
theorem and_le (x y : BitVec w) : (x &&& y).toNat ≤ y.toNat := by
  rw [BitVec.toNat_and]; exact Nat.and_le_right

/-- Two numbers that fit into `k` bits, combined with `|`. -/
theorem or_lt {k : Nat} (hx : x.toNat < 2 ^ k) (hy : y.toNat < 2 ^ k) : (x ||| y).toNat < 2 ^ k := by
  rw [BitVec.toNat_or]; exact Nat.or_lt_two_pow hx hy

/-- A `bool` stored as a number. -/
theorem b2i_lt (c : Bool) : (b2i w c).toNat < 2 := by
  cases c
  · simp [b2i]
  · simp only [b2i, ite_true, BitVec.toNat_ofNat]; exact Nat.lt_of_le_of_lt (Nat.mod_le ..) (by omega)

/-- A `bool` read back from a number. -/
theorem b2i_ne (c : Bool) (h : 0 < w := by omega) : (b2i w c != 0#w) = c := by
  cases c
  · simp [b2i]
  · have : (1#w) ≠ 0#w := fun e => by
      have := congrArg BitVec.toNat e
      rw [BitVec.toNat_ofNat, BitVec.toNat_ofNat, Nat.zero_mod, Nat.mod_eq_of_lt (Nat.one_lt_two_pow (by omega))] at this
      omega
    simp [b2i, this]

/-- A number that is not negative has the same value with and without a sign. -/
theorem toInt_nonneg (h : 0 ≤ x.toInt) : x.toInt = x.toNat := by
  by_cases hs : 2 * x.toNat < 2 ^ w
  · exact BitVec.toInt_eq_toNat_of_lt hs
  · have := x.isLt
    rw [BitVec.toInt_eq_toNat_cond, ite_eq_right hs] at h
    generalize 2 ^ w = c at *; omega

/-- A small number has the same value with and without a sign. -/
theorem toInt_small (h : 2 * x.toNat < 2 ^ w) : x.toInt = x.toNat := BitVec.toInt_eq_toNat_of_lt h

end CxxProof
