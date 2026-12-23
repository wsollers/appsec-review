/-!
# CxxModel.Float

IEEE 754 `float` and `double` on bit patterns. Every operation is computed exactly on integers and
rounded once, to the nearest value and to even on a tie, which is what LLVM IR assumes about the
floating-point environment. Everything reduces in the kernel; Lean's own `Float` is not used.
-/

namespace CxxModel

/-- A `float` (`w = 32`) or a `double` (`w = 64`).

`nan` is a NaN that an operation produced. LLVM leaves its sign, payload and quiet bit open, so
looking at them is outside the model. A NaN that was only stored, loaded or passed keeps its bits. -/
inductive Fp (w : Nat) where
  | bits (b : BitVec w)
  | nan
deriving DecidableEq, Repr, Inhabited

namespace Fp

/-- Width of the fraction field. -/
def frac (w : Nat) : Nat := if w = 32 then 23 else 52

/-- The largest exponent of a finite value; also the exponent bias. -/
def bias (w : Nat) : Nat := 2 ^ (w - 2 - frac w) - 1

/-- The exponent of the last fraction bit of a subnormal value. -/
def low (w : Nat) : Int := 1 - (bias w : Int) - frac w

/-- The bits of infinity. Smaller magnitudes are finite and larger ones are NaNs. -/
def infMag (w : Nat) : Nat := 2 ^ (w - 1) - 2 ^ frac w

/-- The bits without the sign. -/
def mag (b : BitVec w) : Nat := b.toNat % 2 ^ (w - 1)

def ofMag (w : Nat) (neg : Bool) (n : Nat) : Fp w :=
  .bits (BitVec.ofNat w (if neg then 2 ^ (w - 1) + n else n))

/-- What a floating-point value stands for: `fin s m e` is `m * 2^e`, negated when `s`. Zero keeps
its sign. -/
inductive Num where
  | nan
  | inf (s : Bool)
  | fin (s : Bool) (m : Nat) (e : Int)
deriving DecidableEq, Repr, Inhabited

def num : Fp w → Num
  | .nan => .nan
  | .bits b =>
    let x := mag b / 2 ^ frac w
    let t := mag b % 2 ^ frac w
    if infMag w < mag b then .nan
    else if infMag w = mag b then .inf b.msb
    else if x = 0 then .fin b.msb t (low w)
    else .fin b.msb (2 ^ frac w + t) (low w + (x - 1 : Nat))

/-- `m * 2^e` rounded to the nearest value, a tie to the even one. Too large a result is infinite. -/
def round (w : Nat) (s : Bool) (m : Nat) (e : Int) : Fp w :=
  if m = 0 then ofMag w s 0
  else
    -- The exponent of the last bit the result can hold.
    let q := max (low w) (e + m.log2 - frac w)
    let kept :=
      if q ≤ e then m * 2 ^ (e - q).toNat
      else
        let k := (q - e).toNat
        let rest := m % 2 ^ k
        let half := 2 ^ (k - 1)
        m / 2 ^ k + (if half < rest ∨ (half = rest ∧ m / 2 ^ k % 2 = 1) then 1 else 0)
    -- A carry out of the fraction moves into the exponent field by itself.
    ofMag w s (min (infMag w) ((q - low w).toNat * 2 ^ frac w + kept))

def ofNum (w : Nat) : Num → Fp w
  | .nan => .nan
  | .inf s => ofMag w s (infMag w)
  | .fin s m e => round w s m e

def Num.add (w : Nat) : Num → Num → Fp w
  | .nan, _ | _, .nan => .nan
  | .inf s, .inf t => if s = t then ofMag w s (infMag w) else .nan
  | .inf s, .fin .. | .fin .., .inf s => ofMag w s (infMag w)
  | .fin s m d, .fin t n e =>
    let l := min d e
    let x : Int := (m * 2 ^ (d - l).toNat : Nat)
    let y : Int := (n * 2 ^ (e - l).toNat : Nat)
    let z := (if s then -x else x) + (if t then -y else y)
    if z = 0 then ofMag w (s && t) 0 else round w (z < 0) z.natAbs l

def Num.mul : Num → Num → Num
  | .nan, _ | _, .nan => .nan
  | .inf s, .inf t => .inf (s != t)
  | .inf s, .fin t n _ | .fin t n _, .inf s => if n = 0 then .nan else .inf (s != t)
  | .fin s m d, .fin t n e => .fin (s != t) (m * n) (d + e)

def Num.div (w : Nat) : Num → Num → Fp w
  | .nan, _ | _, .nan | .inf _, .inf _ => .nan
  | .inf s, .fin t _ _ => ofMag w (s != t) (infMag w)
  | .fin s _ _, .inf t => ofMag w (s != t) 0
  | .fin s m d, .fin t n e =>
    if n = 0 then if m = 0 then .nan else ofMag w (s != t) (infMag w)
    else
      -- Enough quotient bits to round, and one more that says whether anything was left over.
      let k := 2 * frac w + 4
      let a := m * 2 ^ k
      round w (s != t) (2 * (a / n) + (if a % n = 0 then 0 else 1)) (d - e - (k + 1 : Nat))

/-! ## Operations that compute a new value -/

def add (x y : Fp w) : Fp w := x.num.add w y.num
def mul (x y : Fp w) : Fp w := ofNum w (x.num.mul y.num)
def div (x y : Fp w) : Fp w := x.num.div w y.num

/-- `x * y + z` rounded once. -/
def fma (x y z : Fp w) : Fp w := (x.num.mul y.num).add w z.num

/-- `fpext` and `fptrunc`. -/
def cast (w : Nat) (x : Fp v) : Fp w := ofNum w x.num

def ofInt (w : Nat) (i : Int) : Fp w := round w (i < 0) i.natAbs 0

/-- `sitofp` and `uitofp`. -/
def ofSigned (w : Nat) (x : BitVec n) : Fp w := ofInt w x.toInt
def ofUnsigned (w : Nat) (x : BitVec n) : Fp w := ofInt w x.toNat

/-! ## Operations on the bits -/

def neg : Fp w → Fp w
  | .bits b => .bits (b ^^^ BitVec.intMin w)
  | .nan => .nan

def abs : Fp w → Fp w
  | .bits b => .bits (b &&& ~~~ BitVec.intMin w)
  | .nan => .nan

def sub (x y : Fp w) : Fp w := x.add y.neg

/-! ## Comparisons -/

def isNaN : Fp w → Bool
  | .bits b => infMag w < mag b
  | .nan => true

/-- Without NaNs, values are ordered like their magnitude bits with the sign applied. Both zeros
are 0. -/
def key : Fp w → Int
  | .bits b => if b.msb then -(mag b : Int) else mag b
  | .nan => 0

/-- Neither operand is a NaN. -/
def ord (x y : Fp w) : Bool := !x.isNaN && !y.isNaN
def eq (x y : Fp w) : Bool := ord x y && x.key == y.key
def lt (x y : Fp w) : Bool := ord x y && decide (x.key < y.key)
def le (x y : Fp w) : Bool := ord x y && decide (x.key ≤ y.key)

/-- `llvm.is.fpclass` for a mask that asks for both kinds of NaN or for neither. The bits stand for
the two NaNs, then negative infinity, normal, subnormal and zero, then the same from zero up. -/
def isClass (mask : Nat) (x : Fp w) : Bool :=
  if x.isNaN then mask.testBit 0
  else
    let n := if x.key < 0 then (-x.key).toNat else x.key.toNat
    let c := if n = infMag w then 3 else if 2 ^ frac w ≤ n then 2 else if n = 0 then 0 else 1
    let negative := match x with | .bits b => b.msb | .nan => false
    mask.testBit (if negative then 5 - c else 6 + c)

/-! ## Conversion to integers -/

/-- The value without its fractional part, if it is a number. -/
def trunc (x : Fp w) : Option Int :=
  match x.num with
  | .fin s m e =>
    let n : Int := (if 0 ≤ e then m * 2 ^ e.toNat else m / 2 ^ (-e).toNat : Nat)
    some (if s then -n else n)
  | _ => none

/-! ## Facts used by proofs -/

@[simp] theorem num_nan : (nan : Fp w).num = .nan := rfl
@[simp] theorem isNaN_nan : (nan : Fp w).isNaN = true := rfl
@[simp] theorem neg_nan : (nan : Fp w).neg = nan := rfl
@[simp] theorem abs_nan : (nan : Fp w).abs = nan := rfl

theorem Num.add_nan (x : Num) : x.add w .nan = .nan := by cases x <;> rfl
theorem Num.mul_nan (x : Num) : x.mul .nan = .nan := by cases x <;> rfl
theorem Num.div_nan (x : Num) : x.div w .nan = .nan := by cases x <;> rfl

@[simp] theorem nan_add (y : Fp w) : (nan : Fp w).add y = nan := rfl
@[simp] theorem add_nan (x : Fp w) : x.add nan = nan := Num.add_nan _
@[simp] theorem nan_sub (y : Fp w) : (nan : Fp w).sub y = nan := rfl
@[simp] theorem sub_nan (x : Fp w) : x.sub nan = nan := Num.add_nan _
@[simp] theorem nan_mul (y : Fp w) : (nan : Fp w).mul y = nan := rfl
@[simp] theorem mul_nan (x : Fp w) : x.mul nan = nan := by simp [mul, Num.mul_nan, ofNum]
@[simp] theorem nan_div (y : Fp w) : (nan : Fp w).div y = nan := rfl
@[simp] theorem div_nan (x : Fp w) : x.div nan = nan := Num.div_nan _

/-- Every comparison with a NaN is false, so `!(x < y)` does not give `y ≤ x`. -/
theorem lt_eq_false_of_isNaN {x y : Fp w} (h : x.isNaN ∨ y.isNaN) : x.lt y = false := by
  rcases h with h | h <;> simp [lt, ord, h]
theorem le_eq_false_of_isNaN {x y : Fp w} (h : x.isNaN ∨ y.isNaN) : x.le y = false := by
  rcases h with h | h <;> simp [le, ord, h]
theorem eq_eq_false_of_isNaN {x y : Fp w} (h : x.isNaN ∨ y.isNaN) : x.eq y = false := by
  rcases h with h | h <;> simp [eq, ord, h]

/-- Without NaNs, the comparisons are the ones on `key`. -/
theorem lt_iff {x y : Fp w} (hx : x.isNaN = false) (hy : y.isNaN = false) : x.lt y ↔ x.key < y.key := by
  simp [lt, ord, hx, hy]
theorem le_iff {x y : Fp w} (hx : x.isNaN = false) (hy : y.isNaN = false) : x.le y ↔ x.key ≤ y.key := by
  simp [le, ord, hx, hy]

/-! ### Bounds of a conversion -/

/-- `trunc` of the finite value with magnitude bits `n`, without its sign. -/
def truncMag (w n : Nat) : Nat :=
  let x := n / 2 ^ frac w
  let m := n % 2 ^ frac w + if x = 0 then 0 else 2 ^ frac w
  let e := low w + (x - 1 : Nat)
  if 0 ≤ e then m * 2 ^ e.toNat else m / 2 ^ (-e).toNat

theorem trunc_bits (b : BitVec w) (h : mag b < infMag w) :
    (bits b).trunc = some (if b.msb then -(truncMag w (mag b) : Int) else truncMag w (mag b)) := by
  have h1 : ¬ infMag w < mag b := by omega
  have h2 : infMag w ≠ mag b := by omega
  by_cases hx : mag b / 2 ^ frac w = 0 <;>
    simp [trunc, num, truncMag, h1, h2, hx, Nat.add_comm]

theorem truncMag_succ (w n : Nat) : truncMag w n ≤ truncMag w (n + 1) := by
  have hF : 0 < 2 ^ frac w := Nat.two_pow_pos _
  generalize hF' : 2 ^ frac w = F at hF
  have hn := Nat.div_add_mod n F
  have ht := Nat.mod_lt n hF
  simp only [truncMag, hF']
  generalize n / F = x at *
  generalize n % F = t at *
  subst hn
  by_cases hc : t + 1 < F
  · have h1 : (F * x + t + 1) / F = x := by
      rw [Nat.add_assoc, Nat.mul_add_div hF, Nat.div_eq_of_lt hc, Nat.add_zero]
    have h2 : (F * x + t + 1) % F = t + 1 := by
      rw [Nat.add_assoc, Nat.mul_add_mod, Nat.mod_eq_of_lt hc]
    rw [h1, h2]
    split
    · exact Nat.mul_le_mul_right _ (by omega)
    · exact Nat.div_le_div_right (by omega)
  · have ht' : t + 1 = F := by omega
    have h0 : F * x + t + 1 = F * (x + 1) := by rw [Nat.mul_add, Nat.mul_one]; omega
    have h1 : (F * x + t + 1) / F = x + 1 := by rw [h0, Nat.mul_div_cancel_left _ hF]
    have h2 : (F * x + t + 1) % F = 0 := by rw [h0, Nat.mul_mod_right]
    rw [h1, h2]
    by_cases hx : x = 0
    · subst hx
      simp only [Nat.zero_sub, Nat.zero_add, ite_true, Nat.add_zero, ite_eq_right Nat.one_ne_zero]
      split
      · exact Nat.mul_le_mul_right _ (by omega)
      · exact Nat.div_le_div_right (by omega)
    · obtain ⟨y, rfl⟩ : ∃ y, x = y + 1 := ⟨x - 1, by omega⟩
      simp only [Nat.add_sub_cancel, Nat.zero_add, ite_eq_right (Nat.succ_ne_zero _)]
      generalize low w = l
      have hm : t + F ≤ F * 2 := by omega
      by_cases he : 0 ≤ l + (y : Int)
      · have he' : 0 ≤ l + ((y + 1 : Nat) : Int) := by omega
        have hs : (l + ((y + 1 : Nat) : Int)).toNat = (l + (y : Int)).toNat + 1 := by omega
        rw [ite_eq_left he, ite_eq_left he', hs, Nat.pow_succ, Nat.mul_comm (2 ^ _) 2, ← Nat.mul_assoc]
        exact Nat.mul_le_mul_right _ hm
      · rw [ite_eq_right he]
        have hs : (-(l + (y : Int))).toNat = (-(l + ((y + 1 : Nat) : Int))).toNat + 1 := by omega
        have hd : (t + F) / 2 ^ (-(l + (y : Int))).toNat ≤ F / 2 ^ (-(l + ((y + 1 : Nat) : Int))).toNat := by
          rw [hs, Nat.pow_succ]
          exact Nat.le_trans (Nat.div_le_div_right hm) (by rw [Nat.mul_div_mul_right _ _ (by omega)]; exact Nat.le_refl _)
        refine Nat.le_trans hd ?_
        split
        · have : (-(l + ((y + 1 : Nat) : Int))).toNat = 0 := by omega
          rw [this]
          have : (l + ((y + 1 : Nat) : Int)).toNat = 0 := by omega
          rw [this]; simp
        · exact Nat.le_refl _

theorem truncMag_mono (w : Nat) (h : m ≤ n) : truncMag w m ≤ truncMag w n := by
  induction h with
  | refl => exact Nat.le_refl _
  | step _ ih => exact Nat.le_trans ih (truncMag_succ w _)

theorem finite_of_trunc {x : Fp w} (h : x.trunc = some i) : ∃ b, x = bits b ∧ mag b < infMag w := by
  match x with
  | .nan => simp [trunc] at h
  | .bits b =>
    refine ⟨b, rfl, ?_⟩
    rcases Nat.lt_trichotomy (mag b) (infMag w) with h1 | h1 | h1
    · exact h1
    · simp [trunc, num, h1] at h
    · simp [trunc, num, h1] at h

/-- A larger value has a larger integer part. With two constants whose integer parts are known, this
bounds the integer part of everything between them. -/
theorem trunc_mono {x y : Fp w} (h : x.key ≤ y.key) (hx : x.trunc = some i) (hy : y.trunc = some j) : i ≤ j := by
  obtain ⟨a, rfl, ha⟩ := finite_of_trunc hx
  obtain ⟨b, rfl, hb⟩ := finite_of_trunc hy
  rw [trunc_bits _ ha] at hx
  rw [trunc_bits _ hb] at hy
  simp only [Option.some.injEq] at hx hy
  simp only [key] at h
  subst hx hy
  have z : truncMag w 0 = 0 := by simp [truncMag]
  split at h <;> split at h <;> simp_all only [ite_true, ite_false, Bool.false_eq_true]
  · have := truncMag_mono w (m := mag b) (n := mag a) (by omega); omega
  · omega
  · have ha0 : mag a = 0 := by omega
    have hb0 : mag b = 0 := by omega
    simp [ha0, hb0, z]
  · have := truncMag_mono w (m := mag a) (n := mag b) (by omega); omega

theorem trunc_between {lo x hi : Fp w} (h1 : lo.le x) (h2 : x.le hi) (hlo : lo.trunc = some i) (hhi : hi.trunc = some j) :
    ∃ n, x.trunc = some n ∧ i ≤ n ∧ n ≤ j := by
  simp only [le, ord, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h1 h2
  obtain ⟨a, rfl, ha⟩ := finite_of_trunc hlo
  obtain ⟨b, rfl, hb⟩ := finite_of_trunc hhi
  match x, h1, h2 with
  | .bits c, h1, h2 =>
    have hc : mag c < infMag w := by
      have h3 := h1.2; have h4 := h2.2
      simp only [key] at h3 h4
      split at h3 <;> split at h3 <;> split at h4 <;> simp_all <;> omega
    exact ⟨_, trunc_bits c hc, trunc_mono h1.2 hlo (trunc_bits c hc), trunc_mono h2.2 (trunc_bits c hc) hhi⟩
  | .nan, h1, h2 => simp at h1

/-- `x < y` as a bound that includes its end: `z` is the value just below `y`. -/
theorem le_of_lt {x y z : Fp w} (h : x.lt y) (hz : z.isNaN = false) (hk : z.key + 1 = y.key) : x.le z := by
  simp only [lt, le, ord, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h ⊢
  exact ⟨⟨h.1.1, hz⟩, by omega⟩
theorem le_of_gt {x y z : Fp w} (h : y.lt x) (hz : z.isNaN = false) (hk : y.key + 1 = z.key) : z.le x := by
  simp only [lt, le, ord, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h ⊢
  exact ⟨⟨hz, h.1.2⟩, by omega⟩

end Fp

end CxxModel
