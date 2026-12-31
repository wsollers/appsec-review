import CxxModel.Float
/-!
# CxxModel.Decimal

The text `printf` produces for a number with a fraction (`%e`, `%f`, `%g`), exact to the last digit
and rounded to nearest with ties to even, as glibc does under the default rounding mode. The text
leaves out the sign. The decimal point is the one of the C locale.
-/

namespace CxxModel.Decimal

abbrev Text := List (BitVec 8)

/-- `n / d` rounded to the nearest integer, a tie to the even one. -/
def nearest (n d : Nat) : Nat :=
  let r := 2 * (n % d)
  n / d + (if d < r ∨ (d = r ∧ n / d % 2 = 1) then 1 else 0)

/-- `n / d * 10^k` rounded to the nearest integer. -/
def scaled (n d : Nat) (k : Int) : Nat :=
  if 0 ≤ k then nearest (n * 10 ^ k.toNat) d else nearest n (d * 10 ^ (-k).toNat)

/-- The last `k` decimal digits of `v`, in front of `acc`. -/
def digits : Nat → Nat → Text → Text
  | 0, _, acc => acc
  | k + 1, v, acc => digits k (v / 10) (BitVec.ofNat 8 (48 + v % 10) :: acc)

/-- The number of decimal digits of `v`, at least one and at most `fuel + 1`. -/
def count : Nat → Nat → Nat
  | 0, _ => 1
  | fuel + 1, v => if v < 10 then 1 else count fuel (v / 10) + 1

/-- A `double` has at most 309 digits in front of the decimal point. -/
def whole (v : Nat) : Text := digits (count 309 v) v []

/-- The `x` with `10^x ≤ n / d < 10^(x+1)`, for a positive value in the range of a `double`. -/
def exponent (n d : Nat) : Int :=
  if d ≤ n then (count 309 (n / d) : Int) - 1 else down 324 (10 * n) (-1)
where
  down : Nat → Nat → Int → Int
    | 0, _, x => x
    | fuel + 1, n, x => if d ≤ n then x else down fuel (10 * n) (x - 1)

/-- The value rounded to `p + 1` significant digits, as an integer, and its decimal exponent. -/
def significant (n d p : Nat) : Nat × Int :=
  if n = 0 then (0, 0)
  else
    let x := exponent n d
    let q := scaled n d (p - x)
    if q = 10 ^ (p + 1) then (10 ^ p, x + 1) else (q, x)

def point (fraction : Text) : Text := if fraction.isEmpty then [] else 46#8 :: fraction

/-- `%g` drops zeros at the end of the fraction. -/
def trimmed (fraction : Text) : Text := (fraction.reverse.dropWhile (· == 48#8)).reverse

def power (x : Int) : Text :=
  let v := x.natAbs
  [101#8, if x < 0 then 45#8 else 43#8] ++ digits (if v < 100 then 2 else 3) v []

inductive Style where | e | f | g
deriving DecidableEq, Repr

/-- `n / d` with precision `p`. -/
def text (style : Style) (n d p : Nat) : Text :=
  match style with
  | .f =>
    let q := scaled n d p
    whole (q / 10 ^ p) ++ point (digits p q [])
  | .e =>
    let (q, x) := significant n d p
    digits 1 (q / 10 ^ p) [] ++ point (digits p q []) ++ power x
  | .g =>
    -- `p` counts significant digits here, and none means one.
    let p := p - 1
    let (q, x) := significant n d p
    if -4 ≤ x ∧ x ≤ p then
      let k := (p - x).toNat
      whole (q / 10 ^ k) ++ point (trimmed (digits k q []))
    else digits 1 (q / 10 ^ p) [] ++ point (trimmed (digits p q [])) ++ power x

/-- The sign, whether the value is finite, and the text without a sign. The sign that is printed for
a NaN is one of the bits the model leaves open. -/
def render (style : Style) (p : Nat) (x : Fp 64) : Option (Bool × Bool × Text) :=
  match x.num with
  | .nan => none
  | .inf s => some (s, false, [105#8, 110#8, 102#8])
  | .fin s m e =>
    let n := if 0 ≤ e then m * 2 ^ e.toNat else m
    let d := if 0 ≤ e then 1 else 2 ^ (-e).toNat
    some (s, true, text style n d p)

end CxxModel.Decimal
