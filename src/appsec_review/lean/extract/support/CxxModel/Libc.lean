import CxxModel.Core
import CxxModel.Decimal
/-!
# CxxModel.Libc

Executable contracts for C library and runtime functions. These definitions are assumptions about
code outside the model; each use is recorded by name in the manifest of the model that uses it.

`dlim`/`slim`/`lim` carry the size of the array member a pointer argument was formed from, when the
translator can see it, so that leaving a member for its neighbour is reported.

Each rule reports every operation that the C or C++ standard leaves undefined for the call, also where
the installed library would stop before it. Where the standard leaves a result open, `choose` picks it.
-/

namespace CxxModel.Libc
open CxxModel

/-! ## Results that are only known in part -/

/-- For every `k` a negative, a positive or a nonzero `int`. -/
def negativeOf (k : Nat) : BitVec 32 := ~~~(BitVec.ofNat 32 (k % 2147483648))
def positiveOf (k : Nat) : BitVec 32 := BitVec.ofNat 32 (k % 2147483647 + 1)
def nonzeroOf (k : Nat) : BitVec 32 := BitVec.ofNat 32 (k % 4294967295 + 1)

theorem negativeOf_slt (k : Nat) : (negativeOf k).slt 0#32 = true := by
  simp only [negativeOf, BitVec.slt, BitVec.toInt_eq_toNat_cond, BitVec.toNat_not, BitVec.toNat_ofNat]
  simp only [decide_eq_true_eq]
  omega

theorem slt_positiveOf (k : Nat) : (0#32).slt (positiveOf k) = true := by
  simp only [positiveOf, BitVec.slt, BitVec.toInt_eq_toNat_cond, BitVec.toNat_ofNat]
  simp only [decide_eq_true_eq]
  omega

theorem nonzeroOf_ne (k : Nat) : nonzeroOf k ≠ 0#32 := by
  intro h
  have := congrArg BitVec.toNat h
  simp only [nonzeroOf, BitVec.toNat_ofNat] at this
  omega

/-- No negative, positive or nonzero value is left out. -/
theorem exists_negativeOf (r : BitVec 32) (h : r.slt 0#32 = true) : ∃ k, negativeOf k = r := by
  refine ⟨(~~~r).toNat, ?_⟩
  have := r.isLt
  simp only [BitVec.slt, BitVec.toInt_eq_toNat_cond, BitVec.toNat_ofNat, decide_eq_true_eq] at h
  apply BitVec.eq_of_toNat_eq
  simp only [negativeOf, BitVec.toNat_not, BitVec.toNat_ofNat]
  omega

theorem exists_positiveOf (r : BitVec 32) (h : (0#32).slt r = true) : ∃ k, positiveOf k = r := by
  refine ⟨r.toNat - 1, ?_⟩
  have := r.isLt
  simp only [BitVec.slt, BitVec.toInt_eq_toNat_cond, BitVec.toNat_ofNat, decide_eq_true_eq] at h
  apply BitVec.eq_of_toNat_eq
  simp only [positiveOf, BitVec.toNat_ofNat]
  omega

theorem exists_nonzeroOf (r : BitVec 32) (h : r ≠ 0#32) : ∃ k, nonzeroOf k = r := by
  refine ⟨r.toNat - 1, ?_⟩
  have := r.isLt
  have : r.toNat ≠ 0 := fun e => h (BitVec.eq_of_toNat_eq (by simpa using e))
  apply BitVec.eq_of_toNat_eq
  simp only [nonzeroOf, BitVec.toNat_ofNat]
  omega

/-- The result of a comparison. The standard fixes only its sign. -/
def signed : Ordering → M (BitVec 32)
  | .lt => do pure (negativeOf (← choose))
  | .eq => pure 0#32
  | .gt => do pure (positiveOf (← choose))

theorem signed_apply (o : Ordering) (m : Mem) : ∃ r m', signed o m = .ok r m' ∧
    (o = .lt → r.slt 0#32 = true) ∧ (o = .eq → r = 0#32) ∧ (o = .gt → (0#32).slt r = true) := by
  cases o with
  | lt => exact ⟨_, _, rfl, fun _ => negativeOf_slt _, nofun, nofun⟩
  | eq => exact ⟨_, _, rfl, nofun, fun _ => rfl, nofun⟩
  | gt => exact ⟨_, _, rfl, nofun, nofun, fun _ => slt_positiveOf _⟩

/-! ## Requirements of a call -/

/-- `body`, for a call that also requires `pre`. If `pre` fails and `body` does not notice, because the
library does something else first or reads less, the call has broken a precondition. -/
def requiring (pre : M Unit) (body : M α) (s : Site) : M α := fun m =>
  if !m.strict then body m
  else match pre m with
    | .ok _ _ => body m
    | .stuck w t => .stuck w t
    | broken => match body m, broken with
      | .ub k t, _ => .ub k t
      | _, .ub .subobjectOob t => .ub .subobjectOob t
      | _, _ => .ub .libPrecondition s

theorem requiring_of_ok {pre : M Unit} {m m' : Mem} (h : pre m = .ok () m') (body : M α) (s : Site) :
    requiring pre body s m = body m := by
  unfold requiring; split <;> simp [h]

/-- A pointer that the standard does not allow to be null, where the library goes on with `other`. -/
def unlessNull (p : Ptr) (other body : M α) (s : Site) : M α := fun m =>
  if p.isNull then (if m.strict then .ub .libPrecondition s else other m) else body m

/-! ## Memory and text -/

/-- Pointer arguments declared nonnull are checked before anything is read. -/
def nonnull (p : Ptr) (s : Site) : M Unit := if p.isNull then M.ub .nonnullArg s else pure ()

/-- Null, member-bound and access checks for a library access of `n` bytes. As in LLVM, an
access of no bytes needs only a non-null pointer; C++ also requires it to be valid. -/
def region (p : Ptr) (n : Nat) (lim : Option Nat) (write : Bool) (s : Site) : M Unit := fun m =>
  if p.isNull then .ub .nonnullArg s
  else if n == 0 then .ok () m
  else match m.access p n 1 write with
    | .error (.ub k) => .ub k s
    | .error (.stuck w) => .stuck w s
    | .ok _ =>
      match lim with
      | some l => if m.strict && n > l then .ub .subobjectOob s else .ok () m
      | none => .ok () m

def overlaps (p q : Ptr) (n k : Nat) : Bool :=
  match p, q with
  | .loc b i, .loc c j => b == c && i < j + k && j < i + n
  | _, _ => false

/-- Bounds are checked before overlap: a call that breaks both rules is reported as out of bounds. -/
def memcpy (d src : Ptr) (n : BitVec 64) (dlim slim : Option Nat) (s : Site) : M Unit := do
  nonnull d s
  nonnull src s
  region src n.toNat slim false s
  region d n.toNat dlim true s
  if n == 0#64 then pure ()
  else if d != src && overlaps d src n.toNat n.toNat then M.ub .overlap s
  else
    let bs ← readBytes src n.toNat 1 s
    writeBytes d 1 bs s

def memmove (d src : Ptr) (n : BitVec 64) (dlim slim : Option Nat) (s : Site) : M Unit := do
  nonnull d s
  nonnull src s
  region src n.toNat slim false s
  region d n.toNat dlim true s
  if n == 0#64 then pure ()
  else
    let bs ← readBytes src n.toNat 1 s
    writeBytes d 1 bs s

def memset (d : Ptr) (c : BitVec 8) (n : BitVec 64) (dlim : Option Nat) (s : Site) : M Unit := do
  region d n.toNat dlim true s
  if n == 0#64 then pure () else writeBytes d 1 (List.replicate n.toNat (.val c)) s

/-- The `n` characters at `p` are a range that may be read. An empty range needs nothing. -/
def readable (p : Ptr) (n : Nat) (lim : Option Nat) (s : Site) : M Unit :=
  if n == 0 then pure () else region p n lim false s

/-- The first difference decides, but `memcmp` may read every byte it is given, so all of them count. -/
def cmpBytes : List Byte → List Byte → Except Mem.Fault Ordering
  | [], _ | _, [] => .ok .eq
  | .val a :: as, .val b :: bs =>
    match cmpBytes as bs with
    | .ok r => .ok (if a == b then r else if a.ult b then .lt else .gt)
    | .error e => .error e
  | .undef :: _, _ | _, .undef :: _ => .error (.ub .uninitRead)
  | _, _ => .error (.stuck "comparison of pointer representations or of open NaN bits")

/-- How the `n` bytes at `a` compare with those at `b`. -/
def compareBlocks (a b : Ptr) (n : BitVec 64) (alim blim : Option Nat) (s : Site) : M Ordering := do
  nonnull a s
  nonnull b s
  region a n.toNat alim false s
  region b n.toNat blim false s
  if n == 0#64 then pure .eq
  else
    let x ← readBytes a n.toNat 1 s
    let y ← readBytes b n.toNat 1 s
    liftFault (cmpBytes x y) s

def memcmp (a b : Ptr) (n : BitVec 64) (alim blim : Option Nat) (s : Site) : M (BitVec 32) := do
  signed (← compareBlocks a b n alim blim s)

/-- `bcmp` tells only whether the bytes are equal. -/
def bcmp (a b : Ptr) (n : BitVec 64) (alim blim : Option Nat) (s : Site) : M (BitVec 32) := do
  if (← compareBlocks a b n alim blim s) == .eq then pure 0#32 else pure (nonzeroOf (← choose))

/-- Bytes before the first NUL in `bs`; running out of storage first is an out-of-bounds read. -/
def untilNul : List Byte → Except Mem.Fault (List (BitVec 8))
  | [] => .error (.ub .oobRead)
  | .val v :: rest =>
    if v == 0#8 then .ok []
    else match untilNul rest with
      | .ok r => .ok (v :: r)
      | .error e => .error e
  | .undef :: _ => .error (.ub .uninitRead)
  | .frag _ _ :: _ => .error (.stuck "pointer representation read as text")
  | .nan _ _ :: _ => .error (.stuck "bits of a NaN read as text")

/-- All bytes from `p` to the end of its allocation. -/
def tail (p : Ptr) (s : Site) : M (List Byte) := fun m =>
  match m.access p 0 1 false, p with
  | .error (.ub k), _ => .ub k s
  | .error (.stuck w), _ => .stuck w s
  | .ok (b, off), _ =>
    match m.block? b with
    | some bl => .ok (m.bytes b off (bl.data.size - off)) m
    | none => .stuck "unknown storage" s

def cstring (p : Ptr) (slim : Option Nat) (s : Site) : M (List (BitVec 8)) := do
  if p.isNull then M.ub .nonnullArg s
  else
    let bs ← tail p s
    let r ← liftFault (untilNul bs) s
    region p (r.length + 1) slim false s
    pure r

def strlen (p : Ptr) (lim : Option Nat) (s : Site) : M (BitVec 64) := do
  let r ← cstring p lim s
  pure (BitVec.ofNat 64 r.length)

def strcpy (d src : Ptr) (dlim slim : Option Nat) (s : Site) : M Ptr := do
  nonnull d s
  let r ← cstring src slim s
  let n := r.length + 1
  region d n dlim true s
  if overlaps d src n n then M.ub .overlap s
  else
    let bs ← readBytes src n 1 s
    writeBytes d 1 bs s
    pure d

/-- The first `n` characters of `bs`, or those before its NUL if that comes first. -/
def atMost : Nat → List Byte → Except Mem.Fault (List (BitVec 8))
  | 0, _ => .ok []
  | _ + 1, [] => .error (.ub .oobRead)
  | n + 1, .val v :: rest =>
    if v == 0#8 then .ok []
    else match atMost n rest with
      | .ok r => .ok (v :: r)
      | .error e => .error e
  | _ + 1, .undef :: _ => .error (.ub .uninitRead)
  | _ + 1, .frag _ _ :: _ => .error (.stuck "pointer representation read as text")
  | _ + 1, .nan _ _ :: _ => .error (.stuck "bits of a NaN read as text")

/-- The first `n` characters at `p`, or those before its NUL. It needs a NUL only if it has fewer. -/
def counted (p : Ptr) (n : Nat) (lim : Option Nat) (s : Site) : M (List (BitVec 8)) := do
  if n == 0 then pure []
  else
    let r ← liftFault (atMost n (← tail p s)) s
    region p (min n (r.length + 1)) lim false s
    pure r

/-- `src` needs a NUL only if it has fewer than `n` characters. The NUL that is added does not count
towards `n`. C forbids an overlap of the characters that are read with the bytes that are written. No
check of the native build looks for it if only the NUL is written. AddressSanitizer also reports a source
inside the old text, about which the model says nothing. -/
def strncat (d src : Ptr) (n : BitVec 64) (dlim slim : Option Nat) (s : Site) : M Ptr := do
  nonnull d s
  nonnull src s
  let new ← counted src n.toNat slim s
  let used := min n.toNat (new.length + 1)
  let old ← cstring d dlim s
  region d (old.length + new.length + 1) dlim true s
  let to ← ptrAdd d old.length s
  if overlaps to src (new.length + 1) used && !new.isEmpty then M.ub .overlap s
  else if overlaps to src 1 used && (← M.getMem).strict then M.ub .libPrecondition s
  else if overlaps d src old.length used then M.stuck "strncat from the text that it extends" s
  else
    writeBytes to 1 (new.map .val ++ [.val 0#8]) s
    pure d

def strcmpList : List (BitVec 8) → List (BitVec 8) → Ordering
  | [], [] => .eq
  | [], _ => .lt
  | _, [] => .gt
  | a :: as, b :: bs => if a == b then strcmpList as bs else if a.ult b then .lt else .gt

/-- Both strings must be terminated in bounds, wherever they differ. -/
def strcmp (a b : Ptr) (alim blim : Option Nat) (s : Site) : M (BitVec 32) := do
  nonnull a s
  nonnull b s
  let x ← cstring a alim s
  let y ← cstring b blim s
  signed (strcmpList x y)

/-- Both texts must have `n` characters or a NUL in bounds, wherever they differ. -/
def strncmp (a b : Ptr) (n : BitVec 64) (alim blim : Option Nat) (s : Site) : M (BitVec 32) := do
  nonnull a s
  nonnull b s
  let x ← counted a n.toNat alim s
  let y ← counted b n.toNat blim s
  signed (strcmpList x y)

def strchr (p : Ptr) (c : BitVec 32) (lim : Option Nat) (s : Site) : M Ptr := do
  let r ← cstring p lim s
  let ch : BitVec 8 := c.setWidth 8
  if ch == 0#8 then ptrAdd p r.length s
  else match r.findIdx? (· == ch) with
    | some i => ptrAdd p i s
    | none => pure .null

/-- C defines the functions for characters only for an `unsigned char` or `EOF`. -/
def character (c : BitVec 32) (s : Site) : M Unit := do
  if (← M.getMem).strict && !(c == -1#32 || c.ult 256#32) then M.ub .libPrecondition s else pure ()

def between (low high : Nat) (c : BitVec 32) : Bool := low ≤ c.toNat && c.toNat ≤ high

def isdigit (c : BitVec 32) (s : Site) : M (BitVec 32) := do
  character c s
  if between 48 57 c then pure (nonzeroOf (← choose)) else pure 0#32

def isalnum (c : BitVec 32) (s : Site) : M (BitVec 32) := do
  character c s
  if between 48 57 c || between 65 90 c || between 97 122 c then pure (nonzeroOf (← choose)) else pure 0#32

/-- The installed library also takes a `char` that is negative, and returns it as an `unsigned char`. -/
def tolower (c : BitVec 32) (s : Site) : M (BitVec 32) := do
  character c s
  if between 65 90 c then pure (c + 32#32)
  else if -128 ≤ c.toInt && c.toInt < -1 then pure (c + 256#32)
  else pure c

/-- The number that `strtol` reads at the start of a text: white space, a sign and digits. -/
def decimal (l : List (BitVec 8)) : Int :=
  let l := l.dropWhile fun c => c == 32#8 || (9#8).ule c && c.ule 13#8
  let digits (l : List (BitVec 8)) : Nat :=
    (l.takeWhile fun c => (48#8).ule c && c.ule 57#8).foldl (fun n c => 10 * n + (c.toNat - 48)) 0
  match l with
  | [] => 0
  | c :: r => if c == 45#8 then -digits r else if c == 43#8 then digits r else digits (c :: r)

/-- C leaves a number open that does not fit an `int`. The installed library cuts off a `long`. -/
def atoi (p : Ptr) (lim : Option Nat) (s : Site) : M (BitVec 32) := do
  let n := decimal (← cstring p lim s)
  if (← M.getMem).strict && !(-2 ^ 31 ≤ n && n < 2 ^ 31) then M.ub .libPrecondition s
  else pure (BitVec.ofInt 32 (max (-2 ^ 63) (min (2 ^ 63 - 1) n)))

/-! ## Allocation -/

/-- `none` when the request fails. New storage is indeterminate. -/
def alloc (k : Kind) (n : Nat) : M (Option Ptr) := fun m =>
  let i := m.allocs
  let m := { m with allocs := i + 1 }
  if m.oom i n then .ok none m
  else
    let (p, m') := m.push { kind := k, data := Array.replicate n .undef }
    .ok (some p) m'

def malloc (n : BitVec 64) (_ : Site) : M Ptr := do
  match ← alloc .malloc n.toNat with
  | some p => pure p
  | none => pure .null

def calloc (n k : BitVec 64) (s : Site) : M Ptr := do
  if n.umulOverflow k then pure .null
  else match ← alloc .malloc (n.toNat * k.toNat) with
    | some p =>
      writeBytes p 1 (List.replicate (n.toNat * k.toNat) (.val 0#8)) s
      pure p
    | none => pure .null

/-- Release `p`, which must be the start of a live allocation made by the matching allocator. -/
def release (k : Kind) (p : Ptr) (size : Option Nat) (s : Site) : M Unit := fun m =>
  match p with
  | .null => .ok () m
  | .loc b off =>
    match m.block? b with
    | none => .stuck "pointer to storage the initial memory does not describe" s
    | some bl =>
      if off != 0 then .ub .badFree s
      else match bl.kind with
        | .malloc | .new | .newArray =>
          if !bl.live then .ub .doubleFree s
          else if bl.kind != k then .ub .freeMismatch s
          else if size.any (· != bl.data.size) then .ub .freeMismatch s
          else .ok () (m.modifyBlock b fun bl => { bl with live := false })
        | _ => .ub .badFree s

def free (p : Ptr) (s : Site) : M Unit := release .malloc p none s

/-- Assumes `realloc(p, 0)` frees `p` and returns null, and that growth always moves the block. -/
def realloc (p : Ptr) (n : BitVec 64) (s : Site) : M Ptr := do
  match p with
  | .null => malloc n s
  | .loc b off => fun m =>
    match m.block? b with
    | none => .stuck "pointer to storage the initial memory does not describe" s
    | some bl =>
      if off != 0 then .ub .badFree s
      else if bl.kind != .malloc then (if bl.kind == .new || bl.kind == .newArray then .ub .freeMismatch s else .ub .badFree s)
      else if !bl.live then .ub .useAfterFree s
      else if n == 0#64 then (do free p s; pure Ptr.null : M Ptr) m
      else (do
        match ← alloc .malloc n.toNat with
        | none => pure Ptr.null
        | some q =>
          let bs ← readBytes p (min n.toNat bl.data.size) 1 s
          writeBytes q 1 bs s
          free p s
          pure q : M Ptr) m

/-- Throw a library exception of type `ty`. Its contents are not modelled. -/
def throwStd (ty : String) (_ : Site) : M α := fun m =>
  let (p, m') := m.push { kind := .exn ty, data := #[] }
  .threw p m'

/-- `std::__throw_length_error(what)` and its relatives copy the text at `what` into the exception.
For a null pointer libstdc++ throws `std::logic_error` instead. -/
def throwMsg (ty : String) (what : Ptr) (lim : Option Nat) (s : Site) : M α :=
  unlessNull what (throwStd "std::logic_error" s) (do let _ ← cstring what lim s; throwStd ty s) s

def opNew (k : Kind) (n : BitVec 64) (s : Site) : M Ptr := do
  match ← alloc k n.toNat with
  | some p => pure p
  | none => throwStd "std::bad_alloc" s

def opDelete (k : Kind) (p : Ptr) (s : Site) : M Unit := release k p none s
def opDeleteSized (k : Kind) (p : Ptr) (n : BitVec 64) (s : Site) : M Unit :=
  release k p (some n.toNat) s

def abort (_ : Site) : M α := M.aborted "abort"
def terminate (_ : Site) : M α := M.aborted "std::terminate"
/-- A call to a function outside the model that is assumed to end the program. -/
def noreturn (name : String) (_ : Site) : M α := M.aborted name

/-! ## Local variables that are set up on first use

The compiler gives such a variable a guard. Byte 0 is set once the variable is ready, and byte 1 while
it is being set up, as in the C++ library of GCC. Only compiled code and these rules write a guard,
so an unset byte in one means nothing and counts as zero. -/

def guardByte (bs : List Byte) (i : Nat) : BitVec 8 :=
  match bs[i]? with
  | some (.val v) => v
  | _ => 0#8

/-- The compiled code's own look at byte 0. -/
def guardTest (g : Ptr) (s : Site) : M (BitVec 8) := do
  let bs ← readBytes g 1 1 s
  pure (guardByte bs 0)

def guardWrite (g : Ptr) (ready busy : BitVec 8) (s : Site) : M Unit :=
  writeBytes g 4 [.val ready, .val busy, .val 0#8, .val 0#8] s

/-- One if the caller has to set the variable up, zero if it is ready. Coming back to a variable
while it is being set up is undefined behaviour. -/
def guardAcquire (g : Ptr) (s : Site) : M (BitVec 32) := do
  let bs ← readBytes g 4 4 s
  if guardByte bs 0 != 0#8 then pure 0#32
  else if guardByte bs 1 != 0#8 then M.ub .libPrecondition s
  else do
    guardWrite g 0#8 1#8 s
    pure 1#32

def guardRelease (g : Ptr) (s : Site) : M Unit := guardWrite g 1#8 0#8 s
def guardAbort (g : Ptr) (s : Site) : M Unit := guardWrite g 0#8 0#8 s

/-- Registering a function to run when the program or the thread ends. The model stops before that. -/
def atExit (_ : Site) : M Unit := pure ()

/-! ## Exceptions -/

def cxaAllocate (n : BitVec 64) (_ : Site) : M Ptr := fun m =>
  let (p, m') := m.push { kind := .exn "", data := Array.replicate n.toNat .undef }
  .ok p m'

def cxaFree (p : Ptr) (s : Site) : M Unit := fun m =>
  match p with
  | .loc b _ => .ok () (m.modifyBlock b fun bl => { bl with live := false })
  | .null => .stuck "freeing a null exception" s

def cxaThrow (p : Ptr) (ty : String) (s : Site) : M α := fun m =>
  match p with
  | .loc b _ => .threw p (m.modifyBlock b fun bl => { bl with kind := .exn ty })
  | .null => .stuck "throwing a null exception" s

/-! ## Formatted output -/

inductive Fmt where
  | lit (bs : List (BitVec 8))
  | str (p : Ptr) (lim : Option Nat)
  | strPrec (prec : BitVec 32) (p : Ptr) (lim : Option Nat)
  | dec (v : Int) (width : Nat) (zero : Bool)
  | hex (v : Nat) (width : Nat) (zero upper : Bool)
  | chr (v : BitVec 32)
  | num (v : Fp 64) (style : Decimal.Style) (prec width : Nat) (zero : Bool)
  /-- Storage that the call reads and does not print. -/
  | source (p : Ptr) (n : Nat)

def digit (upper : Bool) (d : Nat) : BitVec 8 :=
  if d < 10 then BitVec.ofNat 8 (48 + d) else BitVec.ofNat 8 ((if upper then 55 else 87) + d)

def digits (base : Nat) (upper : Bool) : Nat → Nat → List (BitVec 8) → List (BitVec 8)
  | 0, _, acc => acc
  | f + 1, v, acc =>
    let acc := digit upper (v % base) :: acc
    if v / base = 0 then acc else digits base upper f (v / base) acc

def pad (width : Nat) (zero neg : Bool) (ds : List (BitVec 8)) : List (BitVec 8) :=
  let sign : List (BitVec 8) := if neg then [45#8] else []
  let k := width - (sign.length + ds.length)
  if zero then sign ++ List.replicate k 48#8 ++ ds else List.replicate k 32#8 ++ sign ++ ds

/-- At most `n` bytes, stopping at a NUL; storage may end once `n` bytes were read. -/
def upTo : Nat → List Byte → Except Mem.Fault (List (BitVec 8))
  | 0, _ => .ok []
  | _ + 1, [] => .error (.ub .oobRead)
  | n + 1, .val v :: rest =>
    if v == 0#8 then .ok []
    else match upTo n rest with
      | .ok r => .ok (v :: r)
      | .error e => .error e
  | _ + 1, .undef :: _ => .error (.ub .uninitRead)
  | _ + 1, .frag _ _ :: _ => .error (.stuck "pointer representation read as text")
  | _ + 1, .nan _ _ :: _ => .error (.stuck "bits of a NaN read as text")

/-- `(null)`, which glibc prints for a null string. -/
def nullText : List (BitVec 8) := [40#8, 110#8, 117#8, 108#8, 108#8, 41#8]

/-- Rendered bytes and the source ranges they were read from. With a precision, glibc prints `(null)`
only if all of it fits. -/
def Fmt.render (s : Site) : Fmt → M (List (BitVec 8) × List (Ptr × Nat))
  | .lit bs => pure (bs, [])
  | .str p lim => unlessNull p (pure (nullText, [])) (text p lim) s
  | .strPrec n p lim =>
    if n.slt 0#32 then unlessNull p (pure (nullText, [])) (text p lim) s
    else unlessNull p (pure (if n.toNat < 6 then [] else nullText, [])) (do
      let bs ← if n == 0#32 then pure [] else tail p s
      let r ← liftFault (upTo n.toNat bs) s
      let k := min (r.length + 1) n.toNat
      readable p k lim s
      pure (r, [(p, k)])) s
  | .dec v w z => pure (pad w z (v < 0) (digits 10 false 40 v.natAbs []), [])
  | .hex v w z u => pure (pad w z false (digits 16 u 40 v []), [])
  | .chr v => pure ([v.setWidth 8], [])
  | .num v st p w z =>
    match Decimal.render st p v with
    | none => M.stuck "text of a NaN" s
    | some (neg, finite, ds) => pure (pad w (z && finite) neg ds, [])
  | .source p n => pure ([], [(p, n)])
where
  text (p : Ptr) (lim : Option Nat) : M (List (BitVec 8) × List (Ptr × Nat)) := do
    let r ← cstring p lim s
    pure (r, [(p, r.length + 1)])

def renderAll (s : Site) : List Fmt → M (List (BitVec 8) × List (Ptr × Nat))
  | [] => pure ([], [])
  | f :: fs => do
    let (a, r) ← f.render s
    let (b, q) ← renderAll s fs
    pure (a ++ b, r ++ q)

/-- `cap = none` is `sprintf`. Reading a source that overlaps the output is undefined. A size above
`INT_MAX` is not described: POSIX makes it an error, and glibc writes a truncated string when the
size runs past the end of the address space. -/
def format (d : Ptr) (cap : Option Nat) (fs : List Fmt) (dlim : Option Nat) (s : Site) :
    M (BitVec 32) := do
  if cap.any (· > 2147483647) then M.stuck "formatting into more than INT_MAX bytes" s else
  let (out, srcs) ← renderAll s fs
  if out.length > 2147483647 then M.stuck "formatted length exceeds INT_MAX" s
  else if cap == some 0 then pure (BitVec.ofNat 32 out.length)
  else
    let kept := match cap with
      | some c => out.take (c - 1)
      | none => out
    region d (kept.length + 1) dlim true s
    if srcs.any fun (p, n) => overlaps d p (kept.length + 1) n then M.ub .overlap s
    else
      writeBytes d 1 (kept.map Byte.val ++ [.val 0#8]) s
      pure (BitVec.ofNat 32 out.length)

def snprintf (d : Ptr) (n : BitVec 64) (fs : List Fmt) (dlim : Option Nat) (s : Site) :
    M (BitVec 32) := format d (some n.toNat) fs dlim s
def sprintf (d : Ptr) (fs : List Fmt) (dlim : Option Nat) (s : Site) : M (BitVec 32) :=
  format d none fs dlim s

/-! ### A format that is only known when the program runs -/

/-- An argument behind the format, with the type the call passes. `lim` is the rest of the array
member that a pointer comes from. -/
inductive Arg where
  | int (w : Nat) (v : BitVec w)
  | ptr (p : Ptr) (lim : Option Nat)
  | num (v : Fp 64)

/-- A directive without its argument. `prec` is `some none` for `.*`. -/
structure Directive where
  zero : Bool
  width : Option Nat
  prec : Option (Option Nat)
  long : Bool
  conv : BitVec 8

def uncovered : Except Mem.Fault α := .error (.stuck "a format directive the model does not cover")

/-- A decimal number of at most `INT_MAX`, if one is there. -/
def number (n : Option Nat) : List (BitVec 8) → Except Mem.Fault (Option Nat × List (BitVec 8))
  | [] => .ok (n, [])
  | c :: cs =>
    if 48#8 ≤ c && c ≤ 57#8 then
      let v := 10 * n.getD 0 + (c.toNat - 48)
      if v > 2147483647 then uncovered else number (some v) cs
    else .ok (n, c :: cs)

def directive (cs : List (BitVec 8)) : Except Mem.Fault (Directive × List (BitVec 8)) := do
  let (zero, cs) := match cs with
    | 48#8 :: r => (true, r)
    | r => (false, r)
  let (width, cs) ← number none cs
  let (prec, cs) ← match cs with
    | 46#8 :: 42#8 :: r => .ok (some none, r)
    | 46#8 :: r => do let (p, r) ← number none r; .ok (some (some (p.getD 0)), r)
    | r => .ok (none, r)
  let (long, cs) := match cs with
    | 108#8 :: 108#8 :: r => (true, r)
    | c :: r => if c ∈ [108#8, 122#8, 106#8, 116#8] then (true, r) else (false, c :: r)
    | [] => (false, [])
  match cs with
  | [] => uncovered
  | conv :: r => .ok ({ zero, width, prec, long, conv }, r)

/-- An argument that is missing or has another type is undefined. -/
def misfit : Except Mem.Fault α := .error (.ub .libPrecondition)

/-- An integer argument of the width the directive names. -/
def integer (long : Bool) (print : (w : Nat) → BitVec w → Fmt) : List Arg → Except Mem.Fault (Fmt × List Arg)
  | .int w v :: r => if w = (if long then 64 else 32) then .ok (print w v, r) else misfit
  | _ => misfit

/-- The piece a directive prints, and the arguments behind the ones it takes. -/
def Directive.piece (d : Directive) (args : List Arg) : Except Mem.Fault (Fmt × List Arg) :=
  let plain := !d.zero && d.width.isNone && !d.long
  let w := d.width.getD 0
  if d.conv = 37#8 then
    if plain && d.prec.isNone then .ok (.lit [37#8], args) else uncovered
  else if d.conv = 115#8 then
    if !plain then uncovered
    else match d.prec, args with
      | none, .ptr p lim :: r => .ok (.str p lim, r)
      | some (some n), .ptr p lim :: r => .ok (.strPrec (BitVec.ofNat 32 n) p lim, r)
      | some none, .int 32 n :: .ptr p lim :: r => .ok (.strPrec n p lim, r)
      | _, _ => misfit
  else if d.conv = 99#8 then
    if !plain || d.prec.isSome then uncovered
    else match args with
      | .int 32 v :: r => .ok (.chr v, r)
      | _ => misfit
  else if d.conv ∈ [101#8, 102#8, 103#8] then
    match d.prec with
    | some none => uncovered
    | p => match args with
      | .num v :: r =>
        let style := if d.conv = 101#8 then .e else if d.conv = 102#8 then .f else .g
        .ok (.num v style ((p.bind id).getD 6) w d.zero, r)
      | _ => misfit
  else if d.prec.isSome then uncovered
  else if d.conv ∈ [100#8, 105#8] then integer d.long (fun _ v => .dec v.toInt w d.zero) args
  else if d.conv = 117#8 then integer d.long (fun _ v => .dec (Int.ofNat v.toNat) w d.zero) args
  else if d.conv = 120#8 then integer d.long (fun _ v => .hex v.toNat w d.zero false) args
  else if d.conv = 88#8 then integer d.long (fun _ v => .hex v.toNat w d.zero true) args
  else uncovered

/-- The pieces of a format. Arguments that no directive takes are ignored. -/
def parse : Nat → List (BitVec 8) → List Arg → Except Mem.Fault (List Fmt)
  | 0, _, _ | _, [], _ => .ok []
  | fuel + 1, c :: cs, args =>
    if c = 37#8 then do
      let (d, cs) ← directive cs
      let (piece, args) ← d.piece args
      .ok (piece :: (← parse fuel cs args))
    else do .ok (.lit [c] :: (← parse fuel cs args))

/-- Read a format from memory. It is one more source the output must not overlap. -/
def formatAt (p : Ptr) (args : List Arg) (lim : Option Nat) (s : Site) : M (List Fmt) := do
  let t ← cstring p lim s
  let fs ← liftFault (parse t.length t args) s
  pure (.source p (t.length + 1) :: fs)

end CxxModel.Libc
