import CxxModel.Core
/-! Objects of described libraries: what they own, and what a call to such a library may change. -/
set_option autoImplicit false

namespace CxxObjects
open CxxModel

/-- What a library object owns: whole allocations, by their number, and in them the bytes that hold
values of the program's own types. Only the other bytes are the library's private memory. -/
structure Owns where
  blocks : List Nat := []
  lent : List (Nat × Nat × Nat) := []
deriving DecidableEq, Repr, Inhabited

/-- Whether byte `i` of allocation `b` holds a value of the program's. -/
def Owns.lends (o : Owns) (b i : Nat) : Bool := o.lent.any fun (c, first, n) => c == b && first ≤ i && i < first + n

def object (m : Mem) (p : Ptr) : Option (Block × Int) :=
  match p with
  | .null => none
  | .loc b i => match m.block? b with
    | some o => if o.live then some (o, i) else none
    | none => none

def readable (m : Mem) (p : Ptr) (n : Int) : Bool :=
  match object m p with
  | some (o, i) => decide (0 ≤ n) && decide (0 ≤ i) && decide (i + n ≤ o.data.size)
  | none => false

def writable (m : Mem) (p : Ptr) (n : Int) : Bool :=
  readable m p n && match object m p with
  | some (o, _) => o.kind.writable
  | none => false

def aligned (m : Mem) (p : Ptr) (k : Int) : Bool :=
  match object m p with
  | some (o, i) => (o.align : Int) % k == 0 && i % k == 0
  | none => false

def bytes (m : Mem) (p : Ptr) (n : Int) : List Byte :=
  match object m p with
  | some (o, i) => (List.range n.toNat).map fun k => o.data.getD (i.toNat + k) .undef
  | none => []

/-- Whether an object of `n` bytes, aligned to `k`, can be at `p`. -/
def room (m : Mem) (p : Ptr) (n k : Int) : Bool := writable m p n && aligned m p k

/-- An allocation without the bytes that belong to the program. -/
def Owns.mask (o : Owns) (b : Nat) (x : Block) : Block :=
  if o.lent = [] then x else { x with data := x.data.mapIdx fun i v => if o.lends b i then .undef else v }

/-- The private memory of an object that owns `o`. -/
def held (m : Mem) (o : Owns) : List (Option Block) := o.blocks.map fun b => (m.dyn[b]?).map (o.mask b)

/-- `m` with the `n` bytes at `p` as they are in `a`. -/
def taken (m a : Mem) (p : Ptr) (n : Int) : Mem :=
  match p with
  | .null => m
  | .loc b i => m.write b i.toNat (bytes a p n)

/-- `x`, with the bytes that belong to the program as they are in `was`. -/
def Owns.keep (o : Owns) (b : Nat) (was x : Block) : Block :=
  if o.lent = [] then x else { x with data := x.data.mapIdx fun i v => if o.lends b i then was.data.getD i v else v }

/-- `m` with the private memory of an object that owns `o` as it is in `a`. -/
def privately (m a : Mem) (o : Owns) : Mem :=
  { m with dyn := m.dyn.mapIdx fun b x => if b ∈ o.blocks then o.keep b x (a.dyn.getD b x) else x }

/-- `m` with the objects that `a` has beyond those of `m`. -/
def grown (m a : Mem) : Mem := { m with dyn := m.dyn ++ a.dyn.extract m.dyn.size a.dyn.size }

def separate (p : Ptr) (n : Int) (q : Ptr) (k : Int) : Bool :=
  match p, q with
  | .loc b i, .loc c j => b != c || decide (n ≤ 0) || decide (k ≤ 0) || decide (i + n ≤ j) || decide (j + k ≤ i)
  | _, _ => true

/-- Whether `p` points into an allocation of `o`. -/
def Owns.has (o : Owns) (p : Ptr) : Bool :=
  match p with
  | .loc (.dyn b) _ => o.blocks.contains b
  | _ => false

/-- Whether two objects, of `n` and `k` bytes, share neither their own bytes nor what they own. -/
def apart (p : Ptr) (n : Int) (o : Owns) (q : Ptr) (k : Int) (r : Owns) : Bool :=
  separate p n q k && !o.has q && !r.has p && o.blocks.all fun b => !r.blocks.contains b

/-- What every valid object satisfies: its bytes are there, and what it owns is live heap memory elsewhere. -/
def Solid (m : Mem) (p : Ptr) (n k : Int) (o : Owns) : Prop :=
  room m p n k = true ∧ o.has p = false ∧
  ∀ b ∈ o.blocks, ∃ x, m.dyn[b]? = some x ∧ x.live = true ∧ (x.kind = .new ∨ x.kind = .newArray ∨ x.kind = .malloc)

/-- Neither the bytes of an object nor its private memory differ between `m` and `a`. -/
def Same (m a : Mem) (p : Ptr) (n k : Int) (o : Owns) : Prop :=
  room a p n k = true ∧ bytes a p n = bytes m p n ∧ held a o = held m o

/-- Everything `o` has was already owned by one of `old`, or is new since `m`. -/
def within (m : Mem) (o : Owns) (old : List Nat) : Bool := o.blocks.all fun b => old.contains b || decide (m.dyn.size ≤ b)

/-- `a` is `m` after changes to at most the ranges `w`, the allocations `bs` and new allocations. -/
structure Step (m a : Mem) (w : List (Ptr × Int)) (bs : List Nat) : Prop where
  grows : m.dyn.size ≤ a.dyn.size
  strict : a.strict = m.strict
  block : ∀ b x, m.block? b = some x → (∀ n, b = .dyn n → n ∉ bs) → ∃ y, a.block? b = some y ∧
    y.kind = x.kind ∧ y.align = x.align ∧ y.live = x.live ∧ y.data.size = x.data.size ∧
    ((∀ r ∈ w, ∀ i, r.1 ≠ .loc b i) → y = x) ∧
    ∀ k : Nat, (∀ r ∈ w, ∀ i, r.1 = .loc b i → (k : Int) < i ∨ i + r.2 ≤ k) → y.data[k]? = x.data[k]?

/-- Memory that a call uses: where it starts, how many bytes it has, and what the object in it owns. -/
abbrev Thing := Ptr × Int × Owns

def owns (o : Option Owns) : Owns := o.getD {}

def moved (p : Ptr) (n : Int) : Ptr :=
  match p with
  | .null => .null
  | .loc b i => .loc b (i + n)

def initialized (m : Mem) (p : Ptr) (n : Int) : Bool :=
  readable m p n && (bytes m p n).all fun | .undef => false | _ => true

/-- Whether `n` objects of `size` bytes each, starting at `p`, are all valid. `f` says what the one at a pointer owns. -/
def valid (p : Ptr) (n size : Int) (f : Ptr → Option Owns) : Bool :=
  decide (0 ≤ n) && (List.range n.toNat).all fun (i : Nat) => (f (moved p (i * size))).isSome

/-- These objects. -/
def row (p : Ptr) (n size : Int) (f : Ptr → Option Owns) : List Thing :=
  (List.range n.toNat).map fun (i : Nat) => (moved p (i * size), size, owns (f (moved p (i * size))))

/-- Whether an object `r` at `q` is valid and in private memory of the object `o`, with all it owns. -/
def inside (o r : Option Owns) (q : Ptr) : Bool :=
  match o, r with
  | some o, some r => o.has q && r.blocks.all fun b => o.blocks.contains b
  | _, _ => false

def clear (l r : List Thing) : Bool := l.all fun x => r.all fun y => apart x.1 x.2.1 x.2.2 y.1 y.2.1 y.2.2

def distinct : List Thing → Bool
  | [] => true
  | x :: rest => clear [x] rest && distinct rest

def blocks (l : List Thing) : List Nat := l.flatMap fun x => x.2.2.blocks

/-- What all of them own. -/
def together (l : List Thing) : Owns := ⟨blocks l, l.flatMap fun x => x.2.2.lent⟩

/-- Whether an object is valid and owns only allocations that are new since `m` or are in `old`. -/
def gained (o : Option Owns) (m : Mem) (old : List Nat) : Bool :=
  match o with
  | some o => within m o old
  | none => false

def gainedAll (p : Ptr) (n size : Int) (f : Ptr → Option Owns) (m : Mem) (old : List Nat) : Bool :=
  decide (0 ≤ n) && (List.range n.toNat).all fun (i : Nat) => gained (f (moved p (i * size))) m old

def number (m : Mem) (p : Ptr) (n : Nat) : Option Nat :=
  if readable m p n then (leNat (bytes m p n)).toOption else none

def pointer (m : Mem) (p : Ptr) : Option Ptr := if readable m p 8 then (decodePtr (bytes m p 8)).toOption else none

/-- The bytes as plain values, if all of them are. -/
def plain : List Byte → Option (List (BitVec 8))
  | [] => some []
  | .val v :: rest => (plain rest).map (v :: ·)
  | _ => none

/-- Where a `std::string` keeps its characters, and how many it has. -/
def stringParts (m : Mem) (p : Ptr) : Option (Ptr × Nat) :=
  match pointer m p, number m (moved p 8) 8 with
  | some q, some n => some (q, n)
  | _, _ => none

def stringText (m : Mem) (p : Ptr) : Option (List (BitVec 8)) :=
  match stringParts m p with
  | some (q, n) => if readable m q n then plain (bytes m q n) else none
  | none => none

/-- The memory of a `std::string`: the object, and its characters with the zero byte after them. -/
def stringAt (m : Mem) (p : Ptr) : List Thing :=
  (p, 32, {}) :: match stringParts m p with
    | some (q, n) => [(q, n + 1, {})]
    | none => []

/-- What a valid `std::string` at `p` owns. Its text is in the object, which has room for 15 characters, or in an
allocation of its own, which has one byte more than the string's capacity. A zero byte follows the text. -/
def string (m : Mem) (p : Ptr) : Option Owns :=
  match stringParts m p with
  | none => none
  | some (q, n) =>
    if room m p 32 8 = true ∧ (stringText m p).isSome = true ∧ number m (moved q n) 1 = some 0 then
      if q = moved p 16 then if n ≤ 15 then some {} else none
      else match q, number m (moved p 16) 8 with
        | .loc (.dyn b) 0, some c => match m.dyn[b]? with
          | some x =>
            if x.live = true ∧ x.kind = .new ∧ x.data.size = c + 1 ∧ n ≤ c ∧ Owns.has ⟨[b], []⟩ p = false then some ⟨[b], []⟩
            else none
          | none => none
        | _, _ => none
    else none

def untilZero : List Byte → Option (List (BitVec 8))
  | .val v :: rest => if v = 0#8 then some [] else (untilZero rest).map (v :: ·)
  | _ => none

/-- What precedes the first zero byte at or after `p`, if there is one in the object. -/
def cText (m : Mem) (p : Ptr) : Option (List (BitVec 8)) :=
  match object m p with
  | some (o, i) => if 0 ≤ i then untilZero (o.data.toList.drop i.toNat) else none
  | none => none

def cStringAt (m : Mem) (p : Ptr) : List Thing :=
  match cText m p with
  | some t => [(p, t.length + 1, {})]
  | none => []

end CxxObjects
