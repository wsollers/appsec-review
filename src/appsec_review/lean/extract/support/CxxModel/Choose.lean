import CxxModel.Answers
/-!
# CxxModel.Choose

Makes up answers for functions outside a model that no native run may call, such as `system` or `send`.
The model runs up to a call, an answer is drafted at random, and the first one that the description of the
function allows is used. `Description.check` decides that, as it does for the answers of real functions.
Used only for testing models against native code; no proof depends on it.
-/

namespace CxxModel.Choose
open Harness Answers

/-- What the calls that a description is about may do, in the form that drafting an answer needs. -/
structure Rule where
  description : Description
  /-- The types of what it returns. -/
  results : String
  /-- The ranges it may change. -/
  changes : List Val → Mem → List (Ptr × Int)
  /-- What it releases when it returns. -/
  released : List Val → Mem → Option Ptr
  creates : Bool
  /-- The numbers in the condition on its result, worth trying as results, sizes and contents. -/
  numbers : List Int

/-! ## An answer in the text form of a case -/

def placeWords : Place → List String
  | .arg n off => ["a", toString n, toString off]
  | .buffer n off => ["p", toString n, toString off]
  | .object n off => ["o", toString n, toString off]
  | .through p off => ["d", toString off] ++ placeWords p

def valueWords : Value → List String
  | .int v => ["i", String.ofList (Nat.toDigits 16 v)]
  | .null => ["n"]
  | .place p => placeWords p

def dataWord (bs : List Byte) : String :=
  if bs.isEmpty then "-" else bs.foldl (init := "") fun out b => match b with
    | .val v => hex2 v.toNat out
    | _ => out ++ (if b == keptByte then "==" else if b == libraryByte then "**" else "??")

def listWords (xs : List α) (words : α → List String) : List String := toString xs.length :: xs.flatMap words

def linkWords (links : List (Nat × Value)) : List String := listWords links fun (n, v) => toString n :: valueWords v

def answerWords (a : Answer) : List String :=
  let ending := match a.ending with
    | .returns => "r"
    | .throws "" => "t"
    | .throws ty => s!"t:{ty}"
    | .ends => "e"
  let kind (x : New) := if x.owned then "l" else match x.block.kind with
    | .new => "n"
    | .newArray => "a"
    | _ => "m"
  [a.symbol, s!"{a.arguments}>{a.results}", ending]
    ++ listWords a.values valueWords
    ++ listWords a.reads (fun r => [if r.initialized then "i" else "r", toString r.size] ++ placeWords r.place)
    ++ listWords a.writes (fun w => placeWords w.place ++ [dataWord w.data] ++ linkWords w.links)
    ++ listWords a.new (fun x => [kind x, toString x.block.align, toString x.block.data.size,
        dataWord x.block.data.toList] ++ linkWords x.links)
    ++ listWords a.released placeWords

/-! ## Drafting an answer -/

/-- Everything known at a call. -/
structure Call where
  objects : Objects
  case : Case
  args : List Val
  mem : Mem

/-- How an answer can name this place: by an argument, a buffer, an earlier object, or by a pointer
stored where an argument leads. -/
def Call.name (c : Call) : Ptr → Option Place
  | .null => none
  | .loc b off =>
    let args := c.args.zipIdx.filterMap fun
      | (.ptr (.loc a i), n) => some (a, i, n)
      | _ => none
    (args.findSome? fun (a, i, n) => if a == b then some (.arg n (off - i)) else none)
    <|> ((List.range (c.case.blocks.length + c.case.vars.length)).findSome? fun n =>
      if blockId c.case n == b then some (.buffer n off) else none)
    <|> (c.objects.toList.zipIdx.findSome? fun (o, n) => if o == some b then some (.object n off) else none)
    <|> (args.findSome? fun (a, i, n) => (c.mem.block? a).bind fun o => o.data.toList.zipIdx.findSome? fun
      | (.frag (.loc d j) 0, k) => if d == b then some (.through (.arg n (k - i)) (off - j)) else none
      | _ => none)

abbrev Rand := StateM UInt64

/-- A number below `n`. -/
def below (n : Nat) : Rand Nat := do
  let s := (← get) * 6364136223846793005 + 1442695040888963407
  set s
  pure ((s >>> 33).toNat % max n 1)

def chance (n : Nat) : Rand Bool := do pure ((← below n) == 0)

def one (xs : List α) (other : α) : Rand α := do pure (xs.getD (← below xs.length) other)

def bytes (n : Nat) : Rand (List Byte) := (List.range n).mapM fun _ => do pure (.val (BitVec.ofNat 8 (← below 256)))

/-- The lowest `n` bytes of a number. -/
def little (n : Nat) (v : Int) : List Byte := (List.range n).map fun i => .val (BitVec.ofInt 8 (v >>> (8 * i)))

/-- A text with its end, which may start with a character that the description names. -/
def words (r : Rule) (n : Nat) : Rand (List Byte) := do
  let named := r.numbers.filter fun v => 32 ≤ v && v < 127
  let first ← if ← chance 3 then pure (32 + (← below 95) : Int) else one named 47
  let rest ← (List.range 40).mapM fun _ => do pure ((32 + (← below 95) : Nat) : Int)
  pure (((first :: rest).take (← below (min n 41))).flatMap (little 1) ++ [.val 0])

/-- A number to return: a usual one, one that the description names, or one that has to do with an argument. -/
def number (r : Rule) (c : Call) (w : Nat) : Rand Nat := do
  let given := c.args.filterMap fun
    | .int _ v => some v.toInt
    | _ => none
  let v : Int ← match ← below 10 with
    | 0 | 1 => one [0, -1, 1] 0
    | 2 | 3 => one r.numbers 0
    | 4 | 5 => one given 3
    | 6 => do pure (((← below ((← one given 64).toNat + 1)) : Nat) : Int)
    | 7 => do pure ((← one r.numbers 0) + (← one [-1, 1] 1))
    | 8 => one [2 ^ (w - 1) - 1, -(2 ^ (w - 1))] 0
    | _ => do pure ((← below 64) : Int)
  pure (v % 2 ^ w).toNat

/-- A place that the program knows. -/
def known (c : Call) : Rand Value := do
  let there := c.args.filterMap (fun | .ptr p => some p | _ => none)
    ++ c.case.vars.map (fun v => .loc (.glob v.1) 0)
    ++ c.objects.toList.filterMap (·.map fun b => .loc b 0)
  match ← one there .null with
  | .null => pure .null
  | .loc b off =>
    let size := ((c.mem.block? b).map (·.data.size)).getD 0
    let off ← if (← below 3) == 0 then pure (((← below (size + 1)) : Nat) : Int) else pure off
    pure (((c.name (.loc b off)).map Value.place).getD .null)

/-- One returned value. Nothing stands for a new object. -/
def result (r : Rule) (c : Call) (type : Char) : Rand (Option Value) := do
  if let some w := width type then return some (.int (← number r c w))
  if r.creates && (← below 3) != 0 then return none
  if ← chance 3 then return some .null
  pure (some (← known c))

/-- What a call may leave in a range of `n` bytes, from its start. The rest stays as it is. -/
def content (r : Rule) (c : Call) (n : Nat) (returned : List Int) : Rand (List Byte × List (Nat × Value)) := do
  let most := min n 16384
  let plain (bs : List Byte) := (bs.take n, [])
  match ← below 10 with
  | 0 | 1 => pure ([], [])
  | 2 => pure (plain (little most 0))
  | 3 => pure (plain (← bytes most))
  | 4 => pure (plain (← words r n))
  | 5 => pure (plain (little 8 (← one returned 0)))
  | 6 => pure (plain (← bytes (min most (← one (returned.filter (0 < ·)) n).toNat)))
  | 7 => pure (plain (little 4 ((← one r.numbers 0) + (← below 256))))
  | 8 => if n < 8 then pure ([], []) else pure (List.replicate 8 .undef, [(0, ← known c)])
  | _ => pure (plain (← bytes 1))

def fresh (r : Rule) (c : Call) : Rand New := do
  let named := r.numbers.filter fun v => 0 < v && v ≤ 65536
  let size ← if ← chance 4 then do pure (1 + (← below 64)) else do pure (← one named 16).toNat
  let (start, links) ← content r c size []
  let rest ← one [.undef, .val 0] Byte.undef
  let kind ← one [.malloc, .malloc, .malloc, .new, .newArray] Kind.malloc
  pure { owned := false, links,
         block := { kind, align := 16, data := (start ++ List.replicate (size - start.length) rest).toArray } }

/-- A change to `errno` or to another variable of the program. A stored pointer is left alone. -/
def changed (c : Call) : Rand (List Write) := do
  if (← below 3) != 0 then return []
  let n ← below c.case.vars.length
  let some (name, _) := c.case.vars[n]? | return []
  let place := Place.buffer (c.case.blocks.length + n)
  if name == "(errno)" then return [{ place := place 0, data := little 4 (← one [2, 4, 11, 17, 104] 4), links := [] }]
  let old : Array Byte := ((c.mem.block? (.glob name)).map (·.data)).getD #[]
  let k ← below old.size
  match old[k]? with
  | some (.val v) =>
    let new ← one [0, 1, v.toNat + 1, ← below 256] 0
    pure [{ place := place k, data := [.val (BitVec.ofNat 8 new)], links := [] }]
  | _ => pure []

def draft (r : Rule) (c : Call) (ending : Ending) (results : List (Option Value)) : Rand Answer := do
  let mut values := #[]
  let mut new := #[]
  for v in results do
    match v with
    | some v => values := values.push v
    | none =>
      values := values.push (.place (.object (c.objects.size + new.size) 0))
      new := new.push (← fresh r c)
  let returned := values.toList.filterMap fun
    | .int v => some (v : Int)
    | _ => none
  let mut writes := []
  for (p, n) in r.changes c.args c.mem do
    if let some place := c.name p then
      let (data, links) ← content r c n.toNat returned
      if !data.isEmpty then writes := writes ++ [{ place, data, links }]
  let released := match ending, r.released c.args c.mem with
    | .returns, some p => (c.name p).toList
    | _, _ => []
  pure {
    symbol := r.description.symbol, arguments := r.description.arguments, results := r.results, ending
    values := values.toList, reads := [], writes := writes ++ (← changed c), new := new.toList, released
    first := c.objects.size }

/-- The objects of a case with room for those of one more answer. -/
def room (objects : Objects) (a : Answer) : Objects := objects ++ Array.replicate a.new.length none

/-- Whether the model can take this answer and the description allows it. -/
def fits (c : Call) (a : Answer) (d : Description) : Bool :=
  match a.apply (room c.objects a) (blockId c.case) c.args c.mem .undef with
  | .error _ => false
  | .ok (v, after) => match d.check c.args c.mem a.ending v after [] with
    | .kept => true
    | _ => false

/-- How the call ends and what it returns is drawn first and then kept for a while, because an answer that is
easy to find would otherwise crowd out all others. -/
def search (r : Rule) (all : List Description) (c : Call) : Rand (Option Answer) := do
  for _ in [0:200] do
    let ends := r.description.ends && (← chance 4)
    let results ← if ends then pure [] else r.results.toList.mapM (result r c)
    for _ in [0:12] do
      let a ← draft r c (if ends then .ends else .returns) results
      if all.all (fits c a) then return some a
  return none

/-- An answer that every description covering this call allows, or why there is none. -/
def choose (rules : List Rule) (seed : UInt64) (f : String) (c : Call) : Except String Answer :=
  match rules.filter fun r => r.description.symbol == f && r.description.arguments == shape c.args with
  | [] => .error s!"no description of {f} is about this call"
  | about => match about.filter (·.description.covered c.args c.mem) with
    | [] => .error s!"the description of {f} does not cover this call"
    | r :: rest => match (search r ((r :: rest).map (·.description)) c).run' seed with
      | some a => .ok a
      | none => .error s!"no answer was found that the description of {f} allows"

/-- Calls of one case that get an answer. -/
def most : Nat := 64

def asked : String := "answer "
def refused : String := "no answer "

/-- Answer the calls of a run one after another. The text says why the last one has no answer. -/
def chosen (run : Ext → Outcome α) (rules : List Rule) (c : Case) (seed : UInt64) : Array Answer × Option String :=
  Id.run do
    let mut answers := #[]
    let mut objects : Objects := #[]
    for n in [0:most + 1] do
      let ext : Ext := fun f args m =>
        if m.calls != n then answering answers objects (blockId c) none [] f args m
        else if n == most then .aborted s!"{refused}it makes more than {most} calls" m
        else .aborted (match choose rules (seed + n.toUInt64 * 7919) f { objects, case := c, args, mem := m } with
          | .ok a => asked ++ " ".intercalate (answerWords a)
          | .error why => refused ++ why) m
      match run ext with
      | .aborted w m =>
        if w.startsWith refused then return (answers, some (String.ofList (w.toList.drop refused.length)))
        if !w.startsWith asked then return (answers, none)
        match answer.run ((w.splitOn " ").drop 1) with
        | .error e => return (answers, some s!"an answer can't be read: {e}")
        | .ok (a, _) =>
          let a := { a with first := objects.size }
          objects := a.number (room objects a) m.dyn.size
          answers := answers.push a
      | _ => return (answers, none)
    return (answers, none)

/-- For every case of the file `args[0]`, write to `args[1]` its answers as they stand at the end of a case,
and as `<id>!` why the last call has none. The checks that no sanitizer can make are off, so an answer is there
for every call that a native run can get to. The answers depend on `<id>` only after its first dot, so what
comes before may say where a function is in a run. -/
def main (table : Ext → Nat → List Val → M (List Val)) (rules : List Rule) (globals : List (String × Block))
    (limit : Nat) (args : List String) : IO UInt32 := do
  let globals := dedup globals
  let h ← IO.FS.Handle.mk (args.getD 1 "out") .write
  for line in ← IO.FS.lines (args.getD 0 "cases") do
    match case.run ((line.splitOn " ").filter (· ≠ "")) with
    | .error e => h.putStrLn s!"- harness {e}"
    | .ok (c, _) =>
      let (given, why) := chosen (fun ext => table ext c.fn c.args (initial globals limit c false)) rules c
        (hash (".".intercalate ((c.id.splitOn ".").drop 1)))
      h.putStrLn (" ".intercalate (c.id :: listWords given.toList answerWords))
      if let some w := why then h.putStrLn s!"{c.id}! {w}"
  h.flush
  pure 0

end CxxModel.Choose
