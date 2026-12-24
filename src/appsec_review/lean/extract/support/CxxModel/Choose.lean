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

/-- What a description says about some bytes. Random bytes would hardly ever fit it. -/
inductive Said where
  /-- A number of so many bytes. -/
  | number (size : Nat) (v : Int)
  | null
  /-- The address so many bytes after the start of the same range or new object. -/
  | own (off : Int)
  /-- The start of a new object. -/
  | object

/-- What the calls that a description is about may do, in the form that drafting an answer needs. -/
structure Rule where
  description : Description
  /-- The types of what it returns. -/
  results : String
  /-- The ranges it may change, and what it may say about the bytes so far into each. -/
  changes : List Val → Mem → List (Ptr × Int × List (Nat × Said))
  /-- What it releases when it returns. -/
  released : List Val → Mem → List Ptr
  creates : Bool
  /-- The numbers in the condition on its result, worth trying as results, sizes and contents. -/
  numbers : List Int
  /-- How large it says that a new object is. -/
  sizes : List Nat
  /-- The same where it depends on the call. -/
  asked : List Val → Mem → List Int
  /-- What it may say about the bytes so far into a new object. -/
  inside : List (Nat × Said)
  /-- The numbers that the program compares with. -/
  compared : List Int := []

/-- The entries of a list, of which `next` finds the one after each. Every rule gives a limit that is long
enough for a list that ends. -/
def entries (next : Ptr → Ptr) : (limit : Nat) → Ptr → List Ptr
  | _, .null | 0, _ => []
  | more + 1, p => p :: entries next more (next p)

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
        dataWord (x.block.data.popWhile (· matches .undef)).toList] ++ linkWords x.links)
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

/-- A number that the program compares with, that the description names, or that one of them was given. -/
def telling (r : Rule) (c : Call) : Rand Int := do
  let given := (c.args ++ c.case.args).filterMap fun
    | .int _ v => some v.toInt
    | _ => none
  let all := if r.compared.isEmpty then r.numbers else r.compared
  match ← below 4 with
  | 0 => one (if r.numbers.isEmpty then all else r.numbers) 0
  | 1 => one (if given.isEmpty then all else given) 0
  | _ => one all 0

def bytes (n : Nat) : Rand (List Byte) := (List.range n).mapM fun _ => do pure (.val (BitVec.ofNat 8 (← below 256)))

/-- The lowest `n` bytes of a number. -/
def little (n : Nat) (v : Int) : List Byte := (List.range n).map fun i => .val (BitVec.ofInt 8 (v >>> (8 * i)))

/-- Random bytes, among whose first ones are numbers that a program can tell apart from others. -/
def telltale (r : Rule) (c : Call) (n : Nat) : Rand (List Byte) := do
  let mut out := []
  for _ in [0:min 16 (n / 4)] do
    if out.length + 4 ≤ n then
      out := out ++ (← match ← below 4 with
        | 0 => do pure (little 4 (← telling r c))
        | 1 => do pure (little (if out.length + 8 ≤ n then 8 else 4) (← telling r c))
        | _ => bytes 4)
  pure (out ++ (← bytes (n - out.length)))

/-- A text with its end, which may start with a character that the description names. -/
def words (r : Rule) (n : Nat) : Rand (List Byte) := do
  let named := r.numbers.filter fun v => 32 ≤ v && v < 127
  let first ← if ← chance 3 then pure (32 + (← below 95) : Int) else one named 47
  let rest ← (List.range 40).mapM fun _ => do pure ((32 + (← below 95) : Nat) : Int)
  pure (((first :: rest).take (← below (min n 41))).flatMap (little 1) ++ [.val 0])

/-- A number to return: a usual one, one that says something to the description or the program, or one that has
to do with an argument. -/
def number (r : Rule) (c : Call) (w : Nat) : Rand Nat := do
  let given := c.args.filterMap fun
    | .int _ v => some v.toInt
    | _ => none
  let v : Int ← match ← below 10 with
    | 0 | 1 => one [0, -1, 1] 0
    | 2 | 3 => telling r c
    | 4 | 5 => one given 3
    | 6 => do pure (((← below ((← one given 64).toNat + 1)) : Nat) : Int)
    | 7 => do pure ((← telling r c) + (← one [-1, 1] 1))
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

/-- Eight bytes for a pointer to be stored in. -/
def slot : List Byte := List.replicate 8 .undef

/-- What a call may leave in a range of `n` bytes, from its start. The rest stays as it is. -/
def content (r : Rule) (c : Call) (n : Nat) (returned : List Int) : Rand (List Byte × List (Nat × Value)) := do
  let most := min n 16384
  let plain (bs : List Byte) := (bs.take n, [])
  match ← below 12 with
  | 0 | 1 => pure ([], [])
  | 2 => pure (plain (little most 0))
  | 3 | 4 => pure (plain (← bytes most))
  | 5 => pure (plain (← words r n))
  | 6 => pure (plain (little 8 (← one returned 0)))
  | 7 => pure (plain (← bytes (min most (← one (returned.filter (0 < ·)) n).toNat)))
  | 8 => pure (plain (little 4 ((← one r.numbers 0) + (← below 256))))
  | 9 => pure (plain (← telltale r c most))
  | 10 => if n < 8 then pure ([], []) else pure (slot, [(0, ← known c)])
  | _ => pure (plain (← bytes 1))

/-- A change to `errno` or to another variable of the program. -/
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
  | some (.frag _ i) =>
    if k < i || old.size < k - i + 8 then pure []
    else pure [{ place := place (k - i), data := slot, links := [(0, ← known c)] }]
  | _ => pure []

/-! ### New objects and what is said about them -/

/-- Drafting with the new objects of the answer so far. -/
abbrev Making := StateT (Array New) Rand

def Said.size : Said → Nat
  | .number n _ => n
  | _ => 8

/-- Some of the things said about `n` bytes that can hold together: all, as many as chance wants, or none. -/
def together (n : Nat) (said : List (Nat × Said)) : Rand (List (Nat × Said)) := do
  let how ← below 8
  if how == 0 then return []
  let mut left := said
  let mut out := []
  for _ in said do
    let k ← below left.length
    let some (at', s) := left[k]? | break
    left := left.eraseIdx k
    if at' + s.size ≤ n && out.all (fun (b, t) => at' + s.size ≤ b || b + t.size ≤ at') && (how != 1 || (← chance 2)) then
      out := (at', s) :: out
  return out

def moved (off : Int) : Place → Place
  | .arg n i => .arg n (i + off)
  | .buffer n i => .buffer n (i + off)
  | .object n i => .object n (i + off)
  | .through p i => .through p (i + off)

/-- The bytes that make it true, with the pointer among them, in a range or object that starts at `here`. -/
def Said.bytes (here : Place) (another : Making Value) : Said → Making (List Byte × List (Nat × Value))
  | .number n v => pure (little n v, [])
  | .null => pure (slot, [(0, .null)])
  | .own off => pure (slot, [(0, .place (moved off here))])
  | .object => do pure (slot, [(0, ← another)])

/-- A new object. Further ones can follow from what is said about it, as many as `more` after each other. -/
def make (r : Rule) (c : Call) : (more : Nat) → Making Value
  | 0 => pure .null
  | more + 1 => do
    let n := (← getThe (Array New)).size
    let here := Place.object (c.objects.size + n) 0
    let kind ← one [.malloc, .malloc, .malloc, .new, .newArray] Kind.malloc
    -- It has its number before those that it leads to.
    modify (·.push { owned := false, block := { kind, align := 16, data := #[] }, links := [] })
    let usable (sizes : List Int) := (sizes.filter fun v => 0 < v && v ≤ 65536).map (·.toNat)
    let sizes := r.sizes ++ usable (r.asked c.args c.mem)
    let size ← if ← chance 8 then do pure (1 + (← below 64)) else one (sizes ++ usable r.numbers) 16
    let size ← if sizes.isEmpty || (← chance 4) then pure size else one sizes size
    let (start, links) ← if ← chance 4 then content r c size [] else do
      pure (← telltale r c (min size 4096), [])
    let rest ← if size > 4096 then pure .undef else one [.undef, .val 0] Byte.undef
    let mut data := (start ++ List.replicate (size - start.length) rest).toArray
    let mut links := links
    for (at', s) in ← together size r.inside do
      let (bs, link) ← s.bytes here (make r c more)
      data := Mem.writeAt data at' bs
      links := links.filter (fun (k, _) => k + 8 ≤ at' || at' + bs.length ≤ k) ++ link.map fun (k, v) => (at' + k, v)
    modify (·.modify n fun x => { x with block := { x.block with data }, links })
    pure (.place here)

/-- How many new objects one leads to, each through the one before it. -/
def longest : Nat := 4

/-- An answer that returns `results`, where nothing stands for a new object. -/
def draft (r : Rule) (c : Call) (ending : Ending) (results : List (Option Value)) : Rand Answer := do
  let fill : Making (List Value × List Write) := do
    let values ← results.mapM fun
      | some v => pure v
      | none => make r c longest
    let returned := values.filterMap fun
      | .int v => some (v : Int)
      | _ => none
    let mut writes := []
    for (p, n, said) in r.changes c.args c.mem do
      if let some place := c.name p then
        let (data, links) ← content r c n.toNat returned
        if !data.isEmpty then writes := writes ++ [{ place, data, links }]
        for (at', s) in ← together n.toNat said do
          let (data, links) ← s.bytes place (make r c longest)
          writes := writes ++ [{ place := moved at' place, data, links }]
    pure (values, writes)
  let ((values, writes), new) ← fill.run #[]
  let released := if ending matches .returns then (r.released c.args c.mem).filterMap c.name else []
  pure {
    symbol := r.description.symbol, arguments := r.description.arguments, results := r.results, ending
    values, reads := [], writes := writes ++ (← changed c), new := new.toList, released
    first := c.objects.size }

/-- The objects of a case with room for those of one more answer. -/
def room (objects : Objects) (a : Answer) : Objects := objects ++ Array.replicate a.new.length none

/-- Whether the model can take this answer and all descriptions allow it. -/
def fits (all : List Description) (c : Call) (a : Answer) : Bool :=
  match a.apply (room c.objects a) (blockId c.case) c.args c.mem .undef with
  | .error _ => false
  | .ok (v, after) =>
    -- `check` asks this too, but only after it has gone through all memory.
    all.all (fun d => !(a.ending matches .returns) || d.returned c.args c.mem v after)
      && all.all fun d => d.check c.args c.mem a.ending v after [] matches .kept

/-- Whether the answer returns a new object, or has to lead to one: without the pointers to them, a description
does not allow it. A caller has no reason to look at any other new object. -/
def needsNew (all : List Description) (c : Call) (a : Answer) : Bool :=
  let isNew : Value → Bool
    | .place (.object n _) => c.objects.size ≤ n
    | _ => false
  !a.new.isEmpty && (a.values.any isNew ||
    !fits all c { a with writes := a.writes.map fun w => { w with links := w.links.filter fun l => !isNew l.2 } })

/-- How the call ends and what it returns is drawn first and then kept for a while, because an answer that is
easy to find would otherwise crowd out all others. For the same reason, every second search is at first only for
an answer that needs a new object, if there can be one. -/
def search (r : Rule) (all : List Description) (c : Call) : Rand (Option Answer) := do
  let leads := r.results.contains 'p' || (r.changes c.args c.mem).any fun (_, _, said) => said.any (·.2 matches .object)
  let some' := if r.creates && leads && (← chance 2) then 100 else 0
  for n in [0:200] do
    let ends := r.description.ends && (← chance 4)
    let results ← if ends then pure [] else r.results.toList.mapM (result r c)
    for _ in [0:12] do
      let a ← draft r c (if ends then .ends else .returns) results
      if fits all c a && (some' ≤ n || needsNew all c a) then return some a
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
comes before may say where a function is in a run. `compared` has the numbers that each function compares with. -/
def main (table : Ext → Nat → List Val → M (List Val)) (rules : List Rule) (globals : List (String × Block))
    (limit : Nat) (compared : Nat → List Int) (args : List String) : IO UInt32 := do
  let globals := dedup globals
  let h ← IO.FS.Handle.mk (args.getD 1 "out") .write
  for line in ← IO.FS.lines (args.getD 0 "cases") do
    match case.run ((line.splitOn " ").filter (· ≠ "")) with
    | .error e => h.putStrLn s!"- harness {e}"
    | .ok (c, _) =>
      let rules := rules.map fun r => { r with compared := compared c.fn }
      let (given, why) := chosen (fun ext => table ext c.fn c.args (initial globals limit c false)) rules c
        (hash (".".intercalate ((c.id.splitOn ".").drop 1)))
      h.putStrLn (" ".intercalate (c.id :: listWords given.toList answerWords))
      if let some w := why then h.putStrLn s!"{c.id}! {w}"
    h.flush
  pure 0

end CxxModel.Choose
