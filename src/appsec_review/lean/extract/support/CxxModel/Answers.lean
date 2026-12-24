import CxxModel.Harness
/-!
# CxxModel.Answers

Gives a model the answers that functions outside it gave in a native run, in the text form of
`lean/compare/answers.py`. Used only for testing models against native code; no proof depends on it.

A call is told apart by its number. To compare the calls themselves, the program is stopped at call
`n` and memory is printed as it is there, so calls before undefined behaviour are compared too.
-/

namespace CxxModel.Answers
open Harness

inductive Place where
  | arg (n : Nat) (off : Int)
  | buffer (n : Nat) (off : Int)
  | object (n : Nat) (off : Int)
  | through (p : Place) (off : Int)
deriving Repr, Inhabited

inductive Value where
  | int (v : Nat)
  | null
  | place (p : Place)
deriving Repr, Inhabited

structure Read where
  initialized : Bool
  size : Nat
  place : Place

structure Write where
  place : Place
  data : List Byte
  links : List (Nat × Value)

/-- `owned` storage belongs to the library. It exists before the call and the program can't release it. -/
structure New where
  owned : Bool
  block : Block
  links : List (Nat × Value)

inductive Ending where
  | returns
  | throws (type : String)
  | ends

structure Answer where
  symbol : String
  arguments : String
  results : String
  ending : Ending
  values : List Value
  reads : List Read
  writes : List Write
  new : List New
  released : List Place
  /-- The number of its first new object among those of the whole case. -/
  first : Nat := 0

partial def placeOf (kind : String) : P Place := do
  match kind with
  | "a" => pure (.arg (← nat) (← int))
  | "p" => pure (.buffer (← nat) (← int))
  | "o" => pure (.object (← nat) (← int))
  | "d" => let off ← int; pure (.through (← placeOf (← tok)) off)
  | t => throw s!"not a place: {t}"

def place : P Place := do placeOf (← tok)

def value : P Value := do
  match ← tok with
  | "i" => pure (.int (hexNat (← tok)))
  | "n" => pure .null
  | t => pure (.place (← placeOf t))

def links : P (List (Nat × Value)) := do many (← nat) (do pure (← nat, ← value))

/-- In a write: the byte is as it was before, but the call may have set it to that. -/
def keptByte : Byte := .frag (.loc (.code "library") 0) 9

def written : List Char → List Byte
  | '=' :: '=' :: rest => keptByte :: written rest
  | a :: b :: rest => decodeBytes [a, b] ++ written rest
  | _ => []

/-- `new` over `old`. A byte nobody had set may be set now, and then counts as `perhaps`. -/
def over (perhaps old new : Byte) : Byte :=
  if new != keptByte then new else if old == .undef then perhaps else old

def data : P (List Byte) := do
  let t ← tok
  pure (if t == "-" then [] else written t.toList)

def ending : P Ending := do
  match ← tok with
  | "r" => pure .returns
  | "e" => pure .ends
  | t =>
    if t.startsWith "t" then pure (.throws (String.ofList (t.toList.drop 2)))
    else throw s!"neither returns, throws nor ends: {t}"

def answer : P Answer := do
  let symbol ← tok
  let shape ← tok
  let ending ← ending
  let (arguments, results) ← match shape.splitOn ">" with
    | [a, r] => pure (a, r)
    | _ => throw s!"not the shape of a call: {shape}"
  let values ← many (← nat) value
  let reads ← many (← nat) (do pure { initialized := (← tok) == "i", size := ← nat, place := ← place })
  let writes ← many (← nat) (do pure { place := ← place, data := ← data, links := ← links })
  let new ← many (← nat) (do
    let kind ← tok
    let align ← nat
    let size ← nat
    let data ← data
    if data.length > size || data.contains keptByte then throw "object content does not match its size"
    pure {
      owned := kind == "l"
      block := {
        kind := if kind == "m" then .malloc else if kind == "n" then .new else if kind == "a" then .newArray else .global
        align, data := data.toArray ++ Array.replicate (size - data.length) .undef }
      links := ← links })
  let released ← many (← nat) place
  pure { symbol, arguments, results, ending, values, reads, writes, new, released }

/-- The answers at the end of a case line, with their objects numbered. -/
def answers : P (Array Answer) := do
  if (← get).isEmpty then return #[]
  let found ← many (← nat) answer
  pure (found.foldl (fun (out, n) a => (out.push { a with first := n }, n + a.new.length)) (#[], 0)).1

def letter : Val → String
  | .ptr _ => "p"
  | .int 1 _ => "b"
  | .int 8 _ => "c"
  | .int 16 _ => "s"
  | .int 32 _ => "i"
  | .int 64 _ => "l"
  | _ => "?"

def width : Char → Option Nat
  | 'b' => some 1
  | 'c' => some 8
  | 's' => some 16
  | 'i' => some 32
  | 'l' => some 64
  | _ => none

def shape (args : List Val) : String := String.join (args.map letter)

/-- The block of each object of a case, as far as it is known. -/
abbrev Objects := Array (Option BlockId)

/-- Where a place is, in memory as it was before the call. -/
def Place.find (objects : Objects) (buffer : Nat → BlockId) (args : List Val) (m : Mem) : Place → Except Mem.Fault Ptr
  | .arg n off => match args[n]? with
    | some (.ptr (.loc b i)) => .ok (.loc b (i + off))
    | _ => .error (.stuck "an answer names an argument that points nowhere")
  | .buffer n off => .ok (.loc (buffer n) off)
  | .object n off => match objects[n]? with
    | some (some b) => .ok (.loc b off)
    | _ => .error (.stuck "an answer names an object before it exists")
  | .through p off => do
    let (b, at') ← m.access (← p.find objects buffer args m) 8 1 false
    match ← decodePtr (m.bytes b at' 8) with
    | .loc c i => .ok (.loc c (i + off))
    | .null => .error (.stuck "an answer goes through a null pointer")

def Value.pointer (find : Place → Except Mem.Fault Ptr) : Value → Except Mem.Fault Ptr
  | .null => .ok .null
  | .place p => find p
  | .int _ => .error (.stuck "an answer stores an integer as a pointer")

/-- Bytes with pointers stored in them. -/
def linked (find : Place → Except Mem.Fault Ptr) (bs : List Byte) (links : List (Nat × Value)) :
    Except Mem.Fault (List Byte) := do
  let mut out := bs.toArray
  for (at', v) in links do out := Mem.writeAt out at' (ptrBytes (← v.pointer find))
  pure out.toList

/-- Number the blocks of the answer's new objects, the first of which will be block `next`. -/
def Answer.number (a : Answer) (objects : Objects) (next : Nat) : Objects := Id.run do
  let mut out := objects
  let mut next := next
  let mut n := a.first
  for x in a.new do
    if !x.owned then
      out := out.setIfInBounds n (some (.dyn next))
      next := next + 1
    n := n + 1
  return out

/-- Memory before the call with the content of the library's own storage, which only the answer tells. -/
def Answer.shown (a : Answer) (objects : Objects) (find : Place → Except Mem.Fault Ptr) (m : Mem) :
    Except Mem.Fault Mem := do
  let mut m := m
  let mut n := a.first
  for x in a.new do
    if x.owned then
      if let some (some b) := objects[n]? then
        m := m.write b 0 (← linked find x.block.data.toList x.links)
    n := n + 1
  pure m

/-- What the call returned, and memory after it. Places are looked up in memory before the call.
`perhaps` is what a byte becomes that nobody had set and the call may have. -/
def Answer.apply (a : Answer) (objects : Objects) (buffer : Nat → BlockId) (args : List Val) (m : Mem)
    (perhaps : Byte := libraryByte) : Except Mem.Fault (Val × Mem) := do
  let objects := a.number objects m.dyn.size
  let find := Place.find objects buffer args m
  for r in a.reads do
    let (b, off) ← m.access (← find r.place) r.size 1 false
    if r.initialized && (m.bytes b off r.size).contains .undef then .error (.ub .uninitRead)
  let targets ← a.writes.mapM fun w => do pure (← find w.place, ← linked find w.data w.links)
  let gone ← a.released.mapM find
  let mut after ← a.shown objects find m
  for x in a.new do
    if !x.owned then
      let bs ← linked find x.block.data.toList x.links
      after := (after.push { x.block with data := bs.toArray }).2
  for (p, bs) in targets do
    match after.access p bs.length 1 true with
    | .ok (b, off) => after := after.write b off (List.zipWith (over perhaps) (after.bytes b off bs.length) bs)
    | .error _ => .error (.stuck "an answer writes where the model has no memory")
  for p in gone do
    match p, p.isNull with
    | .loc b 0, _ =>
      if (after.block? b).any (·.live) then after := after.modifyBlock b fun bl => { bl with live := false }
      else .error (.stuck "an answer releases what is already gone")
    | _, _ => .error (.stuck "an answer releases part of an object")
  let part (v : Value) (c : Char) : Except Mem.Fault Val := match v, c, width c with
    | _, 'p', _ => do pure (.ptr (← v.pointer find))
    | .int n, _, some w => pure (.int w (BitVec.ofNat w n))
    | _, _, _ => .error (.stuck s!"an answer of an unknown type: {c}")
  let result ← match a.values, a.results.toList with
    | [], [] => pure Val.unit
    | [v], [c] => part v c
    | [v, w], [c, d] => pure (.pair (← part v c) (← part w d))
    | [], _ => match a.ending with
      | .returns => .error (.stuck "an answer without its result")
      | _ => pure Val.unit
    | _, _ => .error (.stuck "an answer whose result this library can't pass on")
  pure (result, after)

/-- A call as text: the function, the types and values of its arguments, and all memory. -/
def showCall (f : String) (args : List Val) (m : Mem) : String :=
  s!"{f} {shape args}>{String.join (args.map fun v => " " ++ showVal v)}{showMem m true}{showConstants m args true}"

/-! ## Whether an answer is one that the description of its function allows -/

/-- What an assumption says about one function outside the model. `arguments` names the types of the
calls it is about. `kept` is memory after a call as far as memory before it and the bytes that may
change fix it. Its flag is false for a call that ended the program. -/
structure Description where
  number : Nat
  symbol : String
  arguments : String
  /-- False for a function that always throws. -/
  returns : Bool
  throws : Bool
  /-- It says nothing about calls that throw. -/
  leavesOutThrows : Bool
  ends : Bool
  covered : List Val → Mem → Bool
  kept : List Val → Bool → Mem → Mem → Mem
  returned : List Val → Mem → Val → Mem → Bool

inductive Check where
  | kept
  | undecided (why : String)
  | contradicted (clause seen : String)

/-- Both must hold. A contradiction counts whatever the other one says. -/
def Check.and : Check → Check → Check
  | .contradicted c s, _ | _, .contradicted c s => .contradicted c s
  | .undecided w, _ | _, .undecided w => .undecided w
  | .kept, .kept => .kept

/-- Whether pointers lead, directly or through memory, to a byte whose value the model does not know. -/
partial def reaches (m : Mem) (seen : List BlockId) : List BlockId → Bool
  | [] => false
  | b :: rest =>
    if seen.contains b then reaches m seen rest
    else match m.block? b with
      | some o =>
        if !o.live then reaches m (b :: seen) rest
        else o.data.contains libraryByte || reaches m (b :: seen) (o.data.toList.filterMap (fun
          | .frag (.loc c _) _ => some c
          | _ => none) ++ rest)
      | none => reaches m (b :: seen) rest

def blocks : Val → List BlockId
  | .ptr (.loc b _) => [b]
  | .pair a b => blocks a ++ blocks b
  | _ => []

def unknown (m : Mem) (vs : List Val) : Bool := reaches m [] (vs.flatMap blocks)

def showByte (b : Byte) : String := match b with
  | .undef => "??"
  | .val v => hex2 v.toNat ""
  | .frag _ _ => if b == libraryByte then "**" else "a pointer"
  | .nan _ _ => "a NaN"

/-- Whether a call left the block as the description says it did. -/
def checkBlock (name : String) (want real : Block) : Check := Id.run do
  if want.live != real.live then
    return .contradicted "releases" s!"{name} is {if real.live then "still there" else "gone"}"
  if want.kind != real.kind || want.align != real.align || want.data.size != real.data.size then
    return .contradicted "changes" s!"{name} is another object"
  for i in [0:want.data.size] do
    let (a, b) := (want.data[i]!, real.data[i]!)
    if a != b then return .contradicted "changes" s!"byte {i} of {name} was {showByte a} and is {showByte b}"
  return .kept

def checkMem (want real : Mem) : Check := Id.run do
  if want.dyn.size != real.dyn.size then return .contradicted "creates" s!"{real.dyn.size - want.dyn.size} new objects"
  let mut out := Check.kept
  for i in [0:want.dyn.size] do out := out.and (checkBlock s!"object {i}" want.dyn[i]! real.dyn[i]!)
  for ((name, a), (_, b)) in want.glob.zip real.glob do out := out.and (checkBlock name a b)
  return out

/-- A call and how it ended, against the description. Memory before it holds what is known since.
A byte that nobody had set and that looks the same afterwards counts as unchanged in `after`, as every
byte does that got the value it had. `others` is memory after the call if such bytes were set after all. -/
def Description.check (d : Description) (args : List Val) (before : Mem) (ending : Ending) (result : Val)
    (after : Mem) (others : List Mem) : Check :=
  let broken := if d.returns then "returns" else "throws"
  match ending with
  | .throws ty =>
    if d.throws then checkMem (d.kept args true before after) after else .contradicted "returns" s!"throws {ty}"
  | .ends => if d.ends then checkMem (d.kept args false before after) after else .contradicted broken "ends the program"
  | .returns => if !d.returns then .contradicted broken s!"returns {showVal result}" else (checkMem (d.kept args true before after) after).and (
    if (after :: others).any (d.returned args before result) then .kept
    else if unknown before args || unknown after (result :: args) then .undecided "ensures needs bytes that are not known"
    else .contradicted "ensures" s!"returns {showVal result}")

/-- What the native build fills memory with that nobody has set. -/
def filler : Byte := .val 0xbe

def Ending.thrown : Ending → Bool
  | .throws _ => true
  | _ => false

/-- One line for a call with these arguments. `answer` is null if the native run has none, which says
that the call did not come back, and then the native report has to tell why. -/
def Description.line (d : Description) (answer : Option Answer) (objects : Objects) (buffer : Nat → BlockId)
    (args : List Val) (m : Mem) : String :=
  let found : Except Mem.Fault (Mem × Option (Ending × Val × Mem × List Mem)) := match answer with
    | none => .ok (m, none)
    | some a => do
      let known := a.number objects m.dyn.size
      let before ← a.shown known (Place.find known buffer args m) m
      let (v, after) ← a.apply objects buffer args m .undef
      let (_, filled) ← a.apply objects buffer args m filler
      pure (before, some (a.ending, v, after, [filled]))
  s!"{d.number} " ++ match found with
  | .error _ => "undecided the model can't take this answer"
  | .ok (before, ended) =>
    if !d.covered args before then
      if unknown before args then "undecided requires needs bytes that are not known" else "uncovered"
    else match ended with
      | none => if d.ends then "open ends" else if d.returns then "open" else "open throws"
      | some (ending, v, after, others) =>
        if d.leavesOutThrows && ending.thrown then "uncovered"
        else match d.check args before ending v after others with
        | .kept => "kept"
        | .undecided w => s!"undecided {w}"
        | .contradicted c w => s!"contradicted {c} {w}"

/-- Starts the reason for which a run was stopped at a call. No function name has a space in it. -/
def stopped : String := "call "

/-- Size of an exception whose object this library does not know. Reading it proves nothing. -/
def unknownException : Nat := 1024

/-- Answer call number `n` with `answers[n]`. A call that the native run did not make ends the run, and so
does call `stop`, whose reason has one more line for each description of the function. -/
def answering (answers : Array Answer) (objects : Objects) (buffer : Nat → BlockId) (stop : Option Nat)
    (described : List Description := []) : Ext :=
  fun f args m =>
    if stop == some m.calls then
      let known := described.filter fun d => d.symbol == f && d.arguments == shape args
      let given := answers[m.calls]?.filter fun a => a.symbol == f && a.arguments == shape args
      .aborted ("\n".intercalate ((stopped ++ showCall f args m) :: known.map (·.line given objects buffer args m))) m
    else match answers[m.calls]? with
    | none => .aborted s!"call:{f}" m
    | some a =>
      if a.symbol != f || a.arguments != shape args then .aborted s!"call:{f}" m
      else match a.apply objects buffer args m with
      | .error (.ub k) => .ub k default
      | .error (.stuck w) => .stuck w default
      | .ok (v, m') => match a.ending with
        | .returns => .ok v m'
        | .ends => .aborted f m'
        | .throws ty =>
          -- A handler describes the object of a library class itself, as after `throwStd`.
          let data := if (Exn.libraryBases ty).isSome then #[] else Array.replicate unknownException libraryByte
          let (p, m'') := m'.push { kind := .exn ty, data }
          .threw p m''

/-- Storage that the library owns is there from the start. Its content arrives with the answer. -/
def withOwned (answers : Array Answer) (m : Mem) : Objects × Mem := Id.run do
  let mut objects : Objects := #[]
  let mut m := m
  for a in answers do
    for x in a.new do
      if x.owned then
        objects := objects.push (some (.dyn m.dyn.size))
        m := (m.push { x.block with data := Array.replicate x.block.data.size libraryByte }).2
      else objects := objects.push none
  return (objects, m)

/-- Stop at each call in turn. Returns the text of each, and the blocks of all objects. -/
def calls (run : Ext → Outcome α) (answers : Array Answer) (buffer : Nat → BlockId) (objects : Objects)
    (described : List Description) : Array String × Objects := Id.run do
  let mut objects := objects
  let mut out := #[]
  for n in [0:answers.size + 1] do
    match run (answering answers objects buffer (some n) described) with
    | .aborted w m =>
      if !w.startsWith stopped then return (out, objects)
      out := out.push w
      if let some a := answers[n]? then objects := a.number objects m.dyn.size
    | _ => return (out, objects)
  return (out, objects)

/-- How many of `most` calls a run makes before it ends. -/
def callsMade (run : Ext → Outcome α) (answers : Array Answer) (buffer : Nat → BlockId) (objects : Objects)
    (most : Nat) : Nat :=
  let made (n : Nat) : Bool := match run (answering answers objects buffer (some n)) with
    | .aborted w _ => w.startsWith stopped
    | _ => false
  ((List.range most).find? fun n => !made n).getD most

/-- Run every case of the file `args[0]` and write to `args[1]` one line per run, and one `<id>@<n>` for
each call to a function outside the model. `<id>@<n>!` says how the call fits one of the descriptions
in `described`. A case that ends in undefined behaviour is run again without the checks sanitizers
cannot make, as `<id>~`. The calls are those of that second run, and the line of the first one ends with
how many of them it makes. -/
def main (table : Ext → Nat → List Val → M (List Val)) (described : List Description)
    (globals : List (String × Block)) (limit : Nat) (args : List String) : IO UInt32 := do
  let globals := dedup globals
  let h ← IO.FS.Handle.mk (args.getD 1 "out") .write
  for line in ← IO.FS.lines (args.getD 0 "cases") do
    let read : P (Case × Array Answer) := do pure (← case, ← answers)
    match (read.run ((line.splitOn " ").filter (· ≠ ""))) with
    | .error e => h.putStrLn s!"- harness {e}"
    | .ok ((c, given), _) =>
      let run (strict : Bool) (ext : Ext) : Outcome (List Val) :=
        table ext c.fn c.args (withOwned given (initial globals limit c strict)).2
      let (found, objects) := calls (run false) given (blockId c) (withOwned given (initial globals limit c false)).1
        described
      for w in found, n in [0:found.size] do
        for (part, k) in (w.splitOn "\n").zipIdx do h.putStrLn s!"{c.id}@{n}{if k == 0 then "" else "!"} {part}"
      let ext := answering given objects (blockId c) none
      let r := run true ext
      if r.isUB then
        h.putStrLn s!"{c.id} {showOutcome r} {callsMade (run true) given (blockId c) objects found.size}"
        h.putStrLn s!"{c.id}~ {showOutcome (run false ext)}"
      else h.putStrLn s!"{c.id} {showOutcome r}"
    h.flush
  pure 0

end CxxModel.Answers
