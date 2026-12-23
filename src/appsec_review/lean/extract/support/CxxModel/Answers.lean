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

/-- `new` over `old`. A byte nobody had set may be set now, so then it proves nothing. -/
def over (old new : Byte) : Byte :=
  if new != keptByte then new else if old == .undef then libraryByte else old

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
    if data.length ≠ size || data.contains keptByte then throw "object content does not match its size"
    pure {
      owned := kind == "l"
      block := {
        kind := if kind == "m" then .malloc else if kind == "n" then .new else if kind == "a" then .newArray else .global
        align, data := data.toArray }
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

/-- What the call returned, and memory after it. Places are looked up in memory before the call. -/
def Answer.apply (a : Answer) (objects : Objects) (buffer : Nat → BlockId) (args : List Val) (m : Mem) :
    Except Mem.Fault (Val × Mem) := do
  let objects := a.number objects m.dyn.size
  let find := Place.find objects buffer args m
  for r in a.reads do
    let (b, off) ← m.access (← find r.place) r.size 1 false
    if r.initialized && (m.bytes b off r.size).contains .undef then .error (.ub .uninitRead)
  let targets ← a.writes.mapM fun w => do pure (← find w.place, ← linked find w.data w.links)
  let gone ← a.released.mapM find
  let mut after := m
  let mut n := a.first
  for x in a.new do
    let bs ← linked find x.block.data.toList x.links
    if x.owned then
      if let some (some b) := objects[n]? then after := after.write b 0 bs
    else after := (after.push { x.block with data := bs.toArray }).2
    n := n + 1
  for (p, bs) in targets do
    match after.access p bs.length 1 true with
    | .ok (b, off) => after := after.write b off (List.zipWith over (after.bytes b off bs.length) bs)
    | .error _ => .error (.stuck "an answer writes where the model has no memory")
  for p in gone do
    match p, p.isNull with
    | .loc b 0, _ =>
      if (after.block? b).any (·.live) then after := after.modifyBlock b fun bl => { bl with live := false }
      else .error (.stuck "an answer releases what is already gone")
    | _, _ => .error (.stuck "an answer releases part of an object")
  let result ← match a.values, a.results.toList with
    | [], [] => pure Val.unit
    | [v], ['p'] => pure (.ptr (← v.pointer find))
    | [.int v], [c] => match width c with
      | some w => pure (.int w (BitVec.ofNat w v))
      | none => .error (.stuck s!"an answer of unknown width: {c}")
    | [], _ => match a.ending with
      | .returns => .error (.stuck "an answer without its result")
      | _ => pure Val.unit
    | _, _ => .error (.stuck "an answer whose result this library can't pass on")
  pure (result, after)

/-- A call as text: the function, the types and values of its arguments, and all memory. -/
def showCall (f : String) (args : List Val) (m : Mem) : String :=
  s!"{f} {shape args}>{String.join (args.map fun v => " " ++ showVal v)}{showMem m true}{showConstants m args}"

/-- Starts the reason for which a run was stopped at a call. No function name has a space in it. -/
def stopped : String := "call "

/-- Size of an exception whose object this library does not know. Reading it proves nothing. -/
def unknownException : Nat := 1024

/-- Answer call number `n` with `answers[n]`. A call that the native run did not make ends the run, and so
does call `stop`. -/
def answering (answers : Array Answer) (objects : Objects) (buffer : Nat → BlockId) (stop : Option Nat) : Ext :=
  fun f args m =>
    if stop == some m.calls then .aborted (stopped ++ showCall f args m) m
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
          let (p, m'') := m'.push { kind := .exn ty, data := Array.replicate unknownException libraryByte }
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
def calls (run : Ext → Outcome α) (answers : Array Answer) (buffer : Nat → BlockId) (objects : Objects) :
    Array String × Objects := Id.run do
  let mut objects := objects
  let mut out := #[]
  for n in [0:answers.size + 1] do
    match run (answering answers objects buffer (some n)) with
    | .aborted w m =>
      if !w.startsWith stopped then return (out, objects)
      out := out.push w
      if let some a := answers[n]? then objects := a.number objects m.dyn.size
    | _ => return (out, objects)
  return (out, objects)

/-- Run every case of the file `args[0]` and write to `args[1]` one line per run, and one `<id>@<n>` for
each call to a function outside the model. A case that ends in undefined behaviour is run again without
the checks sanitizers cannot make, as `<id>~`. -/
def main (table : Ext → Nat → List Val → M (List Val)) (globals : List (String × Block)) (limit : Nat)
    (args : List String) : IO UInt32 := do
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
      for w in found, n in [0:found.size] do h.putStrLn s!"{c.id}@{n} {w}"
      let ext := answering given objects (blockId c) none
      let r := run true ext
      h.putStrLn s!"{c.id} {showOutcome r}"
      if r.isUB then h.putStrLn s!"{c.id}~ {showOutcome (run false ext)}"
  h.flush
  pure 0

end CxxModel.Answers
