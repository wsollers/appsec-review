import CxxModel.Exceptions
/-!
# CxxModel.Harness

Reads generated cases, runs executable models on them and prints the outcome in the format of
`native_runtime.cpp`. Used only for testing models against native code; no proof depends on it.
-/

namespace CxxModel.Harness

abbrev P := StateT (List String) (Except String)

def tok : P String := do
  match ← get with
  | [] => throw "unexpected end of case"
  | t :: rest => set rest; pure t

def nat : P Nat := do
  let t ← tok
  match t.toNat? with
  | some n => pure n
  | none => throw s!"not a number: {t}"

def int : P Int := do
  let t ← tok
  match t.toInt? with
  | some n => pure n
  | none => throw s!"not an integer: {t}"

def many (n : Nat) (p : P α) : P (List α) := (List.range n).mapM fun _ => p

def hexDigit (c : Char) : Nat :=
  if c.toNat < 58 then c.toNat - 48 else c.toNat - 87

def hexNat (s : String) : Nat := s.toList.foldl (fun a c => 16 * a + hexDigit c) 0

/-- A byte that belongs to a library: it can be copied, but reading it as a value or a pointer is
outside the model. No stored pointer has a byte 8. -/
def libraryByte : Byte := .frag (.loc (.code "library") 0) 8

def decodeByte : Char → Char → Byte
  | '?', _ => .undef
  | '*', _ => libraryByte
  | a, b => .val (BitVec.ofNat 8 (16 * hexDigit a + hexDigit b))

/-- Reads two characters for each byte, in a loop because a buffer can be large. `+00500.` stands for 500
bytes 00. -/
def decodeBytes (text : List Char) : List Byte := go text none #[]
where
  go : List Char → Option (Byte × Nat) → Array Byte → List Byte
    | '.' :: rest, some (x, n), done => go rest none (done ++ Array.replicate n x)
    | c :: rest, some (x, n), done => go rest (some (x, 10 * n + (c.toNat - 48))) done
    | '+' :: a :: b :: rest, none, done => go rest (some (decodeByte a b, 0)) done
    | a :: b :: rest, none, done => go rest none (done.push (decodeByte a b))
    | _, _, done => done.toList

/-- What a pointer points into: the number of a buffer, or `@` and the name of a constant or function. -/
def target : P BlockId := do
  let t ← tok
  match t.toList with
  | '@' :: 'f' :: ':' :: name => pure (.code (String.ofList name))
  | '@' :: 'g' :: ':' :: name => pure (.glob (String.ofList name))
  | _ => match t.toNat? with
    | some n => pure (.dyn n)
    | none => throw s!"not a buffer: {t}"

def buffer : P Block := do
  let k ← tok
  let align ← nat
  let size ← nat
  let text ← tok
  let links ← many (← nat) (do pure (← nat, ← target, ← int))
  let data := if text == "-" then Array.replicate size .undef else (decodeBytes text.toList).toArray
  if data.size ≠ size then throw "buffer content does not match its size"
  let data := links.foldl (fun d (l : Nat × BlockId × Int) =>
    Mem.writeAt d l.1 (ptrBytes (.loc l.2.1 l.2.2))) data
  if k.startsWith "g:" then return { kind := .global, align, data }
  let kind := if k == "n" then Kind.new else if k == "a" then .newArray else .malloc
  pure { kind, align := max align 16, data }

def argument : P Val := do
  match ← tok with
  | "i" => pure (.int 64 (BitVec.ofNat 64 (hexNat (← tok))))
  | "f" => let w ← nat; pure (.fp w (.bits (BitVec.ofNat w (hexNat (← tok)))))
  | "p" => let b ← target; pure (.ptr (.loc b (← int)))
  | "n" => pure (.ptr .null)
  | "h" => pure (.held (decodeBytes (← tok).toList))
  | t => throw s!"unknown argument kind {t}"

/-- `vars` holds the program's variables by name. In the text of a case they are the last buffers. -/
structure Case where
  id : String
  fn : Nat
  blocks : List Block
  args : List Val
  vars : List (String × Block) := []

/-- The block that buffer `i` of a case is in memory. -/
def blockId (c : Case) (i : Nat) : BlockId :=
  if i < c.blocks.length then .dyn i else
    match c.vars[i - c.blocks.length]? with
    | some v => .glob v.1
    | none => .dyn i

/-- `c` with pointers to variables that use the variable's name instead of a buffer number. -/
def Case.named (c : Case) : Case :=
  if c.vars.isEmpty then c else
    let target : Ptr → Ptr
      | .loc (.dyn i) off => .loc (blockId c i) off
      | p => p
    let block (b : Block) : Block := { b with data := b.data.map fun
      | .frag p k => .frag (target p) k
      | x => x }
    { c with
      blocks := c.blocks.map block
      vars := c.vars.map fun v => (v.1, block v.2)
      args := c.args.map fun
        | .ptr p => .ptr (target p)
        | v => v }

def case : P Case := do
  let id ← tok
  let fn ← nat
  let found ← many (← nat) do
    let kind := (← get).headD ""
    pure (kind, ← buffer)
  let (blocks, vars) := found.span fun b => !b.1.startsWith "g:"
  if vars.any fun b => !b.1.startsWith "g:" then throw "a buffer follows a variable"
  let args ← many (← nat) argument
  let c : Case := { id, fn, args, blocks := blocks.map (·.2), vars := vars.map fun b => ((b.1.drop 2).toString, b.2) }
  pure c.named

def hexChar (n : Nat) : Char := Char.ofNat (if n < 10 then 48 + n else 87 + n)

def hex2 (n : Nat) (acc : String) : String := (acc.push (hexChar (n / 16))).push (hexChar (n % 16))

def showPtr : Ptr → String
  | .null => "n"
  | .loc (.dyn b) off => s!"p {b} {off}"
  | .loc (.glob g) off => s!"p g:{g} {off}"
  | .loc (.code f) off => s!"p f:{f} {off}"

/-- Two characters for each byte. A pointer is only marked here, because its target needs more. Bytes of a
library have stars. -/
def showBytes (xs : List Byte) (acc : String) : String :=
  xs.foldl (init := acc) fun out x => match x with
    | .undef => out ++ "??"
    | .val v => hex2 v.toNat out
    | .frag _ i => out ++ if i < 8 then "pp" else "**"
    | .nan n i => out ++ (if i == 0 then s!"n{n}" else "nn")

/-- Whether two bytes have the same text, and one that can be repeated. -/
def sameText : Byte → Byte → Bool
  | .undef, .undef => true
  | .val a, .val b => a == b
  | .frag _ i, .frag _ j => i == 8 && j == 8
  | _, _ => false

/-- The content of a block as `showBytes` writes it, but 32 or more equal bytes as `+<byte><how many>.`
The pointers in it follow. One loop does both, because a block can be large. -/
def showContent (data : Array Byte) (acc : String) : String := Id.run do
  let mut out := acc
  let mut links := ""
  let mut last := Byte.undef
  let mut n := 0
  let mut at_ := 0
  for x in data do
    if let .frag p 0 := x then links := links ++ s!" {at_} {(showPtr p).drop 2}"
    at_ := at_ + 1
    if n != 0 && sameText last x then
      n := n + 1
      continue
    out := flush out last n
    last := x
    n := 1
  return flush out last n ++ links
where
  flush (out : String) (x : Byte) (n : Nat) : String :=
    if n < 32 then n.repeat (showBytes [x]) out else (showBytes [x] (out.push '+')) ++ s!"{n}."

def showVal : Val → String
  | .unit => "u"
  | .int _ v => "i " ++ String.ofList (Nat.toDigits 16 v.toNat)
  | .fp w (.bits b) => s!"f {w} " ++ String.ofList (Nat.toDigits 16 b.toNat)
  | .fp w .nan => s!"f {w} nan"
  | .ptr p => showPtr p
  | .pair a b => showVal a ++ " " ++ showVal b
  | .held xs => showBytes xs "h "

def showBlock (name kind : String) (b : Block) : String := Id.run do
  let out := s!" R {name} {kind} {b.data.size} {if b.live then 1 else 0} "
  if !b.live || b.data.size == 0 then return out ++ "- ]"
  return showContent b.data out ++ " ]"

def showMem (m : Mem) (stack : Bool := false) : String := Id.run do
  let mut out := ""
  for i in [0:m.dyn.size] do
    let b := m.dyn[i]!
    match b.kind with
    | .stack => if stack && b.live then out := out ++ showBlock (toString i) "b" b
    | .exn _ => if stack && b.live then out := out ++ showBlock (toString i) "e" b
    | _ => out := out ++ showBlock (toString i) "b" b
  for (g, b) in m.glob do
    if b.kind matches .global then out := out ++ showBlock s!"g:{g}" "v" b
  return out

def constantOf : Ptr → Option String
  | .loc (.glob g) _ => some g
  | _ => none

def constantsIn (b : Block) : List String :=
  if b.live then b.data.toList.filterMap fun
    | .frag p 0 => constantOf p
    | _ => none
  else []

/-- The constants that the results or the printed blocks point to, directly or through each other. `stack` is
the one given to `showMem`. -/
def showConstants (m : Mem) (vs : List Val) (stack : Bool := false) : String := Id.run do
  if m.glob.all fun g => g.2.kind matches .global then return ""
  let mut next := vs.filterMap fun
    | .ptr p => constantOf p
    | _ => none
  for b in m.dyn do
    match b.kind with
    | .stack | .exn _ => if stack then next := next ++ constantsIn b
    | _ => next := next ++ constantsIn b
  for (_, b) in m.glob do
    if b.kind matches .global then next := next ++ constantsIn b
  let mut out := ""
  let mut seen : List String := []
  for _ in m.glob do
    let mut found : List String := []
    for g in next do
      if seen.contains g then continue
      seen := g :: seen
      if let some b := m.glob.lookup g then
        if b.kind matches .global then continue
        out := out ++ showBlock s!"g:{g}" "c" b
        found := found ++ constantsIn b
    if found.isEmpty then break
    next := found
  return out

def exnType (m : Mem) : Ptr → String
  | .loc b _ => match m.block? b with
    | some { kind := .exn ty, .. } => ty.replace " " "_"
    | _ => "unknown"
  | .null => "unknown"

/-- The message of an exception derived from `std::runtime_error` or `std::logic_error`, if the model has
it. In such an object the address of the text follows the one of the virtual table. -/
def showMessage (m : Mem) (p : Ptr) : String :=
  let text : M (List (BitVec 8)) := do Libc.cstring (← loadPtr (← ptrAdd p 8 default) 8 default) none default
  match text m with
  | .ok bs _ => " w " ++ (if bs.isEmpty then "-" else bs.foldl (fun out b => hex2 b.toNat out) "")
  | _ => ""

/-- What a finished run leaves behind: whether an exception is still being handled, and the live heap
blocks, with those that functions outside the model gave to it. -/
def showLeft (m : Mem) : String := Id.run do
  let mut out := s!" L {if m.caught.isEmpty then 0 else 1}"
  for i in [0:m.dyn.size] do
    let b := m.dyn[i]!
    if b.live && b.kind matches .malloc | .new | .newArray then out := out ++ s!" {b.data.size} {i}"
  return out

/-- An exception that leaves the function is destroyed first, as the caller's handler does in
`native_runtime.cpp`. -/
def showThrown (p : Ptr) (m : Mem) : String :=
  let what := exnType m p ++ showMessage m p
  match Exn.destroy p default (own := fun _ => none) m with
  | .ok _ m' => s!"threw {what}{showMem m'}{showConstants m' []}{showLeft m'}"
  | _ => s!"threw {what}{showMem m}{showConstants m []}"

def showOutcome : Outcome (List Val) → String
  | .ok [] m => s!"ok u{showMem m}{showConstants m []}{showLeft m}"
  | .ok vs m => s!"ok {" ".intercalate (vs.map showVal)}{showMem m}{showConstants m vs}{showLeft m}"
  | .threw p m => showThrown p m
  | .ub k s => s!"ub {((repr k).pretty.splitOn ".").getLast!} {s.fn} {s.id}"
  | .aborted w m => s!"aborted {w}{showMem m}{showConstants m []}"
  | .stuck w s => s!"stuck {if s.fn == "" then "-" else s.fn} {s.id} {w}"
  | .outOfFuel => "fuel"

/-- `limit` is the largest heap request that succeeds, matching the native allocator setting. What the
case says about a variable replaces what `globals` says. -/
def initial (globals : List (String × Block)) (limit : Nat) (c : Case) (strict : Bool) : Mem :=
  let others := if c.vars.isEmpty then globals else globals.filter fun g => (c.vars.lookup g.1).isNone
  { dyn := c.blocks.toArray, glob := c.vars ++ others, strict, oom := fun _ n => decide (limit < n) }

def dedup (gs : List (String × Block)) : List (String × Block) :=
  gs.foldl (fun acc g => if (acc.lookup g.1).isSome then acc else g :: acc) []

/-- Run every case of the file `args[0]` and write one line per run to `args[1]`. A case that ends
in undefined behaviour is run again without the checks sanitizers cannot make, as `<id>~`. -/
def main (table : Nat → List Val → M (List Val)) (globals : List (String × Block)) (limit : Nat)
    (args : List String) : IO UInt32 := do
  let globals := dedup globals
  let h ← IO.FS.Handle.mk (args.getD 1 "out") .write
  for line in ← IO.FS.lines (args.getD 0 "cases") do
    match (case.run ((line.splitOn " ").filter (· ≠ ""))) with
    | .error e => h.putStrLn s!"- harness {e}"
    | .ok (c, _) =>
      let run (strict : Bool) := table c.fn c.args (initial globals limit c strict)
      let r := run true
      h.putStrLn s!"{c.id} {showOutcome r}"
      if r.isUB then h.putStrLn s!"{c.id}~ {showOutcome (run false)}"
    -- The next case can end the process.
    h.flush
  pure 0

end CxxModel.Harness
