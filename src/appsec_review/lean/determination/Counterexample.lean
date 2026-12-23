import CxxModel.Harness
/-!
# Counterexample

Evaluates the parts of a frozen statement on generated cases. A result here is a lead for the native
replay or a check that a statement can fail. No proof depends on it.
-/

namespace Counterexample
open CxxModel

structure Answer where
  allowed : Bool
  /-- `Limits`, for a function whose contract has limits that only a confirmation has to keep. -/
  within : Option Bool := none
  holds : Bool
  /-- One entry for each situation of the statement. -/
  occurs : List Bool
  outcome : Outcome (List Val)

def showResult (f : α → List Val) : Outcome α → Outcome (List Val)
  | .ok a m => .ok (f a) m
  | .threw p m => .threw p m
  | .ub k s => .ub k s
  | .aborted w m => .aborted w m
  | .stuck w s => .stuck w s
  | .outOfFuel => .outOfFuel

def bits (l : List Bool) : String := String.ofList (l.map fun b => if b then '1' else '0')

/-- What to answer when C or C++ leaves a result open, besides the first possible value each time.
A comparison gives 256 or -256, whose last byte is 0, then the least and the greatest `int`, and
then another value each time. A yes-or-no question gets yes, yes, no, and both in turn. -/
def picks : List (String × (Nat → Nat)) :=
  [("255", fun _ => 255), ("2147483647", fun _ => 2147483647), ("2147483646", fun _ => 2147483646), ("n", id)]

/-- Whether another `pick` can change the run. An error keeps no memory, so then it is not known. -/
def mayDiffer : Outcome α → Bool
  | .ok _ m | .threw _ m | .aborted _ m => m.picks != 0
  | .ub .. | .stuck .. => true
  | .outOfFuel => false

/-- The case with 190 in every byte that it leaves unset, as in the native build, or none if it sets all. -/
def filled (c : Harness.Case) : Option Harness.Case :=
  let unset (b : Block) := b.data.any fun | .undef => true | _ => false
  let set : Byte → Byte := fun | .undef => .val 190#8 | x => x
  let fill (b : Block) : Block := { b with data := b.data.map set }
  let held : Val → Bool := fun | .held xs => xs.contains .undef | _ => false
  if c.blocks.any unset || c.vars.any (fun v => unset v.2) || c.args.any held then
    some { c with
      blocks := c.blocks.map fill
      vars := c.vars.map fun v => (v.1, fill v.2)
      args := c.args.map fun | .held xs => .held (xs.map set) | x => x }
  else none

private unsafe def notedImpl (refused : IO.Ref Bool) (limit n : Nat) : Bool :=
  if limit < n then unsafeBaseIO do refused.set true; return true
  else false

/-- Whether a heap request for `n` bytes fails. The compiled code also sets `refused` when one does,
which goes into the printed line and nowhere else. -/
@[implemented_by notedImpl]
def noted (_refused : IO.Ref Bool) (limit n : Nat) : Bool := decide (limit < n)

/-- One line per case: its id, `allowed` followed by `within` if there is one, `holds`, the situations
followed by `!` if a heap request failed and `-` if none did, and the outcome as the comparison harness
prints it. The runs with `~` and `=` always print `-`. A case that ends in undefined behaviour is run
again as `<id>~` without the checks that sanitizers cannot make. A case that ends in another way in
which the statement is false is run again as `<id>=` with its unset bytes filled in. A case whose
result differs when open results do is printed again as `<id>?<name>`, with the name from `picks`. -/
def main (ask : Mem → List Val → Option Answer) (globals : List (String × Block)) (limit : Nat)
    (args : List String) : IO UInt32 := do
  let globals := Harness.dedup globals
  let h ← IO.FS.Handle.mk (args.getD 1 "out") .write
  let refused ← IO.mkRef false
  for line in ← IO.FS.lines (args.getD 0 "cases") do
    match (Harness.case.run ((line.splitOn " ").filter (· ≠ ""))) with
    | .error e => h.putStrLn s!"- 0 0 - harness {e}"
    | .ok (c, _) =>
      let run (pick : Nat → Nat) (strict : Bool) :=
        ask { Harness.initial globals limit c strict with pick, oom := fun _ n => noted refused limit n } c.args
      let show' (a : Answer) (mark : String) :=
        s!"{bits (a.allowed :: a.within.toList)} {bits [a.holds]} {bits a.occurs}{mark} {Harness.showOutcome a.outcome}"
      let mark : IO String := do return if ← refused.get then "!" else "-"
      let put (id : String) (pick : Nat → Nat) (a : Answer) (shown : String) : IO Unit := do
        h.putStrLn s!"{id} {shown}"
        if a.outcome.isUB then
          if let some b := run pick false then
            h.putStrLn s!"{id}~ 0 0 - {Harness.showOutcome b.outcome}"
        else if !a.holds then
          if let some full := filled c then
            if let some b := ask { Harness.initial globals limit full true with pick } full.args then
              h.putStrLn s!"{id}= {show' b "-"}"
      let first : Nat → Nat := fun _ => 0
      refused.set false
      match run first true with
      | none => h.putStrLn s!"{c.id} 0 0 - harness the case does not fit the statement"
      | some a =>
        let shown := show' a (← mark)
        put c.id first a shown
        if mayDiffer a.outcome then
          let mut seen := [shown]
          for (name, pick) in picks do
            refused.set false
            if let some b := run pick true then
              let shown := show' b (← mark)
              unless seen.contains shown do
                seen := shown :: seen
                put s!"{c.id}?{name}" pick b shown
  h.flush
  pure 0

end Counterexample
