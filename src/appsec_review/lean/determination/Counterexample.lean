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

/-- One line per case: its id, `allowed` followed by `within` if there is one, `holds`, the situations,
and the outcome as the comparison harness prints it. A case that ends in undefined behaviour is run again as `<id>~` without the
checks that sanitizers cannot make. -/
def main (ask : Mem → List Val → Option Answer) (globals : List (String × Block)) (limit : Nat)
    (args : List String) : IO UInt32 := do
  let globals := Harness.dedup globals
  let h ← IO.FS.Handle.mk (args.getD 1 "out") .write
  for line in ← IO.FS.lines (args.getD 0 "cases") do
    match (Harness.case.run ((line.splitOn " ").filter (· ≠ ""))) with
    | .error e => h.putStrLn s!"- 0 0 - harness {e}"
    | .ok (c, _) =>
      let run (strict : Bool) := ask (Harness.initial globals limit c strict) c.args
      match run true with
      | none => h.putStrLn s!"{c.id} 0 0 - harness the case does not fit the statement"
      | some a =>
        h.putStrLn s!"{c.id} {bits (a.allowed :: a.within.toList)} {bits [a.holds]} {bits a.occurs}- {Harness.showOutcome a.outcome}"
        if a.outcome.isUB then
          if let some b := run false then
            h.putStrLn s!"{c.id}~ 0 0 - {Harness.showOutcome b.outcome}"
  h.flush
  pure 0

end Counterexample
