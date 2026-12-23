import Lean
/-!
# Module axioms

Finds what keeps the modules of a proof from being finished: the axioms they declare, and their
declarations that use one directly. The host asks for this only to stop a proof early. What a finished
proof rests on is read from the export that the kernels check.
-/

open Lean

def constantsIn : ConstantInfo → Array Name
  | .axiomInfo v => #[v.name]
  | .defnInfo v | .thmInfo v | .opaqueInfo v => v.type.getUsedConstants ++ v.value.getUsedConstants
  | info => info.type.getUsedConstants

/-- Arguments: the axioms that are allowed, `--`, and the modules, of which the last imports the others.
Prints the module, the declaration and the axiom as a JSON array for each use of another axiom. -/
def main (args : List String) : IO Unit := do
  let allowed := (args.takeWhile (· != "--")).map String.toName
  let modules := ((args.dropWhile (· != "--")).drop 1).map String.toName
  let some last := modules.getLast? | throw <| IO.userError "no module was named"
  let env ← importModules #[{ module := last }] {}
  for module in modules do
    let some index := env.getModuleIdx? module | throw <| IO.userError s!"{module} is not imported"
    let some data := env.header.moduleData[index.toNat]? | throw <| IO.userError s!"{module} is not loaded"
    for info in data.constants do
      for name in constantsIn info do
        if let some (.axiomInfo _) := env.find? name then
          unless allowed.contains name do
            IO.println (toJson #[toString module, toString info.name, toString name]).compress
