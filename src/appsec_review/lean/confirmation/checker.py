"""Checks what the reviewer handed in: its verdict and its Lean proof.

Lean decides whether the proof holds. This module decides whether it is a proof of the prepared statement, and what the
verdict may be called. Lean runs only on the fleet.
"""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.lean.extract.library import lean_lock
from appsec_review.lean.runner import NOT_RUN_STATUSES, LeanContainerRunner

STANDARD = {"propext", "Classical.choice", "Quot.sound"}
#: The axiom of ``native_decide``: Lean compiled the computation and ran it. Only the example ``case_exists`` may use it.
RUN_BY_LEAN = re.compile(r"\._native\.native_decide\.ax_[0-9_]+$")
NEEDED = {"true": ("issue_happens",), "false": ("issue_impossible", "case_exists"), "unclear": ()}
BASES = ("lean", "source", "documented", "unchecked")
#: Words that let a submission change what Lean checks or runs.
OWN_CODE = re.compile(
    r"\b(implemented_by|extern|csimp|unsafe|axiom\w*|addDecl\w*|run_cmd|run_elab|run_meta|elab\w*|initialize"
    r"|builtin_initialize|include_str|IO|debug)\b")
TRIAL_SECONDS = 300
CHECK_SECONDS = 540
MOST_OUTPUT = 6000
LEAN = "/opt/lean/bin/lean"
LEAN_MEMORY_MB = 6000

CHECK = """import Lean
import Decision
open Lean Elab Command

def number? : Expr → Option Nat
  | .lit (.natVal n) => some n
  | .app (.app (.app (.const ``OfNat.ofNat _) _) (.lit (.natVal n))) _ => some n
  | _ => none

partial def places : Expr → Array (String × Nat)
  | .app (.const (.str p "site") _) k => (number? k).toArray.map (p.toString, ·)
  | .app (.app (.const `CxxModel.Site.mk _) (.lit (.strVal tag))) k => (number? k).toArray.map ("Model." ++ tag, ·)
  | .app f a => places f ++ places a
  | .lam _ t b _ | .forallE _ t b _ => places t ++ places b
  | .letE _ t v b _ => places t ++ places v ++ places b
  | .mdata _ e | .proj _ _ e => places e
  | _ => #[]

/-- The models and places a statement is about, also through the definitions of the submission itself. -/
partial def about (env : Environment) (e : Expr) : StateM (NameSet × NameSet × Array (String × Nat)) Unit := do
  for sub in e.getUsedConstants do
    let (seen, models, sites) ← get
    if seen.contains sub then continue
    set (seen.insert sub, if (`Model).isPrefixOf sub then models.insert sub else models, sites)
    if (`Claim).isPrefixOf sub || env.getModuleIdxFor? sub == env.getModuleIdx? `Decision then
      if let some v := (env.find? sub).bind (·.value?) then about env v
  modify fun (a, b, sites) => (a, b, sites ++ places e)

/-- The condition of a statement that is exactly the prepared one: ``some none`` if it has no condition. -/
def prepared? (env : Environment) (goal : Name) (e : Expr) : Option (Option Expr) :=
  if !(([CLAIM] : List Name).any (fun m => (env.getModuleIdx? m).isSome && env.getModuleIdxFor? goal == env.getModuleIdx? m)) then none
  else match e with
    | .const n _ => if n == goal then some none else none
    | .app (.const n _) allowed => if n == goal then some (some allowed) else none
    | _ => none

def goals : List (Name × Name) :=
  [(`issue_happens, `Claim.Happens), (`issue_impossible, `Claim.Impossible), (`case_exists, `Claim.CaseExists)]

run_cmd do
  let env ← getEnv
  for t in [NAMES] do
    let n := `Decision ++ t
    let some c := env.find? n | IO.println (Json.compress (json% {name: $(toString t), missing: true})); continue
    let axioms ← liftCoreM (collectAxioms n)
    let (_, _, models, sites) := (about env c.type).run ({}, {}, #[])
    let shown ← liftTermElabM (do return (← Meta.ppExpr c.type).pretty 110)
    let fits := (goals.lookup t).bind fun g => prepared? env g c.type
    let source := ((goals.lookup t).bind env.getModuleIdxFor?).bind (env.header.moduleNames[·.toNat]?)
    let condition ← match fits.join with
      | some a => liftTermElabM do
          let a := match a with | .const n _ => ((env.find? n).bind (·.value?)).getD a | _ => a
          return (← Meta.ppExpr a).pretty 110
      | none => pure ""
    IO.println (Json.compress (Json.mkObj [("name", toString t), ("theorem", c matches .thmInfo _), ("statement", shown),
      ("prepared", fits.isSome), ("from", toString (source.getD .anonymous)), ("condition_id", toString ((fits.join.map (·.hash)).getD 0)), ("condition", condition),
      ("axioms", toJson (axioms.map toString)), ("models", toJson (models.toArray.map toString)),
      ("sites", toJson (sites.map fun (m, k) => s!"{m}#{k}"))]))
"""


class LeanDidNotRun(RuntimeError):
    """The command never reached Lean. This says nothing about the proof."""


@dataclass(frozen=True)
class Compiled:
    ok: bool
    timed_out: bool
    output: str


def own_lean(models: Path, to: Path, roots: Sequence[str]) -> Path:
    """Copy the Lean files that one finding needs, with their compiled form.

    A check sends only these to the server, and preparing another finding can't change them.
    """
    seen: set[str] = set()
    todo = list(roots)
    while todo:
        module = todo.pop()
        text = models / (module.replace(".", "/") + ".lean")
        if module not in seen and text.exists():
            seen.add(module)
            todo += re.findall(r"^import (\S+)", text.read_text(encoding="utf-8"), re.M)
    if to.exists():
        shutil.rmtree(to)
    for module in sorted(seen):
        for name in (module.replace(".", "/") + ".lean", "out/" + module.replace(".", "/") + ".olean"):
            (to / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(models / name, to / name)
    lines = json.loads((models / "lines.json").read_text(encoding="utf-8"))
    (to / "lines.json").write_text(json.dumps({m: n for m, n in lines.items() if m in seen}, indent=1, sort_keys=True),
                                   encoding="utf-8")
    return to


def uncovered(claim: Mapping[str, Any]) -> list[str]:
    """What the finding is also about, but the prepared statement isn't."""
    return [*claim.get("missed", ()), *(f"runs that start at {x}" for x in claim.get("other_starts", ()))]


def without_comments(text: str) -> str:
    """Lean source without comments. Nested comments end where Lean ends them."""
    out, depth, i = [], 0, 0
    while i < len(text):
        two = text[i:i + 2]
        if two == "/-":
            depth, i = depth + 1, i + 2
        elif two == "-/" and depth:
            depth, i = depth - 1, i + 2
        elif depth:
            i += 1
        elif two == "--":
            i = text.find("\n", i) if "\n" in text[i:] else len(text)
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


class Checker:
    """Runs the Lean files that the workers write, next to the compiled models of one finding."""

    def __init__(self, models: Path, work: Path, runner: LeanContainerRunner, claim: Mapping[str, Any]) -> None:
        self.models, self.work, self.runner, self.claim = models, work, runner, claim
        self.allowed = {str(claim.get("module") or ""), str(claim.get("inner") or "")} - {""}

    def _lean(self, folder: Path, *args: str, seconds: int) -> Compiled:
        with lean_lock():
            out = self.runner.execute(
                ["/usr/bin/timeout", str(seconds), LEAN, "-M", str(LEAN_MEMORY_MB), *args],
                target_mount_dir=self.models, scratch_dir=folder,
                environment={"LEAN_PATH": "/target/out:/scratch/build"})
        if out.status in NOT_RUN_STATUSES:
            raise LeanDidNotRun(f"{out.status}: {out.error_detail}")
        text = (out.stdout + out.stderr).strip()
        if out.status == "oom":
            text += "\nLean ran out of memory."
        return Compiled(out.ok, out.status == "timeout", text)

    def _folder(self, name: str, files: Mapping[str, str]) -> Path:
        folder = self.work / name
        if folder.exists():
            shutil.rmtree(folder)
        (folder / "build").mkdir(parents=True)
        for file, text in files.items():
            (folder / file).write_text(text, encoding="utf-8")
        return folder

    def try_file(self, text: str) -> Compiled:
        """Compile a file that a worker wrote, and return what Lean says. It doesn't count as a proof."""
        folder = self._folder("trial", {"Trial.lean": text})
        out = self._lean(folder, "Trial.lean", seconds=TRIAL_SECONDS)
        if out.timed_out:
            return Compiled(False, True, f"Lean was stopped after {TRIAL_SECONDS} s.\n{shorten(out.output)}")
        return Compiled(out.ok, False, shorten(out.output))

    def check(self, said: Mapping[str, Any], decision: str) -> dict[str, Any]:
        """The answer for a verdict and its proof. Anything that doesn't hold turns it into ``unclear``."""
        claimed = str(said.get("verdict", "")).lower()
        problems: list[str] = []
        if claimed not in NEEDED:
            problems.append("the verdict has to be true, false or unclear")
        if claimed == "false" and (left := uncovered(self.claim)):
            problems.append(f"the prepared statement leaves out {', '.join(left)}")
        proofs = self._proven(decision, NEEDED.get(claimed, ()), problems)
        module, inner = str(self.claim.get("module") or ""), str(self.claim.get("inner") or "")
        at_inner = bool(inner) and any(x.get("from") == inner for x in proofs)
        assumptions = list(said.get("assumptions") or ())
        for a in assumptions:
            if a.get("basis") not in BASES:
                problems.append(f"assumption without a valid basis: {a.get('text')}")
            elif a["basis"] in ("lean", "source") and not a.get("where"):
                problems.append(f"assumption without a place: {a.get('text')}")
            elif a["basis"] == "unchecked":
                problems.append(f"not checked: {a.get('text')}")
        if claimed == "true" and not assumptions:
            problems.append("a true verdict has to say as an assumption how the real program makes this call")
        if claimed == "unclear" and not said.get("missing"):
            problems.append("an unclear verdict has to say what is missing")
        return {
            "answer": claimed if claimed in ("true", "false") and not problems else "unclear",
            "reviewer_said": claimed, "problems": problems, "statement": inner if at_inner else module,
            "from_inner_function": at_inner, "proofs": proofs,
        }

    def _proven(self, decision: str, names: Sequence[str], problems: list[str]) -> list[dict[str, Any]]:
        if not names:
            return []
        if not decision.strip():
            problems.append("there is no proof")
            return []
        if "skipKernelTC" in decision:
            problems.append("the proof turns off a check of Lean")
        own_code = OWN_CODE.search(without_comments(decision))
        folder = self._folder("check", {"Decision.lean": decision})
        r = self._lean(folder, "-o", "build/Decision.olean", "Decision.lean", seconds=CHECK_SECONDS)
        if not r.ok:
            why = f"Lean was stopped after {CHECK_SECONDS} s" if r.timed_out else "Lean rejects the proof"
            problems.append(f"{why}: {shorten(r.output)}")
            return []
        (folder / "build/Check.lean").write_text(
            CHECK.replace("NAMES", ", ".join("`" + n for n in names))
            .replace("CLAIM", ", ".join("`" + n for n in sorted(self.allowed))), encoding="utf-8")
        r = self._lean(folder, "build/Check.lean", seconds=CHECK_SECONDS)
        rows = [json.loads(x) for x in r.output.splitlines() if x.startswith("{")]
        if [x.get("name") for x in rows] != list(names):
            problems.append(f"the check could not read the theorems: {shorten(r.output)}")
            return []
        lines = json.loads((self.models / "lines.json").read_text(encoding="utf-8"))
        for x in rows:
            name = f"Decision.{x['name']}"
            if x.get("missing"):
                problems.append(f"{name} is missing")
                continue
            if not x["theorem"]:
                problems.append(f"{name} is not a theorem")
            x["run_by_lean"] = x["name"] == "case_exists" and not own_code and any(map(RUN_BY_LEAN.search, x["axioms"]))
            if other := {a for a in x["axioms"] if not (x["run_by_lean"] and RUN_BY_LEAN.search(a))} - STANDARD:
                problems.append(f"{name} rests on {', '.join(sorted(other))}")
            if not x["prepared"]:
                problems.append(f"{name} is not the prepared statement")
            elif not any(m.rsplit(".", 1)[-1] in ("run", "runWithin") for m in x["models"]):
                problems.append(f"{name} is not about running a generated model")
            x["lines"] = sorted({lines.get(m, {}).get(k) or f"{m} {k}" for m, k in (s.split("#") for s in x["sites"])})
        if len({x["condition_id"] for x in rows if not x.get("missing")}) > 1:
            problems.append("issue_impossible and case_exists have different conditions")
        return rows


def shorten(text: str, most: int = MOST_OUTPUT) -> str:
    if len(text) <= most:
        return text
    return f"{text[:most * 2 // 3]}\n[{len(text) - most} characters left out]\n{text[-most // 3:]}"


def settle(answer: str, objections: Sequence[Mapping[str, Any]]) -> tuple[str, list[str]]:
    """The final answer, and the objections that stay open. A challenge never makes an answer stronger."""
    still = [str(x.get("text")) for x in objections if x.get("open") is not False]
    return ("unclear" if still else answer), still
