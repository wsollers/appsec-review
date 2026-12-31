"""Write the two theorems that decide a finding, before any reviewer looks at it.

``Claim.Happens``     some input makes the reported operation fail in the reported way.
``Claim.Impossible``  no allowed input makes it fail in that way.

Both start at the outermost function whose model contains the reported operation. If several functions that don't call
each other reach it, both start at the outermost function they share, so that "impossible" covers all of them. Both are
about the same thing: the kinds of failure that fit the weakness, at the reported operation. "Impossible" says nothing about other failures of the
function. A run can also stop before the reported operation, for another reason or because the models can't describe
something; Lean can't tell whether that hides something, so the reviewer has to say why it doesn't.
"""

from __future__ import annotations

import json
import re

from .pieces import PreparationError

BOUNDS_WRITE = ["oobWrite", "indexOob", "subobjectOob"]
BOUNDS_READ = ["oobRead", "indexOob", "subobjectOob"]
BOUNDS = ["oobRead", "oobWrite", "indexOob", "subobjectOob"]
WRITES = (120, 121, 122, 124, 787, 788)
KINDS = {
    **dict.fromkeys(WRITES, BOUNDS_WRITE), **dict.fromkeys((125, 126, 127), BOUNDS_READ),
    **dict.fromkeys((118, 119, 129, 193, 805, 823), BOUNDS),
    **dict.fromkeys((128, 131, 190, 191, 680, 681, 192, 194, 195, 197), [*BOUNDS, "signedOverflow"]),
    369: ["divByZero", "divOverflow"], 415: ["doubleFree"], 416: ["useAfterFree", "useAfterScope"],
    457: ["uninitRead"], 908: ["uninitRead"], 476: ["nullDeref", "nullArith"], 590: ["badFree"], 762: ["freeMismatch"],
    672: ["useAfterFree", "useAfterScope", "doubleFree"], 825: ["useAfterFree", "useAfterScope"],
}


# These models look at the source before the destination. A length that is too large for both is reported as a read.
COPIES = r"Libc\.(?:memcpy|memmove|strcpy|strncat|sn?printf) .*\(site (\d+)\)"

READ_FIRST = """ The finding is about a write, but the models of the library's copy functions
look at the source first: a length that is too large for both sides is reported as `oobRead`. So that counts too. TRUE still
needs a length that is too large for the destination. Say so in the reason, with the size of the destination."""

SAME_VALUES = """
The program does the same calculation before, at {}. A run with this flaw can already fail there, so that counts too.
"""

SAME_ELEMENT = """ The finding is about a write, but the program reads the same
element before, at {}. A run with this flaw already fails there, as `oobRead`, so that counts too."""


def reported_lines(program, finding, risky: list[dict]) -> list[str]:
    """The lines whose operation the finding is about, as file:line."""
    def named(at: str) -> bool:
        file, line = at.rsplit(":", 1)
        return any(file == f and a <= int(line) <= b for f, a, b in finding.places)

    def is_head(at: str) -> bool:
        """The places only name this line because it is next to the opening line of its function."""
        file, line = _split(at)
        around = [(a, b) for f, a, b in finding.places if f == file and a <= line <= b]
        heads = {f.line for fs in program.index.bodies.values() for f in fs if f.file == file and f.line <= line <= f.end}
        return bool(around) and all(b - a <= 6 and any(a <= h <= b for h in heads) for a, b in around)

    words = set(re.findall(r"\w+", finding.statement))
    names = {w for w in words if "_" in w or re.search(r"[a-z][A-Z]", w)}

    def mentioned(at: str) -> set[str]:
        text = program.source_line(*_split(at))
        called = set(re.findall(r"(\w+)\s*\(", text)) - {"if", "for", "while", "switch", "return", "sizeof"}
        return names & set(re.findall(r"\w+", text)) | words & called

    rows = [r for r in risky if named(r["at"])]
    for function in {r["function"] for r in rows}:
        # A line next to the opening line of its function counts only if the claim mentions something in it. Otherwise
        # take the lines of that function that it does mention.
        mine = [r for r in rows if r["function"] == function]
        better = [r for r in risky if r["function"] == function and mentioned(r["at"])]
        if better and all(is_head(r["at"]) and not mentioned(r["at"]) for r in mine):
            rows = [r for r in rows if r["function"] != function] + better
    if not rows:
        # The places are only the heads of functions: take the lines that use the names in the claim.
        shared = {r["at"]: len(names & set(re.findall(r"\w+", program.source_line(*_split(r["at"]))))) for r in risky}
        most = max(shared.values(), default=0)
        rows = [r for r in risky if 0 < min(2, most) <= shared[r["at"]]]
    by_call = [r for r in rows if words & set(re.findall(r"(\w+)\s*\(", program.source_line(*_split(r["at"]))))]
    by_kind = [r for r in rows if r["what"] != "operand"]
    return sorted({r["at"] for r in by_call or by_kind or rows})


def operations(risky: list[dict], lines: list[str]) -> dict[str, list[dict]]:
    """The risky values at the reported lines. An index that is only passed on there is followed to where it is used."""
    out: dict[str, list[dict]] = {}
    todo = [(at, r) for at in lines for r in risky if r["at"] == at]
    while todo:
        at, r = todo.pop()
        kind, _, callee = r["what"].partition(" in ")
        inside = [x for x in risky if callee and x["function"] == callee and x["what"].partition(" in ")[0] == kind]
        if r in out.setdefault(at, []):
            continue
        out[at].append(r)
        todo += [(x["at"], x) for x in inside]
        r["followed"] = bool(inside)
    return out


def _split(at: str) -> tuple[str, int]:
    file, line = at.rsplit(":", 1)
    return file, int(line)


def signature(text: str) -> tuple[list[tuple[str, str]], str]:
    """The parameters and the result type of ``run``."""
    at = text.index("\ndef run ") + len("\ndef run ")
    out, depth, start = [], 0, at
    for i in range(at, len(text)):
        c = text[i]
        if c == "(":
            start = i + 1 if depth == 0 else start
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                names, kind = text[start:i].split(" : ", 1)
                out += [(n, kind) for n in names.split()]
        elif c == ":" and depth == 0:
            result = text[i + 1:text.index(":=", i)].strip()
            return out, result.removeprefix("M ").strip()
    raise ValueError("no run function")


def write_claim(store, program, finding, risky: list[dict], pieces: list) -> dict:
    """Writes and compiles ``Claim.F<id>``. Returns what it is about, or why there is none."""
    kinds = KINDS.get(finding.cwe)
    if not kinds:
        return {"none_because": f"no kind of failure in the models belongs to CWE-{finding.cwe}"}
    main = finding.operation or reported_lines(program, finding, risky)
    lines = [*finding.read_before, *finding.also_before, *main] if finding.operation else main
    if finding.read_before:
        kinds = [*kinds, *({"oobRead"} - set(kinds))]
    if not lines:
        return {"none_because": "no reported line has an operation that can fail"}
    texts = {m: t for m, t in store.build.texts.items() if m.startswith("Model.")}
    imports = {m: set(re.findall(r"^import (Model\.\S+)", t, re.M)) for m, t in texts.items()}
    table = json.loads((store.build_folder / "lines.json").read_text(encoding="utf-8"))

    def below(m: str) -> set[str]:
        seen, todo = set(), [m]
        while todo:
            if (x := todo.pop()) not in seen:
                seen.add(x)
                todo += imports.get(x, ())
        return seen

    at_line = {at: [] for at in lines} | operations(risky, lines)
    hit: dict[str, list[int]] = {}
    seen_at: dict[str, set[str]] = {}
    for m in texts:
        checks = {int(n) for n in re.findall(r"checkIndex .*\(site (\d+)\)", texts[m])}
        for at, rows in at_line.items():
            here = {int(n) for n, x in table.get(m, {}).items() if x == at}
            used = [r for r in rows if not r.get("followed")]
            if here and rows and all(r["what"].split(" in ")[0] == "index" for r in rows) and len(here & checks) >= len(used):
                # The array has a known length: a wrong index already fails at this check, before anything is read or
                # written.
                here &= checks
            if here:
                hit.setdefault(m, []).extend(here)
                seen_at.setdefault(m, set()).add(at)
    hit = {m: sorted(n) for m, n in hit.items()}
    reach = {x.module: below(x.module) for x in pieces if x.module}
    # Other functions can reach the earlier places without the reported operation. They are not about this finding.
    reported = {*main, *operations(risky, main)}
    aim = {m for m in hit if seen_at[m] & reported}
    tops = [m for m, all_ in reach.items() if all_ & aim
            and not any(m != o and m in other and other & aim for o, other in reach.items())]
    if not tops:
        return {"none_because": f"no model has an operation at {', '.join(lines)}"}
    fn = {x.module: x.fn for x in pieces if x.module}

    def rank(m: str) -> int:
        """How early the finding names a place that this start leads to. Reviewers name the main place first."""
        fns = [store.owner[x] for x in reach[m] if x in store.owner]
        return next((i for i, (file, a, b) in enumerate(finding.places)
                     if any(f.file == file and f.line <= b and f.end >= a for f in fns)), len(finding.places))

    start = min(tops, key=rank)
    if len(tops) > 1:
        # Start where they all come through.
        need = set().union(*(reach[m] & aim for m in tops))
        shared = {m: r for m in store.owner if m in texts and need <= (r := below(m)) and all(m in reach[t] for t in tops)}
        if shared:
            start = max(sorted(shared), key=lambda m: len(shared[m]))
            tops, reach[start], fn[start] = [start], shared[start], store.owner[start]
    here = reach[start] & hit.keys()
    sites = [(m, n) for m in sorted(here) for n in hit[m]]
    if "oobWrite" in kinds and any(int(n) in hit[m] for m in here for n in re.findall(COPIES, texts[m])):
        kinds = [*kinds, *({"oobRead"} - set(kinds))]
    covered = set().union(*(seen_at[m] for m in reach[start] & hit.keys()))
    missed = [at for at, rows in at_line.items() if at not in covered and not (rows and all(r.get("followed") for r in rows))]
    name = "Claim.F" + re.sub(r"\W", "_", finding.id)
    new = {name: claim_text(start, fn[start], sites, kinds, sorted(covered), texts[start], program, finding)}
    # The same question from the innermost function that leads to all of these places. It is for "true" only.
    inner = min((m for m in sorted(reach[start]) if m in store.owner and here <= below(m)), key=lambda m: len(below(m)), default=start)
    if inner != start:
        new[name + "_inner"] = claim_text(inner, store.owner[inner], sites, kinds, sorted(covered), texts[inner], program, finding)
    store.build.add(new)
    if wrong := store.build.compile(list(new)):
        raise PreparationError(f"Lean rejects the prepared statement: {wrong}")
    return {**({"inner": name + "_inner", "inner_starts_at": store.owner[inner].name} if inner != start else {}),
            "module": name, "starts_at": fn[start].name, "model": start, "lines": sorted(covered), "missed": missed, "kinds": kinds,
            "sites": [f"{m}#{n}" for m, n in sites], "other_starts": [fn[m].name for m in tops if m != start]}


def why_reads(kinds, finding) -> str:
    if "oobRead" not in kinds or finding.cwe not in WRITES:
        return ""
    return SAME_ELEMENT.format(", ".join(finding.read_before)) if finding.read_before else READ_FIRST


def claim_text(start, fn, sites, kinds, lines, model, program, finding) -> str:
    params, result = signature(model)
    inputs = [(n, t) for n, t in params if (n, t) != ("fuel", "Nat")]
    call = " ".join("fuel" if (n, t) == ("fuel", "Nat") else f"i.{n}" for n, t in params)
    source = "\n".join(f"    {at}: {program.source_line(*_split(at)).strip()}" for at in lines)
    head = " ".join(program.source_line(fn.file, n).strip() for n in range(fn.line, fn.line + 3)).split("{")[0].strip()
    state = f"{start}.state" if "\ndef state " in model else "[]"
    names = [n for n, _ in inputs if n != "ext"]
    args, given = " ".join(names), " ".join(f"i.{n}" for n in names)
    types = "".join(f"({n} : {t}) → " for n, t in inputs if n != "ext")
    has_ext, fuel = "ext" in dict(inputs), "fuel" if ("fuel", "Nat") in params else "_fuel"
    call = call.replace("i.ext", "i.ext.outside")
    return f'''import {start}
import Rules.Start
/-! Written by code from finding {finding.id}, CWE-{finding.cwe}. Do not edit.

The reported operation:
{source}
{SAME_VALUES.format(", ".join(finding.also_before)) if finding.also_before else ""}
The run starts at {fn.file}:{fn.line}: {head}
-/

namespace Claim
open CxxModel

/-- The reported operation in the models. -/
def places : List Site := [{", ".join(f"{m}.site {n}" for m, n in sites)}]

/-- The failures that fit the reported weakness.{why_reads(kinds, finding)} -/
def kinds : List UB := [{", ".join("." + k for k in kinds)}]

/-- One call of the function: what it is given, the memory, and what the functions outside the models do. -/
structure Input where
{chr(10).join(f"  {n} : {t}" for n, t in inputs)}
  mem : Mem

/-- A failure that a function outside the models reports counts as one at its call. -/
def result ({fuel} : Nat) (i : Input) : Outcome ({result}) := {start}.run {call} i.mem

/-- The constants and global variables of the program are in memory. The variables can have any contents. -/
def Loaded (m : Mem) : Prop :=
  m.strict = true ∧ (∃ rest, m.glob = {start}.globals ++ rest) ∧ m.hasState {state} = true

/-- The reported operation fails in the reported way. -/
def Failure (o : Outcome ({result})) : Prop := ∃ k ∈ kinds, ∃ s ∈ places, o = .ub k s

/-- TRUE: some call makes the reported operation fail. -/
def Happens : Prop := ∃ fuel i, Loaded i.mem ∧ Failure (result fuel i)

/-- FALSE: the reported operation doesn't fail in the reported way in any allowed call, however long it runs. -/
def Impossible (Allowed : Input → Prop) : Prop :=
  ∀ fuel i, Loaded i.mem → Allowed i → ¬ Failure (result fuel i)

/-- FALSE also needs this: an allowed call that ends normally. Choose one that gets past the reported operation. -/
def CaseExists (Allowed : Input → Prop) : Prop :=
  ∃ fuel i, Loaded i.mem ∧ Allowed i ∧ (result fuel i).isDefined = true

/-- A memory with the constants, zeroed global variables, and the objects you give as `.dyn 0`, `.dyn 1`, ... -/
def memory (dyn : Array Block) : Mem :=
  {{ dyn, glob := {start}.globals ++ ({state} : List Storage).map Storage.zeroed }}

set_option maxRecDepth 100000 in
theorem memory_loaded (dyn : Array Block) : Loaded (memory dyn) := 
  ⟨rfl, ⟨_, rfl⟩, Mem.hasState_zeroed (by cbv)⟩

/-- An object of `size` zero bytes with some fields filled in, each as offset and bytes. `ptrBytes p` gives the bytes of a
pointer and `leBytes n v` those of an integer. -/
def object (kind : Kind) (size : Nat) (fields : List (Nat × List Byte) := []) : Block :=
  {{ kind, data := fields.foldl (fun d f => Mem.writeAt d f.1 f.2) (Array.replicate size (.val 0#8)) }}

/-- What the functions outside the models do, as a list of names and answers. ``cbv`` can evaluate this. It can't evaluate
a ``match`` on the name of a function or a constant, so compare such names with ``==``. -/
def answers (table : List (String × (List Val → M Val))) : Ext := fun name args =>
  match table.find? (fun entry => entry.1 == name) with
  | some entry => entry.2 args
  | none => M.stuck ("no answer given for " ++ name) ⟨"Claim.answers", 0⟩

/-- For trying inputs: ``#eval Claim.describe (Claim.result 1000 input)``. This is not a proof. -/
def describe : Outcome ({result}) → String
  | .ok _ _ => "returns"
  | .threw _ _ => "throws"
  | .ub k s => s!"undefined behaviour {{repr k}} at {{s.fn}} {{s.id}}" ++ (if k ∈ kinds ∧ s ∈ places then ", the reported failure" else "")
  | .aborted why _ => "aborts: " ++ why
  | .stuck why s => s!"stuck at {{s.fn}} {{s.id}}: " ++ why
  | .outOfFuel => "needs more fuel"

/-- Enough for TRUE: one call whose run is a failure of a listed kind at a listed place. -/
theorem happens_of_run (fuel : Nat) (i : Input) (k : UB) (s : Site) (loaded : Loaded i.mem)
    (run : result fuel i = .ub k s) (kind : k ∈ kinds := by decide) (place : s ∈ places := by decide) : Happens :=
  ⟨fuel, i, loaded, k, kind, s, place, run⟩

-- Otherwise Lean starts to run the model while it checks this statement, and times out on large ones.
attribute [local irreducible] Safe in
/-- Enough for `Impossible`. `Args` is what the caller guarantees about the arguments. `Keep` is what you know about the
memory, and it has to stay true during the whole run. Prove `start` from `Allowed`, and `safe` with `walk`. -/
theorem impossible_of_safe {{Allowed : Input → Prop}} (Args : {types}Prop) (Keep : {types}Mem → Prop)
    (start : ∀ i, Loaded i.mem → Allowed i → Args {given} ∧ Keep {given} i.mem{f" ∧ i.ext.Leaves (Keep {given})" if has_ext else ""})
    (safe : ∀ {"(ext : Ext) " if has_ext else ""}({fuel} : Nat) {" ".join(f"({n} : {t})" for n, t in inputs if n != "ext")} (m : Mem),{f" ext.Fine (Keep {args}) →" if has_ext else ""}
      Args {args} → Keep {args} m → Safe ⟨places, kinds⟩ (Keep {args})
        ({start}.run {" ".join(n for n, _ in params)}) (fun _ _ => True) m) : Impossible Allowed := by
  intro fuel i loaded allowed
  have {"⟨a, k, e⟩" if has_ext else "⟨a, k⟩"} := start i loaded allowed
  exact (safe {"i.ext.outside " if has_ext else ""}fuel {given} i.mem {"(Ext.outside_fine e) " if has_ext else ""}a k).never

/-- Enough for the example of FALSE: one allowed call. Lean may run it instead of proving it: `(by native_decide)`. -/
theorem case_of_run {{Allowed : Input → Prop}} (fuel : Nat) (i : Input) (loaded : Loaded i.mem) (allowed : Allowed i)
    (run : (result fuel i).isDefined = true) : CaseExists Allowed := ⟨fuel, i, loaded, allowed, run⟩

end Claim
'''