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

import re

from .gather import callee_name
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


#: A called function with at most this many places that can fail is part of the operation that calls it.
SMALL_HELPER = 12
USES_MEMORY = re.compile(r"\b(?:load\w*|store\w*|Libc\.\w+|check(?:Index|Ref|Element)) .*\(site (\d+)\)")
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


def can_fail(store, gatherer, module: str) -> dict[str, list[str]]:
    """The lines at which the model of a function can fail, and what they call among the modeled functions."""
    out = {at: [] for at in store.lines_of(module).values()}
    for (caller, callee), lines in call_lines(store, gatherer, {module}).items():
        for at in lines:
            out.setdefault(at, []).append(store.owner[callee].name)
    return out


def call_lines(store, gatherer, modules) -> dict[tuple[str, str], set[str]]:
    """Where one modeled function calls another by name: (caller, callee) -> file:line."""
    module = {f.key: m for m, f in store.owner.items()}
    out: dict[tuple[str, str], set[str]] = {}
    for m in modules & store.owner.keys():
        f = store.owner[m]
        v = gatherer.view(f)
        for _, i in v.instructions():
            if i.op in ("call", "invoke") and (name := callee_name(i)) and (g := store.p.fn(f.unit, name)):
                if g.key in module:
                    out.setdefault((m, module[g.key]), set()).add(f"{f.file}:{v.line(i)}")
    return out


class _Places:
    """The places in the models that belong to the reported lines."""

    def __init__(self, store, gatherer, finding, risky: list[dict]) -> None:
        self.store, self.lines = store, [*finding.read_before, *finding.also_before, *finding.operation]
        self.main = set(finding.operation)
        self.texts = {m: t for m, t in store.build.texts.items() if m.startswith("Model.")}
        self.imports = {m: set(re.findall(r"^import (Model\.\S+)", t, re.M)) for m, t in self.texts.items()}
        self.calls = call_lines(store, gatherer, self.texts.keys())
        self.hit: dict[str, set[int]] = {}
        self.seen_at: dict[str, set[str]] = {}
        #: A call at a reported line, and the functions below it whose failures count because of that call.
        self.entered: dict[tuple[str, str], set[str]] = {}
        for m in self.texts:
            self._own(m, risky)
        for (caller, callee), lines in self.calls.items():
            for at in lines & set(self.lines):
                self._helper(caller, callee, at)

    def below(self, m: str) -> set[str]:
        seen, todo = set(), [m]
        while todo:
            if (x := todo.pop()) not in seen:
                seen.add(x)
                todo += self.imports.get(x, ())
        return seen

    def _own(self, m: str, risky: list[dict]) -> None:
        checks = {int(n) for n in re.findall(r"checkIndex .*\(site (\d+)\)", self.texts[m])}
        table = self.store.lines_of(m)
        for at in self.lines:
            here = {n for n, x in table.items() if x == at}
            rows = [r for r in risky if r["at"] == at]
            if here and rows and all(r["what"] == "index" for r in rows) and len(here & checks) >= len(rows):
                # The array has a known length: a wrong index already fails at this check, before anything is read or
                # written.
                here &= checks
            if here:
                self.hit.setdefault(m, set()).update(here)
                self.seen_at.setdefault(m, set()).add(at)

    def _helper(self, caller: str, callee: str, at: str) -> None:
        """The reported line calls a modeled function. If it is a small helper, such as a copy, it fails in there."""
        inside = self.below(callee)
        named = {m for m in inside if m in self.hit}
        sites = {m: {int(n) for n in USES_MEMORY.findall(self.texts[m])} for m in inside if m in self.texts}
        if not named and not 0 < sum(map(len, sites.values())) <= SMALL_HELPER:
            return
        if not named:
            for m, here in sites.items():
                if here:
                    self.hit.setdefault(m, set()).update(here)
        self.entered[caller, at] = self.entered.get((caller, at), set()) | inside
        self.seen_at.setdefault(caller, set()).add(at)

    def stray(self, start: str) -> set[tuple[str, str]]:
        """The reported calls whose helper can also be reached in another way, in a run from ``start``."""
        models = self.below(start)
        return {(caller, at) for (caller, at), inside in self.entered.items() if caller in models
                for m in models - inside for x in self.imports[m] & inside
                if not self.calls.get((m, x)) or self.calls[m, x] - set(self.lines)}

    def drop(self, calls: set[tuple[str, str]]) -> None:
        """Don't count failures in these helpers."""
        gone = set().union(*(self.entered.pop(c) for c in calls))
        kept = set().union(*self.entered.values())
        for m in gone - kept:
            self.hit.pop(m, None)
            self.seen_at.pop(m, None)
        for caller, at in calls:
            if at not in {x for n, x in self.store.lines_of(caller).items() if n in self.hit.get(caller, ())}:
                self.seen_at.get(caller, set()).discard(at)


def write_claim(store, gatherer, finding, risky: list[dict], pieces: list) -> dict:
    """Writes and compiles ``Claim.F<id>``. Returns what it is about, or why there is none.

    ``finding.operation`` holds the reported lines.
    """
    kinds = KINDS.get(finding.cwe)
    if not kinds:
        return {"none_because": f"no kind of failure in the models belongs to CWE-{finding.cwe}"}
    if finding.read_before:
        kinds = [*kinds, *({"oobRead"} - set(kinds))]
    program, places = store.p, _Places(store, gatherer, finding, risky)
    texts, below = places.texts, places.below
    reach = {x.module: below(x.module) for x in pieces if x.module}
    while True:
        start, tops = _start(store, finding, places, reach)
        if start is None:
            return {"none_because": f"no model can fail at {', '.join(places.lines)}"}
        stray = places.stray(start)
        if not stray:
            break
        # Start further in, where the helper is only called from the reported lines.
        need = _aim(places)
        closer = [m for m in reach_of(reach, below, start) if m in store.owner and need <= below(m) and not places.stray(m)]
        if closer:
            start = max(sorted(closer), key=lambda m: len(below(m)))
            tops = [start]
            break
        places.drop(stray)
    hit, seen_at = places.hit, places.seen_at
    here = below(start) & hit.keys()
    sites = [(m, n) for m in sorted(here) for n in sorted(hit[m])]
    if "oobWrite" in kinds and any(int(n) in hit[m] for m in here for n in re.findall(COPIES, texts[m])):
        kinds = [*kinds, *({"oobRead"} - set(kinds))]
    covered = sorted(set().union(*(seen_at.get(m, set()) for m in below(start))))
    missed = [at for at in places.lines if at not in covered]
    helpers = sorted({store.owner[m].name for inside in places.entered.values() for m in inside & here if m in store.owner})
    name = "Claim.F" + re.sub(r"\W", "_", finding.id)

    def text(m: str) -> str:
        return claim_text(m, store.owner[m], sites, kinds, covered, helpers, texts[m], program, finding)

    new = {name: text(start)}
    # The same question from the innermost function that leads to all of these places. It is for "true" only.
    inner = min((m for m in sorted(below(start)) if m in store.owner and here <= below(m) and not places.stray(m)
                 and _aim(places) & here <= below(m)), key=lambda m: len(below(m)), default=start)
    if inner != start:
        new[name + "_inner"] = text(inner)
    store.build.add(new)
    if wrong := store.build.compile(list(new)):
        raise PreparationError(f"Lean rejects the prepared statement: {wrong}")
    return {**({"inner": name + "_inner", "inner_starts_at": store.owner[inner].name} if inner != start else {}),
            "module": name, "starts_at": store.owner[start].name, "model": start, "lines": covered, "missed": missed,
            "kinds": kinds, "helpers": helpers, "sites": [f"{m}#{n}" for m, n in sites],
            "other_starts": [store.owner[m].name for m in tops if m != start]}


def reach_of(reach: dict[str, set[str]], below, m: str) -> set[str]:
    return reach.get(m) or below(m)


def _aim(places: _Places) -> set[str]:
    """The models with a reported operation. Other functions can reach the earlier places without it."""
    return {m for m, at in places.seen_at.items() if at & places.main}


def _start(store, finding, places: _Places, reach: dict[str, set[str]]) -> tuple[str | None, list[str]]:
    """The outermost function that leads to the reported lines, and all functions that do."""
    aim, below = _aim(places), places.below
    tops = [m for m, all_ in reach.items() if all_ & aim
            and not any(m != o and m in other and other & aim for o, other in reach.items())]
    if not tops:
        return None, []

    def rank(m: str) -> int:
        """How early the finding names a place that this start leads to. Reviewers name the main place first."""
        fns = [store.owner[x] for x in reach[m] if x in store.owner]
        return next((i for i, (file, a, b) in enumerate(finding.places)
                     if any(f.file == file and f.line <= b and f.end >= a for f in fns)), len(finding.places))

    start = min(tops, key=rank)
    if len(tops) > 1:
        # Start where they all come through.
        need = set().union(*(reach[m] & aim for m in tops))
        shared = {m: r for m in store.owner if m in places.texts and need <= (r := below(m))
                  and all(m in reach[t] for t in tops)}
        if shared:
            start = max(sorted(shared), key=lambda m: len(shared[m]))
            tops = [start]
    return start, tops


def plain(text: str) -> str:
    """Text from the target, for use in a Lean comment."""
    return text.replace("-/", "- /").replace("/-", "/ -")


def why_reads(kinds, finding) -> str:
    if "oobRead" not in kinds or finding.cwe not in WRITES:
        return ""
    return SAME_ELEMENT.format(plain(", ".join(finding.read_before))) if finding.read_before else READ_FIRST


def claim_text(start, fn, sites, kinds, lines, helpers, model, program, finding) -> str:
    params, result = signature(model)
    inputs = [(n, t) for n, t in params if (n, t) != ("fuel", "Nat")]
    call = " ".join("fuel" if (n, t) == ("fuel", "Nat") else f"i.{n}" for n, t in params)
    source = plain("\n".join(f"    {at}: {program.source_line(*_split(at)).strip()}" for at in lines))
    if helpers:
        source += plain(f"\n\nA failure inside {', '.join(helpers)} counts too. Only the reported lines lead there in this run.")
    head = " ".join(program.source_line(fn.file, n).strip() for n in range(fn.line, fn.line + 3)).split("{")[0].strip()
    where = plain(f"{fn.file}:{fn.line}: {head}")
    state = f"{start}.state" if "\ndef state " in model else "[]"
    names = [n for n, _ in inputs if n != "ext"]
    args, given = " ".join(names), " ".join(f"i.{n}" for n in names)
    types = "".join(f"({n} : {t}) → " for n, t in inputs if n != "ext")
    has_ext, fuel = "ext" in dict(inputs), "fuel" if ("fuel", "Nat") in params else "_fuel"
    call = call.replace("i.ext", "i.ext.outside")
    return f'''import {start}
import Rules.Start
/-! Written by code from finding {plain(finding.id)}, CWE-{finding.cwe}. Do not edit.

The reported operation:
{source}
{SAME_VALUES.format(plain(", ".join(finding.also_before))) if finding.also_before else ""}
The run starts at {where}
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