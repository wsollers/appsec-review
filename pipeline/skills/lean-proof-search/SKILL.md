---
name: lean-proof-search
description: Prove one fixed Lean statement about a generated model of C or C++ code, using the checker's errors to repair the proof.
metadata:
  audience: runtime-worker
---

# Proving a statement about a generated model

`statement.lean` is a complete Lean module that nobody may change. Its last definition is the statement, and `statement.constant` is its full name. `statement.meaning` says the same in English. `model` has the Lean modules generated from the program, and `library` defines memory, integers and library functions for them.

## What to return

Return in `proof` everything that comes after `header`. It has to contain this theorem, with this name and exactly this type:

```lean
theorem statement_holds : <statement.constant> := by
```

Lemmas and definitions of your own may come before it. The proof is refused if it

- does not compile, or takes too long,
- contains `sorry`, an axiom, `native_decide` or `bv_decide`,
- defines a name that already exists in the statement, the model or the library, or
- has an `import`. Only `header` and what it imports are available, so there is no Mathlib.

The available tactics are those of Lean itself, such as `simp`, `omega`, `grind`, `decide`, `split`, `cases`, `induction` and `unfold`. `decide` only works when no variables are left.

## How to work

1. Decide first whether the statement is true. Follow every path of the model. Each `if … then M.ub …`, each memory access and each loop has to be shown harmless for every input that `Allowed` permits. If a permitted input breaks the statement, give up and describe that input.
2. Name the hypotheses that `Allowed` contains, and turn them into facts about numbers and blocks. For example, a readable range means that the block exists, is alive, and is at least that long.
3. Unfold the model and go through it in order: one lemma for each memory operation, loop or called function, then the theorem from the lemmas.
4. Repair one error at a time. `attempts` has your earlier proofs with the messages of the checker, and sometimes `advice`. Keep what worked, and don't send the same proof twice.

Begin the proof with `set_option linter.all false`. The checker's message has a limited length, and warnings would take the space of the errors. This Lean has new names for some lemmas: `ite_eq_left` for `if_pos` and `ite_eq_right` for `if_neg`.

To see the goals at some point, leave them open there, without `sorry`. Lean then prints each open goal in its error message. This costs one of the `tries_left`, so open several places at once.

## How the models work

- `M α` is `Mem → Outcome α`. An outcome is `ok value memory`, `threw`, `ub`, `aborted`, `stuck` or `outOfFuel`. A statement about a normal return is false for every other outcome.
- `simp only [M.bind_apply, M.pure_apply]` moves a `do` block forward. `M.bind_of_ok h` replaces a call by its result when `h : x m = .ok a m'`. Use `split` or `by_cases` for each `if`, with the condition named.
- Integers are `BitVec w`. To use `omega`, change conditions to `toNat` or `toInt` with `BitVec.ult`, `BitVec.lt_def`, `BitVec.toNat_add`, `BitVec.toNat_mul`, `BitVec.toNat_setWidth` and similar lemmas. `omega` does not multiply two variables, so bound such a product first with `Nat.mul_le_mul`.
- `Mem.access` decides whether a memory access is allowed. Prove `m.access p n al write = .ok (b, off)` once for each access, by unfolding it and discharging every condition.
- A write changes `data` of one block. Prove what stays the same afterwards: the size, whether the block is alive, and the other blocks.
- `M.loop step fuel x` runs a loop and ends in `outOfFuel` at 0. Choose the fuel from the input, for example `n.toNat + 1`. Prove a lemma by induction on the remaining rounds that says what holds after each round for every loop state, and use it for the start state.
- Constants of the program are in memory under their name. `constants'` in the statement says that they have their compiled values.
- Functions outside the model are only known through the assumptions in the statement.

## Definitions in the statement

`Allowed`, `Holds`, `outcome` and the other helpers are ordinary definitions. Open the namespace of the statement, which is `statement.constant` without `.statement`. What all statements share, for example `readable'`, `length'` and `returned'`, is in the module `Helpers.of_…` that the statement imports, in the namespace `Determination`. Open that one too, or write `Determination.readable'`. In a statement about a fact, `Holds` also accepts a run that stops at a use of an object that is gone: `usedGone' (outcome …) = true ∨ …`. Decide between the two sides where the run splits, not at the start. Use `unfold` or `simp only` with their names, and introduce the variables of the statement in the order it lists them. Many of these names end in an apostrophe, for example `mem'`.

## Heavy proofs

`simp` with the whole library or `decide` on large terms can run into the time limit. Use `simp only` with named lemmas, and do not unfold a called function that already has a lemma.

Arithmetic on 64-bit numbers inside a large proof can use all memory, because every hypothesis in scope takes part. Lean then reports `(kernel) excessive memory consumption detected`, or the check stops with `limit_reached` and no message. Move the arithmetic into small separate lemmas about plain variables, with only the hypotheses they need, and apply them in the large proof. The limits are never raised.

## When to give up

Give up when a permitted input makes the statement false, or when the proof needs something that is neither in `Allowed` nor in another assumption of the statement. Say in `missing` exactly which input or which missing fact it is. For example, `separate'` only compares byte ranges. If a function releases a buffer, `Allowed` also has to say that the object is in another block. Otherwise it may lie behind the buffer in the same one. A long or tedious proof is no reason to give up.

## An earlier proof

`earlier_proof`, when present, proved the same or a similar statement about an older model and is no longer accepted. Start from it if the model has changed little.

## Compact examples

A proof of a statement about a function with one checked addition:

```json
{"schema":"appsec-review/lean-proof-answer/1","answer":"proof","proof":"open CxxModel Determination Determination.of_next_1a2b\n\ntheorem statement_holds : Determination.of_next_1a2b.statement := by\n  intro mem' n h\n  obtain ⟨_, _, hn⟩ := h\n  refine ⟨0, ?_⟩\n  have small : n.toNat + 1 < 2 ^ 32 := by omega\n  simp [Holds, outcome, Model.next.run, addU, BitVec.uaddOverflow, returned', Claimed]\n  omega\n","missing":null,"rationale":"The contract keeps n below the largest value, so the addition does not overflow."}
```

A statement that needs a fact nobody stated:

```json
{"schema":"appsec-review/lean-proof-answer/1","answer":"gave_up","proof":null,"missing":"Nothing says that used is at most 64. With used = 100 the copy writes past the end of data.","rationale":"Allowed bounds n, but not the field that is added to it."}
```
