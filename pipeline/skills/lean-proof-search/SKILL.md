---
name: lean-proof-search
description: Prove one fixed Lean statement about a generated model of C or C++ code in small pieces, one function at a time, using the checker's errors to repair them.
metadata:
  audience: runtime-worker
---

# Proving a statement about a generated model

A proof is made in pieces. Each question is about one function of the model and is one of these two:

- **With `theorem` and `statement`:** prove the fixed statement. `statement.lean` is a complete Lean module that nobody may change. Its last definition is the statement, and `statement.constant` is its full name. `statement.meaning` says the same in English.
- **With `wanted`:** prove lemmas about this function, because the proof of a function that calls it needs them.

| Field | What it has |
| --- | --- |
| `model` | the Lean module of this function, generated from the program. If a statement is about several compiled versions, it has all of them. |
| `called` | the functions it calls, and those they call in turn if no lemma covers them and there is room: the name of the `module`, and its code or only its parameters. The function itself is `<module>.run`. |
| `library` | definitions that this question needs besides the module `CxxModel`. Your fixed instructions have the files of `CxxModel`: memory, integers and library functions |
| `map_lemmas` | only if the statement is about a `std::map` or `std::set`: the names, conditions and uses of proved lemmas about its nodes, in `CxxMaps` |
| `lemmas` | the pieces that are already proved, each with its `namespace`, what it is `about`, its `definitions` and its `lemmas` |
| `answers` | what became of the lemmas you asked for last |
| `attempts` | your refused answers since the last piece that was kept, with the messages of the checker, sometimes `advice`, and in `kept` the names of the lemmas that were kept anyway |
| `tries_left` | how many more answers may be refused |

## What to return

One of three answers:

| `answer` | Meaning |
| --- | --- |
| `lemmas` | a piece of the proof. It is compiled at once. |
| `needs` | which lemmas about functions in `called` you need first. Say what each one has to state. |
| `gave_up` | the statement or the wanted lemma is false, or it needs something that is not stated. Say in `missing` what that is. |

A piece consists of `definitions` and `lemmas`.

- `definitions` comes first, unchanged. It can hold `open` lines, definitions and notations, or be null.
- Each lemma becomes `theorem <name> <statement> :=`, a new line, and `proof`. So `statement` has the parameters and the type, such as `{m : Mem} (h : a < b) : a ≤ b`, and `proof` begins with `by` or is a term.
- Set `offered` to true for lemmas that proofs of other functions may use, and to false for steps in between.
- `more` is true if another piece about the same function has to follow.
- The theorem that proves the statement is a lemma named `statement_holds` whose `statement` is null. It has to be the last lemma, with `more` false. The proof of all pieces together is then checked by the kernels.

Each piece is a module of its own, in the namespace `Lemmas.<name>`. `CxxModel` is open. The imports are added for you, and an answer with an `import` is refused.

- Write `<name>.<lemma>` for a lemma of an earlier piece, for example `read_u16_1.returns`.
- Your fixed instructions end with the list of proved general lemmas and their tactics. Write `open CxxProof` in `definitions` to use them. Without it, `cxx_step`, `cxx_let`, `cxx_num`, `cxx_side` and `cxx_keep` do not exist. The lemmas about `std::map` need `open CxxMaps` as well.
- Single letters such as `m`, `b` or `α` that are not declared become implicit parameters. Longer names do not.

A piece that compiles is kept, and you do not have to send it again. If some lemmas of a piece fail, the ones that do not depend on them are kept. So send several small lemmas rather than one long proof, and at most about 400 lines at a time. Use `more` for the rest.

A lemma is not kept if it

- does not compile, or takes too long,
- contains `sorry`, an axiom, `native_decide` or `bv_decide`, or
- defines a name that already exists in the statement, the model or the library.

There is no Mathlib. The other tactics are those of Lean itself, such as `simp`, `omega`, `grind`, `decide`, `split`, `cases`, `induction` and `unfold`. `decide` only works when no variables are left.

## How to work

1. Decide first whether the statement or the wanted lemma is true. Follow every path of the model. Each `if … then M.ub …`, each memory access and each loop has to be shown harmless for every permitted input. If a permitted input breaks it, give up and describe that input.
2. **Called functions first.** Look at each call and at what `lemmas` already says about the function. If something is missing, ask for it with `needs`, for all called functions in one answer. Such a lemma should be useful for every caller:
   - when the function returns: the size, state and content of the memory it is given
   - what it returns
   - which memory stays as it was

   Write it in Lean with the full names, or in precise words. A function of a few lines without a loop needs no lemma of its own: unfold it in the caller, together with the small functions it calls. If such functions only hand on their argument, `wp_of_ok rfl` takes the whole call.
3. **Then each loop**, as a lemma of its own: what holds before every round, and why the rounds end.
4. **Then the function itself**, with one lemma for each longer part.
5. **Then what `Allowed` says**, as facts about numbers and blocks. For example, a readable range means that the block exists, is alive, and is at least that long.
6. **Last the theorem**, from the lemmas.

Steps 3 to 6 can be one answer if the function is short.

Repair one error at a time. Keep what worked, and don't send the same proof twice. If a lemma that you wanted cannot be proved, `answers` says why. Then look for a weaker one that is still enough, or for another way.

When you prove `wanted` lemmas, and one of them is false or needs one more condition, prove the strongest true version instead and say in `rationale` what is different. That is better than giving up.

The checker's message has a limited length. This Lean has new names for some lemmas: `ite_eq_left` for `if_pos` and `ite_eq_right` for `if_neg`.

To see the goals at some point, leave them open there, without `sorry`. Lean then prints each open goal in its error message. This costs one of the `tries_left`, so open several places at once.

## How the models work

- `M α` is `Mem → Outcome α`. An outcome is `ok value memory`, `threw`, `ub`, `aborted`, `stuck` or `outOfFuel`. A statement about a normal return is false for every other outcome.
- `simp only [M.bind_apply, M.pure_apply]` moves a `do` block forward. `M.bind_of_ok h` replaces a call by its result when `h : x m = .ok a m'`. Use `split` or `by_cases` for each `if`, with the condition named. The rules `wp_…` of `CxxProof` do the same in smaller terms.
- Integers are `BitVec w`. To use `omega`, change conditions to `toNat` or `toInt` with `BitVec.ult`, `BitVec.lt_def`, `BitVec.toNat_add`, `BitVec.toNat_mul`, `BitVec.toNat_setWidth` and similar lemmas. `omega` does not multiply two variables, so bound such a product first with `Nat.mul_le_mul`.
- `Mem.access` decides whether a memory access is allowed. Prove `m.access p n al write = .ok (b, off)` once for each access, by unfolding it and discharging every condition.
- A write changes `data` of one block. Prove what stays the same afterwards: the size, whether the block is alive, and the other blocks.
- `M.loop step fuel x` runs a loop and ends in `outOfFuel` at 0. Choose the fuel from the input, for example `n.toNat + 1`. Prove by induction on the remaining rounds, or with `wp_loop`, what holds after each round for every loop state, and use it for the start state.
- `Held n` is a small structure in a register, kept as its `n` bytes. `h.isSet offset size` says that every byte of a member was set. `h.int offset size` is its number, or `none` if a byte was never set or is part of a pointer. `loadHeld` copies such a structure from memory without an error for unset bytes, and drops the bytes that no member uses. The error comes where a member without a value is used.
- Constants of the program are in memory under their name. `constants'` in the statement says that they have their compiled values.
- Functions outside the model are only known through the assumptions in the statement.

## Definitions in the statement

`Allowed`, `Holds`, `outcome` and the other helpers are ordinary definitions. Open the namespace of the statement, which is `statement.constant` without `.statement`. What all statements share, for example `readable'`, `length'` and `returned'`, is in the module `Helpers.of_…` that the statement imports, in the namespace `Determination`. Open that one too, or write `Determination.readable'`. In a statement about a fact, `Holds` also accepts a run that stops at a use of an object that is gone: `usedGone' (outcome …) = true ∨ …`. Decide between the two sides where the run splits, not at the start. Use `unfold` or `simp only` with their names, and introduce the variables of the statement in the order it lists them. Many of these names end in an apostrophe, for example `mem'`. In a long statement, a condition can start with `let read1' := …` for a read of memory that it uses more than once. `simp only [Allowed3] at h`, with the name of the condition, puts the reads back in. If the statement is about several compiled versions, a later one can use a condition of an earlier one, such as `Version0.Allowed7`. A long condition can also say right before each part, instead of once at the start, that the memory for that part can be read. So look at how a condition is written before you take a hypothesis apart.

A lemma that names the statement or one of its helpers serves this statement only. State lemmas about the function without them where that is no extra work, because other proofs can then use them too.

## Heavy proofs

`simp` with the whole library or `decide` on large terms can run into the time limit. Use `simp only` with named lemmas, and do not unfold a called function that already has a lemma.

Arithmetic on 64-bit numbers inside a large proof can use all memory, because every hypothesis in scope takes part. Lean then reports `(kernel) excessive memory consumption detected`, or the check stops with `limit_reached` and no message. Move the arithmetic into small separate lemmas about plain variables, with only the hypotheses they need, and apply them in the large proof. The limits are never raised.

## When to give up

Give up when a permitted input makes the statement false, or when the proof needs something that is neither in `Allowed` nor in another assumption of the statement. Say in `missing` exactly which input or which missing fact it is. For example, `separate'` only compares byte ranges. If a function releases a buffer, `Allowed` also has to say that the object is in another block. Otherwise it may lie behind the buffer in the same one. A long or tedious proof is no reason to give up.

## An earlier proof

`earlier_proof`, when present, proved the same statement about an older model and is no longer accepted. Start from it if the model has changed little. Its modules are not available, so copy what you need.

## Examples

### A call and a loop with the general lemmas

`bump` is the lemma about a called function. Its caller `tally` counts in a local array, in a loop. What is least obvious is what has to hold before each round in `wp_loop`, and `.pop`, which removes the local variables at the end. `Quiet m m'` says that the caller's memory stays as it was.

```lean
/-- One cell of a block is a number before and after, and nothing else changes. -/
theorem bump {E : Ends} (hb : Blk m b K A k) (hw : K.writable = true) (h : Nums m b o 1) :
    wp (Model.x0_cpp.bump.run (.loc b o)) (fun _ m' => Nums m' b o 1 ∧ Same (outside b o 1) m m') E m := by
  have hr := h.bound hb
  unfold Model.x0_cpp.bump.run
  cxx_step wp_loadNum hb h with x hx
  cxx_step wp_addS with add _ ha
  cxx_step wp_storeInt hb with m1 h1 s1
  exact ⟨h1.nums, s1⟩

/-- With `n` numbers in `text`, the function returns a byte and leaves the caller's memory as it was. -/
theorem returns {n : BitVec 32} (hb : Blk m b K A k) (h : Nums m b o n.toNat) :
    ∃ fuel r m', Model.x0_cpp.tally.run fuel (.loc b o) n m = .ok r m' ∧ r.toNat < 256 ∧ Quiet m m' := by
  refine ⟨n.toNat + 1, wp_returns (Q := fun (r : BitVec 32) m' => r.toNat < 256 ∧ Quiet m m') ?_⟩
  have := hb.rank
  unfold Model.x0_cpp.tally.run
  rw [wp_withFrame]
  cxx_step wp_alloca with c m1 r hc s1
  cxx_step wp_lifetimeStart hc.local with m2 hc s2
  cxx_step wp_memset hc with m3 h3 s3
  cxx_keep s3 at hc
  have q : Quiet m m3 := (s1.trans s2).trans s3
  refine wp_loop (fun k (i : BitVec 32) m' => k = n.toNat - i.toNat ∧ i.toNat ≤ n.toNat ∧
    Quiet m m' ∧ Blk m' c .stack 1 4 ∧ Nums m' c 0 4) ?_ _ (n.toNat) _ _ ?_ (by omega)
  · rintro j next i m' ⟨rfl, hi, q, hc, hn⟩ ih
    unfold Model.x0_cpp.tally.loop_for_cond
    cxx_keep q at hb h
    refine wp_if (fun hlt => ?_) (fun hlt => ?_)
    · have hlt : i.toNat < n.toNat := by cxx_num
      have e : (BitVec.setWidth 64 i).toInt = i.toNat := by cxx_num
      rw [e]
      cxx_step wp_ptrIndex
      cxx_step wp_loadNum hb h with ch _
      have hm := and_le (BitVec.setWidth 32 ch) 3#32
      cxx_let ix hx
      have hix : ix.toInt = ((BitVec.setWidth 32 ch) &&& 3#32).toNat := by subst hx; cxx_num
      cxx_step wp_checkIndex
      cxx_step wp_ptrAdd hc
      cxx_step wp_imp (bump hc rfl (hn.sub (by cxx_side) (by cxx_side))) with - m4 ⟨h4, s4⟩
      refine ih _ _ _ ?_ ⟨rfl, ?_, q.trans s4, hc.same s4, hn.write s4 h4⟩ <;> cxx_num
    · cxx_step wp_loadNum hc hn with r _
      cxx_step wp_lifetimeEnd hc.local with m4 hc s4
      exact ⟨by cxx_num, (q.trans s4).pop⟩
  · exact ⟨rfl, by cxx_num, q, hc, h3.nums_fill⟩
```

### From the statement to the memory rules and back

`of_readable`, `of_writable`, `of_length`, `of_pointer`, `of_number`, `plain_iff` and `separate_iff` turn what `Allowed` says into blocks and bytes for the rules `wp_…`. `returned_of` turns the goal into a `wp`. `compared_of` and `unchanged_of` prove the words of the conclusion. The order is the same for most statements. In this one, `row` points to a pointer and a number. The parts marked `…` are left out.

```lean
  intro ext hext m row name out ⟨_, _, ha, hr, hi, ⟨⟨hp, hn⟩, hd⟩, hl, hw, hs, _, hs'⟩
  refine ⟨0, ?_⟩
  -- 1. A block for each range of memory, then what is stored there.
  obtain ⟨b, o, K, A, k, rfl, hb, _, h0, h1⟩ := of_readable hr
  simp only [aligned_iff hb, moved_loc] at ha hn hd hs'
  obtain ⟨p, Hp, ep⟩ := of_pointer hb hp
  obtain ⟨n, Hn, en⟩ := of_number hb hn
  simp only [ep, en, Option.getD_some] at hd hs'
  -- …
  obtain ⟨d, od, Kd, Ad, kd, rfl, hD, _, h4, h5⟩ := of_readable (readable_of_plain hd)
  -- …
  have hd := ((plain_iff hD).mp hd).2
  -- …
  -- 2. The function, step by step. An early end proves the words of the conclusion.
  apply returned_of
  unfold Model.x0_cpp.last.run
  cxx_step wp_ptrIndex
  cxx_step wp_loadInt hb Hn
  refine wp_if (fun h => ?_) (fun h => ?_)
  · exact ⟨fun _ => compared_of hb hb (.refl _ _), by decide, unchanged_of hb hb (.refl _ _)⟩
  -- … `s : Same (outside c oc 4) m m2` says what a write or an outside call left as it was.
  have hb0 := hb
  cxx_keep s at hb Hp Hn hD hd hc
  -- …
  exact ⟨fun _ => compared_of hb0 hb s, by cxx_num, unchanged_of hb0 hb s⟩
```

### Answers

The proof of a statement about a function with one checked addition, in one piece:

```json
{"schema":"appsec-review/lean-proof-answer/2","answer":"lemmas","definitions":"open Determination Determination.of_next_1a2b","lemmas":[{"name":"small","statement":"{n : BitVec 32} (h : n.toNat < 100) : n.toNat + 1 < 2 ^ 32","proof":"by omega","offered":false},{"name":"statement_holds","statement":null,"proof":"by\n  intro mem' n h\n  obtain ⟨_, _, hn⟩ := h\n  refine ⟨0, ?_⟩\n  have := small hn\n  simp [Holds, outcome, Model.next.run, addU, BitVec.uaddOverflow, returned', Claimed]\n  omega","offered":false}],"more":false,"needs":[],"missing":null,"rationale":"The contract keeps n below 100, so the addition does not overflow."}
```

A function that calls another one, about which nothing is proved yet:

```json
{"schema":"appsec-review/lean-proof-answer/2","answer":"needs","definitions":null,"lemmas":[],"more":false,"needs":[{"function":"Model.x0_cpp.bump","lemma":"For every block that is alive and writable and has a number at offset o, the function returns normally, there is a number at o afterwards, and no other byte changes."}],"missing":null,"rationale":"The loop calls bump with an index below 4."}
```

A statement that needs a fact nobody stated:

```json
{"schema":"appsec-review/lean-proof-answer/2","answer":"gave_up","definitions":null,"lemmas":[],"more":false,"needs":[],"missing":"Nothing says that used is at most 64. With used = 100 the copy writes past the end of data.","rationale":"Allowed bounds n, but not the field that is added to it."}
```
