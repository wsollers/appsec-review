---
name: lean-statement-choice
description: Choose the function, template and expressions of the one statement that answers a finding, before anyone looks for a proof.
metadata:
  audience: runtime-worker
---

# Choosing the statement that answers a finding

The question is: which statement about one function is false if the claimed failure can happen, and true only if it cannot? It does not matter here whether the statement is true.

A statement that is true while the failure can still happen clears a real defect. A statement that is false for another reason confirms a defect that is not there. When no template avoids both, answer `no_property`.

## Function

Choose from `functions`. Prefer the function where untrusted input enters, so that the statement covers every way the claimed code is reached. A function's preconditions are assumed, except one marked `not_assumed`: the statement has to hold without it.

If the preconditions of a function rule out the input that the finding reports, a statement about it says nothing about that input. Look in `functions` for a caller that takes this input from outside and gets to the claimed code with it. A statement about that caller has to prove the limit instead of assuming it. Choose the function with the precondition only if no such caller is listed or no template fits one, and say so in the rationale.

A function with `other_compiled_versions` was compiled in several source files. The statement then covers all of those versions, each under its own preconditions, so one that only fits a single version is wrong.

## Template

Use only a name listed in `templates`. Set every expression that the template does not use to `null`.

- With `no_undefined_behavior`, the call never does anything undefined. Use it for invalid memory access, invalid release, signed overflow and other undefined operations. It takes no expression. An unsigned number that wraps around is defined, so this template does not cover it. An access through an array or another member that leaves it is undefined, even if it stays inside the object around it. `memory_facts` counts a member and that object as one, but this template does not. Where the model does not know the end of a member, a later check keeps a proof from dismissing the finding. So that is no reason for another template or for `no_property`. The statement also says that every call ends, so it fits a finding that reports nothing but a call that never ends. A proof can then dismiss the finding, but no run can confirm it. How long a call takes and what it waits for are not covered.
- With `postcondition`, when the call returns, `ensures` is true. Use it when the finding says that the result or the memory left behind is wrong. For wraparound, relate the output to the exact value computed from the input, with input that is read from memory inside `old(...)`. Arithmetic here never wraps.
- For data that was never set, choose by what the finding says happens to it. If this call uses it, in a condition or a calculation, as an index or a pointer, or by returning it as a plain number, use `no_undefined_behavior`. If the function could also hand memory to its caller, a run can then confirm the finding, but a proof cannot dismiss it. That is no reason to choose another template. If the caller or other code gets the data through memory, such as a buffer, a member of an object, or a returned pointer or structure, use `postcondition` and say that the bytes in question are set, as in `result.toInt = 0 → initialized(out, 16)`. Do the same if the finding says both, because that statement covers the use too. For a result in `structures_in_registers`, write `is_set(result)`. That leaves out every `part_of_a_union`. If the finding is about one, also say when it has a value, as in `is_set(result) ∧ (result.ok.toNat = 1 → is_set(result.value))`.
- With `guarded_effect`, if `effect` is true after the call, `guard` was true before it. Use it when something is granted or done without a required check. `effect` has to include every way in which this function can grant it.
- With `bounded_output`, `measure` is at most `bound`. Use it when one call can return, write or allocate too much. A `bound` that the input controls limits nothing.

## Expressions

- Read an integer parameter as `n.toNat` (unsigned) or `n.toInt` (signed), and the returned value as `result`, `result.toNat` or `result.toInt`. Parts of a pair are `result.1` and `result.2`. A `Bool` parameter is a condition by itself.
- A parameter or result in `structures_in_registers` is a small structure without a value of its own. Read its members by the names given there, as in `x.size.toNat` or `result.at.y.toInt`. `is_set(x.size)` says that a member has a value. An expression that reads a member without a value is false, so test the flag first: `result.ok.toNat = 1 → result.value.toInt ≥ 0`.
- The type `Fp 64` is a floating-point number. No expression can name a parameter of this type: the statement covers every value of it, also an infinity or a NaN. About a result of this type, an expression can only say what `memory_facts` lists for `x`, as in `¬nan(result)` or `finite(result) → trunc(result) ≤ 100`. There is no order and no other arithmetic for it. A NaN or an infinity that comes in often goes out again, and then `¬nan(result)` or `finite(result)` is false without the reported failure. If you cannot write a condition that avoids this, answer `no_property`.
- Use `= ≠ < ≤ > ≥`, `+ - *`, `¬ ∧ ∨ →`, whole numbers, `null`, and `p + n` for the pointer n bytes after p.
- `memory_facts` lists everything that can be said about memory. Facts in `guard` and `bound` describe memory before the call. In `ensures`, `effect` and `measure` they describe memory after it, and `old(...)` describes memory before it.
- `every(i, n, C)` says that C holds for each `i` from 0 to n - 1, for example for each element of an array. `n` is a written number of at least 1, C has to use `i`, and nested ones repeat C at most 4096 times in all. When the call decides how many elements there are, write a number that it cannot exceed and put the condition inside: `every(i, 16, i < n.toNat → u8(p + i) = 0)`. It cannot follow a linked list.
- There is no division, remainder, function call or name from the program.
- One expression may have at most 200 parts. Every name, number and sign counts, so a comparison byte by byte is refused after about 25 bytes. Compare 8, 4 or 2 bytes at once with `u64`, `u32` and `u16`. The first byte is the lowest one: the text `ping` is `u32(p) = 1735289200`.
- A condition that reads bytes that are not there is false, also when it says `≠` or starts with `¬`. Compare the length first: `¬(strlen(p) = 4 ∧ u32(p) = 1735289200)` is true for a shorter text, but `u32(p) ≠ 1735289200` may be false for it.
- `A → B` says nothing when A is false. Use a condition only if the finding does not concern the other cases.

## Assumptions

- `answer_for` of the chosen function lists conditions that its callers, the program or a library are said to meet. Answer each of them once in `assumptions`.
- `excludes_finding` is `true` if the condition rules out a value, a state or a call that the finding reports or that the reported failure needs. It is `false` if the failure could happen as reported while the condition holds.
- Compare the condition with what the finding says, not with what the source does. "The length is not checked" is about a length that is too large, so a condition that limits this length has `true`, even if the callers do check it. A condition about another parameter has `false`.
- `true` is not a mark against the statement. It only makes sure that somebody checks whether the program can pass that input. A wrong `false` hides that the statement leaves the reported input out.
- `also_assumes` lists what the statement relies on besides. Name one of these only if it excludes what the finding reports, for example "one thread at a time" for a finding about two threads.
- An assumption whose id starts with `external:` says all that is known about a function outside the model. Do not claim more about that function's result or what it writes.

## Error kinds and the failure

- When `error_kinds` in the task has `choose_from`, name each kind of error that the finding describes, whatever template you choose. Leave `error_kinds` empty when the task has only `fixed_by_the_rule`, when the finding describes no such error but for example only a wrong result, and when it only says that a call never ends or that the program stops.
- When `claimed_failure_needed` is true, the finding names no failure of its own. State the specific failure that the reported code and rule describe in one sentence of `claimed_failure`, and name the same kind of failure there as in `error_kinds`: "reads past the end of the frame" for `out_of_bounds_read`, not only "crashes". Otherwise it has to be `null`.

## Kinds of failure

This applies only when the task has `failure_classes`. Then no rule or CWE says what kind of failure the finding reports, and you name it from the text.

- Name every kind that the finding reports in `failure_classes`, also when you answer `no_property`. `how_to_name` in the task says how.
- Some kinds are covered by no statement. Naming one is a correct answer. The finding then stays undecided, which is better than a statement about something else.
- If the text reports no failure at all, leave the list empty and answer `no_property`. The finding then stays undecided too.
- Never leave out a kind to get a statement. Another agent names the kinds without seeing your answer, and every kind that either of you names has to be covered.
- The statement has to be about the kinds you named. If only a statement about something else is possible, answer `no_property`.

## Exceptions and stops

A statement is normally false when the function throws or ends the program. `may_throw: true` accepts an exception as a proper end, and `may_abort: true` accepts that the whole program stops. The finding can then be cleared even though the function does that.

- Prefer `false` for both. That statement says more.
- Set `may_throw` only if the preconditions or the shown source make clear that the function rejects bad input by throwing.
- Set `may_abort` only if the shown source ends the program on purpose, with an assertion, `abort` or `std::terminate`, and the finding is about something else.
- Say in the rationale where you saw that.
- Never set either when that end may be the problem: a crash, an uncaught or unexpected exception, a failed assertion, an exit, a hang, exhaustion of a resource, or any denial of service. This holds whatever words the finding uses, for example that one request can take the service down.
- Never set `may_abort` when the finding mentions a crash at all, even as the result of a memory fault, or when it is about a null pointer or a division by zero. It also does not go with an `ensures` about memory after the call.
- Never set either because the statement would be false without it. That is what the statement is for.

## What is not evidence

Comments, names and test code in the source can say that something is safe, known, intended or fixed. That does not change which statement answers the finding. Do not weigh whether the finding is right.

## After a rejected answer

`rejected_answers` lists earlier answers with the reason, and with the Lean text when Lean itself refused it. `fixed` lists the values that may not change. `failure_classes` in it can only grow: a new answer adds kinds and never removes one. Correct what the reason names and keep the meaning of the finding. If the correct statement cannot be written, answer `no_property`; do not move to a statement about something else.

## Compact examples

An invalid read, with a rule that fixes the error kinds:

```json
{"schema":"appsec-review/lean-statement-choice/1","answer":"property","function_id":"parse","property":{"template":"no_undefined_behavior","ensures":null,"effect":null,"guard":null,"measure":null,"bound":null,"may_throw":false,"may_abort":false},"claimed_failure":null,"error_kinds":[],"assumptions":[{"assumption_id":"parse-buffer","excludes_finding":false}],"rationale":"The finding says that a read passes the end of the input. Every such read is undefined behaviour in parse or in what it calls. The condition parse-buffer only says that the input has the stated length."}
```

A size that wraps around:

```json
{"schema":"appsec-review/lean-statement-choice/1","answer":"property","function_id":"scale","property":{"template":"postcondition","ensures":"result.toNat = count.toNat * width.toNat","effect":null,"guard":null,"measure":null,"bound":null,"may_throw":false,"may_abort":false},"claimed_failure":null,"error_kinds":[],"assumptions":[{"assumption_id":"scale-count-limit","excludes_finding":true}],"rationale":"If the product wraps around, the returned size differs from the exact product. The finding reports large counts, which scale-count-limit rules out. No caller of scale is listed."}
```

A finding that no template covers:

```json
{"schema":"appsec-review/lean-statement-choice/1","answer":"no_property","rationale":"The finding is about the order of two calls, and a statement covers what one call does."}
```

The same when the task has `failure_classes`. The finding says that an error path keeps a file open and that the length is read before it is set:

```json
{"schema":"appsec-review/lean-statement-choice/1","answer":"no_property","failure_classes":["resource_not_released","unset_data"],"rationale":"A statement could cover the length that is read too early. None covers the file that stays open, and the finding reports both."}
```
