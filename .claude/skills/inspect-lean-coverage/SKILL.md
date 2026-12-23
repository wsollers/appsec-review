---
name: inspect-lean-coverage
description: Look up what Lean covers in a finished review run, including models, assumptions, statements and decisions per finding, and what the shipped binaries contain. Use it when the user asks about the results of a finished run. Never use it while reviewing or judging findings, or while writing, checking or proving Lean statements.
metadata:
  audience: repository-agent
---

# Inspect what Lean covers in a finished run

## Who must not use this

Do not call `query_lean_coverage` or read `runs/<run-id>/jobs/job_lean_coverage_indexing/` while you are:

- finding, ranking, reviewing, challenging or judging findings;
- writing a component contract, or a Lean statement, assumption or proof;
- checking a statement, or searching for a counterexample;
- evaluating whether Lean adds value.

The index holds earlier Lean decisions. Someone who has seen them can copy an answer, and then nobody
can tell whether Lean added anything. If your session does both kinds of work, do that work first, or
leave the lookup to another session. Never put an answer from the index into a prompt, brief or kickoff
message for such work.

## Look something up

Start the operator tools for the exact run, as described in
[retrieval-mcp.md](../../../docs/operations/retrieval-mcp.md), and call `query_lean_coverage`:

| Question | Call |
| --- | --- |
| How much does Lean cover? | `mode: summary`, with `scope: component` or `file` for a breakdown |
| What is known about this file or these lines? | `mode: functions` with `path`, `start_line`, `end_line` |
| Everything about one function | `mode: function` with `function` |
| Which functions have a contract but no model? | `mode: functions`, `kind: contract_without_model`; each row says why |
| What was stated and decided about a finding? | `mode: findings` with `finding` |
| What rests on an assumption? | `mode: assumption_users` with `assumption_id` |
| Which programs and libraries were built, and how? | `mode: binaries`, `role: image` |
| What does the index not know? | `mode: gaps` |
| Which jobs asked for the index without permission? | `mode: issues` |

Large answers come in pages. Pass `pagination.next_cursor` as `cursor` until there is none.

## Read an answer correctly

- **Lookup only:** Before you state a decision, a statement or a proof, open the artifact that the row
  names under `sources`, compare its hash, and cite that artifact.
- **`unknown` is not `none`:** `none` means that no contract covers the function. `unknown` means that
  an input was missing or unreadable. Report `coverage_gaps` together with the answer.
- **A symbol is not a match:** `in_binary` says that the function is in the file. It does not say that
  the model behaves like it. `level` compares the model with a test build, not with the shipped file.
- **`unclear` stays unclear:** Report it with its reason. Do not turn it into yes or no.
- **No decision is not a clean result:** The same holds for `undecided`.

A run without the index has it switched off, or has nothing from Lean. Do not start a run or a job to
get it. The page of [the index job](../../../docs/operations/job_lean_coverage_indexing.md) explains the
fields and the gap codes.
