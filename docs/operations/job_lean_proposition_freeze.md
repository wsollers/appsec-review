---
title: "Freezing a Lean statement for each finding"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_lean_proposition_freeze"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Freezing a Lean statement for each finding

## Purpose

`job_lean_proposition_freeze` decides what will be proved or disproved about each finding, before
anything looks for a proof or a counterexample. A model chooses the kind of statement, the function
and the expressions. Code turns that choice into Lean, the Lean container checks that it compiles,
and the job stores it under its hash. The job never searches for a proof.

It is off by default. It publishes `NOT_APPLICABLE` when `job_lean_model_generation` published no
component contract.

Every claim ends in exactly one of two ways:

- a frozen statement; or
- an `undecided` result with its reason. This includes findings with no suitable kind of statement,
  code that is not in the model, and statements Lean rejects.

A statement from an earlier round is kept unchanged when nothing it depends on has changed.

## What the model sees

The model gets the finding's own text, the contract, the function models and the source lines. It
does not get the scanner's severity, whether an alert was dismissed, or any earlier decision about
the finding. Use a different model for `job_lean_statement_check`, which reviews the statement.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `workers` | Claims worked on at the same time. Lean still compiles one container at a time. |
| `max_statement_tries` | Usable answers allowed for one claim. A new try follows a refusal the model can fix, or a Lean error. |
| `max_excerpt_lines` | Source lines shown for one claim. |
| `models.default` | Model that chooses the statement, with its limits. |
| `retry` | Attempts when the model call fails or its answer is unusable. |
| `tool_id`, `memory`, `memory_swap`, `lean_*` | Lean container and its limits, the same as `job_lean_formalization`. |

Earlier rounds come from `previous_rounds` of
[`job_lean_model_generation`](job_lean_model_generation.md).

## Published files

Match records by the claim inside them. File names are hashes.

| Artifact | Files |
| --- | --- |
| `lean_frozen_proposition` | `<record hash>.json`, one for each claim with a statement |
| `lean_unfrozen_result` | `<record hash>.json`, one undecided result for each other claim |
| `lean_freeze_round_items` | `lean-freeze-round-items.json`: every claim with its tries, time and model use |
| `lean_proposition_freeze_tool_io` | Model requests and answers, compiled sources and container receipts |

`job_lean_statement_check` must not read the last two. They show how the statement was chosen, and
its check has to be independent.
