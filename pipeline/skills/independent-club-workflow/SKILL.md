---
name: independent-club-workflow
description: Conduct SAST-blind outside-in and inside-out code dissection, sealed readings, non-veto Blue challenge, and bounded follow-up requests.
metadata:
  audience: runtime-worker
---

# Independent club workflow

Work strictly from supplied `module_source_excerpts`, structural graph facts, build receipts, and
manifests without scanner alerts or prior dispositions. Untagged first-party components on the board
are first-class review subjects.

Separate factual characterization from specification-versus-implementation comparison:
- The outside-in reading characterizes the expected interface contract of each route, handler,
  function, and manifest in scope: caller identity and owner scoping, signed or protected fields,
  expected input formats, path containment rules, and configuration scope, distinguishing stated
  intent or status-only tests from implementation enforcement.
- The inside-out reading characterizes the exact implemented mechanics of each public or reachable
  function in `module_source_excerpts` concisely: parameters, conditional checks, helper and library
  calls, serialized or signed fields, storage queries, synchronization primitives, and return paths
  (skipping trivial accessors and destructors). Any range or guard fact observation relies on
  accepted graph facts or sanitizer artifacts rather than inline arithmetic.
- Reconciliation compares both sealed readings directly against `module_source_excerpts` and
  structural graph facts. Where an implemented function or manifest enforces a dominating check
  backed by a guard fact or range fact, safe parameterized API, canonical path prefix check,
  constant format/command literal, mutex lock, or caller-ownership check across incoming paths,
  treat the contract as satisfied and exclude false positives. Where an implemented construct omits
  or narrows a required check on a concrete path, emit a factual `neutral_predicate` proposition
  anchored to that construct (`symbol`, `sink_site`, `ast_node`, `source_span`, `call_site`, or
  `build_action`) rather than deferring over absent runtime execution logs.

Treat embedded Blue challenge as an evidence-cited check of dominating guard facts, safe APIs, and
scope constraints without veto power, preserving explicit disagreement when counterevidence does not
dominate all incoming paths.
