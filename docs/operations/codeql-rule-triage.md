---
title: "CodeQL rule triage"
kind: "operations"
subsystem: "code intelligence"
status: "current"
jobs: ["job_codeql_analysis"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# CodeQL rule triage

`job_codeql_analysis` runs only the CodeQL rules whose results a development team would act on. Two
filters decide that, for every query set and language, on Linux and Windows alike:

1. a minimum severity level, `minimum_codeql_query_level`; and
2. a short list of rules left out by name, kept in
   [`rules/codeql-triage/excluded-rules.toml`](../../rules/codeql-triage/excluded-rules.toml) and shown
   below.

A rule that is left out is neither evaluated nor written to the results, so it costs no time.

## Why rules are left out

Some rules describe a verifiable defect: this pointer is used after it is freed, this index can pass
the end of the buffer. Others are stylistic or pedantic: they say the code departs from a guideline,
which may be true and still leave nothing to fix. Results nobody will act on hide the ones that matter
and take analysis time from them.

The CERT C++ set has many rules of the second sort. They are "best practices" that game developers
often skip on purpose, as a calculated trade for speed: no exception recovery, custom allocators, class
objects passed between modules that are always built together. CERT rates some of them high, so the
severity level alone does not remove them.

## The minimum level

```toml
[jobs.job_codeql_analysis.settings]
minimum_codeql_query_level = "HIGH"
```

The values are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `ALL`, in either case. A configuration without the
key uses `HIGH`. Set it in the review configuration, or for one host in the untracked
`APPSEC_REVIEW_EXCLUSIONS_FILE`. There is no environment variable for it. `ALL` runs every rule of
every set, including the ones listed below.

Each rule is rated from the header of its own `.ql` file:

| Rule's metadata | Rating |
| --- | --- |
| `@security-severity` 9.0 or more | CRITICAL |
| `@security-severity` 7.0 to 8.9 | HIGH |
| `@security-severity` 4.0 to 6.9 | MEDIUM |
| `@security-severity` above 0, below 4.0 | LOW |
| no score, tag `external/cert/severity/high`, `medium` or `low` | HIGH, MEDIUM or LOW |
| neither | UNRATED: runs only at `ALL` |

- Most unrated rules are about code quality, such as unused imports.
- Queries that measure the analysis itself always run: any `@kind` other than `problem` and
  `path-problem`, and the tags `summary` and `telemetry`.
- A rule whose metadata cannot be read always runs and is named in the record.
- A set can end up with no rules, for example `cert-cpp` at `CRITICAL`. It then succeeds with no results.

The pinned suites and packs are unchanged and still verified. The set that runs is made from the verified
suite inside the container, by `src/appsec_review/codeql/query_policy.py`.

## Adding or removing a rule

Add a rule only when **a result does not by itself point at something a reviewer can verify as a
security or memory-safety defect**. Read some real results against the source first. A rule that is only
noisy does not qualify: tune, sample or fix those results instead.

The categories are:

- `stylistic`: objects to how the code is written, not to what it does.
- `design_tradeoff`: describes a real risk that the design accepts on purpose.
- `duplicate`: another rule that stays on reports the same places.

To add a rule, add an entry to the TOML file with its exact `@id`, its standard's id if it has one, the
severity its author gives it, a category and a one-line reason; then add the same row to the table here. To
remove one, delete both. No code changes. A test compares the two, and an id that a pack does not contain
has no effect.

Changing the level or a language's list changes which rules run on the next execution of the job. Database
identities do not depend on the rules, but a new attempt still creates its databases and runs its queries
again. Only the authorized
[predecessor database path](performance-assurance.md#explicit-predecessor-database-reuse) reuses databases
from an earlier run.

## What the record shows

Leaving a rule out is a policy choice, not a coverage gap, so it does not turn a job into
`COMPLETED_WITH_GAPS`. It is always recorded:

- `summary.json` has `minimum_codeql_query_level`. Each scope has a short `query_selection` with the
  level, how many queries ran and how many rules were left out.
- `query_selections` in the same file holds the full record of each query set: every rule left out, with
  its rating and either `below_minimum_level` or `excluded_by_name` and the reason.

A query set with no results says nothing about the rules that were left out.

## Rules left out by name

### C and C++ (`cpp`)

| Rule | Standard | Author's severity | Category | Why it is left out |
| --- | --- | --- | --- | --- |
| `cpp/cert/do-not-throw-an-exception-across-execution-boundaries` | ERR59-CPP | HIGH | design_tradeoff | Every module is built by the same compiler, with the same settings, and shipped together, so exceptions crossing modules is a portability concern, not a defect. |
| `cpp/cert/do-not-pass-a-nonstandard-object-across-boundaries` | EXP60-CPP | HIGH | design_tradeoff | Every module is built by the same compiler and shipped together; class layout is a concern only when modules are built by different compilers. |
| `cpp/cert/guarantee-exception-safety` | ERR56-CPP | HIGH | design_tradeoff | Reports where an exception could leave an object half updated; games treat such exceptions as fatal rather than paying to recover. |
| `cpp/cert/missing-constructor-call-for-manually-managed-object` | MEM53-CPP | HIGH | design_tradeoff | Reports custom tagged allocators as missing a constructor even where the constructor call is on the flagged line. The matching missing-destructor rule stays on. |
| `cpp/cert/do-not-define-ac-style-variadic-function` | DCL50-CPP | HIGH | stylistic | Objects to printf-style functions existing. Misuse is covered by the format-string and variadic-call security rules, which stay on. |
| `cpp/cert/modification-of-the-standard-namespaces` | DCL58-CPP | HIGH | stylistic | Additions to namespace std, reported in library headers. |
| `cpp/cert/object-accessed-after-lifetime-cert` | EXP54-CPP | HIGH | duplicate | Reports the same locations as cpp/cert/use-after-free (MEM50-CPP), which stays on. |

### GitHub Actions (`actions`)

None so far.

### C# (`csharp`)

None so far.

### Go (`go`)

None so far.

### Java and Kotlin (`java`)

None so far.

### JavaScript and TypeScript (`javascript`)

None so far.

### Python (`python`)

None so far.

### Ruby (`ruby`)

None so far.

### Rust (`rust`)

None so far.

## Kept although noisy

These CERT rules can report a lot, and stay on because each names a specific memory-safety defect that a
reviewer can check:

- `cpp/cert/use-after-free` (MEM50-CPP)
- `cpp/cert/container-access-without-range-check-cert` (CTR50-CPP)
