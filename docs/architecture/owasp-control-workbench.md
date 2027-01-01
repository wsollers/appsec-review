---
title: "OWASP control-assessment workbench"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# OWASP control-assessment workbench

The workbench is a bounded, evidence-backed stage **before hunt/package assembly and red/blue
review**. It assesses named control subjects, not application compliance or customer safety.
The job is enabled by default (`settings.enabled = true`) in `assessment` mode across all shipped
profiles. Set `settings.enabled = false` to opt out before freezing a run. Assessment does not
authorize target execution.

## Placement and authority

In direct and Dagster graphs, accepted source, component, build and static-analysis producers feed
prioritization, code-graph indexing and security tagging before OWASP. The workbench uses the tag
cloud, classifications and graph context to route bounded work. They are **not control proof**.
There is no dependency from prioritization or tagging back to OWASP.

```mermaid
flowchart TD
  P[Accepted source / component / build / static evidence] --> R[Review prioritization]
  P --> G[Code graph]
  R --> G
  G --> T[Security tagging / tag cloud]
  R --> T
  P --> O[OWASP control assessment - enabled by default]
  R --> O
  G --> O
  T -->|bounded routing context, not proof| O
  O --> I[Review data indexing: PRECOMPUTED control_evidence]
  I --> A[Lead / hunt package assembly]
  A --> H[Hunt and red discovery]
  H --> B[Blue refutation / independent verifier]
  P -->|retrieve original evidence for each final predicate| B
```

Direct `start`/`resume`/`plan-resume` and Dagster select this chain when the jobs are enabled.
Direct `--force-from` accepts tagging or OWASP only when enabled; OWASP is enabled by
default but can be explicitly disabled. Both drivers derive review-job membership and ordering from
the typed contracts, including enabled CI/post-build producers; third-party sync remains standalone. See
[wave 1 operations](../operations/wave1-review.md).

## Catalog authority, completeness and licensing

`appsec-review.toml` pins each complete English catalog under `data/reference/owasp/catalogs/`:
canonical SHA-256, immutable upstream commit, version/ref and license. Independent reviewed
inventory and normalized-content pins in `owasp_workbench/acquisition.py` prevent an outer
configuration re-pin from blessing missing IDs, altered text or fabricated profile metadata.

| Catalog | Pinned version | Records | Role |
|---|---|---:|---|
| ASVS | 5.0.0 | 345 | Normative control authority |
| MASVS | 2.1.0 | 24 | Normative control authority |
| MASTG | 2.0.0 | 292 | Supporting test documents, including `tests-beta`; not controls |
| API Security Top 10 | 2023 | 10 | Risk/routing context only |
| Top 10 | 2025 | 10 | Risk/routing context only |

Acquisition records Git tree/blob membership, source hashes and complete ID inventories, plus
attribution, upstream license text and normalization/change notices (CC-BY-SA-4.0 as declared).
Preserve these when redistributing; the normalizer never replaces control text with model memory.
Acquisition is reproducible from the pinned upstream, not a claim that acceptance tests performed
a new live refresh. Qualification fixtures remain separate from the complete configured catalogs.

MASVS 2 removed upstream L1/L2 levels. The local `L1`/`L2` aliases both select all 24 controls;
they are not upstream profiles. ASVS uses its actual level selection. **Full catalog inventory
does not imply full assessment coverage.**

## Control-to-failure-mode reference

The operator's [`lookup_control_crosswalk`](../operations/retrieval-mcp.md) reads a
[versioned reference release](../../data/reference/owasp/crosswalk/asvs-5.0.0-r2/release.toml).
It is **not** an assessment job. One requirement can have several distinct failure modes and
CWEs; one mode can recur across requirements. There is no primary CWE. For example:

| ASVS 5.0.0 | Failure mode | Weakness |
|---|---|---|
| V8.2.1 | `FM-AUTHZ-ABSENT`: no authorization check | CWE-862 |
| V8.2.1 | `FM-AUTHZ-DECISION`: check uses the wrong permissions | CWE-863 |
| V8.2.2 | `FM-OBJECT-KEY`: a caller-controlled key selects another owner's record | CWE-639 |
| V16.3.2 | `FM-AUDIT-EVENT`: an audit event is absent | CWE-778 |
| V16.3.2 | `FM-AUDIT-DISCLOSURE`: the event records protected data | CWE-532 |
| V16.4.1 | `FM-AUDIT-INJECTION`: input changes the record structure | CWE-117 |
| V16.4.2 | `FM-AUDIT-TAMPERING`: permissions allow existing logs to be changed | CWE-732 |
| V16.4.2 | `FM-AUDIT-READ`: private logs are readable by unauthorized users | CWE-200 |

Both `can_fail_as` and `classified_as` are project-authored, not OWASP endorsements.
`related_attack_pattern` cites the CWE XML relationship, the corresponding CAPEC STIX
external reference, or both. `references_technique` requires a CAPEC `ATTACK` external
reference to an active Enterprise ATT&CK attack-pattern. For example, CWE-117 names
CAPEC-268 and CAPEC-268 references T1070. Neither V16.4.1 nor CWE-117 thereby maps
directly to T1070. CWE-778 has no supported onward edge here. These are associations
between catalog records, not evidence that any attack or control failure applies to a target.

![Audit logging crosswalk: ASVS requirements branch into failure modes and CWEs; selected upstream links continue through CAPEC to ATT&CK.](../assets/control-crosswalk.svg)

Read the two panels left to right, continuing at the **same CWE** between panels. For example,
the log-injection branch continues from CWE-117 through CAPEC-268 to T1070. The missing-event
branch stops at CWE-778. The [diagram generator](../../scripts/render-control-crosswalk.py)
checks the illustrated edges against the installed release; it neither requires nor depicts
a target review run.

Forward and reverse pages use the same paths in their original direction. Each result
includes the shortest control/mode/weakness path **or** one of its supported extensions;
short paths come first. `records` resolves each endpoint against `catalog_pins`. An edge's
`source_refs` name the record, field, and (for a list) value in that source. In `modes.tsv`,
the record key is `mode_id` and `controls` is a space-separated list of exact native IDs.

For example, one `results` entry from a lookup of either `V16.3.2` or `CWE-778` is:

```json
{"failure_mode_label":"Audit event missing","edges":[
  {"from":"V16.3.2","type":"can_fail_as","to":"FM-AUDIT-EVENT","basis":"project_judgment",
   "source_refs":["FM-AUDIT-EVENT.controls[V16.3.2]"]},
  {"from":"FM-AUDIT-EVENT","type":"classified_as","to":"CWE-778","basis":"project_judgment",
   "source_refs":["FM-AUDIT-EVENT.cwe"]}
]}
```

Release `asvs-5.0.0-r2` reviews all 345 requirements: **326 mapped**, including **77 with
multiple distinct CWEs**, and **19 reviewed with no supported mapping**. There are 417 distinct
control/CWE pairs through 239 named modes. Documentation gaps map to CWE-1059 when the
requirement is about technical documentation, not to a presumed implementation defect.
The release manifest groups the 19 omissions by reason; for example, a missing malware scan
does not prove that a file contains malware. All four dispositions remain supported:
`mapped`, `reviewed_no_supported_mapping`, `not_yet_reviewed`, and `required_catalog_unavailable`.
The last two have zero requirements in this revision. A missing release asset returns a
catalog gap; a hash mismatch is an integrity error. Revision 1 remains unchanged.

**Release maintenance.** Keep published directories immutable; make a new revision for
judgment changes or repins and select it with `crosswalk.RELEASE`, retaining mode IDs if their meaning stays the same. Maintain
`modes.tsv` and the explicit residual IDs in `release.toml`. Use the complete ASVS acquisition
and an existing MITRE sync snapshot matching all three source pins. No network refresh, job
or review run is part of preparation. From an editable checkout:

```sh
python scripts/prepare-control-crosswalk.py --mitre-snapshot /path/to/mitre/snapshots/sha256-...
```

The command reproduces `mitre.json` from the exact raw source bytes, checks inventory and
reverse-index agreement, and fails on drift. When preparing a **new** revision, use
`--write-projection`, record its two printed digests in the new manifest, then run the
read-only command above. The projection retains IDs, STIX locators and cited relationships,
not catalog prose. References to absent or retired endpoints are omitted rather than replaced;
the lookup needs only the shipped release and ASVS catalog, never the MITRE feed cache.

## Proof obligations and actual supported scope

`owasp-proof-obligations/4` implements reviewed static subject procedures for two source languages.
Each procedure names one control, one recogniser and the language it reads (`Procedure.language`);
`procedure_for(control, languages=...)` admits only the procedures whose language is among the
component's accepted source languages (`source_support.languages`), so a Python component is never
dispatched a C/C++ control and vice versa. Runtime procedures are language-independent. `V1.2.4` has one
procedure per language: in a component with both, each source file is read by the procedure of its own
language.

Python (`subject_selection.py`, AST sites):

| ASVS control | Recognized subject |
|---|---|
| `V1.2.4` | SQL call with a visible SQL template, direct or through one local assignment |
| `V6.2.1` | Password `len` comparison in bounded validation/registration functions |
| `V8.2.1` | Explicit function-level authorization over a literal implemented HTTP route |
| `V8.3.1` | Trusted-service authorization enforcement over a literal implemented HTTP route |

C and C++ (`c_subjects.py` recogniser families, `c_procedures.py` procedures; T-5013). The subject is
one complete function definition (or one type that holds an authenticated session) with the
recognised call lines and the input-entry lines inside it (`subject.sites`), so the worker sees the
entry and the sink of the same function. The scanner blanks comments, literals and preprocessor
lines, matches brace blocks and takes a block whose head ends in a parameter list as a function; it
needs no compiler at inference time, and accepted tree-sitter `function_definition` spans prioritise
the same subjects during discovery. Recognition is lexical (a call is a name followed by a
parenthesis); macro bodies, K&R definitions and unbalanced braces are named scanner gaps.

| Family | Recognised in a function | Controls |
|---|---|---|
| `c_input_entry/1` | `recv`/`read`/`fgets`/`fread`/`getenv`/`argv[...]` and the other input calls | `V1.3.3`, `V2.2.1` |
| `c_command_sink/1` | `popen`/`system`/`exec*`/`posix_spawn` and the Windows launches (`CreateProcess`, `ShellExecute`, `WinExec`, ...) | `V1.2.5` |
| `c_sql_execution/1` | SQL client calls (`sqlite3_exec`, `PQexec`, `mysql_query`, `SQLExecDirect`, ...), `executeQuery`/`executeUpdate`/`prepareStatement` on an object, `execute` on a statement object, and execution calls whose object or namespace names a database, unless the SQL text is constant | `V1.2.4` |
| `c_format_sink/1` | printf-family call whose format argument is not a literal | `V1.3.10` |
| `c_copy_sink/1` | `strcpy`/`strcat`/`sprintf`/`memcpy`/`memmove`-family copies | `V1.4.1` |
| `c_allocation_size/1` | `malloc`/`calloc`/`realloc`/`alloca`/`new[]` with a computed size | `V1.4.2` |
| `c_memory_release/1` | `free`/`delete` | `V1.4.3` |
| `c_file_path/1` | `fopen`/`open`/`realpath`/`stat`/`unlink`-family, their Microsoft forms (`_wfopen`, `_access`, `fopen_s`, ...) and `fstream` on a non-literal path. A name that is also an everyday word (`remove`, `access`, `open`, `rename`, ...) counts only when its scope and number of arguments fit the file function: the `std::remove` algorithm, a member call, a declaration, a variable and the project's own function of that name do not. What the text cannot settle stays a question | `V5.3.2` |
| `c_session_state/1` | functions that create, refresh, validate, expire or destroy an authenticated session, by their own name, a call they make or the session state they write or test; types that hold a session's lifetime or tie it to a user (`session_code.py`) | `V7.2.2`, `V7.2.3`, `V7.3.1`, `V7.3.2`, `V7.4.1` |
| `c_sign_in/1` | functions that sign a user in, take over the session token of a sign-in answer, or check a token, ticket, password or the credential of a new connection (`session_code.py`) | `V7.2.1`, `V7.2.4`, `V16.3.1` |
| `c_remote_request/1` | functions that act on a request or message of a remote sender (`request_code.py`) | `V8.2.1`, `V8.2.2`, `V8.3.1` |
| `c_login_check/1` | functions that decide who somebody is: a password or code check, a built-in account, a way around the sign-in, a user named by an identity provider, a ticket or token that is read or checked (`login_code.py`) | `V6.3.1`, `V6.3.2`, `V6.3.4`, `V6.8.1`, `V6.8.2` |
| `c_cryptography/1` | functions that protect something with cryptography, or turn a certificate check off (`crypto_code.py`) | `V11.2.1`, `V11.2.4`, `V11.3.1`, `V11.3.2`, `V11.3.3`, `V11.4.1`, `V11.4.2`, `V11.4.4`, `V11.5.1`, `V11.6.1`, `V12.3.2` |
| `c_log_sink/1` | `syslog`, `fprintf(stderr, ...)`, `std::cerr`, output calls in `log*`/`audit*` functions and calls to them (not `login`, `logout`, `logical` or `log2`) | `V16.2.1`, `V16.2.5`, `V16.4.1` |
| `c_error_path/1` | error returns (`-1`, `NULL`, `false`, `EXIT_FAILURE`), `exit`/`abort`, `throw`, `errno`/`perror` | `V16.3.4`, `V16.5.1`, `V16.5.3` |

The word session, token, ticket or cookie alone does not make a function a session subject. An id
getter, a telemetry or TLS session, a text tokenizer, an issue tracker's ticket and a function that only
takes a session parameter are not asked about; the record of a subject still lists such mentions under
`recognisers`, and they select nothing. A token, ticket or cookie needs an action such as issue, validate
or revoke, or sign-in evidence in the function. When a component has no session subject, the session
controls are `unsupported_missing_evidence`: nothing is dispatched, and the gap says that the control is not
assessed and that nothing is concluded about it. Recognition is lexical, so session code under names that
say nothing about sessions is missed.

Each session control asks only about the subjects that do what it is about: `V7.2.2` and `V7.2.3` about code
that creates a session or gives it a new identifier or token, `V7.3.1` and `V7.3.2` about code that renews,
looks up, validates or expires one, `V7.4.1` about code that ends one. A subject that does several is asked
about by each. An expiring function counts as both keeping and ending, and a type that ties a session to a
user as both creating and keeping, because such a type without a lifetime is what the timeout controls look
for. A control whose own kind is missing is not assessed, and its gap names the kind. Which functions are
selected as evidence does not depend on this split, so the counts of subjects left out by the evidence
limit are for session code as a whole.

Sign-in code has its own kind, so it does not have to look like session code to be asked about. `V7.2.4` is asked
about code that signs a user in, `V7.2.1` about code that checks a credential, `V16.3.1` about both. Code that only
uses a token it was given is neither: handing it on, putting it in a request header, or joining another service with
an existing session token. The session object of an HTTP client library is a connection, so a client of some web API
is not session code because it holds one, and neither are the sessions of telemetry, networking, lobbies or jobs.
For a service without an HTTP interface the chapters on authentication (V6) and self-contained tokens (V9) are not
admitted, so these three controls are the ones that cover its sign-in code.

The shared rule in `sql_execution.py` decides which C/C++ calls are SQL executions. A `V1.2.4` subject
also carries `subject.sites.query_lines`: the lines of the same function that declare, assign, extend or
format a variable of the query argument. A call with a visibly constant text and the argument-less
execution of a prepared statement are not listed as sites; that is a recognition limit, not an assessment.

Each question says whether its answer depends on the callers of the named code (`caller_dependence`, set per
control in `obligations.py`). `local` controls (injection sinks, copies, allocations, releases and logging) can be
decided from the named code when the answer is the same whatever the callers pass; a missing caller is then no
reason for `cannot_verify`. `callers` controls (trusted input, file paths, sessions, access checks, error handling)
need the callers, unless the named code itself makes the deciding check. An unresolved fact forces `cannot_verify`
only if it could change the answer. The request carries the rule text (`CALLER_RULES`) for the kinds it asks about,
and the reviewer reads the same text.

An admitted control with no procedure for the component's languages is
`unsupported_missing_evidence` with the reason "no reviewed versioned proof procedure for this
selected control: no C/C++ recogniser for this control" (or "no Python recogniser"); the other
controls of the admitted chapters (documentation, business-logic, upload and federated-session
controls) stay named that way rather than silent. These are narrow site recognizers and analyst
questions, not general injection/memory/session analyzers. Excerpts must be parseable (Python) or
scannable (C/C++), unredacted and materially complete for the named definition. A complete narrowed
site can retain its identity while omitted material remains explicit unresolved coverage.
Unsupported languages, unrecognized constructs and other controls stay named
`not_assessed`/unresolved work; a lexical match or documentation declaration cannot satisfy them.

T-146 selects complete original Python subjects rather than the first 120 lines of each file.
Supported sources precede unsupported files; accepted syntax/graph locations prioritize bounded
discovery. `max_discovery_files = 100000` and `max_discovery_bytes = 8388608` bound discovery per
component (files that a recorded build compiled are read past the byte bound), while the `copilot-prod-neon*`, `copilot-prod-hybrid` and `copilot-prod-opus-5.6` profiles raise
`max_source_lines = 800`, `max_queries = 24`, `max_evidence_per_component = 400`, and `max_subjects_per_control = 32` over
slimmed package context and right-sized Gemini slices, execute split request parts in parallel,
rescue timed-out Gemini batches onto `gpt-6.3-astra`, dispatch `validation` cells over a dynamic
work-stealing `deque`, review each batch as soon as its own first pass is done, and record
assessor/reviewer dissent only when the two roles hold opposing polarities. A Copilot request that the
model refuses goes to the [refusal fallback models](review-inference-and-guidance.md), not to the rescue model.
The existing source-line, evidence and subject limits still bound dispatched work.

`max_evidence_per_component` is shared between the kinds of place the recognisers look for, rarest kind first, and
within a kind between the files that were read, built code first and then in review-priority order: one subject per
file, then a second per file, until the cap is used. A control with at least one matching function in the component
therefore gets code before a common kind (error or logging calls, for example) gets more. Files that no
recorded build compiled get only what the others leave. The omitted count is reported per control. Each source record carries `build_membership`
(`compiled`, `not_compiled` or `unknown`), read from the build plan and trace summary that
`job_codeql_analysis` published. `not_compiled` needs a complete compiler list from every build; anything
else is `unknown` and keeps the earlier order. The label states what was built, never that code is safe or
that a control does not apply.

Nobody is asked about code that no reviewed build contains. Where the CodeQL database of every build that could
contain a file also has complete compiler records (command lines, and the text of every file the compiler read),
the evidence leaves out files that no build compiled or included, and functions the preprocessor switched off in
every build. Each is a counted gap that says "not in the reviewed builds": the code is unassessed, and a build that
was not recorded may contain it. In a function that is only partly switched off, the record lists its
`switched_off_lines`, the request marks those lines, and nothing recognised only there becomes a question. The
stored excerpt stays the original source. A file that is compiled by itself is judged by its own command lines only
while nothing includes it; a header that is compiled by itself and also included is judged by all of them. A condition
the records do not settle counts as compiled, and without usable records nothing is left out (`owasp_workbench/preprocessor.py`,
`jobs/job_owasp_control_assessment/recorded_builds.py`).

`max_subjects_per_control` is filled file by file in the
same way, so one large file cannot take the whole quota of a component. A source file belongs to every
Visual Studio project that lists it (`jobs/project_sources.py`); other files belong to the
components with the closest folder. A file that several components share is assessed under each of them, and
a file with neither is counted in a limitation. The
[job page](../operations/job_owasp_control_assessment.md) has the exact rules and says which of these limits a
host can raise in its local exclusions file.
Omitted files, subjects and outside lines remain explicit coverage limits, separate from a
clipped or redacted subject that cannot establish an obligation.

Within a file, functions that hold a sink, an entry point, a data-flow step or a scanner finding come first. Only
those records count as hints: a symbol covers its whole function, so symbols and syntax nodes would mark nearly
every function. The scan limit for these records is shared between all index parts, and a gap names the kinds and
the number of parts with unread records when the limit cuts something.

Complete short HTTP modules retain their policy context; a route function extracted from an
oversized module cannot establish external middleware/authorization prerequisites. Evidence
projection and obligation construction use the same configured evidence set, including settings
above the former hard-coded 100-reference cut. The binding and acceptance identities are
`owasp-evidence-binding/5` and `owasp-assessment-acceptance/5` (subject selection
`owasp-complete-source-subjects/2` carries the subject `language`); no runtime adapter is implied. See the [design and unit record](../tasks/2026-11-13-behavior-oriented-review.md).

At the transport seam, Python-local `WireCodec` (`src/appsec_review/inference/wire_codec.py`)
strips `retrieval_manifest` and component routing bloat (it keeps short `code_facts` lines), exposes obligation eligibility metadata,
compacts rows (`R*`), obligations (`O*`), shared/transcript evidence (`E*`), and expansion
identities (`X*`) across both `staged` and `direct` (`copilot-prod-hybrid`) flows, and
reconstitutes canonical IDs and typed citation envelopes before validator checks. The staged
validator binds both citation arrays to the role's assessed records for the
specific obligation before persisting a conclusion. It replaces only transport metadata,
not content, source scope or locator custody. The result rule is part of the reuse key:
receipts from the previous validator do not satisfy the new contract.

The `MASVS-NETWORK-1` obligation records what runtime evidence would require, but **has no accepted
runtime adapter**. It remains unsupported even with `dynamic_authorized = true`. Static TLS/HTTPS
strings and MASTG mappings are not runtime transport proof.

### Code that the first reading can't read

The scanner reads a C or C++ block by its head, the text between the last statement and the `{`. A head with something
unexpected in it, for example a macro without a semicolon before a `namespace`, used to lose the whole block and every
function in it without a word. With `handler_questions`, such a block is read a second time (`c_heads.py`): known kinds
of heads are searched from the end of the text back, and a `namespace`, `class` or `extern "C"` is entered. Functions
that only this reading finds are asked about as the question set `late-read`, in rows and batches of their own, with
the same procedures. The questions and batch ids that existed before don't change.

A block that still can't be read is a gap `not checked: <file> lines <first>-<last>`, and `coverage.source_not_read`
counts files, blocks and lines. Tables, enumerations and the bodies of macros are no such blocks. Code inside more than
64 nested blocks is not read and is named the same way. The time of the second reading grows with the size of the file
only, and without `handler_questions` it doesn't run.

### Handlers of remote messages

A server's most exposed functions are the handlers of messages that another machine sends. With `handler_questions`,
the job takes them from the program's own declaration instead of from names in the function (`message_lists.py`):

- a list of macro uses with one message class each, in which the macro's name says that the messages go to the server or
  can come from either side. A list counts only when at least three of its classes have a handler method;
- registrations that pass a message name or value and a function, when the function takes a sender or the call names a
  network. Tables such as `{OP_X, &Bank::Handle}`, assignments such as `handlers[OP_X] = &Bank::Handle`, and the `case`
  of an `OP_` or `CMSG_` value that calls one function count too, and so do methods that take a gRPC `ServerContext`.

A message class without a handler of its own runs the one of its base class. The base function gets the questions when
every class on the way is declared once, exactly one handler is found, and nothing suggests that the class has its own.
The name of a base class is looked up as C++ does it: from the namespace of the class outwards, then through `using`
and aliases of the same file. A `using` in another header counts only if the program has no second class of that name.
If two classes could be meant, or the name is a template parameter, an alias of something else than a plain class, or is
written in a file whose namespaces can't be told, the message stays "not checked".

Every declared handler gets the questions that fit what its code does (`handler_code.py`, `handler_procedures.py`), as
the question set `messages`:

| ASVS control | Asked about a handler that |
|---|---|
| `V2.2.1` | uses an amount, count, price or similar value: negative, zero, too large, a total that wraps, more than is there |
| `V2.2.3` | uses several related values: do they fit each other and what the server knows |
| `V2.3.1` | begins, continues or ends something, or whose message has a partner: a message without, before or twice after its partner |
| `V2.3.2` | uses a limit, budget, quota or waiting time |
| `V2.3.3` | takes in one place and gives in another: what stays when a step fails |
| `V2.3.4` | claims, reserves, buys or collects something that exists once |
| `V8.2.3` | takes several fields of an object from the sender |
| `V8.2.1`, `V8.2.2` | carries out an operation, or names an object, and is not asked by the older rules |
| `V16.5.3` | finds a broken rule, only logs it and goes on |

`V16.5.3` is also asked about the functions that a handler calls directly and about the function that takes the
handler's work out of a queue. That one is found by the named value that the handler puts in and a `case` or comparison
takes out. The record names the lines to look at first, the messages, their partners and the place of the declaration.
The questions say that another way to break the control counts as well.

What is not covered is said:

- A handler without a question is a gap `not checked: <function> (<file>:<lines>)` with the reason, for example that it
  changes nothing, that it is too long, or that its control was not chosen. `coverage.message_handlers` has the number of
  declared handlers, the number with a question, and the others by name.
- A declared message without a certain handler is a gap `not checked: message <name>, declared at <file>:<line>`. The gap
  says when the handler may be inherited, and from which classes, or when a macro seems to write it.
- Places that look like handlers of remote messages but don't say for certain which function runs are gaps too, by file
  and name: a lambda, a function that isn't found or isn't the only one of its name, a `case` that calls no single
  function, and a clear message list with fewer than three known handlers.
- Messages that go to a client, and functions registered for an event that nothing calls remote, are counted in the
  limitations.
- Only direct calls are searched for ignored rule breaks, one step deep; a name that several functions have is skipped.
- A check whose refusal depends on what the log function returns is no ignored rule break, and neither is one whose log
  call may end the function or the program, such as `LOG_FATAL` or `LOG_AND_RETURN`. The other handler questions show
  that code.

### Places that the network reaches come first

With `network_first`, the stores of `job_program_reachability` decide which batches are launched, and under a limit kept,
first (`network_order.py`): places with a shown way from the network, then with a possible way, then with a way from
other input, then unknown ones, and last the functions that no store has although every build has a usable store. A
declared handler counts as possible at least. Within a group the order is the one described in the
[validation step](../operations/job_owasp_control_assessment.md#validation). A batch counts by its nearest place.

A way that no store knows proves nothing. Such a place keeps its question, is asked later, and is never called
unreachable or safe. Without any store all places are unknown and the order stays as it was. The order changes no
request. `max_questions` limits the number of questions: the nearest ones stay, and every other one is recorded as
`not assessed: … this place is not checked`. `coverage.questions_beyond_limit` counts those per control and
`coverage.questions_by_reach` the asked and the unchecked ones per group.

### Reads must fit the next request

One turn may ask for many long excerpts. `owasp_workbench/read_budget.py` measures each turn's answers with the
same estimator and limit as the request check, for the assessor, the rescue model and the reviewer, in both flows:

- Answers that fit are added unchanged. When the model may still read again, a quarter of the free room is kept
  for later turns.
- A whole-file read that `max_source_lines` would cut is replaced by the lines the questions are about
  (`owasp_workbench/read_focus.py`): the asked function, the functions it calls, its callers, the types,
  declarations and macros it uses, then names seen in earlier reads. The start of the file is given only when the
  file names none of these. If the turn still does not fit, every whole-file read over 120 lines gets the same
  treatment. Lines that a cited record or an earlier turn already gave are not given again.
- For each such file the model gets a note with the file's length, the chosen lines and an outline of the other
  definitions near them. When it may read again, the note also says how to ask for a range: the same
  `source_identity` and `"locator": {"lines": [first, last]}`. The application fills in the path, hash and custody
  from the accepted record.
- If there is still too little room, the smaller answers stay whole and the others share the room that is left as shorter excerpts: whole
  lines, correct line numbers, marked truncated. An answer without room for a useful excerpt is not added.
- A notice in the same evidence list names every shortened and every missing read, and says whether the model can
  ask again (next turn, or for a narrower range) or whether no further read is possible. Reads that were not
  returned do not count against the model's remaining queries.
- Older evidence stays in the request, because later citations are checked against it.
- What the model asked for and never saw for lack of room is a limitation on each obligation of that request part,
  and the part records the number as `unread_sources`. A long file of which only chosen lines were given is named in
  a separate limitation that says so; it does not count as unread, because room was not the reason.
- One long file gives at most twice `max_source_lines` in chosen lines, no piece longer than one read. Of a longer
  function the beginning is given, of a longer caller the lines around the call.

A request part that is still too large is run again on the rescue model or, when there is none, in halves. If obligations
stay unanswered, the `input_budget` gap names the component, the control and those obligations, for the reviewer too.

Records are read once per process: `materialize_each` shares its answers between request parts and cells under a
64 MiB bound. The key holds everything that changes an answer. Custody checks, query counts and read receipts
still happen for every read.

### The reviewer is another model than the author

The assessor's rescue model is normally the reviewer's model. The review therefore looks at which model answered
each obligation: an answer from the reviewer's model is reviewed by the assessor's model, all others by the
reviewer's. The refusal fallback tries models that did not write the answer first. If the same model served both
sides anyway, the obligation is never `independently_assessed`: it stays `unresolved`, and a gap names the
component, the control and the model. A profile that configures one model for both roles can therefore not confirm
anything independently.

## Evidence custody, routing and worker trust

Input discovery walks bounded **accepted indices**, not the target tree during inference.
Component tag-cloud counts are distinct-subject lower bounds; missing tags are unknown, never
proof of absence. Classification (`component-classification/2`) reads the component's `target:*`
class and facet tags from the accepted `tags` index ([collation pass](collation-pass.md), T-5008);
the workbench has no classifier of its own. It retains confidence, citations (tag identities and
assignment ids) and coverage limitations. Tag discovery reads `tag_assignment` rows of the `tags`
index alone under `max_tag_records` (`routing_context`); priority and graph rows are a second,
separately capped context list (`graph_context`, see
[the shared context limits](#shared-limits-of-the-priority-and-graph-context)), so a large graph shard
cannot hide the class (run `2026-11-16-0005` lost `target:cli` that way). A component-level target or facet record the
cap drops is a **gap** ("target class not read: routing cap omitted tag records"), never a
limitation. A control family applies only to a component whose class admits it
(`applicability-rules/4`): ASVS fully for `target:web-api`, and for `target:network-service` (a
non-HTTP listener) only the transport-agnostic ASVS 5.0 chapters V1, V2, V5 to V8, V11, V12 and V16 (V1.4
holds the memory-safety controls, V6 authentication, V8 access control, V11 cryptography). The web-only chapters (V3, V4, V10 and V17) stay
`not_applicable` citing the class. The others (V9 and V13 to V15) can apply to such a program but have no
question for it, so they are `unsupported_missing_evidence`: missing coverage, not "not applicable". The
ledger verdict is `partially_applicable` with `admitted_chapters`. MASVS needs `target:mobile`; any
other class is a not-applicable ledger line, not a gap. A component whose accepted sources no
recogniser reads (Python and C/C++ are read; T-5013) gets `unsupported_missing_evidence` with the
reason "no supported source language for this component" on every admitted row. A component with
no class is `cannot_determine`, not N/A, and is not dispatched, unless its accepted records show that it
receives data over a network (a listener tag, or an entry point that the reviewed builds compile and that takes
remote input). Such a component is asked what a network service is asked, and keeps the gap that its class is
unresolved.

The C/C++ access control questions (V8.2.1, V8.2.2 and V8.3.1) are about functions that act on what another
machine sent (`request_code.py`, `c_remote_request/1`). Such a function has the sender in its hands, as a
parameter whose type or name says connection, session, client, peer or caller, or is the handler of a message or
request; and it changes something itself or hands the work to a function that does. No transport or framework is
named. Left out are answers and notices that a client receives, requests the program sends itself, and code that
only moves bytes. V8.2.1 asks about the operation, V8.2.2 about the object that the sender names, V8.3.1 about
values the sender claims (an owner, a price, a role). These records serve only the access control questions; the
evidence, batches and request text of other controls do not depend on them. They have bounds of their own: up to
256 functions per component beside `max_evidence_per_component`, and up to four times `max_subjects_per_control`
questions per control. A handler over these bounds or over the subject line limit is a counted gap.

The C/C++ questions on authentication (V6), cryptography (V11) and certificate checks (V12.3.2) work the same way,
each family with 256 functions of its own per component. A function is asked about a control only when it shows
the thing the control is about, so a control for which no function was found is not assessed, and says so:

- `login_code.py` looks for the decision about an identity. Signing in, session tokens and the logging of a sign-in
  are asked elsewhere (V7.2.1, V7.2.4, V16.3.1). V6.3.4 asks about a sign-in that names a way around the normal check.
- `crypto_code.py` knows the calls of widely used libraries and system interfaces. A checksum, a file hash, a random
  delay and a parser's token are left out. A random source counts only when a secret gets its value from it
  (V11.5.1), a comparison only when a secret is compared (V11.2.4, a level 3 control).
- A key written into the source is usually hidden by the secret redaction, and redacted source is no proof. Such a
  function gives no question here; the scanners for secrets report it.

Collation derives a class from what a component's own files do, so a library that only offers functions gets
none. `owasp_workbench/linked_classes.py` gives such a first-party library the classes of the programs that contain
it, from CMake, Make, Automake and Visual Studio build files and recorded build links, following library-to-library
links. Every inherited class is cited with its program and the build facts, under the basis `inherited`. Tools and
tests hand down only their own class, and nothing is inherited without a build fact. A library whose own class is
only `target:cli` (it reads arguments) gets the classes that take requests too. Code of a library is asked about once,
in the library, not again for each program.

A class also goes the other way, but only on proof (`owasp_workbench/service_classes.py`). A component is a
`target:network-service`, beside a class it already has, when

- its own code calls code that listens (basis `listening-call`, cited with each call and the listening line; see below);
- it is a program, it contains a library that listens, and recorded calls lead from the program's own code, tests left out, to the
  function that opens the socket (basis `linked-listener`, cited with the link, each call and the listening line); or
- one of its functions is declared to handle network messages (basis `message-handler`, only with `handler_questions`).

A link alone is not enough: a tool can use another part of the same library. Calls matched by name only do not count.
The search follows at most 12 calls. A program that links a listening library without such a proof keeps its class, and
a limitation names the program, the library and what is missing. So do calls through pointers, which the graph may not have.

**Calls of listening code** (`owasp_workbench/listening_calls.py`). A code base often has its own socket class, and its
servers only call a method of it. Programs that no reviewed build contains have no build links either. So this step starts
at every line of first-party code that listens, accepts or receives datagrams, and follows the calls of the code graph
upwards.

- A call counts when a compiler saw it, or the declared type of the object, the class written before the name or the own
  class decides where it leads. A free function counts only within one component. A method of the same name on another
  class is never reached.
- It goes at most two files away from the listening one: the socket class, a server class built on it, and its user.
  What starts a whole engine that also has a network part is not a server by that.
- A component also serves when its class derives from a server class, or from the class with which that server handles
  its connections, or when it hands the server one of its functions. A class that also opens connections is a plain
  socket class, and deriving from it says nothing.
- Test code, sockets of this machine and lines that every reviewed build switched off do not count. A file that the
  builds leave out counts only when they compile nothing of its component. A socket bound to the loopback address counts.
- Files that listen but belong to no component are named in a limitation, because nobody is asked about them. The
  target catalog makes a component of a listening program without a project file, so what is left is shared code that
  no component owns, a file in the top folder, or a program beyond the bound of 20.

A component without any class has a `class_gap` with the reason, and the published gaps list the components per reason:
it is empty (no fault), it has only build code or only code of other origin, no reader supports its language or finds
sockets in it (that needs C or C++), its network code only opens connections, what it does takes nothing from outside, or
there is no evidence. Its `detail` names the tags, the line or the kinds of files.

`scripts/compare-target-classes.py --run runs/<run-id> [--target <folder>] [--json]` derives the classes of a
finished run again and prints each component before and after, with the number of applicable controls. It reads the run,
writes nothing and calls no model. `--target` names the folder with the source when it is not where the run recorded it.
`--new-components` prints instead the components that a fresh run of the same source would get in addition.

### Shared limits of the priority and graph context

`graph_context` holds at most `max_evidence_per_component` records of a component, and all components together
read at most `max(4 ? components, 33)` times that many rows. Both limits are shared
(`_component_context` in `owasp_workbench/evidence.py`), so one large build or one frequent kind cannot use them up:

- **Kinds**, in this order: `entry_point`, `sink_site`, `dataflow_path`, `flow_summary` and `priority_item` with
  weight 4; then guard, range, review-flow, points-to, memory, tool and IR facts, every other kind together,
  `call_site` and `symbol` with weight 1. A kind gets its weighted part of the rows still to read, and what it
  leaves goes to the next. Each kind is read by its own index, never by passing over call sites.
- **Index parts**: the rows of a kind are taken from every graph and priority shard in turn.
- **Build scopes**: a component's records are taken in rounds. A round holds up to `weight` rows of each kind from
  each build scope. When the accepted compiler lists show which builds read the component's files, the rounds of
  the other listed builds come after theirs. A scope without a list of its own is not treated as another build.

Within a kind and scope the order is that of the stable record identities, so the result is deterministic, and any
prefix of the list keeps the mix. Limitations name what is left out: one line per component with the number of
records omitted ("at least" when unread rows remain), and one line with the kinds that have unread rows and in how
many index parts.

A package keeps the records near its evidence. When none is near, it keeps 32 records in the same mix. For
`copilot-sdk` profiles the wire request holds at most 24 of them per component, as `code_facts` lines
(`kind | path:line | label`) with a note that they are orientation and never evidence to cite; the
rest of the routing records stay off the wire. Other providers receive the records themselves.

Control roles are derived, not ingested: the upstream ASVS 5.0 JSON and MASVS Markdown carry no
component-role metadata, so the normalizer stores `component_roles: []` and the pinned
normalized-records hash forbids editing the catalogs. `standards.control_records` fills empty roles
from `ASVS_CHAPTER_ROLES` (`asvs-chapter-roles/1`, the `engine.COMPONENT_ROLES` vocabulary; `network`
is on every chapter a non-HTTP listener is admitted to) and the two mobile roles for MASVS, recording
`component_roles_basis` on each record. Roles route; they never decide an assessment. A control
whose chapter no map covers is `unsupported_missing_evidence` ("no control role is derivable for this
control"), never hidden as `not_applicable`. A failed or unlaunched validation cell leaves its rows
`cannot_verify` with the named gap, never a silent `not_assessed`.

Each package carries the evidence its obligations cite first, then other accepted records of the
component until a per-request byte budget (half the worker's `max_input_tokens`, four bytes per
token, shared by the batch's packages); every accepted record of the component stays reachable
through bounded expansion by identity (`expansion_identities`), and the omitted count is a package
limitation. For C/C++ questions the list also has the header that goes with an asked source file (or the source file
of an asked header) and the files of callers and called functions that were found but not sent, at most 8 files per
question. A file of the same name in another folder counts only if there are at most two. A row lists its files in
reading order: those of its questions, those around them, those of its other evidence, the rest. `expansion_paths`
names the first 24 of each row, also in the compact wire form, where a file is otherwise only an alias. Before this a package repeated the whole component evidence set, so a 12-row C/C++ batch
never fitted the input budget. The pinned guidance task names the obligation rule version while
the bounded request carries the actual rows and subjects, keeping the composed prompt under its
48 KiB bound. Packages pin both role bundles once; investigation verifies and loads those exact
pins. Published fingerprints include actual dispatched/reused role identities, not unused
package-time bundles. Applicable rows with no supported subject retain explicit non-dispatch
dispositions and unresolved results, without a worker-start event or a failed model batch. A row's
verification status is decided on its supported obligations: an unsupported coverage obligation is a
gap on the row, not a missing independent review. `select_profiles` records a
`reasons` list per family, and `deterministic_join` and the handoff publish a typed
`coverage_disposition` (`partial` while any row is unresolved) beside `terminal_status`. The TOML
`parser_versions` must equal the versions the code implements (`owasp_workbench/versions.py`); the
job refuses to start otherwise.

`owasp-request-assembly/2` applies a second bound to the fully assembled request, including
actual guidance, contracts and limits. It hoists shared evidence/component context per request
and common procedure fields across each row's obligations, not all procedure text across rows.
Oversized multi-row batches bisect recursively, and, with `whole_source_lookups`, a row is split by question before source the
assessor looked up is left out. An oversized singleton trims graph context,
nonclassifying routing context, shared limitations, source the assessor looked up (in a review) and uncited
evidence, in that order. Of the uncited evidence, callers and called checks that the code graph linked go last.
A list of more than 12 coverage gaps enters a request as a count per reason, plus the few gaps on the lines of an
asked function (`gap_counts.py`). The finding package and the row's published limitations keep every line. For
Copilot requests this changes nothing: their wire form never carried the gap lists.
Typed subjects/references remain; every trim or undispatched row records estimates, its limit
and a gap. Recovery of omitted evidence uses only that part's admitted bounded expansion.
Each part has its own turn/query budget and receipt; row completion and attempt counts do not
inherit an oversized sibling's result.

A supported question is never sent without its own cited source. The per-package byte bound of
`build_finding_packages` limits only linked caller/callee context, after the cited records, and no trim
tier removes a cited excerpt. A row with too much source is split by question, and each part carries
the records its own questions cite. If one question's source does not fit even alone, that question is
not sent and its siblings are. The row gets a gap that counts and names the questions left out and says
nothing is concluded about them; it reaches the job's gaps, and the row's completion stays `input_budget`.

Typed references bind run, target, component, build/environment, accepted producer/index membership,
content/file hashes, span and custody. The application re-resolves citations and binds them to the
named AST site. A decisive outcome still requires primary subject evidence in its supporting or
contradictory citation set. Additional C/C++ caller/callee references can supply prerequisite context
only when their identities are admitted by that package's evidence or bounded expansion set, their
scope matches the primary, and re-resolved complete source functions exhibit the direct named call.
Citation checks distinguish `subject_binding` from `prerequisite_binding`, retaining both original
references and the call line. This is source-call context, not a resolved executable call graph:
indirect/member dispatch, shadowed names, incompatible static linkage and unresolved definitions are
not admitted by this adapter. Member/qualification operators remain disqualifying across whitespace
or comments, and the original re-resolved qualified subject name cannot be replaced with a bare name
obtained by rescanning an inline excerpt outside its class.
Assumed semantics and requested prerequisites still prevent a decisive
outcome; Python authorization retains its complete-module prerequisite gate.

A V16.5.1 question about a function that hands out no data about an error, only a fixed status, is `not_applicable` whatever the
callers do.

The error-handling controls whose procedure asks what the callers do (`V16.3.4`, `V16.5.1`, `V16.5.3`) also
get direct callers from the accepted code graph (`call_context.py`). Two parts of it are searched. The call-site
facts of the builds hold the calls a compiler resolved, but in a large build only for the neighbourhood of the
findings. The merged graph (`alternate-cpg`) also holds the functions and calls read from the source text; its
lookups (`retrieval/cpg_callers.py`) go through the shard's own indexes and never scan it. The asked function is
matched by file hash, place and name, so methods, overloads and functions in unnamed namespaces are found. One
that the graph holds without a name, such as an operator, is matched by its exact place.

At most 3 calling functions and 16,000 bytes go with each question, established calls first; calls matched by
name only and indirect calls with more than 4 possible targets come last. Each has its own cited record, and `call_context.links` in the package ties it to its question as
`exact` or `possible`. A link is `exact` only if a compiler established the call and its one target. It is
`possible`, with the reason, when the call was read from the source text, when the graph matched it by name, when
an indirect call has several targets, when the call's place is approximate, or when the asked function was matched
by place only. An `exact` link can support a prerequisite; a `possible` one is only something to read, and neither
is ever the assessed subject.

`call_context.unknown` lists the questions without any linked caller, with the reason: the graph does not have the
function, has no call to it, or the callers are over the bound, in another component or without readable source.
This is missing information, not evidence that nothing calls the function. The graph leaves out a call from the
source text that more than 4 functions could be meant by, links a call through a base class only to that class, and
does not follow every pointer or macro. The same causes are counted in the job's gaps. The question is still asked.

The calls that no linked caller shows are listed one a line in a `call_sites` entry of `context`: place, calling function
and the statement around the call, with credentials hidden. The statement says what is passed and what is done with the
result, which often settles a question about a path or an error without the whole caller. A caller that passes its own
parameter on, or returns the result as it is, decides nothing itself, so its calls are listed as well (`toward` names the
asked function). Up to 8 calls of the asked function, 4 each of up to 3 such callers, and 3,000 bytes go with a question.
A known call whose source cannot be read is listed last, by its place alone. `recorded` counts the calls the graph knows
and `not_listed` those of them that neither the list nor a linked function shows. Calls matched by name only are counted in `by_name_only` and not listed. A
listed call is no evidence record, and what its function checks before the call is not shown; the package says so.

Questions of every other control get near functions within smaller bounds, to spare a round of asking for them. Up
to 3 functions that the asked one calls and 6,000 bytes, checks first, then functions that change something, then the
rest, but logging functions before all others for questions about logging. A function that many questions share is in
a request once; each question links to it. When `caller_dependence` is `callers`, up to 2 callers and 6,000 bytes go
with the question too. A caller that is not sent is counted and named as above. A called function that is not sent is not a gap, because the asked function shows the call.

Functions of the same component that the discovery itself matched by name join the package within its byte bound in
the same order: called checks, callers, called functions that change something, the rest. One that does not fit is
passed over and the next is tried.

The access control questions (V8.2.1, V8.2.2 and V8.3.1) get the same callers and also what the asked function
calls (`relation: callee`), because the check is often a call or two away. Up to 8 called functions and 28,000 bytes go
with a question, in this order:

1. In turns, one that checks or decides something (by its name, or because a condition of the asked function rests on
   it) and one that changes something.
2. What stands behind a function that only passes its work on: one with few statements and no loop, such as an
   interface that calls its implementation. `through` lists the functions on the way.
3. The checks that a check itself calls.
4. While there is room, up to 3 other called functions, first those that are called for what they do, then those whose
   value is used.

What the asked function calls comes from the [program stores](#callers-from-the-program-stores) first. The compiler resolved
the class and the overload of a direct call there, so its link is `exact`. The code graph mostly knows a called function by its
short name and is used where no store has the call. Calls matched by name only are not sent, so an ambiguous one never looks
established; if one step on the way is only possible, the end is `match: possible`. A call that can run more than 4 functions
sends none of them: an `open_calls` entry has its line, how it is made, how many functions it can run and some of their names.
A long function is sent as an excerpt in `context`. A name that the asked function
calls like a check and that the graph does not know is listed as `unfound`: it can be a macro or a function outside the
source. The labels and gap causes of the callers apply; the gaps are counted apart as `callee context`.
V6.3.1, V6.3.4 and V6.8.2 get callers and called functions in the same way, V11.3.2 and V11.5.1 callers only.

Some code helps to answer a question but cannot be its evidence, because a citation has to resolve inside the
request's own component. It is sent as plain lines in `context` (`side_context.py`), each entry with the questions it is
for: callers and called functions of another component, the head of a long caller with the lines around its call, macro
definitions, small logging helpers and logged objects. The answer names their path and lines in its rationale and still cites the asked
function. The bounds above count them too.

A logged object (`logged_object`) is what a log line passes on without showing what is in it: a member of the class, or
what a small function returns that only returns a member. For it, the package has the line that declares the member and
up to 16 lines that put values into it, from the files of its own class (`.Add...(`, `[...] =` and the like), with
credentials hidden. It says what an entry can hold, not that every line runs. Code outside those files that fills the
object is not searched, and the package says so.

What V16.2.5 counts as sensitive is written in its question (`static_limits`), after the standard: credentials and payment
data, which must not be logged, and session and access tokens, which may be logged only hashed or masked. Internal
identifiers, counts, positions, fixed text and names of the product's content are not. Personal data such as an account
name is no failure unless a rule of the product is shown, but it leaves the control open: the answer names it and is
`cannot_verify`, so that a person can decide. An agreed `satisfied` would be a fact for other jobs, which do not read the
rationale.

### Callers from the program stores

The code graph doesn't follow most calls through a base class or a function pointer. The stores of
[`job_program_reachability`](../operations/job_program_reachability.md) have many of them, for every build with a finished C++
database. `reachability/callers.py` reads them, and `call_context.py` puts them together with the callers from the graph, each
place once, within the same bounds.

- **How it is called.** `call` in a link, or the words in the brackets of a listed call, say `virtual`, `pointer`,
  `binary only`, `thread start` or `reference`. A plain call by name has no such word. `builds` names the builds that have the
  call, unless all have it.
- **What is established.** Only a call by name, or one that the linked program shows, is `exact`. A call through a base class or
  a pointer is always `possible`, also with a single known target and also when only the code graph has it, because other
  functions can run there too. A caller further up is no better established than the weakest call between it and the asked
  function. This holds for its link, its plain lines and its line in a list of calls.
- **What a possible caller can settle.** Nothing: the asked function can run without it. `satisfied` and `not_applicable` are not
  accepted when their rationale names such a caller, by its name or by its file and lines, unless an established call from the
  same function is known. Functions of one file that share a name are told apart by their class or their lines. A list of calls
  has names without a class, so an answer stays open if an established and a possible caller there have the same name.
  The answer becomes `cannot_verify` with a named gap (`owasp_workbench/relied_on.py`, for both models). `not_satisfied` stands, with
  the limitation that this way is not established. A name counts wherever it occurs as a word, so a caller called `check` can
  leave a question open that was decided without it; the other mistake would pass a control. The request asks the models to name
  a caller that the conclusion depends on in `assumptions`, which has the same effect, and one that it doesn't depend on only in
  `limitations`.
- **A pass with an unmet condition.** Both models are told that an answer that holds only when something unseen is true is
  `cannot_verify`, with the condition in `assumptions`. In practice they write it as a limitation of a pass, so
  `owasp_workbench/unmet_condition.py` also reads the limitations of `satisfied` and `not_applicable`: a size, count or index said to
  have no check, a check said to be unseen or not part of the shown code, something that is "relied on to" do its part, or a
  bound or check that the answer assumes, relies on, or makes a condition ("only if", "provided that") makes the answer
  `cannot_verify` with that limitation as the gap. The `rationale` is read for the same conditions, but not for a missing check
  alone: "no loop checks a count here" is how an answer explains that the question doesn't apply. That such a sentence plays the
  condition down counts for nothing ("outside the question", "the callers check it", "not needed", "met in line 3"): whether that is
  true can't be told from the words, so no wording turns such an answer back into a pass. Only plain wordings are found.
- **Callers without a name.** If every known caller is only possible, those two answers are also refused when their rationale
  speaks of callers at all ("the callers check it", "call site", "upstream", "dispatcher", "called by", "input route"), with a
  gap that has the word found. This also stops an answer that only says "returns the error to its caller". A rationale that rests on
  such callers in other words can't be recognized. [A pass that rests on callers](#a-pass-that-rests-on-callers) has more rules.
  For called functions there is no such rule about words, only the next one.
- **A possible called function in the reason.** What a possible caller can't settle, a called function that is only possible
  can't settle either: another one can run in its place. `satisfied` and `not_applicable` are refused when their rationale names
  one, or a function listed in `open_calls`, and no established call from the asked function leads there. `not_satisfied` stands
  with a limitation. A class name alone doesn't name the constructor. Without a store most called
  functions are only possible, so more answers stay open.
- **Citing a possible caller or called function.** `satisfied` and `not_applicable` can't cite one that is reached by an indirect
  call as a prerequisite, also when the source has what looks like a plain call. This also holds for an indirect call that only
  the code graph has. For `not_satisfied` it becomes a limitation, but the answer still has to cite the asked function itself.
- **A defect that also cites unrelated code.** If `not_satisfied` cites the asked function, and the only thing wrong with another
  citation is that no call between it and the asked function is known, the answer stands with a limitation that names that place.
  Otherwise one comparison with a sibling function would lose the defect. If the cited text has a call with the short name of the
  asked function, the answer stays `cannot_verify`, because that call may mean another function; a declaration is no call. The
  second model and the failure check still judge the answer. `satisfied` and `not_applicable` have no such exception.
- **Behind library code.** Often the direct caller is code whose source can't be shown, such as the library function that runs a
  stored lambda. The reader then goes up to the nearest functions with readable source, for example the dispatcher that picks
  a handler from a table. Such a caller has `toward` with the functions between and is always `possible`. It goes up at most 8 calls, stops where a
  function has more than 32 callers, and names at most 4. If there are more, it names none. Then, and when it stops at 200 callers
  of the asked function or at 8 calls, the line says that there can be more functions behind it than are named.
- **A way of the input.** `input_route` lists one known way of outside input to the asked function, a line for each function
  with its call of the next. Up to 2 functions further up go along as plain lines within 6,000 bytes, because a check is often
  made there. A way in which no call has a place is left out. A handler that is only reached through a table has no such entry.
- **Which come first.** Callers on that way, then those that input reaches, then established calls, then the others by number
  of targets, place and line. `not_listed` counts what is left out, a caller once for all builds and instances of a template.

A lookup ends after a fixed number of database steps, not after a time, so the same question gets the same package on every
machine. A lookup that ends early is a gap.

A missing call shows nothing: the first request never says that all callers are there or that there are none. The stores don't
hold file hashes, so a call is used only if the function at its place in the accepted source is the one that the store names.

The summary of the stores is an optional input. If a database has no store, or the job is off, the job has a gap that starts
with `caller context:`, and the questions are asked with the callers from the graph alone. The gaps that a store records about
itself are named in the same way, with a count per kind and build. The rules about possible callers, possible called functions
and lists of calls are part of a request that has some, also without a store. A package with none of them, such as one with only macros beside its
evidence, has none of these words. A part that is cut from a larger package keeps the rules of the
whole one, so it can have these words although its own questions have no such caller (T-5323). A recorded answer to a request
that has these words, or a `call_sites` entry, from before these rules isn't used again, and the question is paid for once more.

#### A pass that rests on callers

What one caller checks says nothing about the others. The package keeps, unsent, who calls each asked function and who calls
its established callers (`known_callers`, `owasp_workbench/known_callers.py`), with the lines of each caller and an answer to
the question if these are all. They are all (`complete`) only if

- each known call is made by name, and the lines around each can be shown,
- every build has a program store that can be used,
- no store says that it lacks calls of its program as a whole: it isn't declared complete, the producer cut calls, or there is
  code that belongs to no known function,
- no program store has a gap about the function, such as a file with compile errors, a call without a known target that may
  mean it, a library that can call it, an address that is taken while calls through unknown pointers exist, or a start from
  outside the program,
- no file that the analysis of a build couldn't read fully can name the function, and
- at least one call and a store with the function exist.

**Files that couldn't be read fully** (`caller_files_missing` in a store, `reachability/unread_files.py`). Such a file can
define a macro that nobody knows, and code that a compile error cost can use it. The macro has to write the name of the function
that it calls, so the text of the file is searched for that name, as a whole word, in comments and strings too. The text is the
one in the CodeQL database of that build; the source tree isn't read. For macros of the command lines, the recorded command lines
are searched.

| Result | Effect |
|---|---|
| the text has the name, or `##` in it can make the name | the list isn't complete, and the reason names the file |
| there is no text; the store says that another file is missing, or that a module is imported; or the function is called without its name (constructor, destructor, operator, conversion, `begin`, `end`, `get` and the functions of a coroutine) | the same, because nobody can tell |
| no such file of any build with the function has the name | the list can be complete, and the answer has a limitation with the number of files |

This search doesn't see a macro in such a file that calls the function by way of a macro in another file. What a
prebuilt library calls inside isn't counted but stays a limitation of the answer.
So `complete` means "nothing known speaks against it", not a proof.

If the rationale of `satisfied` or `not_applicable` names a known caller, or speaks of callers and cites one, it must name or
cite every one, and `complete` must hold; the same goes for the callers of a caller. If it speaks of callers without naming one, there may be
only one known and `complete` must hold. Otherwise the answer becomes `cannot_verify` with a gap that says how many callers are
missing or why there can be others. "Every call passes a constant" and "all entry points check it" are such words
too. "Returns it to the caller" and "the caller's buffer" aren't, unless the answer cites a caller or the words are about a check
that the caller makes or that is left to it ("the caller's permission check covers this", "caller-validated"). A plain word
such as `check` names one of several callers only with its class, quoted or with a bracket. `not_satisfied` can rest on a single
caller with an established call.

**The code of each caller must have been given.** A name isn't enough: each of these callers needs its code in what the answer
was made from, in the first request or in source that was read later. The whole function counts, or, for a long one, the
part around the call; if a caller calls twice, both calls. Text that was cut off or left out for lack of room doesn't count. If
only this is missing, the answer counts as open and the next follow-up round gives the code, at most 8 callers and 16,000
bytes. If it is still missing at the end, the answer is `cannot_verify`, and the gap names the callers. An answer that is kept from
an earlier round is held to what that round had. A receipt records this as `callers_given`. For an older receipt it is worked out
from the request and the recorded lookups; its answer isn't asked again, so it can become `cannot_verify` without a new round.

If `job_program_reachability` fails, this job and everything after it aren't started. That is intended, because later jobs
need the stores anyway. There is no cycle: that job needs only the target catalog, the build and the CodeQL databases.

### Macros and the builds that use them

A log line such as `REPORT_ERROR("...")` does not show whether time and place are added, and in one build the macro can
stand for nothing. Which definition a line gets depends on everything the compiler read before it. The application does
not work that out: a reading of the source that is not the compiler's own is wrong in too many ordinary cases.
`macros.py` lists the possible definitions instead, from what each build recorded: its command lines and every file it
read. Definitions count when a build that read the asked file also has them.

- The nearest come first: the asked file, a file it includes, the command line, a file behind an include, then the rest.
  Up to four different texts are sent, each with its place, its builds and the preprocessor conditions around it.
  `further_definitions` always says how many more there are.
- One definition alone is no proof that it is in force. `no_definition_found_in` names the builds that read the asked
  file and have no definition of the name, `no_include_found_in` the builds where no include was found that brings the
  definition into that file.
- `other_meaning` says whether the name is also declared as something else in the reviewed source, with the first
  place. That is a search of the text of all accepted C and C++ files, `.inc` files among them: for functions, pointers
  to functions, variables also in lists, types and enumerators. It does not know which declaration is visible at the
  asked line, it does not see what a macro declares, and it does not read files that are not accepted as source.
- So that no declaration was found is given in two ways. `none found` is only said when nothing can keep the macro away
  from the asked lines: every definition is without a condition and in the asked file above the first use, behind
  unconditional includes above it, or on the command line of every compiler run of that file, in every build that reads
  it, and nothing removes the name or may be missing from the list. Then the instructions do not let an answer be
  `cannot_verify` only because the use as a macro is not proven: a `LOG_X` that every build defines. In all other cases it
  says `only a hint: none found`, and the conclusion must also hold for an ordinary function or variable. A `#define` with
  an `#else` branch is such a case. That nothing was found is never a reason for `satisfied`.
- An include counts as certain only when the file lies beside the including file and is named in quotes, or when it is
  the only file with that path ending and no file outside of the target has the same name. Otherwise the build may have
  read another file, and what the include brings is only possible. Saving a macro and bringing it back (`push_macro`,
  `pop_macro`) counts like `#undef`: the definition may no longer be in force after it.
- The condition of an include guard is left out only when the guard covers the whole file and nothing else sets or
  removes its name. Every other condition is given.
- `list_may_be_incomplete` gives the reasons why a definition can be missing: a build without usable records, an
  included file that is not in the records, a file that cannot be read line by line, or a file no build read. The
  extractor stops at an include it cannot open. Where no compiler run stopped, a file that is included under a condition
  and is not in the records was therefore not read, and is no reason. An unconditional include of such a file still is.
- Text comes only from files accepted as reviewed source. For another file of the target only path and line are given,
  for a file outside of it only that it exists. Credentials are hidden before a long definition is cut.
- A macro that needs arguments is not listed for a name that has none.

The instructions of assessor and reviewer say what this allows: an answer may rest on a macro only if its conclusion
holds for every listed definition and none is missing, and only if it also holds when the name is no macro on that line,
unless the name has no other meaning or the compiler's record (below) settles it. Otherwise it is `cannot_verify` and
names what decides it.

Questions that ask about log lines get the macros of those lines, the macros these use, up to the functions they call
(first those that set the time or write), and short helpers with a logging name that the line calls. At most 6,000
characters go with a question; what does not fit is named without its text. Macros that are used through more than four
others, and those beyond the first 40 of a function, are named with `not_followed`. Other questions get macros only
through the missing-source step, which gives them in the same form: every definition with its conditions and builds, never
a line alone. For a macro that only a readable file shows, `list_may_be_incomplete` says that no build was asked. A macro
never removes a question.

Source that was looked up for the assessor and does not fit into the reviewer's request is named in the package's
limitations and in the gaps of the row. Continued lines are joined before credentials are hidden, so that a value on the
line after a backslash is hidden too; the excerpt keeps its number of lines. Of a long function only parts are sent; its
credentials are hidden in the whole text first, since one can begin on a line that is left out.

A constant that the missing-source step gives also names up to three other places in the reviewed source that define a
constant of that name (`also_defined_at`), and how many more there are (`further_places`).

#### What the compiler recorded

One source can say which definition a line uses: the record that a compiler front end made of the reviewed build. The
settings `macro_facts` and `macro_facts_sha256` name a file with such records; without them nothing below applies. It
has one JSON line per use (`appsec-review/macro-expansion/2`, no other version), with an entry per build: `expanded`, `no_invocation`,
`not_in_database` or `incomplete`, the hash of the source it was made from, whether it is `settled`, and per expansion
the definition, the macros used inside it and what the resulting code calls. `recorded_expansions.py` reads it.

Whether a use is settled for a build is the producer's judgement: `settled` is true or false, and `not_settled_because`
says why not. The job does not work it out again from other fields, and a file without `settled` is refused. Two reasons are accepted when
there is no other: `included_source_not_reviewed` says that the compiler read files whose source was not reviewed and that
the run's own settings explain each of them, `definition_source_not_reviewed` that a definition is in such a file. The item
then has `included_files`, a definition in such a file is named without its text and as left out of the review, and the
limitations count these uses. A missing file without such an explanation (`included_source_missing`) keeps the use
open, and so does a definition in left-out source whose text the record lacks. Such a use supports what the call does in
this build; it is never the only reason for `not_applicable` or `satisfied`.

A settled use counts only when the record was made from the reviewed text of the file and the build's own files have
that definition at that place. The text that is sent always comes from the reviewed source, not from the records.

The settled definitions go in an entry `macro_expansion` with their lines and builds. When every line is settled in every
reviewed build that reads the file, it replaces the possible definitions. Otherwise both are sent, `not_established`
names the builds and lines that are open with the reason, and the instructions ask for a conclusion that also holds for
each possible definition there. No record of a use is never presented as "nothing is logged". `expands_to_no_code` is
said only for a macro that is replaced by nothing or by the compiler's `__noop`, which does not run its arguments.

A line that the preprocessor left out of a build is another matter: there the producer has a positive record
(`not_compiled`, with the line of the condition), and never only silence. The item lists such lines per build under
`not_compiled` and no longer among the open ones. The other builds keep their own answer.

The settings `compiled_branches` and `compiled_branches_sha256` name a second file with such records for whole files
(`appsec-review/compiled-branches/1`, one JSON line per file and build with the left-out line ranges;
`compiled_branches.py`). Ranges that are not known, made from another text or of a header say nothing. A question
whose function lies completely in left-out ranges of every reviewed build is not asked and stays unresolved as
`not_compiled`. Each reviewed build needs its own record of the file, also one that did not read it; if one is missing,
the question is asked. A function that is left out in part, or only
in some builds, is asked with an entry `left_out_lines` that names the lines, the builds and the condition.

`calls` are the functions that the record names for the resulting code. Calls that it marks as never run
(`never_run_calls`, for example in `sizeof`) are not read as logging. A recorded call is no proof that something is
logged either: the call may not be reached, the called function can be empty, or another class's version can run (for
the names in `calls_virtual`, which repeats only calls that are shown and not marked as never run). The body of a
recorded call target is sent under the limits for log lines, found by its recorded name in the files around the macro.
A function that only the definition's text names is looked for too, so that a call the record lacks is not hidden; a
call that never runs leads to no function. Where the record does not know the code (`generated` is null, or a virtual call
is in none of its other lists), the request has no `calls`, and the instructions say that the code is not known.

When a use is not settled but the record names one definition, that definition is sent with a `limit` that gives the
producer's reason, without what the code calls, next to the possible definitions.
`tests/fixtures/codeql/macro_expansion_rows.json` holds rows made by the producer itself; a test makes them again where
the producer is present.

If no definition was recorded for a macro, the request is the same as without the file, so an answer that was paid for
with the same version of the application stays usable. The limitations of the job count the settled and open uses per build and reason.

### The same question in several components

A file can belong to several components, so the same function can meet the same control several times.
`owasp_workbench/repeats.py` asks such a question once and records the answer with every component. Two questions
are the same only when these are equal: the control and its profile, the obligation (function, procedure, scope), the
function's own source records, the linked callers and callees with what is said about them, and the component roles.
Identifiers that name the component itself are left out of the comparison. Routing and graph context, which the request
labels as not evidence, and the package's limitations are not compared.

With `wider_repeats`, the roles don't count either, and the question that is asked may show more linked source than its
copy, never less; only more source may answer what the copy calls unknown. The [handlers](#handlers-of-remote-messages)
and the functions that are found late always use this rule. For the other questions it takes copies out of requests, so
answers that an earlier attempt of the run paid for don't fit them anymore. Set it to `false` to keep those.

- The component that is shown the most source asks, then one that faces the network, then the one that may read the most
  files. A component that is only for tests asks only when no other one does. A copy whose component has other roles
  than the one that was asked names both in its limitations. The other obligations carry `not_asked` with the row they
  repeat, and leave the requests together with source that only they needed.
- At the join each copy gets the assessor's and the reviewer's answer. Its citations are read again for its own
  component and pass the same acceptance checks. One that this component cannot read is rejected, so the copy is
  `cannot_verify`.
- A row decided only by such answers has `execution_completion: reused` and no attempts of its own.
- When the question got no answer, the copies stay unresolved and name the row that was asked.
- The published row names the origin of each shared answer in `shared_answers` (its own obligation, the asked row and
  the asked obligation). A lead whose failed obligations all come from such answers is a duplicate of the lead of
  the asked row (`duplicate_of`): it is still reviewed for its own component, and it is one finding, not several.
  This is written after the last model call and changes no request.

An authentic but unrelated reference fails binding. Semantic predicate
entailment remains **analyst-assessed**, not an extractor-proven fact. Documents, declarations and
tags are context, not proof; downstream/self publications cannot serve as original upstream proof.
Secret literals are redacted without erasing security-relevant identifiers, by the shared
`review/secret_redaction.py` with short literals beside a credential name also hidden; a string or a single word that
`#define` or `-D` gives such a name counts as one. `L"x"`, `_T("x")`, `TEXT("x")` and a raw string are read as the
string in them. After `#define` a number, an expression, a constant or a name of several words stays readable, because
it is code. So does the name before `->member` or `<Type>(` in an assignment, unless it has more than two digits or
the form of a known key. Only the text an excerpt can show is read. Redaction, clipping,
ambiguity and omissions remain metadata and coverage gaps.

An optional first pass (`owasp_workbench/first_pass.py`, off by default) lets a cheaper model say, before the worker
is asked, which questions have nothing the control applies to in the source shown. It sends every function and
control once per call. Only one plain, reasoned `no` sets a question aside. Everything else goes to the worker:
`yes`, `unsure`, a missing, repeated or malformed answer, a failed call, and a question whose source is incomplete or
redacted. A question set aside is not an answer: it stays `cannot_verify` with the reason, its row stays partial, and
it is counted. How often the first pass misses a real problem has not been measured, so nothing enables it.

Controls can also be assessed by group (`owasp_workbench/control_groups.py`, every group in full by default). The
configuration lists the controls whose failure can realistically have only a low or medium result, judged from the
text of the control and not from the results of any target; every other control is high. A group may be asked in full,
by a fixed share, by a cheaper model or not at all. The share is drawn from the control and the function, so it does
not depend on the batch, the order or the component. Questions are left out when the packages are built, before
repeated questions are joined. They are recorded as not assessed and counted by control.

Assessment dispatches actual configured `Infer` requests over bounded packages. A separate fresh
**blinded reviewer** receives the original evidence and the source the worker looked up, never the worker's
answer or transcript (two exceptions, both below: a failure that one model found and then no longer stated, and one that two models found in an earlier attempt). Looked-up source is read again from the accepted files and sent as ordinary evidence, in the
order of the lookups (`looked_up.py`). With `whole_source_lookups`, each question has its own room, a third of the reviewer's input
limit, whatever else its batch asks, and a request that gets too large is split before any of this source is left out. Without it,
the questions of a batch share a quarter of the limit. What still doesn't fit is named in
the limitations and gaps with its place and question. The reviewer is not told what
the worker concluded from it, asked for in vain or cited.
Definitions, callers and the other code of the follow-up turns go with it, for the questions that they were given to.
It answers every obligation the worker judged `satisfied` or `not_satisfied`. Of those without a verdict it
answers the share set by `cannot_verify_review_share` (none by default); the others stay `cannot_verify` and
are counted as not reviewed.
With `failure_verifier_profile` set, one more model checks each obligation that the assessor calls `not_satisfied` with
an accepted citation, whatever the reviewer answered and also when it gave no answer, and no other (`failure_check.py`). It is a fresh request with its own cell id, the reviewer's evidence and contract, and it
is not told about any earlier answer. An obligation names one subject and one invariant and a citation must lie in that
subject, so both checks judge the same fault. The failure stays independently assessed only when this answer is
`not_satisfied` too. If the answer differs, or decides nothing, the obligation gets the gap "verifiers disagree" with
both reasons; if there is no answer, or it came from a model that is not independent of the first two, the gap is "only
one of two verifiers answered". In both cases the lead keeps the state `awaiting_independent_verification` and the row
is no verified control gap. `failure_check` on the obligation records the answer and the models; it is left out of the
index, so no later prompt shows it.
If the reviewer did not fail the obligation, or only on a model of the assessor's own maker, the second verifier decides, and it
must be of another maker than the assessor. So a verified failure always has the models of two makers behind it, and with an
unknown model of the assessor nobody counts as another maker. If it fails the obligation too, the failure is independently assessed; the
reviewer's reason stays in the row as a limitation and, where it passed the obligation, as a disagreement with
`settled`. If it does not, the obligation ends `cannot_verify` with the gap "failure claimed by one model" ("by one maker" if the
reviewer's model of the same maker failed it too; if a maker is not known, the gap says so) and gives a
lead in the state `assessor_only`; `coverage.failures_claimed_by_one_model` counts them.
`max_assessor_rounds` limits the worker's rounds in the direct flow;
the last round of either role, and the last stage of the staged flow, accepts only verdicts.
A `cannot_verify` answer of either role is not taken at once when it names a function, a file or the callers of
the asked function, and that source is in the files the request may read but was not sent (`missing_source.py`). The
application then reads it, at most six places, and asks for all verdicts again. Up to two such turns follow in the same
conversation, only while lookups are left; the second one is for what the new source leads to. They come on top of the
rounds, and after the last round they accept only verdicts. In the staged flow the check follows the assess stage and
happens once: the source is gathered and assessed again before the conclusion. If a follow-up fails, the newest valid
answer or assessment stands.
A follow-up request asks all questions of the part again, because its prefix, its key and its recorded answer would
otherwise change. The answer is not taken as a whole, though: `follow_up.py` merges it with the earlier one question by
question, by the same rule for both roles, every follow-up turn and the assess stage of the staged flow.

| Earlier answer | Later answer | What counts |
|---|---|---|
| `cannot_verify` | anything | the later one |
| anything | `not_satisfied` that passes acceptance | the later one |
| `not_satisfied` that passes acceptance | anything else, also a failure that doesn't pass | the failure, with a limitation that names the later outcome and its reason |
| `not_satisfied` that doesn't pass | anything else | the later one, with a limitation that names the failure |
| `satisfied` or `not_applicable` | `cannot_verify`, or a failure that doesn't pass | the later one, so the question is open: a pass that the model no longer supports never stays |
| `satisfied` | `not_applicable` | the later one |
| `not_applicable` | `satisfied` | `not_applicable`, with the limitation: only an open question can become satisfied |

An earlier failure is checked by the same acceptance as a final answer, for its question alone and against the source
read again from the accepted files. A conversation only adds source, so a citation from an earlier round is checked against what
that round had. The receipt names the kept answers in `answered_in_turn`, so each counts for the model that gave it.
A kept failure goes on like any other: to the reviewer, and to the failure check if both fail it. For such a question
only, their request holds both readings of the first model in a fixed order (`readings`), without saying which one is
its answer, and the rule that neither is evidence. This gives up some of the blinding, so that the point in
dispute is decided and not overlooked; every other question and request stays the same. If the reviewer denies the
failure, the question ends as `dissent`, not as a pass. A receipt that was merged by another rule is not used again; the
recorded answers of the same run are, so a restart merges them anew without paying for them.
Functions that established calls lead to from the asked one, up to three calls away and at most 80, are found first
(`called_functions` in the package; the request itself doesn't list them). Then all files that the request may read are
searched, the asked function's own file first. The class that the answer gives with a name counts: a function of the
same name in another class is read only if there is no better match. What was read this way can be cited like other source.

#### Looking in the whole source

What this part describes needs `whole_source_lookups`, which is [off by default](../operations/job_owasp_control_assessment.md#resume-and-invalidation), except the rules about what a pass may rest on: these always hold. Without the
setting, only the listed files, the headers that the asked file includes and the sources beside them are searched, known callers
are given only to an answer that speaks of callers, at most six definitions with 6,000 characters are sent, and nothing is said about
queued work, released members or switches. Every request is then the same as before the setting existed.

What none of these files has is looked for by its name in every accepted file of the reviewed source, whatever component it
belongs to (`whole_source.py`, `named_code.py`). The entry (`named_code`) says how the definition was found:

| `found_as` | Meaning | Can a pass rest on it? |
|---|---|---|
| `named` | the only one in the class that the answer gave | yes |
| `only_definition` | the only one with this name | yes |
| `in_base_class` | the one in a base of that class | yes |
| `one_of_several` | one of `one_of` that can be meant; `other_places` names the rest | no, also not if all of them were given: `possible` |
| `declared` | a declaration without its body | not if it is a function |

If the class or namespace found is another one than the answer wrote, the entry has the written name in `looked_for` and is
`possible`. At most twelve names are looked for; `not_looked_for` lists the others.

`limitations` says that a name was "looked for in the whole reviewed source and not defined there" only if that is so. It isn't
said if a file couldn't be read, the word is in a file whose language isn't parsed, a macro gets or defines the name, another part of
the source defines it, or more than 16 files seem to define it. A name that is there only in a form that the search doesn't
understand (pasted together by a macro, a parameter list in the old style, a name in brackets, `using lib::Name`) is "used in the
reviewed source in a form not understood". Line ends don't change the result, and files in
UTF-16 are searched too.
If the open answer speaks of callers, a call site, a dispatcher or what is upstream, or the function has at most three known
callers, the turn gives the code of the known callers that it had not (at most 8 and 16,000 characters, a long one around its call) and a `known_callers` list with `complete`, the
reasons why there can be others, and which code is `not given`. If all of these were shown, the callers of the callers come next.
A dispatcher that runs many asked functions through a table is given once, marked `possible`, with all of them in `asked`. A
known caller with an established call can also be cited when a lookup read it. The files are searched for calls of the asked name
only if no caller is known, because a common name also finds calls of other functions.
The same extra turn gives definitions of what the answer names as missing even if no listed file has them: a macro, a
constant, the size of an array, a type or a function, from the headers the asked file includes and the sources beside
them, or from anywhere in the reviewed source as above. At most ten and 16,000 characters are sent, small ones first. The
others are named in `also_not_shown` with their place and size, also if only one was found and it is too long. That one of several
definitions is only possible is decided before this limit, so one left out does not make the other certain. A file that can define
the name but can't be read is named there too. All of these are plain lines and cannot be cited. A header with one source per platform gives the one
a reviewed build read. The first request of a question does not change.

Three more things are given in such a turn, and only for C and C++:

- **What handles queued work** (`queued.py`). A function that puts a request into a queue ends before the work is done, so
  no call leads to the code that does it. If the open answer speaks of later work, the source is searched for what links the two:
  a `case` for the constant that the function puts into the request, a function whose address it hands on, or the override of
  an object that it makes. At most four places are given, and `not_shown` names the others that were found and what was not
  looked for, for example a constant that more than 16 files handle. `constant` is written as at the `case`; if the function writes it
  otherwise, `put_away_as` has that form. None of these is a call, so each is marked `possible`: it can support a failure, but
  no pass.
- **Where a released member is used** (`member_uses.py`). If the function releases a member of its class, the turn gives the
  member's declaration, the copy constructor and assignments that the class writes out, and the other uses of the member: for at
  most three members, 24 files and 40 lines each. Only uses in a closed list of forms surely keep no copy of the pointer: it is
  compared or tested, or what it points to is set or compared. They are counted (`plain_uses`). A release is listed as one. Every
  other use is listed with its place, also one in a macro and one that only reads a field or an element. `all_uses` is always false:
  a copy of the whole object has the pointer too, and it doesn't name the member. Lines in brackets at the end of the entry name
  what was not looked for or is left out, for example that the class doesn't delete both of its copies, or that a macro can paste the
  name together. The class is found by the place of the declaration. If that place is in a template, in a union or structure without a
  name, or in a class whose end isn't found, the entry says that its class isn't read.
- **Switches** (`switches.py`). See [answers that depend on a switch](#answers-that-depend-on-a-switch).

**Whether such code can carry a pass is said by its entry, not by the answer** (`open_entries.py`). The rule reads no sentence
for its meaning: what a model says about uncertain code can't make it certain. `satisfied` and `not_applicable` become
`cannot_verify`, with a gap that names the entry, in these cases:

| The question was given | Gap begins with |
|---|---|
| code marked `possible` or `ambiguous` | `code for this question was only given as possibly what is meant` |
| code that is cut, left out for lack of room, or a declared function without its body; a macro of which a definition is missing, cut, only noted or not established, unless the compiler recorded that it stands for nothing or that no build has its line | `code for this question was not given in full` |
| what can handle queued work | `what can work later on what the function puts away was only found as possible` |
| uses of a released member | `not every use of the released member is known to keep no copy of it` |
| a switch, and the answer doesn't say with the fixed sentence that it depends on this one | `the code depends on a switch, and the answer does not say so` |

It doesn't matter if the answer names the code: "the helper rejects it" rests on it too. An entry counts for every question about the
function it was given for. So one uncertain entry keeps all of them open. This is strict on purpose: some right passes stay open.
Callers have [rules of their own](#a-pass-that-rests-on-callers).

#### Answers that depend on a switch

Some code is right only while a build option or a runtime setting has the value it is shipped with. That is no failure, and to
call it a pass would hide the switch. If an open answer speaks of a switch, a deciding line of the shown code uses it, and the
whole source defines it exactly once, the follow-up turn gives that definition: at most three, the others are only named. The model may then answer
`satisfied` with the fixed limitation `Holds only while NAME is as shipped.`

- If both models say so with that sentence and nothing else is missing, the question gets `final_outcome` and `disposition`
  `depends_on_switch`, and the field `depends_on_switch` has the names.
- It is **not a pass anywhere**. The row stays `cannot_verify` with a gap that says why, its coverage is partial, and
  `coverage.questions_that_depend_on_a_switch` counts it. The index does not project it as control evidence, the threat model does
  not take the control as met, and there is no lead.
- An answer that names a switch whose definition it was not given, or that ties its result to a value, a default or a kind of
  build in any other words than the sentence ("as shipped", "only in shipping builds", "when `WITH_LIMITS` is 1"), stays
  `cannot_verify`. So does one about a plain global variable, which anything can change, or an option that only build files set.
Models propose; application validation and deterministic joins derive states. Assumptions,
evidence requests, dissent, counterevidence, hypotheses and limitations remain in the publication.
Malformed scalar identifiers, outcomes, hypothesis fields, citations and retrieval locators are
validated inside the existing model-output retry boundary. Per-turn retrieval request bounds
(`min_requests_per_turn`, `max_requests_per_turn`) and final-turn text, list, citation and
hypothesis ceilings are configured in `[jobs.job_owasp_control_assessment.settings]` (inheriting
from `[turn_limits]` when omitted) and disclosed in the prompt `contract`, `capability_limits`,
`remaining_budget` and `Capability & Artifact Cards` so no invisible post-call threshold is
enforced against the model. Exhausted retries preserve the original
validation reason as a row gap rather than throwing away earlier batches in the cell.

- `not_satisfied` is a scoped adverse assessment, **not an exploitable vulnerability**.
- Every obligation judged `not_satisfied` gives a lead. When the worker wrote no hypothesis for that code, the
  obligation's rationale is the mechanism and its contradicting citations are the locations; a hypothesis for the
  same place is not doubled. A lead without an independent confirmation keeps the state
  `awaiting_independent_verification`.
- When the worker judged an obligation `satisfied` and the independent reviewer judged it `not_satisfied`, the row
  stays `cannot_verify` and also gives a lead in the state `disputed`. Its text says who passed and who failed it,
  and its locations are the reviewer's citations. A disputed lead is not a verified control gap.
- A limitation can report another flaw of the same function that the question didn't ask about, for example a leak beside a
  bounds question. It is kept with the answer in `other_flaws` (`other_flaws.py`). Bounds, arithmetic, use after release, access and
  input flaws also give one finding of their own per question. Its text starts with "To be checked", it has no CWE and its
  row is `cannot_verify`: nobody checked it, so it is no verified control gap and doesn't change the answer.
  `besides_the_question_observation_count` counts these findings. An answer `satisfied` or `not_applicable` isn't accepted if a
  limitation speaks of the kind of flaw that the control asks about, whatever it says of it: "not a buffer overflow", "cannot
  overflow" and "in another function" are the words of the model whose pass is judged. It isn't accepted either if a limitation
  speaks of one of those other flaws without setting it apart from the question, because the flaw would otherwise be lost. A
  flaw that the text places in another function is only kept as a note.
- When the worker answered `cannot_verify` and the independent reviewer judged the obligation `not_satisfied`, the
  row also stays `cannot_verify` and gives a lead in the state `reviewer_only`, with `dispute.reason`
  `reviewer_only`. Its text says that only the reviewer found it and the assessor could not verify it. The
  reviewer's citations pass the same checks, and the row is neither a disagreement nor a verified control gap.
  It has no special priority: it is scored like any other lead. It can only occur for an obligation that
  `cannot_verify_review_share` selects for review.
  The index makes the same lead from the saved obligations of an attempt that did not record the observation, so
  such an attempt needs a rerun from `job_review_data_indexing`, not a new assessment.
- When only the assessor failed an obligation, and `failure_verifier_profile` is set but that model did not confirm it
  either, the row stays `cannot_verify` and gives a lead in the state `assessor_only`, with `dispute.reason`
  `assessor_only` and the assessor's citations. It is no verified control gap.
- A failed row in the control-gap projection takes its spans from its failing obligations, the confirmed ones when
  there are any: contradicting citations first, then what else was cited for them. Code cited only for a satisfied
  obligation is left out. `mechanisms` holds the
  failing rationale; `cwe_ids` stays empty unless the evidence or the control names one.
- `satisfied` is scoped counterevidence, **not component safety**.
- `not_applicable` as a control status says that every question of the row names code that the question does not fit,
  for example a file-path question about a function that only removes an item from a list. It needs a cited reason on
  the named code and the same answer from the independent reviewer; without either it is `cannot_verify`. A failed
  answer of the reviewer gives a `disputed` lead with `dispute.reason` `assessor_not_applicable`. It is not a pass, not
  a failure and no evidence of a defect: a row where some questions do not apply and the others are satisfied stays
  `cannot_verify` with a gap that says so. `coverage.not_applicable_rows` and `coverage.questions_that_do_not_apply`
  count it apart from `assessed_rows`.
  Where one model says `satisfied` and the other `not_applicable`, neither saw a fault: the question gets
  `final_outcome` and `disposition` `no_failure_found`, with both answers kept beside it, and
  `coverage.questions_without_a_failure_found` counts it. It is no dispute and gives no lead, and it is no pass either: the
  row stays `cannot_verify` with a gap that says why, and the threat model takes a control as met only where both said
  `satisfied`. The join decides this from the answers, so it also holds for answers of an earlier attempt that are used
  again. The index does not project such a row as control evidence. This status is
  about the code; the row's `applicability` is about the component.
- A failure that both models agreed on in an earlier attempt of the run doesn't disappear without a word
  (`earlier_failures.py`, for every control). It is looked up in the finished attempts of this job. If the function and the
  snapshot are the same and this attempt has no agreed answer, or didn't ask the question, the row gets a gap with the
  earlier attempt, the function and "failed, both models agreed". If both models now agree on another answer, a limitation says
  so. If the question failed again, or its code changed, nothing is added. No lead is made from the older one. `coverage.earlier_failures` lists both kinds: `without_agreed_answer_now` and
  `decided_otherwise`. A finished attempt that can't be read is a gap of the job.
  With `failure_verifier_profile` set, such a question goes to the reviewer and to the second verifier even if the
  assessor now passes it, leaves it open or gave no answer, or the first pass set it aside. Without an answer of the assessor it
  stays `cannot_verify`, whatever those two say. Their request holds the earlier reason and the places that it cited as
  `earlier_finding`, with the rule that it is no evidence and may be wrong, and the cited source is looked up for them.
  The assessor's request never holds it, and if the assessor fails the question again, the others are asked without it.
  The earlier failure is gone only if both decide against it with accepted citations and are models of different makers;
  a limitation says so, and later attempts don't ask about it again. Otherwise the question ends `cannot_verify` with the
  gap "failed earlier, not settled now" and all three answers. `earlier_failure` on the obligation records this.
- Unsupported/`not_assessed`, failed work and `cannot_verify` are unresolved coverage, not control
  failures or clean results.
- Even High/Critical or ship-blocking hypotheses remain provisional or awaiting independent
  verification; OWASP does not promote final claims.

Qualification is an explicit synthetic mode with both worker and reviewer inference disabled.
Its results are visibly qualification-only and never production-eligible. Merely placing
`data/inputs/owasp-workbench.json` in a run does not select qualification; assessment rejects it.
Synthetic adverse qualification rows need no accepted target manifest: they publish their fixture
result with zero assessed target controls and an empty production control-gap projection.

## Publication, downstream use and resumability

Four configured worker cells receive deterministic batch partitions across the `owasp_validator` pool, followed
by independent review, exactly-once join and immutable publication. Under Dagster the four cells work through the
batches of all of them, largest first, each in its own process and as far as the machine has room. A batch that a cell
has taken is never passed on, so a cell takes another one only while it has fewer than `12` open and less than a
quarter of the questions. For its first minute it divides by the four planned cells, then by the cells that really
work, so that a cell that never starts or dies holds nothing back: one cell alone keeps up to `24` batches open
(`MAX_OPEN_BATCHES`), and the batches of a cell that is gone are done by the others. The threads of an open batch only
plan request parts and wait; the number of parts sent at once follows the
[shared model-call capacity](../operations/job-tuning.md#how-many-calls-and-workers-run-at-once): it grows while
calls succeed and drops when a provider refuses, and a refused part is sent again by the dispatcher, not lost.
A cell also starts the independent review of a batch when that batch's first pass is done, behind the first
passes still waiting for the same model. The reviewer reads the original evidence and never the first answer, so
the order changes nothing in its request. The verification cells pick up these reviews from the attempt's
verification spool, accept one only for exactly the first pass they have, and do what is missing themselves.
All threads of a cell worker share two C heaps, so memory that one part frees serves the next one. The parsed subjects
of source files are kept for at most 128 MiB of source; a file dropped from there is parsed again, with the same result.
Results are ordered by row, never by completion. Every selected control ×
component row must occur exactly once; a missing, duplicate or unexpected row blocks the join.
A failed cell retains named gaps without erasing successful siblings.
After request splitting, each model attempt records its part and row membership. Row dispatch and
review-attempt counts include only newly dispatched calls for that row, never an oversized sibling,
pre-dispatch rejection or cached reuse. Partial adverse obligation coverage counts as unresolved,
even when the scoped adverse verdict remains useful. Input and classification gaps survive the join
and final coverage/status publication, including first-party exclusions and omitted classification
tags when every retained class produces only N/A rows. Deliberate N/A without such gaps stays complete.

The accepted manifest joins `standards`, `component-classification`, `applicability`,
`validation-work`, `finding-package` and `control-result` shards. It records assessment mode,
accepted upstream manifest, immutable configuration identity and `assessment_bounds`, including
the resolved `max_source_lines` used when later projections re-resolve citations.
The OWASP source view is an application-owned `IndexSelection`, derived alongside explicit input
requirements in the job's dataset module. It narrows producer/index identities without granting
access. The original manifest hash is preserved separately from the view identity; ancestry
envelopes/descriptors are authenticated without opening obsolete payloads. Selected payloads and
generated/binary backing dependencies retain exact admitted-owner and byte checks, and relations
must close over selected, admitted endpoints. Selected verification, query and retained `AcceptedScope.store` opens isolate their
digest/admission state from full or other-view caches; cursor identities also bind the view.
Entity, relation, coverage and entity-ID iteration rechecks the current claim and backing bytes
when opening a selected shard. A retained store carries the view, not its creator's permissions.
Unselected stores retain their existing behavior.
Selected payload validation is shared by ROOT verification and every later open. Named index
publications and receipt-backed shared shards revalidate their exact publication and recursive
producer receipts. `storage.shared.receipt_read_scope` admits dependencies before payload I/O
and before receipt memo/admission shortcuts; it never turns availability into permission.
The common selected verifier also checks declared row counts, so scope construction does not
repeat that same verification through a second opener.
Derived checkpoint objects are recognized through the authenticated producer's declaration and
validated against the exact selected shard, not through a file suffix or a payload's claimed label.
Indexed-payload paths and content hashes are both excluded from control metadata, including
alternate-path aliases. Selected metadata reads require an exact nonnegative integer size matching
the safe regular file before allocation, stream in the existing storage hashing block size, and
reject growth, replacement or custody changes rather than returning truncated bytes.
Named control discovery authenticates identity before hashing or opening the lookup path:
bindings use the existing canonical binding document and admitted object identity; request
identities are reconstructed with the publication serializer from an accepted producer receipt
reference. Looking up those producer references is a declared handoff read, never a citation.
Control references returned by verified publication may also be retained; subsequent opens still
revalidate bytes, provenance and current grants. A fresh unit's consumer receipt can be reconstructed
using the same receipt builder as publication when one authenticated producing request identifies
its origin. Unknown or ambiguous identities are refused before opening the consumer slot, not
recovered by hashing it. No publication fields change, and unfiltered verification retains its
existing discovery behavior.
Explicitly selected/admitted custody-only index dependencies contribute to integrity checks and
read receipts without entering the query surface. Unknown or excluded dependencies fail closed.

Bounded application lookups retain the existing authoritative-index preference and fall back only
when that index supplies no admissible original record. Retained record data is byte-pinned:
reuse reopens every searched shard through the current grant/receipt/custody checks. Parsed paths
and named receipt identities may be retained, but filesystem state and read permissions are not.
Unsupported, undispatched batches do not construct an unused resolver. Supported work still
requires accepted evidence resolution before inference; independent reviews share only the
unit's accepted-source resolver and the locations the assessor read, never its conclusions or transcript.

Attempted or reused, subject-bound results become PRECOMPUTED `control_evidence`, then provisional `owasp_control` leads and
lead/hunt packages. Deep custody and obligations stay lossless in the hash-pinned workbench
authority rather than being corrupted by depth-limited index summaries. Consumers re-open that
authority and re-resolve original refs, preserving proof scope, counterevidence, dissent and gaps.
A failure without a function has a component-level lead, which does not invent a source line. Every PRECOMPUTED interpretation is
**indirect for every final predicate**; a naked source-file identity alone is also not a direct
predicate fact. Red/blue/verifier claims must retrieve underlying evidence and establish their own
predicates. Duplicate underlying sources do not multiply rank or corroboration.
Unassessed, unsupported and subjectless rows remain in the workbench coverage ledger; omitted
unresolved rows are counted as coverage gaps, never promoted to context evidence. Package control
context matches both component and the resolved primary subject's source file. Worker references
use `query_precomputed query_set=control_evidence`; `query_owasp_workbench` remains
application-side and its finding-package filters read nested component/project/control identities.

### One lead per failing function

A row covers one control for a whole component, so its failures can lie in several functions. Each failing function is
a lead with its own file, line, rationale, evidence, score and `untrusted_input` label. The row is the summary: its
`failures` name the leads, and it is no lead itself.

- The same function under several components is one lead that names all of them.
- Two controls that fail on one function are two leads, each with the other in `linked`.
- A failure that names no function stays one lead per row. So does a row from an index that was written before
  this rule. If only some of these failures were confirmed by the reviewer, the others are a second lead.
- Each lead has the `verification_status` of its own answers. The row has one status for all its answers, and one
  dispute makes it `dissent`, so it does not say whether the row holds a verified failure. `verified_gap` does.
- A verified failure needs evidence that resolves. If the evidence of one does not, the gap list names it under
  `coverage_gaps` and keeps the other verified failures of the row. Citations of other answers have no say.
- An entry of the gap list and each of its failures carry the `limitations` of the failing answer. The review club's short list
  repeats those that weaken it, for example that no call to a cited place is known. A cited place without a known call is
  named after the others.
- The lead's identity comes from the snapshot, control, place, function and question. The place includes the columns
  of the site, or its text where it has no columns, so two calls on one line are two leads. The identity does not
  change with the attempt, batch, component or wording.
- Nothing is dropped without a count. The product's `failed_answers` is the sum of `failure_leads`,
  `failed_answers_merged`, `failures_without_usable_evidence` and `failures_beyond_fact_bound`. The last two also
  have a gap. In the row's `failures` both have `lead: null` and count in `failures_without_lead`; a row with
  `failures_beyond_fact_bound` stays a lead.
- The gap list for the threat model also names a failure without a function, so a gap stays when only that one is
  confirmed.

Model receipts live at `data/indexes/owasp/receipts/<semantic-key>.json` in the registered shared
namespace. Their key binds assessment mode, local evidence/routing, catalogs/proof/rules, guidance,
model policy, limits and scope. Verified reuse rechecks provenance and rebinds current accepted
references, making no new model calls. An unrelated manifest re-pin can reuse local work; relevant
source/context, model or guidance changes invalidate it. Frozen global configuration identity is
verified from `data/configuration/resolved.json` and its manifest, not from the target fingerprint.

Downstream expansion reuses successfully verified publication/row/citation identities only within
one collection or assembly operation. This is not a persistent trust cache: run/snapshot/pins,
membership, binding and duplicate-row ambiguity checks remain enforced.

## Guidance, settings and validation limits

- Shared worker authority: `pipeline/prompt-fragments/governing-rules.md`.
- Roles, viewpoints and registered runtime procedures: `pipeline/guidance/registry.json`.
- Bounded tasks: generated finding packages; no repository/target guidance is copied to workers.
- Models, budgets, timeouts, retries and all bounds: central TOML, documented in
  [OWASP operations](../operations/owasp-control-assessment.md#settings).
- Exact composed bundles: `runs/<run-id>/data/guidance/<bundle-sha256>/`.

### Control-area persona, role and runtime-skill assignment

`owasp_workbench.guidance.assign` selects the registered persona from each applicability row's
control domain. `partition_work` batches only compatible domains, admitted chapter sets, personas,
evidence modes and tool requirements, within the configured limits. It does not send every control
to a generic reviewer or create a separate framework per control.

| Control domain | Assigned persona | Loaded specialist fragment |
|---|---|---|
| Authentication, session and identity | `authentication_session` | `authentication_session` |
| Authorization and access control | `authorization_access_control` | `authorization_access_control` |
| Cryptography and data protection | `cryptography_data_protection` | `cryptography_data_protection` |
| Web and API surface | `api_web` | `network_api_surface` |
| Mobile platform | `mobile_platform` | `mobile_platform` |
| Build and supply chain | `build_supply_chain` | `build_supply_chain` |
| Deployment and operations | `deployment_operations` | `cloud_container_deployment` |

The two migrated fragment names are explicit aliases in `pipeline/guidance/registry.json`.
Personas supply viewpoint, effective controls, false-positive cautions, predicate evidence and
hand-offs; they do not replace the concrete proof procedure or expand authority.

| Inference role | Registered runtime skill | Responsibility |
|---|---|---|
| `control_assessor` | `effective-control-verification` | Investigate named obligations against accepted evidence and propose scoped outcomes |
| `independent_reviewer` | `predicate-verification` | Independently assess the same original obligations/evidence in a fresh blinded context, with the source the worker looked up but without its answer or transcript; only a failure that one model found and then dropped comes with both readings |

Both calls retain the batch's domain persona. Skills are shared role-specific procedures, not
bespoke skills for every catalog entry. They are loaded only through
`appsec_review.guidance.skills.load_runtime_skill` for this allowed job. Each request's exact
role/persona/skill/task bundle is hash-pinned; guidance changes invalidate dependent reuse.
Citation resolution and final disposition are application checks, not extra model agreement.
Registered classifier/router/verifier/adjudicator responsibilities do not imply that separate
model calls occur at every deterministic stage. A specialist persona never makes an unsupported
language, control or runtime/manual obligation assessable.

Offline acceptance exercises full-catalog publications, adverse/benign/dissent outcomes,
configured source caps, qualification isolation, projection, packages, actual scripted
red/blue/verifier requests and original-source retrieval. It does **not** establish live-model
efficacy, runtime-adapter behavior, exploit confirmation or customer safety certification.
