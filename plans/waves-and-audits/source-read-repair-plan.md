# Remove source rehashing and whole-file excerpt reads

## Selected operating model: one disposable checkout per game

The operator clones/checks out the game into `target/system_under_test`,
leaves it unchanged throughout the review, saves the reports, then removes
the checkout to make room for the next game. Reusing the directory name does
not reuse a previous game's admission. This supersedes the proposed separate
snapshot publisher and retained source copy for this workflow.

Use the existing checkout **in place**. Establish its identity once at
admission, reusing work already needed to acquire or index it. Bind that
admission to the run and particular checkout. Resolve later checkout jobs to
that same input without reading or hashing every file just to launch.
Review consumers should see a read-only target; tools that require writes
use scratch. The host operator's no-edit guarantee is an operating contract,
not a claim that the checkout is cryptographically immutable. Unmanaged
mutable targets and historical runs do not inherit this contract.

Measure admission separately from planning and two subsequent launches;
after admission, launch bookkeeping should read **zero target payload
bytes**. Replacing the directory for the next game must require fresh
admission, and must not let an old run reopen the new game's bytes.
Do not install a publisher or delete the current target. Report export and
disposal remain operator actions. Deleting the checkout alone does not
delete source-bearing run artifacts such as the catalog's `source_windows`
database; account for temporary indexes separately from saved reports.
This post-export cleanup is tracked in the repository's `docs/TODO.md`
as **T-5276**. It is not implemented by the checkout admission change.

**Integrated launch measurement (implementation-owner report).** The checkout
lifecycle delta `470839267d441833d23f4136b4f47bbcfb6c108d` directly follows
the verified `7cd8373e` intake and excerpt port. In a private
Linux namespace with a real read-only ext4 bind, bare-target admission read
4,096 bytes and computed two leaf hashes. The subsequent planner and two
Dagster begin operations read zero source bytes and computed zero leaf hashes.
An attempted checkout write returned `EROFS`; editing build scratch did not
change the source. Replacing the checkout at the same path with identical
contents invalidated the old run; a new run could admit it. The private
check took 0.370 s; 15 focused unit cases passed in 4.06 s on that revision.
These are fixture results, not an AAA benchmark. Writable inputs, historical
runs, unsupported filesystems and in-graph named writable acquisition still
use live fingerprints. The fresh bare path does not create a detached
archive; named `/2` acquisition, catalog reads and build workspace checks
are separate. The change is local and has not been deployed.

**Outcome:** An authorized job searches for a term, gets the source passage that matched, and can read or cite that passage without reading or hashing the whole file. No application-computed target-file or passage digest is required from acquisition onward. Image, software, and tool verification are separate and unchanged. A one-time output digest for a later audit is optional; it must not become a prerequisite for each read.

## What is actually broken

On Linux `main` at `1115fc4d2`, acquisition creates and re-verifies raw tree snapshots (`target_acquisition/acquire.py:151-152,355-356`); `jobs/cataloging.py:247-267` obtains a digest for every regular file in that snapshot. Inventory computes more file digests. `job_target_catalog/job.py:593-637` builds file-sized source-search records, and `retrieval/core.py:1218-1265` resolves a text match to the record, not the matching passage. `retrieval/source_resolution.py:83-94` reads and hashes the entire backing before `retrieval/core.py:1502-1540` selects lines. The unmerged continuation branch does the same full scan on each page. Smaller model responses alone do not repair that I/O.

The existing runner publishes completed job output under `current/out`; the target checkout is a separate, writable mount. Do not remove an integrity check and keep reading that checkout as if it were the published input. No new shared-file cooperation service or filesystem-wide locking scheme is part of this fix.

## Current execution plan: preserve visibility, then cut over

| Deliverable | How to tell it is done |
|---|---|
| Put bounded reads on the ordinary defensive worker's real request path. | On the first eligible `read_excerpt`, the next refuter/verifier request contains the same authorized lines, coordinates, redaction and truncation flags as before. Use the actual attempted request, labels, grants and receipt accounting. In the mixed review loop, select this path only for text already disclosed in full to that same recipient. A hash or identity grant is not proof of what text was shown. Test with the target unavailable; reject a changed store rather than falling back. |
| Separate supported inputs from fallback inputs. | Track unclassified valid text, private keys, privacy-only evidence, context at file boundaries, long lines, detached generated source, binary-derived text, old or restricted manifests, and clipped/elided package text. For each, record whether the old behavior was text, truncation, denial or a gap. A passing example in one category does not justify switching another. No new discovery or onward evidence access for hunt, PoC or attack-chain stages. |
| Replace acquisition-time source hashes independently of excerpt dispatch. | New inputs use a versioned identity for the actual accepted material. Intake consumes that identity; old runs keep their original interpretation. A different or mutable checkout cannot impersonate the accepted snapshot, including after a same-size edit. Measure source opens and hashes separately from manifest authentication, signing, or final output verification. |
| Reconcile the implementation before claiming completion. | Check both changes together against the current Linux baseline. Both branches have touched `jobs/cataloging.py`, `job_review_intake.md` and `job_target_catalog.md` since `150175a9b`; keep both the one-pass inventory and the line-window capture. Report separately what is committed, which focused checks ran, which real callers switched, and what is merely local. Retire a fallback only for proven-equivalent coverage. Nothing here authorizes changing a live run or deploying. |

Production dispatch and acquisition work were assigned at `503263fba` and `5c9cc0e68`, respectively, against a Linux `main` baseline of `03a302ad8`. Assignment is not implementation. The 15 offline checks below are the baseline, not evidence for either follow-up.

**Measured limit of the first worker change.** The initial `input.package.source` supplies displayed lines and coordinates, but not every field of a `read_excerpt` result. An eligible first excerpt in the mixed loop can use a prior successful `find` or `resolve_evidence` from the same cell for metadata and its issued package for the exact text. Do not insert a synthetic lookup. In run `2026-12-08-0002`, the published lead lane and claim ledger identify 144 refuter/verifier cells; all 144 terminal receipt SHA-256s matched. Of 212 excerpt requests, 211 returned rows and one was denied. Only 26 of the 211 nonempty requests had **any** nonempty `find` or `resolve_evidence` on an earlier turn in that attempt. Thus **26/211 (12.3%) is an upper bound**, not a hit rate: it does not check identity, metadata completeness, or text equality. At least 185 would not have been served by that fast path. Running the new code on an earlier benchmark was neither necessary for this bound nor performed.

**Integration preflight.** A read-only three-way comparison of `503263fba` and `5c9cc0e68` found a concrete conflict in `jobs/cataloging.py`: the callback must return `None` for an omitted file (inventory branch), and use `measure_file(..., decode=count_sloc)` plus its result fields for an admitted file (window branch). Keeping either hunk wholesale loses the other behavior. Recheck with the final commits. Focused offline unit checks for the new worker and acquisition paths have been authorized; no broader suite or live operation has.

### What the proposed isolation would change

```mermaid
flowchart LR
    P["Producer reads an accepted source once"] --> S["Sealed store with indexed lines"]
    Q["Worker asks for a permitted citation"] --> A["Check capability and source identity"]
    A --> M["Existing mixed review"]
    M --> W{"Same cell already received the metadata and exact text?"}
    W -->|Yes| B["Read bounded pages from the store"]
    S --> B
    W -->|No| L["Keep existing whole-file reader"]
    B --> V["Same worker receives normal excerpt"]
    L --> V
    V --> R["Review ledger; later stages may reuse evidence"]
    A -. "proposed separate path" .-> D["Defensive review of an existing claim"]
    S -.-> D
    D -.-> H["Restricted result for reporting or remediation only"]
```

For example, consider an already-granted citation to `parser.cc` lines 120-124. Permission to ask for that citation is a prerequisite on **both** paths. A worker that already received the complete lines plus their metadata can be served the same result more cheaply. If it has only the citation ID, this is a *first disclosure*. The proposed separate path would permit that first disclosure to the defensive reviewer under its existing grant, with the same redaction and limits; it would not require a synthetic prior `find`. Its results and newly read evidence would not feed the shared review ledger, later hunting rounds, or PoC generation. The existing mixed path would retain its current access. This is a decision about **where results can flow**, not whether the index can locate the five lines. The separate path is a proposal, not an implemented or selected mode.

**Verified local worker dispatch.** The worker change is `e4b0ac65`. Its first focused run was **6 passed, 2 failed in 6.02 s** because the I/O spy rejected a provider-call receipt hash before the excerpt lookup ran. At `3eef0adc2f838e532d7fa9fe67654a4cba57b7d4`, only the spy changed: it permits receipt verification, still forbids read-time source/store/shard hashes, and measures the excerpt query. `PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -q --tb=short --basetemp=test/tmp/witnessed-7f47563c-3eef0ad tests/unit/retrieval/test_witnessed_excerpt.py`: **8 passed in 5.76 s**, none over 10 s. In the eligible `find` and `resolve_evidence` cases, the real defensive dispatch path delivered the expected line 8193, label, and coordinates to the next model request with the checkout removed and less than 128 KiB read by the excerpt query after admission. The model transport was a test fixture, not a live provider. This does not switch unwitnessed reads or other workers.

**Acquisition handoff.** At `07a2c41c`, `tests/unit/job_target_acquisition/test_material.py` was **5 passed in 1.26 s**: new eligible POSIX acquisitions use one detached object digest per component, not a per-file digest. Verification still reads the checkout and sealed object, and legacy intake still hashes per file to construct its old identity. No deployment, integration or live rerun has taken place.

The two cases of `tests/unit/job_review_intake/test_target.py::test_acquisition_refuses_unverified_configuration` also passed on `07a2c41c` in 0.83 s. The next acquisition change targets the `/2`-to-`/1` translation at intake, not just the acquisition writer. Tests ran in the owning Linux virtual environments with `PYTHONPATH="$PWD/src"` and separate `--basetemp=test/tmp/...` paths. Dry reconciliation of the two new handoffs also found conflicting generated inventory/matrix output: regenerate those views from the reconciled contracts instead of merging generated JSON by hand.

The requested lookup itself is read-only. The seal is applied when the producer finishes writing the store; the reader consults metadata and reads blocks, not a live target file. Run receipts are separate writes. The proposed isolated mode changes downstream use of a result, not the storage engine, and has not been approved.

**Verified native intake.** At `c15f80e2db9e9e2c6c380ecc32472f4d8e6cf395`, ordinary `/2` intake retains the admitted original manifest and authenticates each sealed component as an object, without recomputing individual file hashes to translate it into `/1`. Its live fingerprint step still computes one per-file digest for the existing raw-tree contract, using the same read to observe the component material. Source history and OpenVEX consume the versioned comparison; old `/1` runs keep their original interpretation. Other planning, catalog and build fingerprints are unchanged. This removes a specific duplicate hashing pass, not run-wide hashing.

The focused command below passed **20 cases in 5.29 s**, none over 10 s, on that commit. The material tests include byte/read and hasher counts, native/legacy selection, changes after admission and replaced objects. This was an offline unit run, not a live acquisition. Both local branch tips remain unmerged; the exact final tips still have the `jobs/cataloging.py`, documentation, and generated-view conflicts described above.

```bash
bash scripts/run-tests.sh --max-tests 24 --strict --shuffle-seed 4821 -- \
  tests/unit/job_target_acquisition/test_material.py \
  tests/unit/job_review_intake/test_target.py::test_fingerprint_uses_real_tree_and_refuses_changed_bytes \
  tests/unit/job_review_intake/test_target.py::test_fingerprint_handler_wires_digest_and_acquisition \
  tests/unit/job_source_history_analysis/test_sources.py::test_system_manifests_pin_each_lane_and_reject_identity_and_count \
  tests/unit/job_source_history_analysis/test_contract.py::test_accepted_inputs_read_exact_pinned_payloads \
  tests/test_openvex_inputs.py::test_native_acquisition_qualifies_only_the_bound_observation \
  tests/test_openvex_inputs.py::test_changed_since_acquisition_is_preserved_as_qualification_not_commit_identity
```

## Implementation sequence

**December 9 production baseline and repair scope.** The sealed intake for
`2026-12-09-0002` reports `sha256-bounded-tree-v1`, 151 files and 1,693,363
bytes; acquisition reported `NOT_REQUESTED`. A `/2`-only fix would miss this
ordinary launch. At Linux `03a302ad8`, Dagster calls `launch_inputs` in
`orchestration/dagster/adapter.py:308-314`; `runtime/launch.py:45-65`
fingerprints the resolved checkout for each checkout job. At observation time
17 distinct jobs with an explicit `TargetAccess.CHECKOUT` declaration already
had current outputs. That is a count of published job types, **not** a
measurement of physical I/O, unique launches, or game-sized performance.

The code-location container has writable binds for both `/opt/app/targets`
and `/opt/app/runs`. A stored hash for a path, a branch revision, or chmod
alone does not make the bytes immutable. The host checkout is on writable
ext4; this WSL kernel does not have `CONFIG_FS_VERITY`. The planning repair
must identify what bytes subsequent jobs actually open and account separately
for one-time admission work and at least two subsequent launches. Do not
silently disable the mutable-input check for historical or unsupported inputs.

Carry the two feature tips forward in an isolated checkout against the actual
Linux baseline, preserving both the inventory fold and the catalog window
capture. `150175a9b` is not an ancestor of `03a302ad8`; their merge-base is
`8a813e277`. Combining the two old tips is not itself a deployable integration.
The last observed active application run was `2026-12-09-0002` (Dagster UUID
`f31846d8-8063-405c-9584-cd540c6506da`); do not change its mounted source
or restart it. Recheck the live state before any cutover.

The existing remediation-planning writer is a separate first-disclosure
consumer. Its current source-context/initial prompt, range lookups, and exact
patch validation have different requirements. Measure the first prompt and
multiple findings on the same admitted file, not just a warm query. Supplying
a short cited window must not require reopening the checkout for each finding;
exact patch validation still needs its admitted raw baseline. No team-sharing
change or new review topology has been selected. Improving this writer does
**not** fix ordinary unwitnessed reads in the mixed review loop.

**Measured launch cost, before repair.** At `c15f80e2`, a two-file
4,096-byte fixture passed through the real planner and two launch-input
resolutions. Each read all 4,096 payload bytes and computed two leaf
digests: 12,288 bytes and six digests before any handler ran. No fixed
launch-time measurement or production rollout exists yet.

The original two tips and `03a302ad8` were reconciled in local merge
`c9ba90756`; a separate source-I/O-only port is in progress to avoid landing
unrelated benchmark or review changes. Eight focused selectors against the
combined checkout collected 24 cases: **23 passed, one failed in 7.37 s**,
none over 10 s. `test_inventory_opens_and_reads_each_regular_file_once`
stopped at `cataloging.py:91` before its byte-count assertions: the stream
wrapper supplied by the test is a context manager whose readable object is
the result of `__enter__`. This result does not establish a duplicate read or
prove a single read. Retained log:
`test/tmp/logs/tests-custom-20261209-015632-840403-92320.log`. The integration
checkout moved to `feature/source-io-port` afterward; rerun the selectors on
the exact ready port before claiming integrated coverage.

| Step | Change | Exit condition |
|---|---|---|
| 1. Serve already authorized passages | Extend the existing large-source catalog work with protected run-owned backing for bounded reads, using original half-open byte ranges, line spans and accepted source identity. Start with an ordinary lead-lane defensive refuter/verifier reading an exact span it has already been granted. Read by indexed key; do not reopen the checkout. Preserve UTF-8 boundaries, source restrictions, redaction across passage boundaries, and result budgets. | An already admitted citation near the end of a file over 16 MiB returns the correct text. After publication, the first lookup and subsequent pages read zero target bytes and do not scan/hash a complete backing object. A storage primitive alone is partial, not worker delivery. |
| 2. Remove target-byte digests at intake | Make the accepted snapshot, rather than a live checkout, the source of truth for new runs. Use an existing immutable provider revision where it identifies the actual materialization; otherwise capture a run-owned, write-once input with its own snapshot ID. A changed or dirty local input must not inherit another snapshot's identity or cache entries. Replace acquisition, re-verification, inventory, and `SourceLocation.file_sha256` dependencies with an explicit versioned snapshot/file locator. Do not invent a hash-shaped substitute or use size/mtime as identity. | Git, Perforce and local input paths that are supported by the relevant entry points have explicit custody and reuse behavior. New-run acquisition, inventory and indexing do not compute target-file content digests. A real sequential import/indexing pass is allowed; an extra pass just to hash is not. |
| 3. Migrate remaining readers | Move review-cell and scoped MCP continuation reads, package views, lead triage, collation, and other target-source consumers onto accepted range reads. Keep file, symbol, AST and other existing identities usable as locators. Handle historical run formats explicitly; never rewrite accepted evidence or fall back from a new-format citation to live checkout bytes. Track generated/binary backing separately from target input. | Inventory each caller as range read, justified whole-input computation, or explicit gap. No unclassified target-byte hashing, no whole-file read for a window, and no new grants. |
| 4. Prove delivery and distinguish discovery | For ordinary defensive jobs, follow an existing granted citation through the real read and into the next model dispatch. For permitted human/operator keyword search, distinguish finding the right passage from merely identifying its file. Record worker keyword discovery separately: on this base, ordinary defensive roles do not have `search`; the club's search-capable adapter is shared with the hunt lane and is not being extended by this change. | The dispatched defensive request contains the authorized late passage, correct coordinates and a usable citation, not unrelated source. Report role, lookup type, omissions, source I/O, and serialized prompt bytes separately. Neither operator search nor an exact worker read proves worker keyword discovery or club delivery. |

## Acceptance evidence

- For the exact-read milestone start with a real, already-issued defensive citation; for any keyword-discovery claim start with a search term only, not a path, line number or preselected identity. Include a large file with an early distractor and a late unique marker. Use bytes actually read, not time alone, as the I/O oracle. Distinguish FTS posting/index-page work from fetching the selected passage; neither a cold first read nor each subsequent page may rehash the shard as a proxy for rehashing the file.
- Close and reopen the accepted store with the original checkout unavailable or changed. The new reader must serve the originally published passage or give an explicit custody gap, never newer bytes. Same path in another run must not alias it. Exercise large lines, CRLF and multibyte text, boundary-spanning terms, invalid text, multiline private keys, and cross-role cursor reuse.
- Separate permission to discover evidence from proof of a finding. Do not change adjudication, SAST blindness, tool signing, or authorization. This is a source retrieval change, not a promise of improved benchmark recall.
- Use focused tests of the real index and dispatch path when requested. A branch, status count, or operator-only lookup is not evidence that jobs saw a passage. Keep existing accepted runs read-only; integration and a live rerun are separate decisions.

## Implementation status

**Current local handoff superseding the earlier integration notes below.**
Use `feature/source-io-port` at `7cd8373e1ba816d67fce1e93c979501ab34c9254`,
not the earlier broad merge. Its parent `b90e76bb3eb555719e99c45aa435f4b242251d49`
ports the earlier reader and acquisition changes onto Linux `03a302ad8`.
The new tip adds bounded reads for the existing remediation writer: one
authentication of a given admitted build file per assessment unit, then
line-range reads without reopening the build file. Validation independently
admits its inputs. Non-retrieving writers and exact patch checks can still
require full contents. Ordinary mixed-review first reads are not covered by
the remediation change.

On the integrated tip, eight existing selectors plus three remediation files
passed: **65 passed in 7.03 s** (12.92 s including collection/wrapper),
zero skips and no case over 10 s. Report:
`test/tmp/reports/tests-custom-20261209-025814-528277-37659.json`.
No runtime snapshot publisher was selected, no launch-time tree scan was
removed by this port, and no deployment or game-scale benchmark was performed.

- **Preserve visibility before switching readers.** Linux `main` at `03a302ad8` still uses the whole-file reader. The local worker tip switches only the eligible same-cell reads described above; other reads keep the existing path.
- **Ordinary target windows (local comparison only).** `feature/large-source-coverage` at `503263fba477ff8070753056862decbf1cfc8804` builds a protected catalog store during the existing verification pass for eligible UTF-8 target files up to 16 MiB, including unclassified text. The offline reader uses text-free identity projections, preserves file-wide withholding, and uses the existing defensive cell authorization and presentation machinery with a separate attempt. Store verification is still a whole-store admission cost. No production worker consumes the store. Gaps include generated/binary sources, restricted selections and windows that cannot reproduce the existing result within 64 KiB.
- **Requested offline comparison:** `.venv/bin/python -m pytest -q --tb=short --basetemp=test/tmp/window-parity-7f47563c-503263f tests/unit/retrieval/test_source_windows.py` (Linux, `503263fba`): **15 passed in 5.79 s**, none over 10 s. The two-line case asserted fewer than 160 KiB read after admission against a store larger than 1 MiB, with the checkout unavailable and per-query hashing forbidden. The test did not log an exact byte count. No production dispatch, unsupported-window parity, or run-wide removal of hashing was established.
- **Bounded storage and producer capture (local only).** `feature/large-source-coverage` at `1b2aa464d1959d4b3a7d85e24cb5c14d4d3b20e8` captures redacted exact native-dependency spans during a source read the producer was already making. It does not open or rehash the target again per citation. The producer publishes a protected, non-searchable SQLite artifact and computes an output digest at publication. The underlying producer still performs its existing length and SHA checks. This replaces the per-citation prototype in `2abdfbe1c`.
- **Native dependency passage store (distinct from the catalog window store).** The review job does not consume this earlier native-only artifact. The native producer is limited to 1 MiB for discovery and 256 KiB for investigation under the examined configuration. The catalog worker result above does not establish a native passage read from a file over 16 MiB.
- **Inventory duplicate pass removed (local only).** `feature/inventory-streaming` at `5c9cc0e686b8ba5bc620d8830333e331cee33bea` uses the digest from the content measurement to build the same inventory call's raw snapshot instead of reading and hashing retained files twice. Snapshot-only regular files still get one content read. Both `job_review_intake` and `job_target_catalog` use this helper; they still make separate invocations, and intake still performs its later planning-fingerprint comparison. This removes a redundant pass, not all acquisition or catalog hashing. One-content-read and snapshot-format regressions were added, not executed.
- **Integration note:** The inventory and protected-passage tips diverge at `150175a9b2b92446d951ed96b8905756f6f77e05`; the newer inventory commit is not contained in the passage tip. Preserve both the one-pass snapshot fold and the downstream large-source measurements when integrating.
- No merge, deployment, benchmark, or change to accepted runs. The eligible worker request path has been exercised in a focused dispatch test. Full worker coverage and the acquisition identity migration remain open.
