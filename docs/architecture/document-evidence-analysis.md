---
title: "Target document analysis and finding handoff"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_document_issue_analysis", "job_inference_security_review", "job_review_data_indexing", "job_review_package_assembly", "job_target_catalog"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Target document analysis and finding handoff

## Purpose and current boundary

Target-owned design docs, STRIDE models, DFDs, OpenAPI, Postman collections, and unit tests help
reviewers discover routes, trust boundaries, and intended controls. They are untrusted target data.
The system must preserve their exact source identity and distinguish a declaration or test from
observed enforcement. The accepted collection, bounded context facts, document hunts, and first
source-mapping candidate ledger are implemented. A bounded provisional navigation projection now
delivers drift and mapping records to the inference job's existing source-scoped package context.
It does not turn the private ledger into adjudicated findings. See the current
[document-analysis job](../operations/job_document_issue_analysis.md) and
[review subsystem](review-inference-and-guidance.md).

## Current data flow

```mermaid
flowchart LR
  T[Target checkout] --> C[job_target_catalog: hash-pinned inventory]
  C --> D[documents shard: records, source lines, route and boundary links]
  D --> A[job_review_data_indexing: document_context]
  A --> I[accepted precomputed shard and query_precomputed]
  I --> P[job_review_package_assembly: scanner leads and document hunts]
  P --> M[job_document_issue_analysis: private candidate ledger]
  C --> M
  M --> DRI[Attempt-local API drift: provisional leads and coverage gaps]
  M --> N[Late document_navigation shard and pinned manifest]
  DRI --> N
  N --> R[job_inference_security_review: bounded provisional package context]
  R --> J[adjudicated finding packages]
  J --> E[gate-certified final publication]
```

`job_target_catalog.retrieval_indexes.build_target_documents` starts after
`repository_discovery.partition_repository` in both `appsec-review start --target <checkout>` and
Dagster `wave1_review`. It accepts only inventory paths and hashes, verifies target bytes, and
publishes the `documents` shard. Parser limitations, absent kinds, and bounded truncation are
named gaps. A changed accepted file hash or escaped path is an integrity failure.

The same producer accepts Markdown, reStructuredText, AsciiDoc, Org and plain-text documents under
`docs`, `design`, `designs`, `architecture`, `adr`, `adrs`, `specs` and `specifications`. In addition
to existing heading, threat and boundary facts, it indexes bounded `text_chunk` records so prose
between headings is searchable. Each chunk retains its exact inclusive source-line span and byte
range. Oversized individual lines and record/file limits are explicit gaps, not silently complete
text coverage.

Declared interfaces include OpenAPI 3 JSON/YAML, Swagger 2 JSON/YAML, AsyncAPI 2/3, protobuf/gRPC,
and GraphQL schema root fields. JSON/YAML specifications are selected by `openapi`, `swagger` or
`asyncapi` in the filename; `.proto`, `.graphql`, `.graphqls` and `.gql` are recognized by suffix.
YAML composition rejects aliases, anchors, duplicate keys and custom tags, with depth/node bounds.
References are never fetched. Unresolved references and unsupported or malformed declarations
remain coverage gaps. HTTP operations join the existing route-context product. gRPC declarations
also form route-key context using `RPC /<package>.<service>/<method>`, not HTTP semantics;
GraphQL root-field keys and asynchronous declarations remain searchable catalog records rather
than HTTP routes. None proves that an implementation exists. No additional job is introduced;
the late drift projection is read through `query_doc_drift`.
The additional AsyncAPI/gRPC/GraphQL coverage areas are published when those inputs are present;
a target need not contain all three formats for its existing document dataset to remain indexed.

Collection settings live in `[jobs.job_target_catalog.settings]`:

| Setting | Default | Bound |
| --- | ---: | --- |
| `max_document_files` | 128 | accepted files |
| `max_document_file_bytes` | 256000 | bytes per file |
| `max_document_records` | 2000 | all facts and text chunks combined |
| `max_document_chunk_lines` | 80 | lines per text chunk |
| `max_document_chunk_bytes` | 4096 | UTF-8 bytes per text chunk |
| `max_document_parse_depth` | 64 | specification/interface nesting |
| `max_document_parse_nodes` | 200000 | YAML parser events or IDL tokens |

These settings and the parser identity participate in the documents-shard fingerprint. Operators
must update declared component releases when deploying changed producer software. PDF/DOCX and
other binary conversion remains deferred; this path does not invoke converters, OCR or target code.

`job_review_data_indexing.precompute.document_context` reads only the accepted `documents` shard.
It groups OpenAPI operations, Postman requests, unit-test requests and slash-prefixed gRPC
declarations by exact method and route;
DFD boundaries and STRIDE threats are grouped by exact boundary ID. It publishes one
`precomputed_fact` per bounded route or boundary subject, with the accepted source identities,
line location, relation links, authority and gap status. It does not execute tests or infer that a
declared control is present. A request without an accepted OpenAPI operation is partial coverage,
not a vulnerability. These facts are available through `query_precomputed(query_set="document_context")`
and remain discoverable through `search`, `find`, `trace`, and `read_excerpt`.
Zero facts is the right result when the target has no OpenAPI, Postman, DFD or threat-model document and none
of its other document records names a route or a boundary; design headings and unit-test cases alone name neither.

The dataset inventory audits both the original `target_documents` shard and the derived
`precomputed_products` shard. Product fingerprints bind rule version, bounds, accepted shard
hashes, and target snapshot. A later accepted input creates a new product identity.

`job_review_package_assembly` publishes one `document_hunt` package per accepted route or
boundary context fact. It grants the fact and at most 64 exact source-record identities through
the scoped retrieval capability, with an explicit truncation gap for any omitted context. The
package has no scanner lead, uses a synthetic document-corpus scope, and carries a gap until an
implementation component is resolved. An implementation file that no component owns gives the
scope `unassigned`, never another component's identifier. Its `nominates` evidence is a computed review question,
not a finding. Package membership is audited against every accepted document-context fact and
hash-verified on read. Document hunts can be assembled when scanner correlation is unavailable;
that absence is recorded as a separate gap. The package format is
`appsec-review/review-package/7`.

`job_document_issue_analysis` consumes the accepted package handoff and re-verifies package
membership and bytes against the accepted index set. It searches accepted source-file identities,
verifies target bytes against catalog hashes, and recognizes literal route registrations such as
`router.get('/route/:id', ...)`. A unique registration yields a candidate with an exact source
line; no match and multiple matches remain explicit mapping gaps. Dynamic registrations,
cross-file mount prefixes, and semantic trust-boundary mappings are outside this first rule and
must not be inferred as absent behavior. Size, decode, and inventory bounds are coverage gaps.
The private exact-byte-addressed `data/shared/objects/<sha256>` ledger contains one candidate
per document hunt, with document and implementation evidence separated. Attempt-local shared
receipts pin the computation and original producer or reuse; legacy
`data/document-issues/<hash>/ledger.json` files remain readable without rewriting their history.
All automated candidates
remain `insufficient_evidence`; the accepted ledger has no findings or scoring inputs without
independent claim review. The adjudication gate requires distinct source proof lines plus red,
blue, and independent verifier decisions that resolve to the accepted source snapshot. The job
does not synthesize those decisions from document text, OpenAPI, tests, or scanner output.

The same job also publishes a separate, always-recomputed API drift artifact. It reads
canonical catalog operation records, groups exact document file identities and reuses
one custody-checked byte read across document/source aliases. Parse and upstream coverage
gaps survive; changed bytes fail closed. Drift IDs retain specification provenance.
Literal route-local guard/annotation observations are navigation evidence, never proof
of effective authentication. OpenAPI anonymous alternatives, method distinctions and
same-line registration multiplicity are preserved. GraphQL root operation and protobuf
service context remain non-HTTP declarations with explicit unsupported-mapping gaps.
See [drift operations and bounds](../operations/document-issue-analysis.md#api-declaration-drift).
The original ledger and drift payloads stay artifact-only. The producer additionally publishes
the `document_navigation` dataset: a `precomputed/document-issues` shard under the existing
`document_context` query set, plus a manifest retaining the original input lineage. The runner's
existing attempt-manifest merger admits this late input directly into inference; indexing and
the earlier package-assembly job do not depend on the document producer, so no cycle is added.

The projection keeps original payload hashes, input-manifest identity and exact source/document
identities and shard/file hashes. Its record bound is `max_source_files`; per-record evidence
references use the existing 32-reference fact bound. Omission, unmapped-source and upstream
coverage gaps remain explicit. `query_doc_drift` reads the real drift facts; ordinary
`document_context` alone is not drift coverage. Raw payload paths remain hidden by the normal
retrieval sanitizer; there is no raw-stream lookup.

## Inference and findings design

The inference job consumes its own accepted-scope lead/hunt packages. It attaches the late
document records to matching accepted source units through the existing bounded `control_context`
role, **without** an OWASP assessment, scanner severity, or finding-lead admission. The package view
shows `provisional_navigation_lead` summaries and retains exact retrievable fact identities.
Unselected units, missing source mappings and context/byte truncation are named gaps rather
than invented coverage. Actual shard opens retain the admitted producer handoff and read receipts.

A reviewer may nominate a security hypothesis from this context, but
the hypothesis must identify an affected source construct or accepted tool observation and state
which behavior needs verification. Document text is evidence of *intent*; OpenAPI is evidence of
a *declared* interface. Neither is direct proof of implementation behavior. A Postman assertion
shows a test author's expectation, not a complete control check. Missing or failed parsing stays
in the claim's coverage record.

Claims then follow the existing [inference security review](inference-security-review.md)
contract: independent evidence resolution, red/blue review, independent verification when policy
requires it, and deterministic adjudication. Only an adjudicated claim with resolving source lines
or run-owned tool artifacts may become a finding package. Proposed, duplicate, unsupported, and
insufficient-evidence claims remain in the private claim ledger and cannot be published as findings.
The finding package must retain the document and code evidence identities separately, exact
manifest and snapshot hashes, affected route/boundary, proof obligations, contradictions, coverage
gaps, and final disposition. Enrichment joins accepted findings to CWE/OWASP, build and deployment
context, severity policy, and remediation work without reinterpreting the adjudicated state.

## Remaining implementation work

1. Extend literal route registration mapping to framework mounts, dynamic routes, handler bodies,
   guards, and source/AST facts. A registration match alone is only a candidate link.
2. The literal-mapping and drift navigation delivery is implemented; broader semantic mapping
   remains outside it. Ambiguous or missing implementation mappings cannot certify behavior.
3. Independent review quality and final finding usefulness still require an explicitly requested
   review. Offline producer/projection/consumer units establish delivery and custody, not live
   adjudication results. The private document ledger is never directly promoted to findings.
4. Add Northwind v1/v2 comparison tests: verify that the same document intent yields different
   decisions only when implementation evidence differs, with explicit false-positive and
   missing-coverage accounting.
