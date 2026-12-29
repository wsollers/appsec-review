---
title: "Generated data-flow diagram and threat model"
kind: "architecture"
subsystem: "review inference and guidance"
status: "historical"
jobs: ["job_artifact_indexing", "job_change_context_analysis", "job_ci_configuration_analysis", "job_code_graph_index", "job_codeql_analysis", "job_cpp_compiled_analysis", "job_dependency_intelligence", "job_document_issue_analysis", "job_evidence_collection", "job_final_report_publication", "job_inference_security_review", "job_language_build", "job_owasp_control_assessment", "job_review_data_indexing", "job_review_package_assembly", "job_review_prioritization", "job_security_tagging", "job_source_history_analysis", "job_target_catalog", "job_threat_model_generation", "job_tree_sitter_ast"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Generated data-flow diagram and threat model

> Current subsystem view: [Review inference and guidance](review-inference-and-guidance.md). This record preserves its original decisions and validation limits; unfinished proposals are not treated as delivered.

This is the historical design record. The current declared contract is generated in
[the job page](../operations/job_threat_model_generation.md).

Status: **design approved for the first slice (section 15); see section 17 for what is implemented
on branch `dfd-threat-model` and what is not. Nothing is merged into `main`.** Registry items:
T-107 (this job) and T-108 (the deployment inventory job it depends on for deployment facts);
the ids are reserved by the registry owner, which adds the entries on approval. The implementation plan is
[`../tasks/2026-11-12-dfd-threat-model-plan.md`](../tasks/2026-11-12-dfd-threat-model-plan.md).
This design is the re-cut of the "F07 threat model" row of T-059 as one job with typed inputs and
gap records. It is a different thing from T-070, which slices *findings* by a game threat model
(section 12).

The user's question: given the data the pipeline already has, can it manufacture a data-flow
diagram (DFD) and a threat model for a target that supplies neither? `job_target_catalog` reports
"no accepted target document" for the kinds `dfd` and `threat_model` on Freeciv, and no job
produces either today.

## 1. Answer

Yes, with a stated ceiling. The pipeline can generate a DFD whose every element is backed by a
source line or a run artifact, and a threat model that is a list of evidence-backed *questions*
per trust-boundary crossing. It cannot generate the owner's intent: which assets matter, who is
trusted, what was accepted as risk. Those stay `unknown` records.

What the evidence supports today, by DFD element:

| Element | Evidence on `main` today | Kind | Not available |
| --- | --- | --- | --- |
| Processes | Declared executable and library build points (`job_target_catalog` `build_units`); built executables and libraries (`job_artifact_indexing` `artifact_catalog`, `job_language_build` `build_actions`); link composition (`artifact_relationships` `LINKS_INTO`, `job_cpp_compiled_analysis` `cpp_build_graph`, the import tables of the built files in `job_post_build_security_assessment` `build_security`); what a build compiled (the source archive of its accepted CodeQL database); which built binary holds a file (`job_debug_symbol_indexing` `normalized_symbols`); the source files and project references of MSBuild projects (`job_target_catalog` `catalog_documents`) | deterministic | Runtime role (daemon, command-line tool, test helper) |
| Entry points | Code graph `entry_point` facts with `source_class` remote, local_user, argv, environment, file, ipc, database (`job_code_graph_index`); functions that the operator listed as receiving outside data (`alternate_cpg_index`); tree-sitter call sites by written callee name (`job_tree_sitter_ast`, no build needed); prioritization `ingress` signals (`job_review_prioritization`) | deterministic | Graph facts exist only where CodeQL built a database and, by default, only near seeded finding locations. `accept`, `listen`, `bind`, `connect` and script loading are in no catalog. No job emits `surface:entry:*` tags (T-086) |
| Declared interfaces | OpenAPI, AsyncAPI, protobuf and GraphQL operations with method, route and security state (`target_documents`, authority `declared`) | deterministic | Only when the target ships such a specification |
| Data stores | Graph sink facts (`sql_query`, `path_access`), database source facts, dependency names (`job_dependency_intelligence` `dependency_context`) | deterministic | No functional category for a dependency (database, TLS, compression, scripting); no persistent-file inventory |
| External entities | Only what an entry point or an outbound call implies | derived | Who the peer is |
| Deployment and exposure | **Nothing published.** `appsec_review.deployment` parses compose, Kubernetes, nginx, redis and postgresql descriptors into services, listeners and relationships, but no job calls it | deterministic library | Dockerfile, Helm, Kustomize, Terraform, CloudFormation, systemd, network policy, volumes, secrets are named as unsupported by that library |
| Trust boundaries | None. Review packages carried `trust_boundary_id: null` until this job provided boundaries | | Everything; this job derives them from evidenced crossings only |
| Component roles | 13 deterministic roles in the OWASP `component-classification` shards | deterministic | No role for a native service, a game server or a command-line tool |
| Mitigation evidence | Graph `guard_fact` and sanitizer counts, OWASP `control-result` rows, CI and configuration tool observations | mixed (control results are model-assisted) | Authentication and authorization call sites are not detected for C or C++ |

How good the result can be:

- **(a) Freeciv** (C client and server, network protocol, saved games, Lua-scripted rulesets, no
  IaC, no package manifest). A usable level-1 DFD: the server, client and tool executables as
  processes; a remote network peer, a local operator, a file supplier and the launch environment
  as external entities; flows at the granularity of the functions that call socket, file and
  environment interfaces; network, file-content and local trust boundaries. The file names in the
  tree (`server/sernet.c`, `server/auth.c`, `server/fcdb.c`, `server/meta.c`, `server/savegame/`,
  `server/scripting/`, `common/networking/packets.def`) show the target has each of these
  surfaces, but the pipeline has no parser for the packet definition file, so per-packet flows and
  packet handlers are an `unknown`, not an element. Three things limit it. First, process
  inventory is noisy until T-091 is fixed (29 autotools directories are separate build units).
  Second, without a whole-program CodeQL export the typed entry points cover only seeded
  neighbourhoods, so most flows rest on name-matched syntax (basis `observed_syntax`), and where
  the target wraps the system calls the flows attach to the wrapper, not to the handlers.
  Third, there is no deployment evidence at all, so every exposure statement is an `unknown`.
  The threat model is a complete STRIDE question list per boundary crossing with the mitigation
  evidence that was found; a model worker can add names and target-specific threats, each
  citation-checked.
- **(b) A web service with IaC.** Better on declared interfaces: OpenAPI operations give routes
  with security state, CodeQL threat-model source kinds are exported for Java, Go and Python, and
  route handlers are detected for web languages. Worse on deployment until T-108 lands: compose
  and Kubernetes services, published ports and `depends_on`/proxy relationships are exactly the
  facts a web DFD needs, and they are parsed by a library no job publishes. With T-108 the
  result is a level-0 and level-1 DFD with real network boundaries (published listener against
  internal service) and data stores identified by product for redis and postgres. Terraform, Helm
  and Dockerfile content stays a named gap; Trivy, Checkov and Hadolint findings attach to
  elements as observations by path, never as topology.

In both cases the result is a starting point a person reviews, marked as generated, and never the
target owner's document.

## 2. Rules the design holds to

1. **Every input is optional.** A missing, disabled, partial or unreadable input is a named
   `producer-gap/1` record and an entry in the input ledger (section 7). The job cannot observe
   whether a person verified an upstream job; it records each input's accepted coverage and gap
   count and passes a partial upstream on as a gap of its own.
2. **Every element cites evidence.** A process, data store, external entity, flow, trust
   boundary, asset, actor, entry point or threat carries at least one evidence reference that
   resolves to source lines or a run-owned artifact. Anything inferred without one is an `unknown`
   record and is never rendered as an element (section 6).
3. **Generated is not supplied.** Outputs are never written to the `documents` index, never
   change the catalog's `target-documents:dfd` and `target-documents:threat_model` coverage, and
   carry an `origin` block and the authority `routing_context` (section 8).
4. **Tests assert the contract**, not whether the threat model is right: schema, citations
   resolve, gaps named, deterministic assembly. There is no answer key.
5. **Freeciv is a test case, not the design basis.** Nothing in the reference data or the schemas
   names a target or a game.
6. Target text is data. Element names taken from the target are sanitized before they are
   rendered or shown to a model worker (section 9), and target-owned exclusions ("out of scope",
   "trusted") are recorded as untrusted context, never applied.

## 3. Where the job sits

One new review-graph job, `job_threat_model_generation`. It reads accepted evidence only
(`TargetAccess.ACCEPTED_EVIDENCE`): no checkout, no scan of the target tree. Source lines are
read only to resolve a citation, through the accepted source view
(`jobs.bound_artifacts.source_context_core`), the same path the inference review uses.

```text
job_target_catalog ─┬─ job_tree_sitter_ast ─────────────┐
                    ├─ job_artifact_indexing ───────────┤
                    ├─ job_cpp_compiled_analysis ───────┤
                    ├─ job_review_prioritization ───────┤
                    ├─ job_code_graph_index ────────────┤
                    ├─ job_dependency_intelligence ─────┼─► job_threat_model_generation ─► job_review_data_indexing ─► ...
                    ├─ job_security_tagging ────────────┤
                    ├─ job_ci_configuration_analysis ───┤
                    ├─ job_evidence_collection ─────────┤
                    ├─ job_owasp_control_assessment ────┤
                    └─ job_deployment_inventory (T-108, when registered) ┘
```

`schedule_after` names the last producers in each chain (`job_owasp_control_assessment`,
`job_dependency_intelligence`, `job_security_tagging`); the rest follow from the inputs.
`job_review_data_indexing` gains `job_threat_model_generation` in its `schedule_after`, so the
dataset audit and inventory see the new datasets. That changes the indexing job's contract
identity, which the integration chunk must state in its handoff. No cycle: the new job consumes
nothing downstream of the indexing job.

### 3.1 Typed inputs

`Job.contract` declares each producer envelope and only the output kinds read. All reads go
through `runtime.consume.accepted_upstream`, `indexing.store.open_shard` and
`runtime.inputs.observe_output`, so read receipts are retained and an undeclared read fails.

| Producer | Output kinds read | Availability | Authority |
| --- | --- | --- | --- |
| `job_target_catalog` | `handoff`, `components`, `build_units`, `target_documents`, `source_files`, `declaration_symbols`, `catalog_documents` (`build-targets.json`) | envelope required, outputs optional (open question 1) | producer_evidence |
| `job_tree_sitter_ast` | `tree_sitter_ast`, `tree_sitter_coverage` | optional | producer_evidence |
| `job_artifact_indexing` | `artifact_catalog`, `artifact_relationships` | optional | producer_evidence |
| `job_language_build` | `build_actions`, `language_build_receipts` | optional | producer_evidence |
| `job_codeql_analysis` | `codeql_observations`, `codeql_plan_and_summary`, `codeql_database` | optional | producer_evidence |
| `job_artifact_security_analysis` | `artifact_security_observations` | optional | producer_evidence |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | optional | producer_evidence |
| `job_post_build_security_assessment` | `build_security` | optional | producer_evidence |
| `job_debug_symbol_indexing` | `normalized_symbols` | optional | producer_evidence |
| `job_code_graph_index` | `code_graph_facts` | optional | producer_evidence |
| `job_review_prioritization` | `priority_items` | optional | routing_context |
| `job_dependency_intelligence` | `dependency_context` | optional | producer_evidence |
| `job_security_tagging` | `tag_assignments` | optional | routing_context |
| `job_owasp_control_assessment` | `owasp_workbench` | optional | producer_evidence |
| `job_ci_configuration_analysis` | `ci_findings` | optional | producer_evidence |
| `job_evidence_collection` | `static_tool_observations` | optional | producer_evidence |
| `job_deployment_inventory` (T-108) | `deployment_inventory` | optional, `when_producer_enabled` once registered | producer_evidence |

Every optional input uses `MissingPolicy.GAP` and `CoveragePolicy.ALLOW_PARTIAL`. The catalog
envelope is the one required input because an accepted-evidence job takes its target snapshot from
its upstream handoffs, and the catalog is already in `WAVE1_REQUIRED`: a run without it does not
exist. `job_source_history_analysis` and `job_change_context_analysis` are deliberately not inputs
(section 13). The build receipts and the CodeQL plan and database say which files a build without a
compile graph compiled; the artifact security findings are targets of security tags.

### 3.2 The deployment inventory is a separate job (T-108)

`appsec_review.deployment.extract_inventory` is a pure function over caller-supplied bytes. It is
the only source of listeners, services and service relationships, and for a web service those are
most of the DFD. This design does not call it from inside the threat-model job: the inventory is
evidence other consumers need too (the OWASP workbench's `deployment_operations` role, the F06
exposure work), so it gets its own small deterministic producer, `job_deployment_inventory`, that
reads descriptor bytes from the accepted `source_files` shards and publishes
`appsec-review/deployment-inventory/1`. Until that job is registered, the deployment lane of this
job reports one gap, "deployment inventory producer is not registered", and every exposure
statement is an `unknown`.

## 4. Steps

Deterministic assembly does all the structural work. A model worker is an optional last
refinement and is off by default.

| Step.task | Kind | What it does |
| --- | --- | --- |
| `load.accepted_inputs` | deterministic | Opens each declared input, records the input ledger, emits one gap per absent, disabled or partial input |
| `facts.structure` | deterministic | Processes and components from build units, artifacts and link relations |
| `facts.interactions` | deterministic | Entry points, outbound calls, stores, code loading and process spawning from graph facts, tree-sitter call sites and prioritization signals |
| `facts.declarations` | deterministic | Declared operations, deployment services and listeners, dependencies, component roles, tags, tool observations |
| `assembly.dfd` | deterministic | Joins facts into elements, flows and boundaries; everything unjoined becomes an `unknown` |
| `threats.enumerate` | deterministic | Applies the threat template catalog per boundary crossing and attaches mitigation evidence |
| `elaboration.model_review` | model, optional | One bounded single-shot worker per partition proposes names, assets and extra threats, each citing supplied evidence labels |
| `validation.resolve_citations` | deterministic | Re-resolves every evidence reference; an element whose citations fail is demoted to an `unknown` |
| `publication.render` | deterministic | Regenerates the Mermaid and Markdown views from the validated JSON |
| `publication.publish_handoff` | deterministic | Writes the result, artifacts and joined gaps |

Step names avoid `inference`, `deterministic`, `inspection` and `provenance`, which the Dagster
adapter routes to the `cpp_analysis` pool by name; the job gets an explicit entry in the adapter's
job pool tables.

### 4.1 Bounded retrieval, no tree scan

Each lane asks bounded questions of accepted index shards through one `EvidenceView` interface
(a thin wrapper over `RetrievalCore` built from the attempt's pinned input manifest with a shard
filter restricted to the declared inputs):

- graph facts: `find(kind="entry_point" | "sink_site" | "call_site", indexes=["graph"])`, read
  to the end in batches of `max_query_rows`;
- tree-sitter: full-text search of `call_expression` nodes by written callee name, one query per
  name in the interaction catalog (section 5.1), each paged to `max_query_rows`;
- everything else: entity listings of one kind from one index, read to the end in batches.

A query that reaches its bound produces a `truncated` gap naming the query; the result is never
presented as complete. Nothing walks the target directory.

### 4.2 The model worker

Single-shot over supplied context, no tools, like the post-build and dependency workers. Its input
is the assembled DFD, the candidate threats and a table of evidence labels (`E1`, `E2`, ...) with
bounded excerpts. It may return, in a closed schema with unknown keys rejected:

- `labels`: a readable name and one-line purpose for an element, citing labels;
- `assets`: data worth protecting that an element holds or carries, citing labels;
- `threats`: target-specific threats beyond the templates, each tied to existing element ids and
  citing labels;
- `flows`: a flow between two existing elements that the cited evidence shows;
- `evidence_requests`: typed questions the supplied context could not answer.

The application, not the worker, decides what is kept. A proposal whose labels are not in the
supplied table, or whose citations fail resolution, is not an element: it is recorded as an
`unknown` of kind `uncited_model_inference`. The worker never changes or removes a deterministic
element. `evidence_requests` are recorded as `unknown` records of kind
`evidence_request_unserved`; serving them with a second application-mediated round is deferred
(plan, follow-ups). This is F07's "typed missing-evidence requests rather than worker
self-expansion".

Partitioning is by process: each call receives one process, its flows, boundaries and candidate
threats, bounded by `max_input_tokens`. Elements left over when `max_calls` is reached are a
`truncated` gap. Requests are built deterministically so recorded replay finds them.

## 5. Reference data

Three small versioned JSON files under `data/reference/threat-model/`, each with a `schema` id,
loaded once, validated against a closed shape and recorded by SHA-256 in every output. None names
a target.

### 5.1 Interaction catalog (`appsec-review/interaction-catalog/1`)

Maps evidence to a closed interaction vocabulary:

| Interaction | Examples of what maps to it |
| --- | --- |
| `network_listen` | callee names `listen`, `accept`, `bind`; a `public_api` route signal; deployment listener |
| `network_receive` | graph `entry_point` with `source_class` remote; a function the operator listed as receiving remote data; callee names `recv`, `recvfrom`, `recvmsg`; declared operation |
| `network_connect` | callee names `connect`, `getaddrinfo`, HTTP client calls; deployment relationship |
| `file_read` / `file_write` | graph `file` sources, `path_access` sinks; prioritization `state.fs_write` |
| `datastore_query` | graph `sql_query` sinks and `database` sources; prioritization `state.db_write` |
| `code_load` | graph `code_injection` sinks on dynamic loading; prioritization `wrapper.ffi`; script-engine load calls |
| `process_spawn` | graph `command_execution` sinks |
| `environment_read` / `argument_read` | graph `environment`, `argv` sources |
| `local_ipc` | graph `ipc` sources |
| `privilege_change` | prioritization `privilege_shift` |
| `auth_verify` | calls that check somebody's identity, such as `pam_authenticate`, `LogonUser`, `AcceptSecurityContext`, `BeginAuthSession` and `jwt_decode`; and calls that check only a shared key or a certificate (see below) |
| `secret_read` | calls that read a stored key or credential, such as `CredRead`, `CryptUnprotectData` and `PEM_read_PrivateKey` |

A call that only encrypts, hashes or computes a checksum has no interaction of its own: it is not
a secret read and does not create a secret store.

The names of the C socket functions (`accept`, `bind`, `connect`, `listen`, `recv` and their variants)
are ordinary words that other code uses too, for example to connect a button to a handler or to close
a dialog. Such a call counts as network use only when it is written without a class or object in front
of it, has as many arguments as the socket function takes, and passes no `&Class::member`,
`SIGNAL`/`SLOT` or lambda. The calls left out are counted in a gap.

A function that the operator listed as an entry point (`declared_entry_points` in the host settings) is read
from the code graph with its sender. Every remote sender, and `unknown`, becomes `network_receive` and
crosses the network boundary; `local_user` becomes `argument_read`, which is local. The sender is shown as
the source class. An entry listed as uncertain is marked `(possible)` and counted in a gap. When the
code graph names no such function, a gap says so.

The declared sender is written for the function, not for the program. The assembly qualifies it, and
keeps the declared value in the text, when code declared for a logged-in user is in a program that is
fed by a server: only that program has functions declared as fed by a server, and another program
has logged-in-user functions and none fed by a server. An unknown (`peer_unidentified`) gives the
count and the reason. When no other program can be shown to be the server, the declared value stays
as it is and the unknown says so.

A program that signs in to somebody else's service (`InitializeSecurityContext`, an LDAP bind, a game
platform login) counts as `network_connect`, not `auth_verify`: it proves its own identity and
checks nobody's.

Some `auth_verify` calls do not check who the user is. The catalog marks them with `proves`:
`shared_key` for the server-side pre-shared-key callbacks of the public TLS libraries (such as
`SSL_CTX_set_psk_server_callback`), which show only that the client holds the key, and
`peer_certificate` for a program's own certificate check (`SSL_CTX_set_cert_verify_callback`). The flow
and the mitigation say which it is. Such a call does not make a caller an "authenticated caller", and
the question where a connection is tied to a user account stays open. `SSL_CTX_set_verify` is not in
the catalog: the same call switches the check on or off, and the evidence does not hold its arguments.

When the authentication piece has no place that checks who the user is, its summary says so and a gap
is recorded. The catalog knows only the calls it lists, so this does not mean there is none.

When a data flow carries input to an operation that has no interaction, the input is placed at the
flow's entry point, where it arrives, and not at the operation where the flow ends. A flow whose entry
point is not in the graph adds no input and is counted in a gap.

It also holds a dependency-name table (package or library name to `database`, `tls`,
`compression`, `scripting`, `http_client`, `serialization`), because `dependency_context` has no
functional category. Each fact records which rule matched and its **basis**:

- `verified_semantic`: a code-graph fact (resolved by CodeQL, cross-checked where available);
- `declared`: a specification, descriptor or build file says so;
- `observed_syntax`: a name-matched, unresolved call site;
- `derived`: computed from other elements (a boundary, an external entity).

The basis is shown on every element and in the rendered view, so a reader can tell a resolved
remote source from a function that merely calls something named `recv`.

### 5.2 Threat template catalog (`appsec-review/threat-templates/1`)

STRIDE per interaction: a template applies to a flow of one interaction kind crossing a boundary
of one kind toward an element of one kind. Each template has `template_id`, `stride` (one of
spoofing, tampering, repudiation, information_disclosure, denial_of_service,
elevation_of_privilege), a title, the question to answer, the obligations that would answer it,
and the mitigation evidence kinds to look for. Example: a `network_receive` flow crossing a
`network` boundary into a process yields tampering ("is every length and index in the received
data checked before use"), denial of service, spoofing ("how is the peer identified") and
elevation of privilege templates.

A template instance is a **candidate threat**: a question the evidence raises, not a finding. Its
state is one of `candidate` (template applied), `elaborated` (a model proposal that passed
validation). There is no `confirmed` state; confirming a weakness is the review's job.

### 5.3 Crosswalk (`appsec-review/threat-crosswalk/1`)

The template file keeps the following broad taxonomy for routing, not control credit:
ASVS 5.0.0 chapters, MASVS 2.1.0 groups, OWASP Top 10 2025 and API Top 10 2023 entries, CWE
families used by the graph's sink classes, and the T-070 attacker-position vocabulary
(`client_to_server`, `server_to_client`, `peer_to_peer`, `hostile_content`, `local`). A unit test
requires every chapter and entry of the pinned catalogs to be either mapped or listed as
explicitly unmapped, so the crosswalk cannot silently fall behind a catalog update.

Each question also selects exact ASVS requirement/failure-mode pairs, or gives a reason
there is no supported pair. The loader verifies those edges against the hash-pinned
`asvs-5.0.0-r2` release and its ASVS inventory. A selected requirement says what to look for,
not that a safeguard exists. Component results, nearby guards and dependency advisories can
appear under `flow.attributes.boundary_controls` as `context_only`, with separate citations;
they cannot establish the flow or mitigate its threats.

Two evidence paths currently support a partial answer. A normalized CodeQL received-data
path must name the exact guard and memory-write sink in the same scope, and the guard must
demonstrably bound the size operand against that destination. This proves an upper bound on
one path, not signed lower bounds or protection on other paths. Separately, a recognized
Python HTTP route from an admitted ASVS V8.2.1 obligation can establish an operation site.
Only a satisfied, independently assessed obligation for that same subject contributes
function-permission evidence; it does not establish object ownership or deployed middleware.
In both cases the site citation must belong to this flow, not several flows. A source-root
guess, a test-only endpoint, a declaration, a passing test or a component verdict is not proof.

## 6. Output schemas

Four documents, each canonical JSON (sorted keys, sorted arrays, no timestamps in content) under
`data/jobs/job_threat_model_generation/attempts/<attempt>/`:

| Schema id | File | Content |
| --- | --- | --- |
| `appsec-review/generated-dfd/1` | `dfd.json` | Elements, flows, boundaries, unknowns |
| `appsec-review/generated-threat-model/2` | `threat-model.json` | Assets, actors, entry points, threats, scoped control assessments, obligations, unknowns |
| `appsec-review/generated-model-evidence/1` | `evidence.json` | The evidence references both documents cite |
| `appsec-review/threat-model-generation/1` | `result.json` | Input ledger, counts, gap list, reference-data hashes, artifact references |

JSON Schemas live in `docs/schemas/threat-model/` and are closed (`additionalProperties: false`).

### 6.1 Common blocks

Every document starts with:

```json
{
  "schema": "appsec-review/generated-dfd/1",
  "origin": {
    "kind": "generated",
    "target_supplied": false,
    "producer": "job_threat_model_generation",
    "run_id": "...", "attempt_id": "...", "target_snapshot": "...",
    "authority": "routing_context",
    "reference_data": {"interaction_catalog_sha256": "...", "threat_templates_sha256": "...",
                       "crosswalk_sha256": "..."},
    "model": null
  }
}
```

`origin.model` is `null`, or `{provider, model, guidance_bundle_sha256}` when elaboration ran.

An evidence reference:

```json
{"ref": "E12", "kind": "index_entity",
 "entity_id": "...", "entity_kind": "entry_point",
 "publication": {"job": "job_code_graph_index", "output_kind": "code_graph_facts", "index": "graph",
                 "shard_id": "...", "sha256": "..."},
 "locator": "server/example.c:120-131#b4100-4420@<file_sha256>",
 "content_sha256": "...", "basis": "verified_semantic", "rule": "graph.entry_point.remote"}
```

`kind` is `index_entity` (a record in an accepted shard, with its source location when it has
one) or `run_artifact` (`{path, sha256, size_bytes}` bound in an upstream handoff). The locator
format is the review's (`path:start-end#bstart-end@file_sha256`).

### 6.2 DFD

- `elements[]`: `{id, kind, name, name_basis, basis, evidence[], attributes, component_ids[]}`
  with `kind` one of `process`, `data_store`, `external_entity`. `evidence` has at least one
  entry; the schema enforces it. `name_basis` is `artifact_name`, `declared_name`, `derived` or
  `model_label`.
- `flows[]`: `{id, source, target, interaction, data, basis, evidence[], crosses[],
  attributes}`. `source` and `target` are element ids; `crosses` lists boundary ids. `data` is a
  short description only when evidence names it (a declared operation, a store product),
  otherwise `null`. There is one flow per process, peer and interaction, not one per call site:
  `attributes` carries `direction` (`inbound` or `outbound`), `site_count`, and `ownership`, the
  weakest rule that tied its sites to the process (`source_path`, `build_presence`, `build_unit` or
  `source_root`), so a reader can see when a flow rests on unit-wide attribution. A site with no
  owner, or one that several programs of a build could contain, has no process and no flow. Each
  kind is counted once in a `location_unresolved` gap. The call sites themselves are the
  `entry_points[]` of the threat model.
- A peer that comes from a package stands only for code in the package's own language, in the
  directory of the manifest that declares it. Other network code gets the generic peer. A package
  whose language is not known gets no traffic.
- `boundaries[]`: `{id, kind, inside[], evidence[], basis}` with `kind` one of `network`,
  `file_content`, `local_user`, `launch_environment`, `process`, `deployment_exposure`,
  `privilege`, `loaded_code`. A boundary exists only where an evidenced flow crosses it: it is
  derived from its crossings and cites them.
- `unknowns[]`: section 6.4.

Ids are stable across runs of the same target revision and, where the native identity is stable,
across revisions: `proc:` + the first 16 hex characters of the SHA-256 of the element's canonical
native identity (build unit id and artifact path for a process, the interaction and enclosing
symbol for an entry point), never of content hashes or ordinals.

How elements are established:

- A **process** is a built executable, or a declared executable build point when nothing was
  built. A built program that no other evidence gives sources takes the source list of the MSBuild
  project of its name, if there is only one such list. Libraries fold into the processes they link
  into (see the link table below); a library with no
  established link is listed as a component of an `unknown` of kind `runtime_role_unknown`.
  A project reference counts only when it holds for every configuration and is not marked as
  not linked. References that depend on a build setting, or whose project cannot be found, link
  nothing and are counted in one gap (`structure.project_references`). Not read: references in
  imported property files and libraries named only in linker settings. Code in a file that a
  linked library lists belongs to the programs that contain the library. Code whose file no
  project lists and no debug symbols place belongs to the program of the build when only one could
  contain it. When several could, it belongs to none of them and is counted once
  (`assembly.build_wide_interactions`).
- Two captured builds can compile one file and keep different parts of it. For each interaction
  site the job asks every captured CodeQL build whether it kept those lines, and the answer decides
  before the file lists do:

  1. A code-graph fact that CodeQL exported from the build's own database proves that the build has
     the lines. The graph is not complete, so a missing fact proves nothing.
  2. Otherwise the `#if` conditions around the lines are evaluated with the settings recorded in that
     build's compiler logs, for each compilation that read the file. The logs count only when all of
     the accepted number are there, and a file's text only when it has the digest of the plan. A macro
     that a command-line value names is followed to its definitions. A build lacks a whole file only
     when no compiler run read it, from any folder.

  Code that several builds kept belongs to each of their programs. It is then one entry point per
  program, with its own id, and `shared_entry_point_count` on the process says how many of its
  entry points other programs have too. Code that no build kept belongs to none
  (`assembly.interactions_no_build_compiled`). When the records don't settle it, the site has no
  program (`assembly.interactions_with_unsettled_build`), or only the programs that are settled
  (`assembly.interactions_with_partly_settled_build`). A build that kept the code but has several
  possible programs leaves only its own answer open. These gaps count the reasons and name the
  files. Limits: the CodeQL database has no published digest of its own, and code that is kept is
  not shown to be called. This uses inputs that the job already has. When they are missing, the
  file lists decide as before.
- A compiled file that no project or build point lists belongs to the one program or library whose
  debug symbols (PDB or DWARF) name it. Its path is in `symbol_source_paths` as well as in
  `source_paths`. The binary is matched by its recorded artifact identity, not by name. Object files
  and test programs that are left out don't count. A file that several binaries hold stays undecided.
  So does a file held by a binary that the model doesn't know. Both are counted in
  `structure.debug_symbols`. When the symbols are not available, that is a gap with the same scope
  and such files stay without a program. Limit: a binary without debug symbols can't object, nor can
  one whose symbols the index left out as a copy of another binary's. A file it shares with one
  indexed binary goes to that one.
- The name of an MSBuild project's product comes from `TargetName` or `AssemblyName`, and for a
  Makefile project from the file name in `NMakeOutput`, with or without an extension. Properties
  the project itself sets are resolved for each configuration. If the file name still depends on
  an unknown property, or two projects name the same program, the name is not used and is counted
  in `structure.project_products`.
- A library belongs to a program through one of these links. Links are followed through libraries:
  a program that links A contains B when A links B. The first two rows carry no label.

  | `link_basis` | Evidence | `basis` |
  | --- | --- | --- |
  | (none) | `LINKS_INTO` of the build | as recorded |
  | (none) | Project reference to a library project | `declared` |
  | `import_table` | The import table of the built PE file, or `DT_NEEDED` of the built ELF file, names exactly one library of the build. The inspection must be of the same file name and SHA-256. | `declared` |
  | `named_at_run_time` | A source file of the program's own project calls a loader such as `LoadLibraryW` or `dlopen`, and holds the library's file name in a string. The link names the file in `named_in`. | `derived` |

  The last link is the weaker one: it shows that the program can load the library, not that it
  always does. A name that fits several libraries makes no link (`structure.imported_libraries`),
  and source files that could not be read are counted (`structure.runtime_libraries`).
  Delay-load imports are not read, because no job publishes them
  ([T-178](../TODO.md#t-178-publish-the-delay-load-imports-of-built-windows-programs)).
- A copy that the linker made of a program is the same program. `Example_suffix.exe` is listed in
  the `aliases` of `Example.exe` when both are in one folder, have the same link stamp (PE time
  stamp or ELF build id) and the same imports, and no build point or project names the longer one.
- A program has the attribute `sources_unknown` and gets no files when its import table is known
  and names no library that the build compiled, no project or build point names it, and the
  evidence does tie another program of the same build to its sources. Such programs are counted in
  `structure.programs_without_sources`.
- A native program names its files in the attributes `source_files`, `source_file_count` and
  `shared_source_file_count` (files that other programs contain too). They are the files its own
  project lists and those of its libraries, or all files of the build when it made just one program.
  Files of a build that belong to no known program are counted in a gap
  (`assembly.files_without_program`). The lists together may take a quarter of
  `max_core_bundle_kb`; files with a known interaction are kept first and a gap counts the rest
  (`assembly.source_files`).
  Deployment services become processes with `basis: declared`, joined to a built artifact only
  when the descriptor names it.
- An **external entity** is derived from an entry point or outbound call: a remote network peer,
  a local operator, a file supplier, the launch environment, an unidentified remote service. Its
  evidence is the crossing.
- A **data store** is a deployment service with a store product, or a `datastore_query` or
  `file_write` interaction; which store, when not named by evidence, is an `unknown`.

### 6.3 Threat model

- `assets[]`: `{id, name, held_by[], holders_incomplete, basis, evidence[]}`. Deterministic assets are limited to what
  evidence names: credentials and key material where a secrets observation or a `data:*` tag
  exists, the store behind a data-store element. Sensitivity is never assigned; it is an
  `unknown` of kind `asset_sensitivity_unknown`.
  `held_by` names only the programs and stores that evidence ties to the asset: a name the evidence
  gives, every program whose captured build compiled a place the asset was seen at (as for interaction
  sites, section 6.2), and for places no build recorded a program that lists the asset's file or the
  other half of its module, or the only program its build, source root or component can mean. An asset
  known only by its component is held by every program whose captured build compiled a file that only
  that component's project file names. Headers and files that several projects name prove nothing here,
  because other components have them too. A project entry that names a known file in another case is that
  file. An entry that cannot be followed (a macro, an item list, a wildcard with exclusions, a shared
  items file whose text is not at hand, damaged text) is kept as a pattern. A project that names a file
  has it, whatever such an entry of another project may mean, so the known holders stay. The entry only
  takes away the claim that nobody else has the file, and one that could name anything does so for every
  file: `holders_incomplete` is then `project_file_list_open`. That includes program source that no project
  names, such as a header, when a further project could have it: one besides those that name the other half
  of its module or, without any, besides the project of the asset's component. Imported
  `.props` and `.targets` files are read too, with the nearest `Directory.Build.props` and
  `Directory.Build.targets`; one that is imported but not in the reviewed source could name anything,
  unless its import, or the `ImportGroup` around it, asks whether that file exists. Imports of the
  installed build tools, kits and package folders, such as `$(VCTargetsPath)` or `$(WindowsSdkDir)`, add
  no project sources and are skipped, unless a settings file in the reviewed source fits the fixed part of
  the import, as in a checked-in copy of the tools; an import by any other macro stays open. File ownership of the
  tagging and review jobs takes the sources a read settings file names, and reports a missing one, or
  those beyond 256 per project, as a gap without calling the project's own list incomplete. A source file that such an entry could
  name is likewise not ruled out for the program of that project. When the run has no `build-targets.json`, the
  project text is missing and such entries are not seen. An asset of code that two programs compiled is held by both
  and counts for both. Otherwise `held_by` is empty, the asset raises no threat's priority, and a
  `location_unresolved` gap (`assembly.assets_without_holder`) counts such assets by reason: no
  captured build compiled the place, the builds' records leave it open, only a component is known, no
  file is named, only files that are not program source, or source files no program is shown to have.
  When another program may have one of the places too, the asset keeps its known holders and
  `assembly.assets_with_partly_settled_holders` counts it; `holders_incomplete` is then
  `build_records_unsettled`. `assembly.assets_with_open_project_lists` counts those marked
  `project_file_list_open`. `null` means that nothing shows further holders; documents from before the
  field do not have it. Holders come from every place of the
  asset, also those beyond the `max_evidence_refs_per_element` that `evidence[]` cites.
  A `generic-api-key` hit is an asset only when its value is literal: a hit whose own retained scanner
  result shows a name without quotes in program source (an identifier, enum constant or macro) is not.
  Values in configuration, shell and unknown files stay, quoted or not. The scanner finding is kept and
  the gap `declarations.generic_key.ordinary_code` counts what was set aside
  ([`generic_key_hits.py`](../../src/appsec_review/generic_key_hits.py), shared with the inference review).
- `actors[]`: one per external entity, with the attacker-position candidates the crosswalk gives
  for its crossings.
- `entry_points[]`: `{id, process, interaction, source_class, enclosing_symbol, basis,
  evidence[]}`.
- `threats[]`: `{id, state, stride, template_id, title, question, element_ids[], flow_ids[],
  boundary_ids[], evidence[], obligations[], mitigation, related_controls[], crosswalk, control_assessments[],
  priority, priority_factors[], asset_ids[], relevant_asset_count}` and more.
  Each control assessment names the expected release, manifest digest, requirement and failure
  mode (or `expected: null` and `unmapped_reason`), its state, the fact established, the
  operation and supporting citation IDs, the missing fact and the role that can supply it.
  `cannot_verify` has no credited citations. `partially_supported` requires both an established
  fact and its complete citation set, and still names the remaining question. If a required
  citation does not resolve, the assessment loses credit rather than keeping a surviving half
  of the proof. The threat-level mitigation summarizes the scoped assessments; no assessment
  status is a job status or a finding. Historical `/1` artifacts contain no such decisions.
  In a native program most assessments stay `cannot_verify`. Only three rules can credit a control: a
  reviewed permission check on a Python HTTP route, a guard that dominates a memory write on a traced
  path from received data, and an OWASP requirement that both assessments found satisfied in a function
  of the flow. Without one of these a named guard function is a hint, not proof.

  `priority` is the sum of `priority_factors[]`, `{factor, points, reason}`: 6 or more is priority 1,
  4 or 5 is 2, 2 or 3 is 3, less is 4. The rule uses evidence only, never names:

  | Factor | Points |
  | --- | --- |
  | `input_origin` (always given) | 5 a flow that receives from another machine or another user; 4 the part of a program that receives it; 3 another part of that program; 3 an exchange with another machine that the program contacts itself (2 for its other parts); 2 local input of a program that also receives remote input, in any part; 2 unknown; 1 local input only |
  | `asset` | 2 a secret is tied to the threat; 1 a confidential asset is |
  | `interaction` | 2 a high-risk interaction; otherwise 1 for tampering or elevation of privilege |
  | `mitigation` | 2 a verified OWASP control failure is in a function of the threat's own flow; a protection gives no points |
  | `reviewed_builds` (always given) | 0 in the reviewed builds; -3 not in the reviewed builds; -3 test code; 0 unknown |

  Where input comes from is judged for the whole program, because the parts of a split program run as
  one process: when one part receives remote input, no other part is called local only. The receiving
  part still ranks one step above the others, and each reason names the part that receives.

  "Takes local input only" is said only when the extent of the program is known, which its build unit
  shows. Code without a build unit is grouped by folder, so two folders of one program look like two
  programs. When another such group shares a language with it and receives, or may receive, remote
  input, the input is unknown (2 points) and the reason names that group. This holds for two groups of
  the same component, and for two groups without a recorded component, which is normal for code known
  only from the code graph; the reason says which. So a folder of local scripts stays local beside a
  receiver of another recorded component or another language, but not when neither has a component.
  Without such a neighbour the factor gives 1 point and says that no build shows which program the code
  belongs to. That is also the choice for a folder group whose only receiving neighbours are programs
  with a build unit: their extent is known and does not contain it, so it ranks 1 point, not 2.
  A program known only by a project file with entries that could not be followed (`project_list_open`)
  may have further files too: without remote input its origin is unknown (2 points). For the same reason
  no declared sender is doubted while another program has such a list, because that needs handlers that
  one program alone contains.

  A row of `owasp-control-gaps.json` raises a flow threat to `gap_identified` when all of this holds:
  both assessments saw the failure and it is not `not_shown` to be reachable; the row names the function
  that failed; an operation of the threat's flow starts inside that function (same file, line within its
  lines); the threat's template expects that requirement of the same ASVS version; and the components
  agree, or one side has none recorded. The threat then cites the failure in `mitigation.evidence`, and
  the factor and the control's missing fact name the requirement, function and place. The control
  assessment stays `cannot_verify` (or `partially_supported` where another citation supports it): it
  reports support, not failures. A failure of the same requirement in another function, a row that names
  no function, and component-level OWASP results stay context. Element threats have no operation of
  their own, so a failure never raises them. When no citation of the failure resolves, the state and the
  points are taken back.

  The rule looks at every operation of the flow, not only at the ones it may cite
  (`max_evidence_refs_per_element`), and counts are taken before any citation is cut. When a flow has
  more operations than it may cite, it keeps one of each function judged for a requirement that its
  threats expect, in a component of the flow: failures first, satisfied answers in at most half of the
  citations. Results about other requirements or components take no place.
  The choice only changes which operations are shown: a program and its peer are assigned to their
  pieces from the citations they would have without control results.

  Evidence of a protection lowers no threat. It shows one place, and a threat is about every operation
  of its flow; nothing recorded today shows that all of them were reviewed.

  A satisfied OWASP control is shown on the threat, by the same rule: an operation of the flow starts
  inside the function, and the template expects the requirement. A control result covers one requirement
  in one whole component and is `satisfied` only when every question about it is, so the lane reads the
  answers for single functions in `obligations[]`. It takes an answer only when both assessments say
  `satisfied`, cite the function, and name no gap and nothing that speaks against it; and when the function
  was read completely. Any other answer about the same requirement and function leaves the function open
  and is not outvoted, whichever row or component it is in: one that is not `satisfied`, was not
  independently assessed or names a gap. An open function is not shown as satisfied. That control
  becomes `partially_supported`: `established` starts with its scope (only the named code, not the
  threat) and the number of satisfied places left out at the reference limit, then names the requirement,
  function, file and line; the citation points at the answer, and `missing_fact` asks for the other
  operations. When no place can be cited, or another proof is already shown, `missing_fact` gives the
  number of satisfied places instead. The mitigation then reads `partially_mitigated`, which never means that the threat is
  mitigated. A verified failure wins: the state is `gap_identified`, and a satisfied answer for the same
  requirement and function is not shown. A flow whose program is not known gets no such support. At the
  limit `max_declaration_records` satisfied functions are dropped before any other record, and the gap
  says how many verified control failures were lost, if any.

  The process attribute `reviewed_builds` (`included`, `not_included`, `unknown`) says whether a
  reviewed or captured build contains the program. Only the program's own build unit can say no:
  `not_included` means that its build was captured and does not have the program. The build of another
  program proves nothing, because a build that failed or was not tried looks the same. Everything else
  is `unknown`, takes no points off and gives its cause in `reviewed_builds_reason`:

  - no build unit is recorded for the program;
  - no build of its own build unit was captured;
  - the captured build of its build unit has no code in the program's language;
  - the records of that build do not settle whether the program is in it;
  - that build does not have the program, but the program takes remote input, contacts another machine
    (and so receives its replies) or has a stated deployment.

  When some build was captured, the gap `assembly.programs_with_unknown_build_state` counts the programs
  that have a build unit and stay unknown, by cause. `not_included` says nothing about what is shipped.
  Test code is recognized by its own evidence, whatever the builds say. A lower priority never removes a
  threat, except at `max_threats`, which a gap reports.

  Documents written before these fields existed have no `priority_factors` and no
  `relevant_asset_count`. Readers accept them; the job always writes both.

  `asset_ids[]` is in order of relevance, not by id: the assets tied to the threat, then those seen in
  the files of its flows, then the others its elements hold, each group with the most sensitive first.
  `relevant_asset_count` is the size of the first two groups. The impact summary and the reader views
  state the total. When all lists together need more than an eighth of `max_core_bundle_kb`, the
  longest are cut from the end (never below 100) and the threat says so; `held_by` stays complete.
  The sensitivity of an asset raises the priority of a threat only when the threat is tied to it: a
  secret and a threat about secrets (a secret read, an authentication check, a secret in arguments or
  the environment), an asset with evidence in a file of the threat's flow, or an asset in the data
  store the threat is about. Other assets change nothing.
- `obligations[]`: what a reviewer would need to establish to answer a threat's question, in the
  form the review protocol's proof obligations use.
- `supplied_documents[]`: ids of any target-supplied `dfd` or `threat_model` records, listed for
  a reader, not merged, with `authority: "intent"` and a note that the target's own text is
  untrusted context.
- `unknowns[]`.

### 6.4 Unknowns

`{id, kind, subject_ids[], statement, would_resolve[]}`, with `kind` closed:
`runtime_role_unknown`, `peer_unidentified`, `flow_endpoint_unresolved`, `protocol_unknown`,
`datastore_unidentified`, `boundary_not_established`, `deployment_not_described`,
`authentication_not_located`, `asset_sensitivity_unknown`, `uncited_model_inference`,
`evidence_request_unserved`, `no_element_established`, `citation_unresolved`. `would_resolve` names the input or evidence that would turn the
unknown into an element (for example `job_deployment_inventory/deployment_inventory`), which is
what makes the unknown list a work list.

An unknown is a statement about the model. A gap (section 7) is a statement about an input. A
missing deployment inventory is one gap and, typically, one `deployment_not_described` unknown per
process.

### 6.5 Rendered form

`publication.render` writes `dfd.mmd` (Mermaid `flowchart`) and `threat-model.md` from the
validated JSON. They are generated views: never hand-edited, each starting with a generated
banner, the target snapshot and the SHA-256 of the JSON it was rendered from. An output validator
re-renders and compares bytes.

- Boundaries are `subgraph` blocks; processes, stores and external entities use distinct shapes;
  each flow label carries its id, interaction and basis.
- Node ids are the element ids. Labels are sanitized target text (section 9).
- A diagram is bounded by `max_render_nodes`; a larger model renders one overview (processes,
  stores, external entities) plus one diagram per process, and the bound is a `truncated` gap
  when reached.
- `threat-model.md` has the tables a person reads: elements with basis, threats by boundary,
  unknowns with what would resolve them, and the input ledger.

Mermaid is the first form because the documentation already uses it and it needs no tool at
publication time. Graphviz output for the LaTeX report is open question 5.

## 7. Gap model

The job sets `strict_gaps=True`. Every gap is built with `interchange.producer_gap`; every
`terminal_status` is a member of `interchange.ProducerStatus`.

| Situation | `GapCode` | `scope_id` | Retryable |
| --- | --- | --- | --- |
| Declared producer has no accepted handoff in the claim | `input_unavailable` | `<producer>` | no |
| Producer is disabled in configuration | `input_unavailable` | `<producer>` | no |
| Producer not registered (deployment inventory before T-108) | `input_unavailable` | `job_deployment_inventory` | no |
| Upstream accepted with gaps or partial coverage | `producer_reported_gap` | `<producer>/<output_kind>` | no |
| Output kind declared but no shard or artifact published | `output_missing` | `<producer>/<output_kind>` | no |
| Lane read its input and established nothing | `empty_result` | `<lane>` | no |
| A bounded query, the element count or the render reached its limit | `truncated` | the query or bound name | no |
| A citation did not resolve | `location_unresolved` | the element id | no |
| Code-graph records, or files whose calls could not be read, left out for one reason | `producer_reported_gap` | the record, or `graph.not_established.<hash>` or `syntax.call_language.<hash>` for several | no |
| `--restart-from-step` makes threats from an assembly or control facts that older code wrote | `producer_reported_gap` | `assembly.older_working_file` | no |
| Reference data or an input record failed validation | `parser_error` | file or record | no |
| Model call failed, timed out or returned invalid output after retries | `producer_failed` | the partition | yes |
| Model call budget exhausted before every partition was sent | `truncated` | `elaboration.model_review` | no |

After a code change only a restart without a step is complete. A restart at the validation or
publication step refuses threats that older code made without the control results.

A reason that repeats is one gap. It gives the number of sites and files, and lists files with their counts up to a limit.

No input gap is retryable. The runtime never reuses an accepted attempt that has a retryable gap,
and running this job again over the same pinned inputs repeats the gap. The gap closes when its
producer publishes a new accepted handoff; that changes a pinned upstream digest, which reruns
this job without the flag.

Model elaboration that is disabled in configuration is not a gap: the unit returns the
disposition `CONFIGURED_DISABLED` and `origin.model` is `null`.

Units that only join other units' gaps carry them as payload and return `"gaps": []`, as
`job_ci_configuration_analysis` does, so each gap is counted once. The job is `SUCCEEDED` only
with no gaps; otherwise `COMPLETED_WITH_GAPS`. It fails only on an integrity error (a pinned
handoff or shard whose bytes changed) or on invalid reference data.

`result.json` carries the **input ledger**: one row per declared input with
`{producer, output_kind, state, handoff_sha256, coverage_disposition, upstream_gap_count,
records_read}` and `state` one of `read`, `absent`, `disabled`, `not_registered`, `partial`,
`empty`. This is the "available, supplied, read, cited" distinction made visible: the ledger says
what was supplied and read, and `evidence.json` says what was cited.

### 7.1 When most inputs are missing

With only the catalog accepted (no build, no tree-sitter, no graph): declared executable build
points become processes with basis `declared`; there are no flows, no boundaries and no threats;
each process has `runtime_role_unknown` and `boundary_not_established` unknowns; every other input
is a gap. The job publishes that honest, nearly empty model as `COMPLETED_WITH_GAPS`. With not
even build units, it publishes zero elements, the gaps and one `unknown` naming what a first
element needs. It never fills the diagram from the model worker: elaboration does not run when
there are no deterministic elements to elaborate.

## 8. Provenance and what consumers may do

Datasets (`Job.datasets`), all with authority `routing_context` except the receipts:

| Output kind | Schema | Disposition | Sensitivity |
| --- | --- | --- | --- |
| `generated_dfd` | `appsec-review/generated-dfd/1` | artifact_only | internal |
| `generated_threat_model` | `appsec-review/generated-threat-model/2` | artifact_only | internal |
| `generated_model_evidence` | `appsec-review/generated-model-evidence/1` | artifact_only | internal |
| `generated_model_views` | `text/markdown` | artifact_only | internal |
| `threat_model_documents` | `appsec-review/threat-model-generation/1` | artifact_only | internal |
| `threat_model_receipts` | `appsec-review/threat-model-receipt/1` | protected, authority `provisional` | sensitive |

A new dataset family `threat_model` is added to `runtime.datasets.FAMILIES`. The first slice is
artifact-only; an indexed publication (a retrieval index of its own, never `documents`) is added
with its first index consumer (plan, follow-ups).

Why `routing_context`: under the review's admissibility rule (R3) any entity kind not listed as
direct evidence is indirect for every predicate. Generated elements are never listed. They "may
guide search, never satisfy an obligation".

| Consumer | May | May not |
| --- | --- | --- |
| `job_target_catalog`, `document_context` product | Nothing changes | Count a generated model as a supplied `dfd` or `threat_model`; the catalog gap stays |
| `job_document_issue_analysis` | Later: compare a supplied document against the generated model and raise reconciliation candidates, with the generated side as routing context | Use the generated model as document evidence or as the owner's statement of intent |
| `job_review_prioritization` | Not a consumer (it runs upstream) | |
| `job_review_package_assembly` | Later, by a package schema change: attach `architecture_context` (process, boundary and entry-point ids) to a unit as routing context | Present a generated boundary as evidence: `scope.trust_boundary_id` holds one only with its `trust_boundaries` state and basis, as routing context (open question 2) |
| `job_inference_security_review` | Use element and threat ids to decide where to look | Cite a generated element to satisfy a predicate; a claim cites the underlying source evidence |
| `job_final_report_publication` | Later: an appendix titled as generated, behind a gate capability like the other attachments | Present it as the target's architecture or as findings |
| Finding metrics, T-070, T-076 | Offer attacker-position *candidates* per entry point to a reviewer or to operator slice rules | Fill a finding's `attacker_position`; that field "is never inferred" and stays null until the review records it |
| T-073, T-086 coverage adapter | Read `entry_points[]` as one candidate entry-point catalogue, if T-086 decides so | Treat it as complete; its ledger says what it could not see |

The first slice changes no consumer. The consumer today is the person reading the views and the
dataset inventory. Each "later" row is its own follow-up with its own decision.

## 9. Untrusted text

Names and descriptions come from the target (artifact names, routes, symbols, service names). They
are data:

- rendering replaces every character outside `[A-Za-z0-9 _./:#-]` and truncates to 80
  characters; node ids never contain target text;
- the model worker receives them inside the labelled evidence table under the governing rules,
  never as instructions;
- a target's own `dfd` or `threat_model` text is not shown to the worker at all in the first
  slice, so a target cannot steer the generated model through its documents;
- nothing from the target selects guidance, tools or configuration.

## 10. Configuration and guidance

Central TOML only; nothing about models, budgets or pools goes in a prompt.

```toml
[jobs.job_threat_model_generation]
name = "threat_model_generation"
workers = 2

[jobs.job_threat_model_generation.settings]
enabled = false            # open question 3
max_processes = 200
max_entry_points = 4000
max_flows = 8000
max_threats = 4000
max_query_rows = 2000
max_evidence_refs_per_element = 8
max_render_nodes = 120

[jobs.job_threat_model_generation.settings.reservation]
cpu = 2
memory_mb = 1024
io_slots = 1
admission_timeout_seconds = 600

[jobs.job_threat_model_generation.settings.model]
enabled = false
provider = "claude-cli"
model = "claude-haiku-5-5"
reasoning = "medium"
max_input_tokens = 48000
max_output_tokens = 8000
timeout_seconds = 300
retries = 1
max_calls = 8
```

plus one `[jobs.job_threat_model_generation.steps.<step>]` table per step of section 4. Settings
are parsed by a typed `ThreatModelSettings` with unknown keys rejected and every bound range
checked; the job is added to `PROFILE_MODEL_JOBS` so a profile can override the model keys.

Runtime guidance, following the add-runtime-guidance checklist:

- role `threat_modeler` in `pipeline/guidance/registry.json` (responsibility: propose names,
  assets and threats for supplied elements, citing supplied evidence labels; prohibited: new
  elements without citations, severity, compliance statements, statements about runtime state);
- persona: the existing `generalist` persona; no new persona;
- task `pipeline/guidance/tasks/threat-model-generation/elaborate_process.md` with the bounded
  question and an exact JSON example that validates against the output schema;
- runtime skill `pipeline/skills/threat-model-elaboration/SKILL.md`, audience `runtime-worker`,
  registered under `runtime_skills` for this job only and loaded through `load_runtime_skill`;
- a `SPECIALIZED_WORKERS` entry so the prompt is composed, hash-pinned under
  `runs/<run-id>/data/guidance/<bundle-sha256>/` and rendered by the existing path.

The worker has no tools and no retrieval. No worker authority is widened: shared behaviour stays
in `governing-rules.md`, and the role text repeats none of it.

## 11. Determinism, reuse, repair

- Deterministic steps are pure functions of the accepted inputs, the settings and the three
  reference files. Output is canonical JSON; arrays are sorted by id; content carries no
  timestamps, host names or attempt-specific paths except in `origin` and `result.json`.
- Reuse follows the runtime: the attempt is reused when the upstream handoff digests, resolved
  configuration, dataset contract and release identities match. The reference data files are part
  of the job's release pattern in `release-dependencies.json` and their hashes are in the result,
  so a changed template or catalog invalidates reuse through the operator-declared release, as
  for other jobs.
- Accepted results of other jobs can be hundreds of megabytes, almost all of it unit results this
  job never reads. `load.accepted_inputs` parses each one once and saves an outline (the handoff
  without the unit results, with its digest) in the attempt's own
  `metadata/handoff-outlines.json`. Later steps run in new processes and read that. Before an
  outline is used, the result file it came from is hashed again; if the file changed, the full
  result is read and checked as before. If the saved outlines themselves were changed, the step
  fails. An attempt without the file reads the full results.
- The model step stores one receipt per partition at a run-level path
  (`data/threat-model/receipts/<key>.json`), keyed by the SHA-256 of the partition's canonical
  request, the pattern the OWASP workbench uses for its receipts. A later attempt with an
  unchanged partition reuses the receipt after checking its identity, so a repair that changes
  one upstream input re-asks only the affected partitions. Recorded replay is keyed by the masked
  request, which is deterministic per unit.
- Repair: a rejected or partial upstream that is later repaired changes that producer's handoff
  digest, so the resume plan re-runs this job and nothing upstream of it. Any change to this
  job's contract or datasets changes its attempt identity. Adding the job to a configuration does
  not rewrite frozen runs.
- Validation happens before publication: schema, unique ids, flow endpoints exist, every element
  has a resolving citation, views re-render to the same bytes. A violation rejects the attempt;
  it does not publish a partial model with a warning.

## 12. Relation to F07, F06, T-070 and the entry-point items

- **F07** (T-059): this job is F07's producer. It covers assets, actors, boundaries, flows,
  threats, obligations and unknowns, consumes classification, applicability, deployment and build
  facts, uses typed missing-evidence requests, and treats target-owned exclusions as untrusted
  context. F07's "document-candidate routing into independent review" (generated threats becoming
  hunts) is deferred to a follow-up.
- **F06** (T-059): T-108 is the static half only (publish the existing inventory). Imported
  service observations, freshness and drift, and live collectors stay in F06.
- **T-070** slices findings by attacker position for a game team. This job does not slice
  findings and does not fill finding fields. It offers attacker-position candidates per entry
  point, which T-076 may show to the reviewer who records the field.
- **T-086** must decide whether entry points come from `surface:entry:*` tags or code-graph
  facts. This job reads code-graph facts and syntax directly and does not make that decision for
  the coverage adapter.
- **T-091** (conditional automake `SUBDIRS`) and **T-098** (vendored third-party code) limit the
  process inventory on Freeciv until they are fixed; the job does not work around them.

## 13. Cost and capacity

Host: 24 cores, about 15 GiB.

- Deterministic steps read SQLite shards read-only and hold facts in memory. The bounds in
  section 10 cap the working set (at most 4,000 entry points, 8,000 flows and 4,000 threats);
  the reservation is 2 CPUs and 1 GiB. These are design bounds, not measurements: the Freeciv
  run by the walk session measures them.
- The job runs after the heavy producers (CodeQL, the compiled analyses), not beside them, and
  takes one I/O slot.
- Model use is off by default. When on: at most `max_calls` = 8 calls of at most 48,000 input
  and 8,000 output tokens, two at a time, so at most 384,000 input and 64,000 output tokens per
  attempt before receipt reuse.
- The interaction queries are the main cost on a large target: one bounded full-text query per
  catalog callee name against the tree-sitter shards. The catalog is a few dozen names.

## 14. Alternatives considered

| Alternative | Why not |
| --- | --- |
| A model worker reads the code and writes the DFD | Unevidenced by construction, not repeatable, scans the target during inference, and target text would steer it. Rule 2 could only be checked after the fact |
| Two jobs (DFD, then threat model) | The DFD has no second consumer yet, and each job costs the full registration surface. The schemas and dataset kinds are separate, so a later split is mechanical |
| Call `extract_inventory` inside this job | The inventory is evidence other consumers need; publishing it once as its own dataset keeps the build graph and deployment graph distinct (F06) |
| Write the generated model into the `documents` index as kind `dfd` and `threat_model` | Document records have no origin field; every consumer would take it for the target's own document. Rejected outright |
| `CHECKOUT` access with a scan for listeners and descriptors | Violates "query bounded indices"; duplicates the catalog and tree-sitter jobs; the walk has not verified a second reader of the tree |
| Reuse `surface:entry:*` tags as the entry-point source | No job emits them (T-086) |
| Fill `scope.trust_boundary_id` without saying what it rests on | A generated boundary would look authoritative; packages state the basis, every candidate and the reason for none |
| Use source history and change context as inputs | They rank where change concentrates; they do not establish an element. They can order the threat list later without a contract change to the schemas |
| Read CodeQL SARIF observations | Findings, not structure; the graph facts already carry sources and sinks |
| Attack trees or PASTA instead of STRIDE per interaction | They need the owner's goals and business context, which is exactly what is unknown. STRIDE per interaction is mechanical over an evidenced DFD |
| A structurizr or Threat Dragon file as the primary output | A tool format as the source of truth cannot carry citations, gaps and unknowns. An export can be rendered later from the JSON |

## 15. Smallest end-to-end slice

Deterministic only, no model, no consumer change:

1. the contract module and schemas;
2. the structure lane (catalog build units, artifacts, link relations) and the interaction lane
   (code-graph entry and sink facts, tree-sitter call sites);
3. DFD assembly, deterministic threat enumeration from the template catalog, citation
   validation;
4. Mermaid and Markdown views;
5. the job with the input ledger, strict gaps and artifact-only datasets.

That is enough to run on Freeciv after the walk reaches the code-graph job and to judge whether
the output is worth the model step, the deployment job and the consumers.

## 16. Open questions for the user

1. **Required catalog envelope.** The accepted constraint is "every input is optional". An
   accepted-evidence job needs one upstream handoff to bind its target snapshot. Recommendation:
   the `job_target_catalog` envelope is required and all its outputs are optional.
2. **Review packages.** May a generated boundary ever be shown to review workers, as a separate
   `architecture_context` routing field? Decided: yes, in `trust_boundary_id`, beside `trust_boundaries`,
   which marks it as routing context ([package contract](review-package-contract.md)).
3. **Default enablement.** Recommendation: merge with `enabled = false` and the model off, and
   enable the deterministic job after the walk's first Freeciv run of it has been read.
4. **Deployment job in scope.** Is T-108 (publishing the existing deployment inventory)
   approved as part of this work? Without it the web-service answer in section 1 stays "no
   deployment facts".
5. **Report form.** Should the final report carry the generated model as an appendix, and if so
   is Mermaid in the HTML report enough or is Graphviz for the LaTeX report wanted?
6. **Model profile.** Which model should the optional elaboration use in the production profile?
   The base configuration follows the other in-job workers.
7. **Generated threats as hunts.** F07 names routing candidates into independent review. Is that
   wanted after the first slice, or should the generated model stay a reading aid?
8. **Gate from T-059.** T-059 gates every fleet row on T-057's first scored run. Does this
   request lift that gate for F07 and the static half of F06?

## 17. Historical implementation status (first slice only)

On branch `dfd-threat-model`, not merged. Unit tests only; integration, acceptance and live
validation have not been run.

Implemented: the contract and closed schemas; the three reference data files; the structure and
interaction lanes; assembly; template threats; citation validation; the Mermaid and Markdown
views; the evidence view over admitted index shards; the job itself, disabled by default.

The following were limitations of that slice, not of current output. Sections 5 and 6 describe current control assessments.

- **Model elaboration** (section 4.2) and its guidance. `origin.model` is always `null`.
- **Declarations lane** (declared operations, dependencies, OWASP roles and results, tags, tool
  observations) and the crosswalk's `related_controls`. The crosswalk data exists and is carried
  on each threat.
- **Deployment inventory** (T-108). Every run records the not-registered gap, so every run
  completes with gaps.
- **Mitigation evidence.** Every threat's mitigation state is `not_examined`.
- **Assets.** The list is empty; each data store has an `asset_sensitivity_unknown`.
- **Threats on data stores.** `datastore_query` and `file_write` flows get a data-store element
  and a `datastore_unidentified` unknown but no boundary and no candidate threat, because a
  boundary rule needs a derived external entity.
- **Consumers.** None reads the outputs.

Two properties of real index data shape the result. Payloads are stored after secret redaction,
so a name or path containing a secret-like word arrives as `<redacted>`; such a process is
identified by its record, not its name, and the lane reports a gap. And tree-sitter call sites
are matched by exact written name against a C and C++ callee list, so a target that wraps the
system calls shows its wrappers, not its handlers.
