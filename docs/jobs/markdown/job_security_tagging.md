---
title: "job_security_tagging — Visual Architecture & Dataflow Dossier"
kind: "operations"
subsystem: "review inference and guidance"
status: "current"
jobs: ["job_security_tagging"]
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---

# job_security_tagging — Visual Architecture & Dataflow Dossier

> **Pipeline Stage:** Stage 4 — Index & Posture | **Dispatch:** `review_graph` | **Target Access:** `checkout` | **Enabled (dev):** `true` | **Canonical Contract:** [`docs/operations/job_security_tagging.md`](../../operations/job_security_tagging.md) | **PDF Edition:** [`job_security_tagging.pdf`](../pdf/job_security_tagging.pdf)

## Job Contract & Epistemic Boundary

| Dimension | Value |
| --- | --- |
| **Job ID** | `job_security_tagging` (`security_tagging`) |
| **Stage / Subsystem** | Stage 4 (Index & Posture) / `review inference and guidance` |
| **Execution Mode** | LLM + Index + Deterministic |
| **Steps / Tasks** | 7 steps / 12 tasks (max workers: `4`) |
| **Accepted Inputs** | 106 artifacts (56 required, 50 optional) from 24 upstream producer(s) |
| **Published Datasets** | 2 datasets (1 indexed, 1 artifact-only) |
| **Downstream Consumers** | 12 job(s) consume sealed `current/out/` artifacts |
| **Retrieval Indexes / MCP** | `tags` / `coverage`, `find`, `query_dataset_inventory`, `search`, `trace` |
| **Bound Tools** | Container: None · Internal: None |
| **Model / Guidance** | Providers: profile · Models: profile · Specialized workers: 1 |
| **Dagster Predecessors** | `job_code_graph_index`, `job_binary_evidence_indexing`, `job_debug_symbol_indexing`, `job_post_build_security_assessment` |
| **Strict Gaps** | `true` |

### Purpose & Epistemic Boundary

Publish evidence-bound security routing tags and a tag-cloud view from accepted source, graph,
observation and coverage records. An observed or invoked capability is not a vulnerability;
a crosswalk-derived tag means applicable, not present or satisfied. The handoff deliberately
publishes an empty `security_findings` list.

---

## 1. Macro Architecture & Trust Boundaries

```mermaid
flowchart LR
  classDef up fill:#F1F5F9,stroke:#334155,stroke-width:1.5px,color:#0F172A
  classDef core fill:#0F172A,stroke:#0F766E,stroke-width:2px,color:#FFFFFF
  classDef iface fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef llm fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef down fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef seal fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  subgraph UP["Upstream Producers (sealed current/out/)"]
    UP0["job_target_catalog<br/>7 artifacts (7 req / 0 opt)<br/>target_artifact_inputs, source_files +5"]:::up
    UP1["job_dependency_intelligence<br/>12 artifacts (3 req / 9 opt)<br/>native_discovery, native_component_curation +10"]:::up
    UP2["job_debug_symbol_indexing<br/>6 artifacts (3 req / 3 opt)<br/>normalized_symbols, symbol_coverage +4"]:::up
    UP3["job_language_build<br/>5 artifacts (3 req / 2 opt)<br/>topology_refinement_inputs, build_actions +3"]:::up
    UP4["job_ci_configuration_analysis<br/>4 artifacts (3 req / 1 opt)<br/>ci_observations, ci_findings +2"]:::up
    UP5["job_cpp_compiled_analysis<br/>8 artifacts (2 req / 6 opt)<br/>cpp_build_graph, clang_ast +6"]:::up
    UP6["job_code_graph_index<br/>5 artifacts (2 req / 3 opt)<br/>code_graph_facts, code_graph_stages +3"]:::up
    UP7["job_codeql_analysis<br/>5 artifacts (2 req / 3 opt)<br/>codeql_database, codeql_predecessor_import +3"]:::up
    UP8["job_artifact_indexing<br/>4 artifacts (2 req / 2 opt)<br/>artifact_catalog, archive_members +2"]:::up
    UP9["job_artifact_security_analysis<br/>4 artifacts (2 req / 2 opt)<br/>artifact_security_observations, artifact_security_results +2"]:::up
    UP10["job_change_context_analysis<br/>4 artifacts (2 req / 2 opt)<br/>change_context, change_context_documents +2"]:::up
    UP11["job_clang_static_analysis<br/>4 artifacts (2 req / 2 opt)<br/>clang_static_observations, clang_static_scope_coverage +2"]:::up
    UP_MORE["+12 more upstream jobs<br/>(38 additional artifacts)"]:::up
  end

  subgraph JOB["job_security_tagging (7 steps · 12 tasks)"]
    ENGINE["job_security_tagging<br/>Mode: LLM + Index + Deterministic<br/>Isolation: attempt_&lt;NNNN&gt; → current"]:::core
    LLM_BOX["Bounded Model / Guidance<br/>configured model<br/>1 specialized worker(s)"]:::llm
    ENGINE <--> LLM_BOX
    SEAL["Atomic Seal<br/>2 dataset(s) · gaps.jsonl · status.json"]:::seal
    ENGINE --> SEAL
  end

  subgraph DOWN["Downstream Consumers"]
    DN0["job_document_issue_analysis<br/>2 artifact(s)"]:::down
    DN1["job_dossier_publication<br/>2 artifact(s)"]:::down
    DN2["job_independent_review_club<br/>2 artifact(s)"]:::down
    DN3["job_inference_security_review<br/>2 artifact(s)"]:::down
    DN4["job_lean_finding_verification<br/>2 artifact(s)"]:::down
    DN5["job_owasp_control_assessment<br/>1 artifact(s)"]:::down
    DN6["job_poc_generation<br/>2 artifact(s)"]:::down
    DN7["job_remediation_planning<br/>2 artifact(s)"]:::down
    DN8["job_review_data_indexing<br/>2 artifact(s)"]:::down
    DN9["job_review_package_assembly<br/>2 artifact(s)"]:::down
    DN10["job_source_only_judgment<br/>2 artifact(s)"]:::down
    DN11["job_threat_model_generation<br/>1 artifact(s)"]:::down
  end
  UP0 --> ENGINE
  UP1 --> ENGINE
  UP2 --> ENGINE
  UP3 --> ENGINE
  UP4 --> ENGINE
  UP5 --> ENGINE
  UP6 --> ENGINE
  UP7 --> ENGINE
  UP8 --> ENGINE
  UP9 --> ENGINE
  UP10 --> ENGINE
  UP11 --> ENGINE
  UP_MORE --> ENGINE
  SEAL --> DN0
  SEAL --> DN1
  SEAL --> DN2
  SEAL --> DN3
  SEAL --> DN4
  SEAL --> DN5
  SEAL --> DN6
  SEAL --> DN7
  SEAL --> DN8
  SEAL --> DN9
  SEAL --> DN10
  SEAL --> DN11
```

---

## 2. Intra-Job Execution & Parallelism DAG

Ordered topologically from declared `task.dependencies` (Kahn wave sort). Tasks within the same wave execute concurrently up to configured pool/worker limits.

```mermaid
flowchart LR
  classDef DET fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef CONTAINER fill:#F0FDFA,stroke:#0F766E,stroke-width:1.5px,color:#0F172A
  classDef LLM fill:#F5F3FF,stroke:#6D28D9,stroke-width:1.5px,color:#0F172A
  classDef FEED fill:#F0F9FF,stroke:#0369A1,stroke-width:1.5px,color:#0F172A
  classDef INDEX fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef SEAL fill:#F0FDF4,stroke:#15803D,stroke-width:1.6px,color:#0F172A

  subgraph S_taxonomy["Step: taxonomy"]
    T0["load_taxonomy<br/>[DET] W0 · 1w · application"]:::DET
  end
  subgraph S_scope["Step: scope"]
    T1["resolve_inputs<br/>[DET] W1 · 1w · application"]:::DET
  end
  subgraph S_collection["Step: collection"]
    T2["coverage_gaps<br/>[DET] W2 · 1w · application"]:::DET
    T3["observation_facts<br/>[DET] W2 · 1w · application"]:::DET
    T4["source_facts<br/>[DET] W2 · 1w · application"]:::DET
  end
  subgraph S_collation["Step: collation"]
    T5["collate_facets<br/>[DET] W3 · 1w · application"]:::DET
    T6["model_pass<br/>[LLM] W4 · 1w · application"]:::LLM
  end
  subgraph S_crosswalk["Step: crosswalk"]
    T7["apply_crosswalk<br/>[DET] W5 · 1w · application"]:::DET
  end
  subgraph S_integrity["Step: integrity"]
    T8["validate_assignments<br/>[DET] W6 · 1w · application"]:::DET
  end
  subgraph S_publication["Step: publication"]
    T9["publish_index<br/>[INDEX] W7 · 1w · index"]:::INDEX
    T10["publish_tag_cloud<br/>[DET] W7 · 1w · application"]:::DET
    T11["publish_handoff<br/>[SEAL] W8 · 1w · application"]:::SEAL
  end
  T0 --> T5
  T1 --> T5
  T4 --> T5
  T3 --> T5
  T2 --> T5
  T0 --> T6
  T1 --> T6
  T5 --> T6
  T0 --> T2
  T1 --> T2
  T0 --> T3
  T1 --> T3
  T0 --> T4
  T1 --> T4
  T0 --> T7
  T1 --> T7
  T4 --> T7
  T3 --> T7
  T2 --> T7
  T5 --> T7
  T6 --> T7
  T0 --> T8
  T4 --> T8
  T3 --> T8
  T2 --> T8
  T5 --> T8
  T6 --> T8
  T7 --> T8
  T0 --> T11
  T1 --> T11
  T4 --> T11
  T3 --> T11
  T2 --> T11
  T5 --> T11
  T6 --> T11
  T8 --> T11
  T9 --> T11
  T10 --> T11
  T0 --> T9
  T1 --> T9
  T8 --> T9
  T0 --> T10
  T8 --> T10
  T0 --> T1
```

---

## 3. Artifact, Index & Retrieval Lineage

```mermaid
flowchart LR
  classDef step fill:#F1F5F9,stroke:#334155,stroke-width:1.4px,color:#0F172A
  classDef idx fill:#EFF6FF,stroke:#1D4ED8,stroke-width:1.5px,color:#0F172A
  classDef art fill:#F8FAFC,stroke:#64748B,stroke-width:1.3px,color:#0F172A
  classDef mcp fill:#F0FDF4,stroke:#15803D,stroke-width:1.5px,color:#0F172A

  PS0["Step: publication"]:::step
  DS0["tag_assignments<br/>appsec-review/tag-assignment/1<br/>(indexed)"]:::idx
  PS0 --> DS0
  MCP0["MCP: find"]:::mcp
  DS0 --> MCP0
  MCP1["MCP: search"]:::mcp
  DS0 --> MCP1
  MCP2["MCP: trace"]:::mcp
  DS0 --> MCP2
  DS1["tagging_documents<br/>appsec-review/security-tagging-handoff/1<br/>(artifact_only)"]:::art
  PS0 --> DS1
  MCP3["MCP: coverage"]:::mcp
  DS1 --> MCP3
  MCP4["MCP: query_dataset_inventory"]:::mcp
  DS1 --> MCP4
```

---

## 4. Step-by-Step Visual Swimlanes (Topological Order)

### Step 1: `taxonomy` (1 task)

1. In `taxonomy.load_taxonomy`, verify configured vocabulary, capability-rule and crosswalk file
   hashes. Reject unknown settings, invalid bounds or incompatible taxonomy.
2. Record identities, namespace status and crosswalk count. Proposed/fixture namespaces do not
   acquire active or authoritative status merely by being loaded.

#### Edit the PII and upload catalog

1. Open [`data/reference/taxonomy/capability-rules.json`](../../../data/reference/taxonomy/capability-rules.json)
   and find `identifiable_data.categories`. For another spelling of a known field, **extend the
   existing category**. For example, in the `email` record change only the `field` array to
   `["email", "email_address", "emailAddress", "contactEmail"]`. Leave `format` and
   `environment_key` intact. This keeps the tag `data:personal-field:email`.
2. For a genuinely different category, **append a record** instead. For example,
   `{"id":"loyalty-account","kind":"personal_field","selectors":{"field":["customerLoyaltyId"]}}`
   adds `data:personal-field:loyalty-account`. Use the
   [selector guide](../../architecture/security-tag-taxonomy.md#choosing-a-catalog-selector) for
   object fields, environment keys, file uploads and media types. Enter only names or types,
   never a sample value. No change to `vocabulary.json` or Python is needed for these edits.
3. From the repository root in Linux/WSL, validate the saved catalog with the job's parser,
   then compute the digest of the **whole file**, not just the edited JSON object:

   ```bash
   rules=data/reference/taxonomy/capability-rules.json
   PYTHONPATH=src .venv/bin/python -c 'import json, sys; from appsec_review.identifiable_data import parse_privacy_catalog; parse_privacy_catalog(json.load(open(sys.argv[1]))["identifiable_data"])' "$rules" &&
     sha256sum "$rules"
   ```

4. Copy the 64-character digest into **`capability_rules_sha256`** under
   `[jobs.job_security_tagging.settings.taxonomy]` in [`appsec-review.toml`](../../../appsec-review.toml).
   Leave `vocabulary_sha256` and `crosswalk_sha256` alone. Review and commit the JSON and TOML
   together. A later edit, even whitespace, requires recomputing the digest. Do not edit a
   run's frozen configuration, its tag cloud, or a downstream index to apply the change.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W0 | `taxonomy.load_taxonomy` | **DET** | `1` / `application` | _none (entry)_ | In-process / undeclared (`T-147`) · [`job.py#L509`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L509) |

### Step 2: `scope` (1 task)

1. In `scope.resolve_inputs`, resolve declared `Job.consumes` SQLite and JSON `Artifact`s directly
   from `jobs/<upstream>/*/current/out/<artifact>/` (`SOURCE_FILES`, `COMPONENTS`, `BUILD_UNITS`,
   `CODE_GRAPH_FACTS`, optional `ALTERNATE_CPG_INDEX`, `TREE_SITTER_AST`, `PRIORITY_ITEMS`,
   scanner/compiled/history/dependency shards, etc.) and verify target fingerprint agreement.
2. Resolve project/component subjects under explicit ownership rules, recording component
   coverage and a component-topology hash. Files belong to components by folder and by the source
   lists of Visual Studio projects; a file listed by several projects counts for each of them
   ([rules](../../architecture/collation-pass.md#35-component-roll-up-and-target-class)). Freeze upstream shard, topology, and ownership
   identities.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W1 | `scope.resolve_inputs` | **DET** | `1` / `application` | `taxonomy.load_taxonomy` | In-process / undeclared (`T-147`) · [`job.py#L521`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L521) |

### Step 3: `collection` (3 tasks)

1. In `collection.source_facts`, stream catalog language/path facts and eligible graph entry/sink
   facts in bounded shard chunks (`max_entities_per_shard = 500000`) across the AAA-scale corpus.
   For invoked tags, verify graph schema, admissibility, mapped class, exact source span, and
   component ownership; reject or qualify nonresolving facts with named reasons. The
   [behavior leaves](../../architecture/security-tag-taxonomy.md#behavior-leaves-what-the-code-does)
   keep written call candidates separate from resolved operations and classify PII movement
   only on a connected output path.
2. In `collection.observation_facts`, map only configured producer/rule combinations and
   observations from read-only producer SQLite shards. Preserve reported weakness/severity basis;
   do not turn a scanner assertion into independent confirmation.
3. In `collection.coverage_gaps`, turn noncomplete upstream coverage and missing required index
   families into reported gap tags. Merge duplicate assignment identities under the AAA-scale
   assignment ceiling (`max_assignments = 5000000`) without corpus-dropping truncation; overflow
   fails rather than silently dropping tags.

For an upload/PII review, use the [catalog editing procedure](../../operations/job_security_tagging.md#edit-the-pii-and-upload-catalog)
to change which declarations and reads qualify.
An accepted schema may yield `data:potential-upload:photo` or a declared
`data:personal-field:email` without compilation. Declarations come from inline OpenAPI 3.0/3.1
JSON/YAML request schemas, not responses or examples. For example, a resolved
`request.getParameter("customerId")` can yield `data:personal-field:account-id`;
`getPart("profilePhoto")` can yield `data:potential-upload:photo`, not a face/GPS claim.
Only a bound accessor is an observed read;
only a complete value-preserving output path yields `data:personal-flow:email`. Missing
inputs, unsupported bindings, and caps limit coverage. No upload, field sample, or value hash
is an input to a search term or an output of the classifier.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W2 | `collection.coverage_gaps` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs` | In-process / undeclared (`T-147`) · [`job.py#L567`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L567) |
| W2 | `collection.observation_facts` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs` | In-process / undeclared (`T-147`) · [`job.py#L561`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L561) |
| W2 | `collection.source_facts` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs` | In-process / undeclared (`T-147`) · [`job.py#L541`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L541) |

### Step 4: `collation` (2 tasks)

1. In `collation.collate_facets`, classify cataloged source files under the resolved
   `source_dispositions` table (`[jobs.job_security_tagging.settings.collation]`), stream only
   hash-verified first-party source bytes within configured per-file (`max_source_bytes_per_file = 262144`)
   and AAA-scale per-component (`max_files_per_component = 500000`) bounds, decode them as UTF-8 or
   Windows-1252, evaluate lexical/path,
   tag-to-facet, and facet-to-facet rules across the closed `role`, `exposure`, `trust`,
   `mechanism`, `asset`, and `state` namespaces, roll up facets per component, derive `target:*`
   classes, and publish `collation.json` (`appsec-review/collation-pass/1`) and `facet-facts.json`
   (indexed under shard `facets`).
2. In `collation.model_pass`, publish a disabled `unit-purposes.json` record with zero model calls
   unless `settings.collation.model_pass.enabled` is true (`false` in every shipped profile). When
   enabled, dispatch one bounded `unit_purpose` model request per first-party component and accept
   `unit-purpose-proposal/1` claims only when every `role`/`asset` value is in the pinned
   vocabulary, every claim cites a supplied `path:line` excerpt or deterministic assignment ID, and
   `purpose` is within 600 characters; rejected proposals or transport errors record a named gap
   without altering deterministic facets. When the provider refuses a request and fallback models
   are configured, one of them answers, and the record names that model under `refusal_fallback`.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W3 | `collation.collate_facets` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs`, `collection.source_facts`, `collection.observation_facts`, `collection.coverage_gaps` | In-process / undeclared (`T-147`) · [`job.py#L572`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L572) |
| W4 | `collation.model_pass` | **LLM** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs`, `collation.collate_facets` | In-process / undeclared (`T-147`) · [`job.py#L589`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L589) |

### Step 5: `crosswalk` (1 task)

1. In `crosswalk.apply_crosswalk`, group observed inputs only by the rule's supported scope:
   same subject, component, project, or supported CI-job context.
2. Emit derived tags with rule identity and `derived_from` inputs. If a resulting namespace uses
   a catalog fixture, emit `gap:catalog-fixture`; do not present the fixture as a live feed.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W5 | `crosswalk.apply_crosswalk` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs`, `collection.source_facts`, `collection.observation_facts`, `collection.coverage_gaps`, `collation.collate_facets`, `collation.model_pass` | In-process / undeclared (`T-147`) · [`job.py#L614`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L614) |

### Step 6: `integrity` (1 task)

1. In `integrity.validate_assignments`, merge collectors and derived records.
2. Validate namespace/basis rules and assignment identity; every derived input must exist and
   every nonderived assignment must cite evidence. Compute basis/family counts only after this check.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W6 | `integrity.validate_assignments` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `collection.source_facts`, `collection.observation_facts`, `collection.coverage_gaps`, `collation.collate_facets`, `collation.model_pass`, `crosswalk.apply_crosswalk` | In-process / undeclared (`T-147`) · [`job.py#L648`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L648) |

### Step 7: `publication` (3 tasks)

1. In `publication.publish_index`, write immutable `TAG_ASSIGNMENTS` SQLite family shards
   (`out/tag_assignments/<shard_id>-<fingerprint>.sqlite`, `appsec-review/tag-assignment/1`) with
   assignment, subject, and derivation relationships, binding taxonomy, topology, upstream shard,
   and content fingerprints.
2. In `publication.publish_tag_cloud`, read `size_basis` alongside `display_count`. Site and
   flow counts distinguish behaviors within a single component; scanner, gap, and component
   counts are separate. Retain the vocabulary's namespace rollup gaps.
3. In `publication.publish_handoff`, write `TAGGING_DOCUMENTS` (`out/tagging_documents/`,
   `appsec-review/security-tagging-handoff/1`) inside
   `jobs/job_security_tagging/default/attempt_<NNNN>/out/`, joining standing and collector/rollup
   gaps, gap tags, counts, ownership policy, and artifact references. Seal `attempt_<NNNN>`
   read-only (`chmod a-w`), write compact `<16 KB` `status.json`
   (`appsec-review/instance-status/1`) plus streaming `gaps.jsonl`
   (`appsec-review/producer-gap/1`), and atomically flip `current -> attempt_<NNNN>`. Publish
   routing facts, never security findings.

When comparing runs, check `tag-cloud.json` → `identifiable_data_catalog.capability_rules_sha256`
before interpreting a change in counts. Adding a selector can produce more classified sites
without a target code change. The cloud counts classified sites and paths, not people, uploaded
files, or runtime transfers.

| Wave | Task ID | Mode | Workers / Pool | Dependencies | Bound Tool / Handler |
| --- | --- | --- | --- | --- | --- |
| W7 | `publication.publish_index` | **INDEX** | `1` / `index` | `taxonomy.load_taxonomy`, `scope.resolve_inputs`, `integrity.validate_assignments` | In-process / undeclared (`T-147`) · [`job.py#L672`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L672) |
| W7 | `publication.publish_tag_cloud` | **DET** | `1` / `application` | `taxonomy.load_taxonomy`, `integrity.validate_assignments` | In-process / undeclared (`T-147`) · [`job.py#L689`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L689) |
| W8 | `publication.publish_handoff` | **SEAL** | `1` / `application` | `taxonomy.load_taxonomy`, `scope.resolve_inputs`, `collection.source_facts`, `collection.observation_facts`, `collection.coverage_gaps`, `collation.collate_facets`, `collation.model_pass`, `integrity.validate_assignments`, `publication.publish_index`, `publication.publish_tag_cloud` | In-process / undeclared (`T-147`) · [`job.py#L698`](../../../src/appsec_review/jobs/job_security_tagging/job.py#L698) |

---

## 5. Accepted Input Contract & Published Datasets

### Accepted Inputs

| Producer | Dataset | Schema | Availability | Missing Policy |
| --- | --- | --- | --- | --- |
| `job_artifact_indexing` | `artifact_catalog` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_indexing` | `archive_members` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_relationships` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_artifact_indexing` | `artifact_index_summary` | `appsec-review/artifact-indexing/1` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_security_results` | `appsec-review/artifact-security-observation/1` | `optional` | `gap` |
| `job_artifact_security_analysis` | `artifact_security_acceptance` | `appsec-review/artifact-security-analysis/1` | `required` | `reject` |
| `job_artifact_security_analysis` | `artifact_scanner_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_functions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_binary_evidence_indexing` | `binary_pseudo_c` | `appsec-review/binary-source-backing/1` | `optional` | `gap` |
| `job_binary_evidence_indexing` | `binary_evidence_summary` | `appsec-review/binary-evidence-index/1` | `required` | `reject` |
| `job_change_context_analysis` | `change_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_change_context_analysis` | `change_context_documents` | `appsec-review/change-context-analysis/1` | `required` | `reject` |
| `job_change_context_analysis` | `operator_exports` | `application/json` | `optional` | `gap` |
| `job_change_context_analysis` | `change_context_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_ci_configuration_analysis` | `ci_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_findings` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_documents` | `appsec-review/ci-configuration-analysis-handoff/1` | `required` | `reject` |
| `job_ci_configuration_analysis` | `ci_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_clang_static_analysis` | `clang_static_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_clang_static_analysis` | `clang_static_summary` | `appsec-review/clang-static-analysis-handoff/1` | `required` | `reject` |
| `job_clang_static_analysis` | `clang_static_raw` | `application/json` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_facts` | `appsec-review/graph-fact/1` | `required` | `reject` |
| `job_code_graph_index` | `code_graph_stages` | `appsec-review/code-graph-stage/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_checkpoints` | `appsec-review/code-graph-checkpoint/1` | `optional` | `gap` |
| `job_code_graph_index` | `code_graph_summary` | `appsec-review/code-graph-index/1` | `required` | `reject` |
| `job_code_graph_index` | `alternate_cpg_index` | `appsec-review/alternate-cpg/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_database` | `appsec-review/codeql-database-dir/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_predecessor_import` | `appsec-review/codeql-predecessor-import/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_graph_export` | `appsec-review/codeql-graph-export/1` | `optional` | `gap` |
| `job_codeql_analysis` | `codeql_observations` | `appsec-review/codeql-sarif-normalizer/4` | `required` | `reject` |
| `job_codeql_analysis` | `codeql_plan_and_summary` | `appsec-review/codeql-analysis-handoff/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_graph_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpg_analysis` | `cpg_summary` | `appsec-review/cpg-analysis/1` | `required` | `reject` |
| `job_cpg_analysis` | `cpg_binary` | `application/octet-stream` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_build_graph` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `clang_ast` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `llvm_ir` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `infer_observations` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `binary_symbols` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_blocked_branches` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_cpp_compiled_analysis` | `cpp_plan_and_summary` | `appsec-review/cpp-compiled-analysis/2` | `required` | `reject` |
| `job_cpp_compiled_analysis` | `cpp_case_material` | `application/octet-stream` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_cpp_symbol_index` | `clangd_summary` | `appsec-review/cpp-symbol-index/1` | `required` | `reject` |
| `job_cpp_symbol_index` | `clangd_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `normalized_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_debug_symbol_indexing` | `symbol_coverage` | `appsec-review/debug-symbol-coverage/1` | `required` | `reject` |
| `job_debug_symbol_indexing` | `target_decision` | `appsec-review/debug-symbol-decision/2` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `raw_artifact_refs` | `appsec-review/debug-symbol-inputs/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `reader_executions` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_debug_symbol_indexing` | `debug_symbol_summary` | `appsec-review/debug-symbol-indexing/1` | `required` | `reject` |
| `job_dependency_intelligence` | `native_discovery` | `appsec-review/native-discovery/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_component_curation` | `appsec-review/native-component-curation/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_metadata_investigation` | `appsec-review/native-metadata-investigation/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_inference_metrics` | `appsec-review/native-inference-metrics/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_spdx` | `SPDX-2.3` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_sbom_provenance` | `appsec-review/native-sbom-provenance/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_sbom_metrics` | `appsec-review/native-sbom-metrics/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `native_advisory_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `native_advisory_lookup` | `appsec-review/native-advisory-lookup/1` | `optional` | `gap` |
| `job_dependency_intelligence` | `dependency_context` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_dependency_intelligence` | `scorecard_responses` | `application/json` | `optional` | `gap` |
| `job_dependency_intelligence` | `dependency_intelligence_handoff` | `appsec-review/dependency-intelligence-handoff/1` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_observations` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_evidence` | `appsec-review/static-tool-evidence/2` | `required` | `reject` |
| `job_evidence_collection` | `static_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_language_build` | `topology_refinement_inputs` | `appsec-review/build-topology-refinement/1` | `required` | `reject` |
| `job_language_build` | `build_actions` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_language_build` | `jvm_build_actions` | `appsec-review/retrieval-index/2` | `optional` | `gap` |
| `job_language_build` | `language_build_receipts` | `appsec-review/language-build-handoff/2` | `required` | `reject` |
| `job_language_build` | `build_workspaces` | `application/octet-stream` | `optional` | `gap` |
| `job_post_build_security_assessment` | `build_security` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_post_build_security_assessment` | `build_security_documents` | `appsec-review/post-build-security-assessment/1` | `required` | `reject` |
| `job_profile_data` | `profile_data` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_profile_data` | `profile_data_handoff` | `appsec-review/profile-data-handoff/1` | `required` | `reject` |
| `job_review_prioritization` | `priority_items` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_review_prioritization` | `prioritization_documents` | `appsec-review/review-prioritization/1` | `required` | `reject` |
| `job_source_history_analysis` | `history_signals` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_source_history_analysis` | `history_documents` | `appsec-review/source-history-analysis/2` | `required` | `reject` |
| `job_source_history_analysis` | `raw_git_history` | `application/octet-stream` | `optional` | `gap` |
| `job_source_history_analysis` | `history_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_sets` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_scope_coverage` | `appsec-review/cpp-index-coverage/1` | `optional` | `gap` |
| `job_svf_alias_analysis` | `svf_alias_summary` | `appsec-review/svf-alias-analysis-handoff/1` | `required` | `reject` |
| `job_svf_alias_analysis` | `svf_alias_raw` | `application/json` | `optional` | `gap` |
| `job_target_analysis_plan` | `planning_feedback_cache` | `appsec-review/target-analysis-proposal/3` | `optional` | `gap` |
| `job_target_analysis_plan` | `analysis_plan` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_analysis_plan` | `analysis_plan_documents` | `appsec-review/target-analysis-plan/1` | `required` | `reject` |
| `job_target_catalog` | `target_artifact_inputs` | `appsec-review/target-artifact-intake/1` | `required` | `reject` |
| `job_target_catalog` | `source_files` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `declaration_symbols` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `components` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `target_documents` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `build_units` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_target_catalog` | `catalog_documents` | `appsec-review/target-catalog/1` | `required` | `reject` |
| `job_test_coverage` | `test_coverage` | `appsec-review/retrieval-index/2` | `required` | `reject` |
| `job_test_coverage` | `test_coverage_handoff` | `appsec-review/test-coverage-handoff/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_ast` | `appsec-review/tree-sitter-normalizer/1` | `required` | `reject` |
| `job_tree_sitter_ast` | `tree_sitter_coverage` | `appsec-review/tree-sitter-ast/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_node_shards` | `appsec-review/tree-sitter-normalizer/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `generated_source_backing` | `appsec-review/generated-source-backing/1` | `optional` | `gap` |
| `job_tree_sitter_ast` | `tree_sitter_tool_io` | `appsec-review/container-execution/1` | `optional` | `gap` |

### Published Datasets & Retrieval Routes

| Dataset | Step | Schema | Disposition | Indexes | MCP Routes |
| --- | --- | --- | --- | --- | --- |
| `tag_assignments` | `publication` | `appsec-review/tag-assignment/1` | `indexed` | `tags` | `find`, `search`, `trace` |
| `tagging_documents` | `publication` | `appsec-review/security-tagging-handoff/1` | `artifact_only` | — | `coverage`, `query_dataset_inventory` |

---

## 6. Configuration Bounds, Model Guidance & Verification

### Central TOML Settings (`appsec-review.toml`)

| Key | Default Value |
| --- | --- |
| `collation` | `{3 keys}` |
| `max_assignments` | `5000000` |
| `max_entities_per_shard` | `500000` |
| `taxonomy` | `{6 keys}` |

### Model Usage & Guidance

Deterministic capability collection, `collation.collate_facets`, and crosswalk derivation dispatch
no model. Optional model usage lives solely in `collation.model_pass`
([T-5008](../../architecture/collation-pass.md#6-optional-model-pass-stage-4-default-off)), which is
disabled by default (`[jobs.job_security_tagging.settings.collation.model_pass] enabled = false`
in every shipped profile). When enabled, `collation.model_pass` invokes the specialized worker
`unit_purpose` (role `unit_purpose_collator`, task `unit_purpose_collation`, runtime skill
`unit-purpose-collation`, zero MCP tools) once per first-party component up to `max_components`
through the application's recorded inference transport. Each request supplies only deterministic
facet tags with assignment IDs, first-party paths, closed `role`/`asset` vocabulary values, and
bounded `path:line` excerpts (`max_excerpt_lines`). Replies must satisfy `unit-purpose-proposal/1`
and cite supplied `path:line` spans or deterministic assignment IDs; accepted claims emit
`reported` facet assignments (`producer = collation-model-pass`) and record the bounded component
purpose in `unit-purposes.json`. Local proposal rejection and standalone failure handling retain
deterministic facets with named gaps. Under active execution admission, provider failure,
cancellation, and integrity/contract failure instead preserve the global stop; optional enrichment
does not authorize continued execution or `current` symlink publication. See the
[failure policy](../../architecture/collation-pass.md).

### Epistemic Gaps & Fail Gates

Source constructors stream `appsec-review/producer-gap/1` records to `gaps.jsonl` alongside gap
tags; interpret canonical projection through [job interchange](../../architecture/job-interchange.md).

| Source reason family | Scope and cost |
| --- | --- |
| Component, source-file, and observation bound messages | Named shard population reached its AAA-scale ceiling (`max_entities_per_shard = 500000`, `max_files_per_component = 500000`). |
| `collation:source_unread:<path>: source is not decodable text` | The file is UTF-16 or other text that cannot be decoded, so it gets no facets. |
| Disabled Swift and `language has no lang tag mapping` | Language facts are unsupported or policy-excluded. |
| `graph-capability:missing_graph`, `producer_coverage`, `producer_fact_gap`, `entity_bound`, `missing_site_facts` | Graph capability coverage is incomplete or absent. |
| `graph-capability:conflicting_fact`, `malformed_fact`, `ineligible_fact`, `unsupported_language`, `unmapped_class` | Named fact cannot supply an invoked tag. |
| `graph-capability:source_unresolved`, `source_span_mismatch`, `component_scope_disagreement`, `component_ownership` | Exact source/ownership association failed or is ambiguous/unowned. |
| `project-sources:<project file>: <reason>` | The source list of this project is missing or partial, so files it builds may have no owner. |
| Required index unavailable; upstream coverage gap tags | Missing evidence family or inherited producer coverage, not negative security evidence. |
| Standing invoked-capability, deferred MITRE crosswalk, and unimplemented crosswalk-scope statements | Only eligible mapped graph classes are covered; `taint_path`, `iac_resource`, `k8s_object`, and `container_stage` scopes are not implemented. |
| `gap:catalog-fixture` and `<namespace>: <rollup_gap>` | Inspect fixture assignments and namespace rollup limitations; these views are not complete external taxonomy coverage. |

Invalid taxonomy hashes, assignment basis/derivation errors, upstream shard drift, and assignment
overflow (`max_assignments = 5000000`) fail the attempt before `current` moves, not advisory gaps.

### Acceptance Checks (Charter A–D)

1. **A. Inputs:** Compare resolved `jobs/<upstream>/*/current/out/<artifact>/` shard digests,
   vocabulary/rules/crosswalk hashes, and component ownership/topology identity. Record the
   eligible input populations and AAA-scale collector ceilings.
2. **B. Independent comparison:** Independently enumerate read-only graph entry/sink facts,
   source-file rows, and observation rule matches. Trace sampled assignments in `TAG_ASSIGNMENTS`
   to original evidence and exact spans; compare deduplicated assignment IDs, basis/family totals,
   and every derived input. Verify the tag cloud does not imply findings.
3. **C. Gaps:** Reconcile `gaps.jsonl`, gap-family assignments, and rollup notes with source
   omissions and rejected facts. Record standing capability/crosswalk costs; stop on unexpected
   causes, even when the job completed with gaps.
4. **D. Baseline:** Save an authorized `stepwise.py accept` baseline and corpus namespace with
   taxonomy/topology hashes, assignment IDs, basis counts, and gap-tag sets. Distinguish changed
   classification rules from changed target evidence.

### Resume & Invalidation

Instances write to `jobs/job_security_tagging/default/attempt_<NNNN>/out/` and atomically flip
`current -> attempt_<NNNN>` after sealing the attempt read-only (`chmod a-w`). Reruns reuse
`current` when upstream `*/current` targets and configuration match. Running
`--restart-from-job job_security_tagging` (or any upstream producer) topologically unlinks
`current` on `job_security_tagging` and its transitive descendants (`job_owasp_control_assessment`,
`job_threat_model_generation`, `job_review_data_indexing`, etc.) while keeping historical
`attempt_<NNNN>` directories and upstream `*/current` intact. Each content-addressed
`TAG_ASSIGNMENTS` family shard fingerprint binds assignment content, target snapshot, vocabulary,
capability rules, crosswalk, component topology, and upstream shard digests. When
`settings.collation.model_pass.enabled` is `false` (default), no model is dispatched; when enabled,
`collation.model_pass` runs through the recorded inference transport after deterministic collation.
Each step loads the whole accepted index. The first step of the run to check a large sealed shard leaves
a [validation receipt](../../architecture/indexing-and-query-reuse.md#shard-validation-receipts), and the
other steps accept it or wait for the check in progress, so the index is not hashed again in every step.
See [jobs and runtime](../../architecture/jobs-and-runtime.md),
[recovery and repair](../../operations/recovery-repair.md), [job-local operational tuning](../../operations/job-tuning.md), and
[security-tagging](../../operations/security-tagging.md#tuning-and-whole-job-recovery-job_security_tagging).

### Verification Test Selectors

| Tier | Selectors |
| --- | --- |
| `acceptance` | `tests/acceptance/job_security_tagging/test_behavioral_tags.py` |
| `integration` | `tests/integration/job_security_tagging/test_behavioral_tags.py`<br>`tests/integration/job_security_tagging/test_security_tagging_jobrunner.py` |
| `live` | _None declared_ |
| `unit` | `tests/unit/job_security_tagging/test_audit_semantics.py`<br>`tests/unit/job_security_tagging/test_behavioral_tags.py`<br>`tests/unit/job_security_tagging/test_collation.py`<br>`tests/unit/job_security_tagging/test_contract.py`<br>`tests/unit/job_security_tagging/test_handler.py`<br>`tests/unit/job_security_tagging/test_model_pass.py`<br>`tests/unit/job_security_tagging/test_native_language_aliases.py`<br>`tests/unit/job_security_tagging/test_reader.py`<br>`tests/unit/job_security_tagging/test_rules_and_roles.py`<br>`tests/orchestration/dagster/test_security_tagging.py`<br>`tests/test_security_tagging.py` |
