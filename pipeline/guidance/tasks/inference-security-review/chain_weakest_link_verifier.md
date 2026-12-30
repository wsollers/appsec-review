---
id: chain_weakest_link_verifier
version: 1
roles: ["independent_verifier"]
requests_tools: ["find", "query_call_paths", "query_cpg_slice", "query_doc_drift", "query_threat_boundaries", "read_excerpt", "resolve_evidence", "trace"]
max_tokens: 650
---
## Question
Reconstruct the weakest link of this neutral ordered path independently from accepted native
evidence. Check all five continuity dimensions on every edge, starting with the least-supported
ones, and try to break each: look for the check, the boundary or the missing step that defeats it. A
dimension whose code or facts were not available to you is `unresolved`; `read_source` gives the code of
any file, function or name of the snapshot. The component findings do
not establish that their connection exists. Explicitly identify missing deployment, privilege or
temporal facts.

## Expected result
The chain-challenge-result object: chain_id, checks and gaps. Each check names edge_index,
dimension, stance (holds, defeated or unresolved) and cites (accepted native relation IDs).
Give exactly one check for every edge and dimension; a plausible narrative is not proof.
