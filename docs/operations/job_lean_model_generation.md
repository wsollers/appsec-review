---
title: "Generating Lean models from compiled C and C++"
kind: "operations"
subsystem: "scanners and evidence collection"
status: "current"
jobs: ["job_lean_model_generation"]
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# Generating Lean models from compiled C and C++

## Purpose

`job_lean_model_generation` turns the functions a component contract names into Lean models, so
that later jobs can prove or disprove statements about them. It is off by default. It publishes
`NOT_APPLICABLE` when no contract in `contracts_dir` is about the target.

The registered job currently has only its artifacts and settings. With a contract present it
fails instead of publishing an empty model.

## Settings

| Setting | Meaning |
| --- | --- |
| `enabled` | Off by default. |
| `contracts_dir` | Folder of component contracts, inside the repository. |
| `target` | Target name the contracts use, when it differs from the run's own target name. |
| `previous_rounds` | One entry for each contract with an earlier round: `contract_id`, `path` and the SHA-256 of its `bundle.json`. |
| `tool_id`, `memory`, `memory_swap`, `lean_*` | Lean container and its limits, the same as `job_lean_formalization`. |

## Published files

A build profile or component gets its own folder. Read the `id` inside a document, not the
folder name.

| Artifact | Files |
| --- | --- |
| `lean_component_contract` | `<component>/component-contract.json` |
| `lean_snapshot_inventory` | `<build profile>/snapshot-inventory.json` |
| `lean_source_regions` | `<build profile>/source-regions.json` |
| `lean_model_manifest` | `<component>/model-manifest.json` |
| `lean_model_package` | `<component>/**/*.lean` |
| `lean_model_source_map` | `<component>/model-source-map.json` |
| `lean_model_round_items` | `<component>/model-round-items.json` |
| `lean_model_generation_tool_io` | Compiler output, compiled Lean modules and receipts |
