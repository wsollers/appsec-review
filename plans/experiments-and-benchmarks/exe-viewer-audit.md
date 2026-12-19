# `exe_viewer` (`peelf_viewer`) Effectiveness & Integration Audit

## 1. Identity & Current Wiring Status
- **Binary / Repo**: `wsollers/exe_viewer` (`peelf_viewer 1.0.0`, checked out at `~/projects/exe_viewer` on WSL and `C:\Users\william.sollers\.copilot\repos\exe_viewer` on Windows; no separate binary named `appsec-viewer` exists).
- **Current Runtime Usage in `appsec-review`**: **0% live invocations (stubbed only)**:
  - `src/appsec_review/reporting/code_flow.py:1134-1184` (`export_exe_viewer_flow`) has zero callers in `src/` or `scripts/`.
  - `src/appsec_review/jobs/job_detailed_finding_report/job.py:783-797` calls `build_detailed_finding_report(...)` without `exe_viewer_graphs`, so `0/114` diagrams in `2026-12-08-0002` used `exe_viewer_fanout` (`3b`) or `exe_viewer_cfg` (`3c`) (`9` fell back to synthetic/structural fallbacks).
  - Unpackaged in `containers/catalog.toml` (no `containers/tools/exe-viewer/`), WSL binary at `out/build/clang18-debug/.../peelf_viewer` predates `4934e40` (`--graph`) and `WU-49` (`--rtti`), and no Windows `.exe` is built yet.
- **Latent JSON Parser Bug (`detailed_finding_report.py:246-355`)**:
  - `peelf_viewer --graph-format json` (`headless_cli.cpp:2218-2266`) emits `virtual_address`, `file_offset`, `instructions: [{address, mnemonic, operands, branch_target}]`, focal `id: "root"`, and `kind: "conditional_branch"`, whereas `flow_diagram_from_exe_viewer_json()` checks `location|address|addr|offset`, singular `detail|instruction`, and `is_focal|is_sink` — silently dropping VAs, instructions, and roles.

## 2. Unused High-Value Capabilities in `peelf_viewer`
1. **Fast Native/Managed/Mach-O Hardening Audit (`--headless <bin> --format json|sarif`)**: `PE1001..PE1008`, `ELF2001..ELF2008`, `MACHO4001..MACHO4006` with exact VA, file offset, default severity, and linker-flag remediation — directly fixes the 3 unrated/unlocated binary-hardening findings in `2026-12-08-0002` that were dropped from `findings.sarif` and failed remediation planning.
2. **`.NET` ECMA-335/CIL (`--clr`) & C++ RTTI/vtable (`--rtti`) Recovery**: Eliminates the `.NET` `CIL needs ILSpy` coverage gap in `job_binary_evidence_indexing` and recovers MSVC/Itanium vtable slot target VAs for C++ virtual dispatch resolution.
3. **Relocation-Tolerant Binary Diff (`--compare <after_bin>`)**: Proves `build_checked` native remediation patches actually modified target machine code (`FunctionMatchKind::Modified`) or flipped hardening checks (`Error -> Pass`) rather than being dead-code/no-op edits.
4. **Pre-Annotated `.peproj` v2 Triage Workspaces (`--script <lua> --project <slug>.peproj`)**: Can emit SHA-256-bound `.peproj` files alongside binary-backed finding dossiers with bookmarks and comments at every finding VA/sink so developers double-click into the exact CFG/disassembly/pseudo-C.

## 3. Efficiency Wins Found During Audit
1. **`58.8 min` Binary/Debug Container Overhead**: `job_artifact_security_analysis` (`32.9 min` via Python `tool-blint`) + `job_debug_symbol_indexing` (`25.9 min` via `tool-native-cpp`) can be supplemented/replaced by single-pass C++23 `peelf_viewer --headless` (~tens of ms per binary, ~15 MB headless `-DPEELF_BUILD_GUI=OFF` install vs `5.2 GB` dev image) with built-in DWARF + cross-platform PDB C13 line parsing.
2. **`21.6 min` Sequential LaTeX Container Spawns**: `job_dossier_publication` spawns 42 sequential `docker run` calls (`13.7 min`); batching `.tex` compilation into one container invocation cuts PDF generation to `<90s`.
3. **Export Deduplication & SARIF `codeFlows`**: `dossiers/items/*/dossier.pdf` and `dossiers/pdf/*.pdf` duplicate `4.3 MB` of PDFs, and `findings.sarif` currently omits `codeFlows` (`0/35`).
