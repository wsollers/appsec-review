"""Per-language and per-build-unit producer coverage over accepted shards.

Each cell states what an accepted shard actually provides for one language or build unit and
lane. Compiled, symbol and CodeQL states come from the coverage the producer recorded, never from the
existence of a file: a lane whose shards only record that it was blocked is ``unavailable`` with that
reason, and one that ran and found nothing is ``complete`` with no entities. CodeQL that ran without a
recorded build unit says so instead of being reported absent. A Joern CPG binary is never graph coverage. The ``code_graph`` lane is computed only from accepted
``graph`` shards published by ``job_code_graph_index`` and their per-family coverage rows
(docs/architecture/code-graph-precomputation.md, section 7.4). A missing lane is ``unavailable``
with a reason; missing coverage is never evidence that a target is clean.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

from appsec_review.graph.contract import GRAPH_INDEX, Coverage, Family
from appsec_review.indexing.derive import bounded_gaps
from appsec_review.indexing.store import AcceptedHandoff, ShardSet
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.whole_file import read_file_bytes
from appsec_review.swift_policy import SWIFT_KNOWN_GAP


LANES = ("source", "syntax", "compiled", "symbols", "cpg_graph", "codeql", "code_graph", "source_sast")
# The code-graph producer (C5). It may be unregistered; the lane then stays unavailable.
GRAPH_JOB = "job_code_graph_index"
GRAPH_UNAVAILABLE = ("no accepted graph shard for this language; code-graph facts come only from "
                     f"{GRAPH_JOB} over an accepted CodeQL export (code-graph-precomputation.md)")
_ALIASES = {
    "c": "c/c++", "c++": "c/c++", "cpp": "c/c++", "c/c++": "c/c++", "objective-c": "c/c++",
    "javascript": "javascript/typescript", "typescript": "javascript/typescript", "tsx": "javascript/typescript",
    "js": "javascript/typescript", "ts": "javascript/typescript", "java": "java/kotlin", "kotlin": "java/kotlin",
    "csharp": "csharp", "c#": "csharp", "python": "python", "go": "go", "rust": "rust", "php": "php",
    "ruby": "ruby", "swift": "swift", "shell": "shell", "bash": "shell",
}
# The branches the compiled-analysis job publishes for each C/C++ build unit, one shard each.
COMPILED_BRANCHES = ("compiled", "ast", "ir", "infer", "binary")
# The languages a build unit of each family can hold; node and python units may build C/C++ components.
_FAMILY_LANGUAGES = {
    "native": {"c/c++"}, "go": {"go"}, "java": {"java/kotlin"}, "dotnet": {"csharp"}, "rust": {"rust"},
    "ruby": {"ruby"}, "node": {"javascript/typescript", "c/c++"}, "python": {"python", "c/c++"},
}
CODEQL_EXTRACTORS = {"c/c++", "csharp", "go", "java/kotlin", "javascript/typescript", "python", "ruby", "swift",
                     "rust"}


def canonical_language(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    return _ALIASES.get(text, text or "unknown")


def _cell(state: str, basis: str, **values: Any) -> dict[str, Any]:
    return {"state": state, "basis": basis, **values}


def graph_shards(shards: ShardSet) -> tuple[Mapping[str, Any], ...]:
    """Accepted ``graph`` shards of the code-graph job; empty while that job is absent."""
    return shards.select(index=GRAPH_INDEX, job=GRAPH_JOB)


def graph_cell(shards: ShardSet, selected: Sequence[Mapping[str, Any]], unavailable_basis: str) -> dict[str, Any]:
    """One ``code_graph`` cell from accepted graph shards and their coverage rows.

    A family is ``complete`` only when it has an accepted shard and every coverage row of its
    shards is complete, ``unavailable`` when it has no shard or only unavailable rows, and
    ``partial`` otherwise (a shard without a coverage row is partial). The lane is ``complete``
    only when every family is complete and ``unavailable`` when every family is unavailable.
    """
    selected = sorted(selected, key=lambda item: (str(item.get("name")), str(item.get("shard_id"))))
    rows: dict[str, list[str]] = defaultdict(list)
    for row in shards.coverage(selected):
        rows[row["shard_id"]].append(str(row["status"]))
    statuses: dict[str, list[str]] = {family.value: [] for family in Family}
    unknown: list[str] = []
    for shard in selected:
        shard_id = str(shard.get("shard_id", "default"))
        if shard.get("producer", {}).get("kind") in {"codeql_database", "producer_neighborhood"}:
            continue  # a database card or a producer-neighborhood shard describes a scope; neither is a fact family
        family = str(shard.get("producer", {}).get("family") or "")
        if family not in statuses:
            unknown.append(shard_id)
            continue
        statuses[family].extend(rows.get(shard_id) or [Coverage.PARTIAL.value])
    families: dict[str, str] = {}
    for family, values in statuses.items():
        if not values or all(value == Coverage.UNAVAILABLE.value for value in values):
            families[family] = Coverage.UNAVAILABLE.value
        elif all(value == Coverage.COMPLETE.value for value in values):
            families[family] = Coverage.COMPLETE.value
        else:
            families[family] = Coverage.PARTIAL.value
    states = set(families.values())
    if states == {Coverage.COMPLETE.value} and not unknown:
        state, basis = Coverage.COMPLETE.value, "accepted graph shards with complete coverage for every fact family"
    elif states == {Coverage.UNAVAILABLE.value}:
        state = Coverage.UNAVAILABLE.value
        basis = unavailable_basis if not selected else \
            "accepted graph shards report every fact family unavailable (no database, failed export or no export pack)"
    else:
        state = Coverage.PARTIAL.value
        missing = sorted(name for name, value in families.items() if value != Coverage.COMPLETE.value)
        basis = "accepted graph shards; incomplete families: " + ", ".join(missing) if missing else \
            "accepted graph shards include shards without a recognised fact family"
    return _cell(state, basis, families=families, shards=[str(item.get("shard_id")) for item in selected][:20],
                 unrecognised_shards=unknown[:20])


def _codeql_cell(shards: ShardSet, selected: Sequence[Mapping[str, Any]], missing: str) -> dict[str, Any]:
    states, gaps = [], []
    for shard in sorted(selected, key=lambda item: str(item["shard_id"])):
        shard_id = str(shard["shard_id"])
        coverage = shards.coverage((shard,))
        states.extend(row["status"] for row in coverage)
        if not coverage:
            states.append("partial")
            gaps.append(f"{shard_id}: scope coverage was not published")
        gaps.extend(f"{shard_id}: {row['area']}: {row['status']}: {row['gap'] or 'no reason published'}"
                    for row in coverage if row["status"] != "complete")
        gaps.extend(f"{shard_id}: {gap}" for gap in shard.get("gaps", ()))
    state = ("unavailable" if not states or all(value == "unavailable" for value in states) else
             "complete" if all(value == "complete" for value in states) and not gaps else "partial")
    return _cell(state, missing if not selected else f"accepted CodeQL scope coverage is {state}",
                 shards=sorted(str(item["shard_id"]) for item in selected)[:20], count=len(selected),
                 gaps=bounded_gaps(gaps), gap_count=len(gaps))


def _unlinked_codeql_cell(shards: ShardSet, selected: Sequence[Mapping[str, Any]],
                          languages: Sequence[str]) -> dict[str, Any]:
    """The cell of a unit without CodeQL of its own while CodeQL ran for its language without naming a unit."""
    recorded = _codeql_cell(shards, selected, "")
    ran = recorded["state"] != "unavailable"
    basis = (f"CodeQL {'ran' if ran else 'failed'} for {', '.join(languages)}, but no build unit is recorded for "
             f"{len(selected)} accepted shard(s); this unit's own coverage is unknown")
    return _cell("partial" if ran else "unavailable", basis, shards=[], count=0,
                 unlinked_shards=recorded["shards"], unlinked_count=len(selected),
                 gaps=bounded_gaps([basis, *recorded["gaps"]]), gap_count=1 + recorded["gap_count"])


def _native_language_cell(shards: ShardSet, selected: Sequence[Mapping[str, Any]], ran: str,
                          missing: str) -> dict[str, Any]:
    """A C/C++ lane over all build units: partial once any scope ran, unavailable when none did."""
    selected = [shard for shard in selected if shard.get("producer", {}).get("terminal_status") != "SKIPPED_NA"]
    rows = shards.coverage(selected)
    recorded = {row["shard_id"] for row in rows}
    # A coverage shard only lists scopes that did not run; without rows it says nothing.
    silent = [str(shard["shard_id"]) for shard in selected if str(shard["shard_id"]) not in recorded
              and not str(shard["shard_id"]).startswith("clangd-coverage-")]
    gaps = [f"{row['area']}: {row['status']}: {row['gap'] or 'no reason published'}"
            for row in rows if row["status"] != "complete"]
    gaps += [f"{shard_id}: coverage was not published" for shard_id in silent]
    if silent or any(row["status"] != "unavailable" for row in rows):
        state, basis = "partial", ran
    else:
        state = "unavailable"
        basis = f"blocked: {rows[0]['gap'] or 'no reason published'}" if rows else missing
    return _cell(state, bounded_gaps([basis])[0], shards=sorted(str(item["shard_id"]) for item in selected)[:20],
                 gaps=bounded_gaps(gaps), gap_count=len(gaps))


def _compiled_unit(shard: Mapping[str, Any]) -> tuple[str, str | None]:
    """The build unit and branch of one compiled-analysis shard, named ``cpp-<build unit>-<branch>``."""
    producer, shard_id = shard.get("producer", {}), str(shard.get("shard_id"))
    branch = str(producer.get("branch") or "")
    if branch in COMPILED_BRANCHES and shard_id.startswith("cpp-") and shard_id.endswith(f"-{branch}"):
        unit = shard_id[len("cpp-"):-len(branch) - 1]
        if unit:
            return unit, branch
    return str(producer.get("scope_id") or shard_id), None


def _compiled_cell(shards: ShardSet, selected: Sequence[tuple[str | None, Mapping[str, Any]]]) -> dict[str, Any]:
    """One build unit's compiled lane from the coverage each branch recorded, never from its file count."""
    if not selected:
        return _cell("unavailable", "no accepted compiled for this unit", count=0)
    branches: dict[str, dict[str, Any]] = {}
    gaps: list[str] = []
    for branch, shard in sorted(selected, key=lambda item: str(item[1]["shard_id"])):
        name = branch or str(shard["shard_id"])
        rows = shards.coverage((shard,))
        states = {str(row["status"]) for row in rows}
        reasons = list(dict.fromkeys([*(str(row["gap"]) for row in rows if row["gap"]),
                                      *(str(gap) for gap in shard.get("gaps", ()))]))
        if not rows:
            reasons.insert(0, "coverage was not published")
        state = "unavailable" if states == {"unavailable"} else (
            "complete" if states == {"complete"} and not reasons else "partial")
        entities = shards.entity_count(shard)
        branches[name] = {"state": state, "entities": entities}
        gaps.extend(f"{name}: {state}: {reason}" for reason in
                    (reasons or (["no reason published"] if state != "complete" else [])))
    if any(branch for branch, _ in selected):
        for name in COMPILED_BRANCHES:
            if name not in branches:
                branches[name] = {"state": "unavailable", "entities": 0}
                gaps.append(f"{name}: unavailable: no accepted shard")
    count = sum(item["entities"] for item in branches.values())
    states = {item["state"] for item in branches.values()}
    if states == {"unavailable"}:
        state, basis = "unavailable", "blocked: " + gaps[0].split(": unavailable: ", 1)[-1]
    elif states == {"complete"}:
        empty = sorted(name for name, item in branches.items() if not item["entities"])
        state, basis = "complete", "every compiled-analysis branch ran" + (
            f"; ran and found nothing: {', '.join(empty)}" if empty else "")
    else:
        state, basis = "partial", "compiled-analysis branches not complete: " + ", ".join(
            f"{name} ({item['state']})" for name, item in sorted(branches.items()) if item["state"] != "complete")
    return _cell(state, bounded_gaps([basis])[0], count=count, branches=branches,
                 shards=sorted(str(shard["shard_id"]) for _, shard in selected)[:20],
                 gaps=bounded_gaps(gaps), gap_count=len(gaps))


def language_matrix(shards: ShardSet, lead_languages: Mapping[str, int], *,
                    enable_swift: bool = False) -> list[dict[str, Any]]:
    """One row per catalogued language with a cell per lane."""
    source_counts: dict[str, int] = defaultdict(int)
    for row in shards.entities(shards.select(index="source", job="job_target_catalog"), kinds=("source_file",)):
        source_counts[canonical_language(row["payload"].get("language"))] += 1
    syntax: dict[str, list[str]] = defaultdict(list)
    scope_languages: dict[str, str] = {}
    for shard in shards.select(index="analysis", job="job_tree_sitter_ast"):
        shard_id = str(shard.get("shard_id"))
        producer = shard.get("producer", {})
        scope_languages.update({str(scope): canonical_language(language)
                                for scope, language in producer.get("scope_languages", {}).items()})
        if shard_id.startswith("tree-sitter-coverage-"):
            continue
        language = canonical_language(producer.get("language"))
        scope_languages[str(producer.get("scope_id") or shard_id)] = language
        syntax[language].append(shard_id)
    syntax_states = {}
    for row in shards.coverage(shards.select(index="analysis", job="job_tree_sitter_ast", prefix="tree-sitter-coverage-")):
        syntax_states[str(row["area"])] = row["status"]
    compiled = _native_language_cell(
        shards, shards.select(job="job_cpp_compiled_analysis"),
        "partial Clang AST and LLVM direct-call extraction", "no accepted C/C++ compiled-analysis shard")
    symbols = _native_language_cell(
        shards, shards.select(index="analysis", job="job_cpp_symbol_index"),
        "accepted clangd symbol shards", "no accepted clangd shard")
    cpg = [str(item.get("shard_id")) for item in shards.select(job="job_cpg_analysis")]
    codeql: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for shard in shards.select(index="observations", job="job_codeql_analysis"):
        codeql[canonical_language(shard.get("producer", {}).get("language"))].append(shard)
    graph: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for shard in graph_shards(shards):
        graph[canonical_language(shard.get("producer", {}).get("language"))].append(shard)
    rows = []
    for language in sorted(set(source_counts) | set(syntax) | set(codeql) | set(graph)):
        native = language == "c/c++"
        scope_states = [state for scope, state in syntax_states.items() if scope_languages.get(scope) == language]
        row = {
            "cell_type": "language", "language": language, "source_files": source_counts.get(language, 0),
            "lanes": {
                "source": _cell("complete" if source_counts.get(language) else "unavailable",
                                "accepted catalog source_file entities", count=source_counts.get(language, 0)),
                "syntax": _cell(("partial" if any(state != "complete" for state in scope_states) else "complete")
                                if syntax.get(language) else "unavailable",
                                "accepted Tree-sitter shards" if syntax.get(language) else
                                "no accepted Tree-sitter shard for this language (grammar unsupported or scope failed)",
                                shards=sorted(syntax.get(language, ()))[:20]),
                "compiled": dict(compiled) if native else
                            _cell("unavailable", "no compiled-analysis branch for this language", shards=[]),
                "symbols": dict(symbols) if native else
                           _cell("unavailable", "no typed symbol producer for this language", shards=[]),
                "cpg_graph": _cell("unavailable", "Joern CPG is retained as a binary artifact only; Joern is not a "
                                   "graph producer (code-graph-precomputation.md)" if native and cpg else
                                   "no Joern CPG for this language",
                                   artifact_shards=sorted(cpg)[:20] if native else []),
                "codeql": _codeql_cell(
                    shards, codeql.get(language, ()),
                    "no CodeQL extractor configured for this language" if language not in CODEQL_EXTRACTORS
                    else "no accepted CodeQL shard for this language"),
                "code_graph": graph_cell(
                    shards, graph.get(language, ()),
                    "no CodeQL extractor configured for this language, so no graph export exists"
                    if language not in CODEQL_EXTRACTORS else GRAPH_UNAVAILABLE),
                "source_sast": _cell("complete" if lead_languages.get(language) else "unavailable",
                                     "accepted source-SAST leads" if lead_languages.get(language) else
                                     "no accepted source-SAST lead names this language (scanner absent, skipped or "
                                     "reported nothing); not evidence of a clean target",
                                     leads=lead_languages.get(language, 0)),
            }}
        if language == "swift" and not enable_swift:
            row["known_gap"] = SWIFT_KNOWN_GAP
            row["lanes"]["source"]["basis"] = (
                "accepted catalog source_file inventory only; no Swift-derived consumer input")
            for lane, cell in row["lanes"].items():
                if lane != "source":
                    cell.update({"state": "unavailable", "basis": SWIFT_KNOWN_GAP})
                    cell.pop("leads", None)
                    cell.pop("shards", None)
                    cell.pop("artifact_shards", None)
                    cell.pop("families", None)
        rows.append(row)
    return rows


def _codeql_index_key(shard: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(shard.get(key) for key in ("name", "shard_id", "schema", "sha256", "fingerprint", "relative_path"))


def _build_receipts(run_root: Path) -> list[Mapping[str, Any]]:
    """Every accepted language-build receipt that names its build unit; empty while there is none."""
    from appsec_review.jobs.artifacts import LANGUAGE_BUILD_RECEIPTS
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    receipts: list[Mapping[str, Any]] = []
    for resolved in resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True)):
        if resolved.path.is_file() and resolved.path.suffix == ".json":
            document = json.loads(read_file_bytes(resolved.path))
            receipts.extend(item for item in (document.get("receipts", ()) if isinstance(document, Mapping) else ())
                            if isinstance(item, Mapping) and item.get("build_unit_id"))
    return receipts


def _captured_build_units(receipts: Sequence[Mapping[str, Any]]) -> dict[tuple[str, str], set[str]]:
    """The build units whose accepted build captured each CodeQL database, by database id and path.

    A scope that read a captured database cannot name a build unit itself. CodeQL analysis takes the
    database's id and path from the build receipt, so both together name the build that made it.
    """
    units: dict[tuple[str, str], set[str]] = defaultdict(set)
    for receipt in receipts:
        captured, unit = receipt.get("captured_codeql_database"), str(receipt["build_unit_id"])
        if receipt.get("terminal_status") in {"SUCCEEDED", "COMPLETED_WITH_GAPS"} and \
                isinstance(captured, Mapping) and captured.get("run_database_path"):
            units[(str(captured.get("id") or unit), f"run:{captured['run_database_path']}")].add(unit)
    return units


def _codeql_scope_units(shards: ShardSet, accepted: AcceptedHandoff | None, target_snapshot: str | None,
                        receipts: Sequence[Mapping[str, Any]]) -> tuple[dict[tuple[Any, ...], str | None], dict[str, str]]:
    """Bind immutable shards through the published CodeQL scope summary or shard producer metadata.

    Also return the build unit of each scope that read a database captured by an accepted build.
    """
    from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    selected = {_codeql_index_key(shard): shard
                for shard in shards.select(index="observations", job="job_codeql_analysis")}
    bindings: dict[tuple[Any, ...], str | None] = {}
    unnamed: dict[tuple[Any, ...], str] = {}
    imported: dict[str, tuple[str, str]] = {}
    summary_inputs = resolve_artifact_inputs(shards.run_root, CODEQL_PLAN_AND_SUMMARY)
    if summary_inputs:
        for resolved in summary_inputs:
            if not resolved.path.is_file() or resolved.path.suffix != ".json":
                continue
            domain = json.loads(read_file_bytes(resolved.path))
            if not isinstance(domain, Mapping):
                continue
            for item in domain.get("scopes", ()):
                if not isinstance(item, Mapping):
                    continue
                if item.get("mode") == "imported" and item.get("external_database_path"):
                    imported[str(item.get("scope_id"))] = (
                        str(item.get("external_database_id")), str(item["external_database_path"]))
                if not isinstance(item.get("index_identity"), Mapping):
                    continue
                key = _codeql_index_key(item["index_identity"])
                if key not in selected:
                    continue
                scope = item.get("scope") or {}
                unit = scope.get("build_unit_id") if isinstance(scope, Mapping) else None
                bindings[key] = str(unit) if unit else None
                if not unit and isinstance(scope, Mapping):
                    unnamed[key] = str(scope.get("scope_id"))
        captured = _captured_build_units(receipts)
        scope_units = {scope_id: next(iter(found)) for scope_id, database in imported.items()
                       if len(found := captured.get(database, set())) == 1}
        bindings.update({key: scope_units[scope_id] for key, scope_id in unnamed.items() if scope_id in scope_units})
        return bindings, scope_units
    if accepted is None:
        return {}, {}
    outputs = accepted.handoff.get("outputs") or {}
    reference = (outputs.get("execution.scopes") or {}).get("artifact")
    if not isinstance(reference, Mapping) or not isinstance(reference.get("path"), str):
        return {}, {}
    path = safe_path(shards.run_root, reference["path"])
    if not path.is_file() or file_sha256(path) != reference.get("sha256"):
        raise ValueError("CodeQL scope binding domain payload is unavailable or tampered")
    domain = json.loads(path.read_bytes())
    if not isinstance(domain, Mapping) or domain.get("record_type") != "scope_index_bindings":
        return {}, {}
    for item in domain.get("scopes", ()):
        if not isinstance(item, Mapping) or not isinstance(item.get("index_identity"), Mapping):
            continue
        key = _codeql_index_key(item["index_identity"])
        if key not in selected:
            continue
        scope = item.get("scope")
        if not isinstance(scope, Mapping):
            raise ValueError("CodeQL scope has no explicit build-unit binding metadata")
        unit = scope.get("build_unit_id")
        bindings[key] = str(unit) if unit else None
    return bindings, {}


def build_unit_matrix(shards: ShardSet, *, codeql_handoff: AcceptedHandoff | None = None,
                      target_snapshot: str | None = None) -> list[dict[str, Any]]:
    """One row per accepted build unit with build, artifact, compiled and CodeQL lanes."""
    units: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    receipts = _build_receipts(shards.run_root)
    families = {str(item["build_unit_id"]): str(item.get("family") or "") for item in receipts}
    for row in shards.entities(shards.select(index="build", job="job_target_catalog"), kinds=("build_action", "project")):
        unit = row["payload"].get("build_unit_id")
        if unit:
            units[str(unit)]["catalog"].append(row["identity"])
    for row in shards.entities(shards.select(index="build", job="job_language_build"), kinds=("build_action",)):
        units[str(row["payload"].get("build_unit_id") or row["native_id"].split(":")[0] or "unassigned")]["build_actions"].append(
            row["identity"])
    for row in shards.entities(shards.select(index="artifacts")):
        unit = row["payload"].get("build_unit_id")
        if unit:
            units[str(unit)]["artifacts"].append(row["identity"])
    compiled: dict[str, list[tuple[str | None, Mapping[str, Any]]]] = defaultdict(list)
    for shard in shards.select(job="job_cpp_compiled_analysis"):
        unit, branch = _compiled_unit(shard)
        compiled[unit].append((branch, shard))
        units[unit]  # a unit known only from compiled shards still gets a row
    codeql: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    unlinked: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    shard_units, scope_units = _codeql_scope_units(shards, codeql_handoff, target_snapshot, receipts)
    for shard in shards.select(index="observations", job="job_codeql_analysis"):
        producer = shard.get("producer", {})
        unit = shard_units.get(_codeql_index_key(shard), producer.get("build_unit_id"))
        if unit:
            units[str(unit)]  # a unit known only from CodeQL shards still gets a row
            codeql[str(unit)].append(shard)
        else:
            unlinked[canonical_language(producer.get("language"))].append(shard)
    graph: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for shard in graph_shards(shards):
        producer = shard.get("producer", {})
        scope = str(producer.get("scope_id") or "")
        unit = producer.get("build_unit_id") or scope_units.get(scope) or scope
        if unit:
            graph[str(unit)].append(shard)
            units[str(unit)]  # a unit known only from graph shards still gets a row
    unlinked_cells: dict[tuple[str, ...], dict[str, Any]] = {}
    rows = []
    for unit, lanes in sorted(units.items()):
        cells = {name: _cell("complete" if lanes.get(name) else "unavailable",
                             f"accepted {name} entities or shards" if lanes.get(name) else
                             f"no accepted {name} for this unit", count=len(lanes.get(name, ())))
                 for name in ("catalog", "build_actions", "artifacts")}
        cells["compiled"] = _compiled_cell(shards, compiled.get(unit, ()))
        cells["code_graph"] = graph_cell(shards, graph.get(unit, ()),
                                         "no accepted graph shard for this unit; " + GRAPH_UNAVAILABLE.split("; ", 1)[1])
        languages = () if unit in codeql else tuple(sorted(
            set(unlinked) & _FAMILY_LANGUAGES.get(families.get(unit, ""), set(unlinked))))
        if languages and languages not in unlinked_cells:
            unlinked_cells[languages] = _unlinked_codeql_cell(
                shards, [shard for language in languages for shard in unlinked[language]], languages)
        cells["codeql"] = dict(unlinked_cells[languages]) if languages else _codeql_cell(
            shards, codeql.get(unit, ()), "no accepted CodeQL shard for this unit")
        rows.append({"cell_type": "build_unit", "build_unit_id": unit, "lanes": cells})
    return rows


def producer_consumer_matrix(jobs: Sequence[Mapping[str, Any]], consumes: Mapping[str, Sequence[str]], *,
                             handoffs: Mapping[str, Any] | None = None,
                             observations: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    status = {str(item["job_id"]): item.get("status") for item in jobs}
    rows = []
    for consumer, producers in sorted(consumes.items()):
        accepted = (handoffs or {}).get(consumer)
        handoff = accepted.handoff if accepted is not None else {}
        observation = (observations or {}).get(consumer)
        reads = observation["reads"] if observation is not None else []
        for producer in producers:
            observed = [record for record in reads if record["producer"] == producer]
            rows.append({
                "cell_type": "producer_consumer", "consumer": consumer, "producer": producer,
                "consumer_status": status.get(consumer), "producer_status": status.get(producer),
                "state": "available" if status.get(producer) == "accepted" else "unavailable",
                "available": status.get(producer) == "accepted",
                "supplied": producer in handoff.get("upstream_handoff_sha256", {}) if handoff else None,
                "read": bool(observed) if observation is not None else None,
                "cited": None, "read_identities": observed,
            })
    return rows
