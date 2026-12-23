"""The function part: which functions of the target have Lean, and what the build made of each one."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from appsec_review.jobs.artifacts import LEAN_COMPONENT_CONTRACT, LEAN_MODEL_GENERATION_TOOL_IO, LEAN_MODEL_MANIFEST
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ContractFunction, FormalRole
from appsec_review.lean.determination.inventory import FunctionFingerprint
from appsec_review.lean.determination.libraries import bundled_library
from appsec_review.lean.determination.model import BoundaryFunction, ModelFunction, assumption_index
from appsec_review.lean.determination.proposition import used_assumptions

from . import builder
from .binaries import BinaryEvidence, load_binaries
from .built import (
    binary_rows, build_summary, compiled_versions, flag_rows, placement_of, placement_rows, report_evidence_gaps,
)
from .links import Links
from .placement import IN_NONE, RULED_OUT, UNCLEAR, Matcher, Placement, Wanted, symbol_names, unlisted
from .programs import MAIN, program_rows
from .records import MODELED, NO_READABLE_MODEL, NOT_READABLE, Component, Inputs, LeanRecords, Row, load_lean

#: The strongest statement that holds for a function, best first.
MODEL, CONTRACT_ONLY, TARGET_LEAN, NONE, UNKNOWN = (
    "model", "contract_without_model", "target_lean", "none", "unknown")
#: The profile of a function that only the built files name.
BUILT = "(build)"
NOT_COMPARED = "not_compared"
_LEVELS = (NOT_COMPARED, "none", "tested", "bounded", "proven")


@dataclass
class Subject:
    """One function of the target."""

    key: str
    profile: str
    wanted: Wanted
    in_inventory: bool
    compiler_generated: bool | None = None
    sources: list[Mapping[str, str]] = field(default_factory=list)
    models: list[Row] = field(default_factory=list)
    placement: Placement | None = None


@dataclass
class FunctionPart:
    rows: dict[str, list[Row]]
    subjects: dict[str, Subject]
    records: LeanRecords
    build_profiles: tuple[str, ...]


def _wanted(row: FunctionFingerprint | ContractFunction | ModelFunction) -> Wanted:
    return Wanted(row.linkage_name or "", row.unit, row.qualified_name, row.source_path, row.start_line, row.end_line)


def _key(profile: str, wanted: Wanted) -> str:
    return _body(profile, wanted.key)


def _body(profile: str, inventory_key: str) -> str:
    return f"{profile}|{inventory_key}"


class _Collector:
    def __init__(self, inputs: Inputs, records: LeanRecords) -> None:
        self.inputs, self.records = inputs, records
        self.subjects: dict[str, Subject] = {}
        for parsed in records.inventories:
            inventory = parsed.value
            for row in inventory.functions:
                if row.in_target:
                    wanted = _wanted(row)
                    key = _key(inventory.build_profile, wanted)
                    self.subjects[key] = Subject(key, inventory.build_profile, wanted, True, row.compiler_generated,
                                                 [parsed.source])
            for unit in inventory.incomplete_units:
                inputs.gap("unit_not_compiled", f"{inventory.build_profile}|{unit.path}",
                           f"the inventory has no functions of this source file: {unit.reason}")

    def models(self, evidence: BinaryEvidence) -> list[Row]:
        rows = []
        for component in self.records.components:
            of_component = _model_rows(component, evidence)
            missing = [row["function_id"] for row in of_component if row["level"] == NOT_COMPARED]
            if missing and self.records.compared:
                self.inputs.gap("no_comparison", component.key,
                                f"{len(missing)} modeled functions have no comparison with compiled code: "
                                + ", ".join(missing))
            for row in of_component:
                if row["function_key"] is not None:
                    self._attach(component, row)
            rows += of_component
        return rows

    def _attach(self, component: Component, row: Row) -> None:
        subject = self.subjects.get(row["function_key"])
        if subject is None:
            place = Wanted(row["linkage_name"] or "", row["unit"], row["qualified_name"], row["path"],
                           row["start_line"], row["end_line"])
            subject = Subject(row["function_key"], component.profile, place, False, None)
            self.subjects[subject.key] = subject
            if self.records.inventories:
                self.inputs.gap("contract_function_not_compiled", f"{component.key}/{row['function_id']}",
                                "the contract names this function, but the inventory of the analysed build does not")
        subject.models.append(row)
        subject.sources += [item for item in row["sources"] if item not in subject.sources]


def _model_rows(component: Component, evidence: BinaryEvidence) -> list[Row]:
    """Every function of a contract, and every further function its model needed."""
    contract = component.contract.value if component.contract else None
    manifest = component.manifest.value if component.manifest else None
    if contract is None:
        return []
    scoped = {row.function_id: row for row in contract.functions}
    modeled = {row.function_id: row for row in manifest.functions} if manifest else {}
    units: dict[str, list[str]] = defaultdict(list)
    for unit in (manifest.build.units if manifest else ()):
        units[unit.path].append(evidence.add_flags(list(unit.arguments), component.manifest.source))
    rows = []
    for function_id in sorted({*scoped, *modeled}):
        about = modeled.get(function_id) or scoped[function_id]
        model = modeled.get(function_id)
        limits = scoped.get(function_id)
        wanted = _wanted(about)
        outside = model is not None and not model.in_target
        record = component.correspondence.get(function_id)
        flags = units.get(about.unit or about.source_path or "") or sorted({key for row in units.values() for key in row})
        is_modeled = model is not None and model.modeled
        rows.append({
            "component": component.key, "function_id": function_id,
            "function_key": None if outside else _key(component.profile, wanted) if wanted.name
            else f"{component.key}/{function_id}",
            "linkage_name": about.linkage_name, "unit": about.unit, "qualified_name": about.qualified_name,
            "path": about.source_path, "start_line": about.start_line, "end_line": about.end_line,
            "outside": plain(model.outside) if outside else None,
            "status": "modeled" if is_modeled else "not_modeled",
            "level": None if not is_modeled else record.value.level.value if record else NOT_COMPARED,
            "disagrees": record.value.disagrees if record else None,
            "in_contract": limits is not None, "role": limits.role.value if limits else None,
            "preconditions": plain(limits.preconditions) if limits else [],
            "not_modeled_reason": None if is_modeled else str(model.not_modeled_reason) if model
            else component.status,
            "not_modeled_detail": None if is_modeled else model.not_modeled_detail if model else component.reason,
            "model_symbol": model.model_symbol if model else None,
            "model_sha256": model.model_sha256 if model else None,
            "possible_errors": plain(model.possible_errors) if model else [],
            "assumption_ids": list(used_assumptions(function_id, contract, manifest)) if is_modeled else [],
            "comparison": _comparison(record.value) if record else None,
            "model_flags": sorted(set(flags)) if is_modeled else [],
            "sources": [*component.sources, *([record.source] if record else [])],
        })
    return rows


def _comparison(record: Any) -> Row:
    """How the model was compared. The compiled code is a test program made for it, never a shipped file."""
    return {"record": plain(record.ref), "level": record.level.value, "reason": record.reason,
            "unfinished": record.unfinished, "disagrees": record.disagrees, "tested": plain(record.tested),
            "bounded": plain(record.bounded), "proven": plain(record.proven),
            "compared_with": "a test program built for the comparison, not a shipped file"}


def _component_rows(components: Iterable[Component], models: Sequence[Row], subjects: Mapping[str, Subject],
                    matcher: Matcher, inputs: Inputs) -> list[Row]:
    rows = []
    for component in components:
        contract = component.contract.value if component.contract else None
        manifest = component.manifest.value if component.manifest else None
        mine = [row for row in models if row["component"] == component.key]
        if component.status != MODELED:
            inputs.gap("component_without_model", component.key, f"{component.status}: {component.reason}"
                       + ("" if contract else "; it is not recorded which functions its contract covers"))
        rows.append({
            "component": component.key, "contract_id": component.contract_id, "build_profile": component.profile,
            "title": contract.title if contract else None, "status": component.status, "reason": component.reason,
            "contract": plain(contract.ref) if contract else None, "model": plain(manifest.ref) if manifest else None,
            "snapshot": plain(contract.snapshot) if contract else None,
            "functions_in_contract": len(contract.functions) if contract
            else component.summary.value.get("functions") if component.summary else None,
            "modeled": sum(row["status"] == "modeled" for row in mine if row["outside"] is None),
            "not_modeled": sum(row["status"] != "modeled" for row in mine if row["outside"] is None),
            "library_functions_modeled": sum(row["status"] == "modeled" for row in mine if row["outside"] is not None),
            "exclusions": plain(contract.exclusions) if contract else [],
            "outside_interfaces": plain(contract.interfaces) if contract else [],
            "differences_to_the_deployed_build": plain(contract.differences) if contract else [],
            "third_party_code_in_the_target": plain(contract.bundled) if contract else [],
            "programs": program_rows(component.key, contract, {
                row["function_id"]: subjects[row["function_key"]].placement for row in mine
                if row["in_contract"] and row["function_key"] in subjects}, matcher, inputs) if contract else [],
            "left_to_an_assumption": plain(manifest.boundary_functions) if manifest else [],
            "sources": component.sources,
        })
        for row in manifest.boundary_functions if manifest else ():
            if row.contradicted:
                inputs.gap("assumption_contradicted_by_compiled_code", f"{component.key}/{row.key}",
                           f"{', '.join(row.said_to_end)} says that the function never returns, but its compiled code can")
    return rows


def _assumption_rows(components: Iterable[Component], models: Sequence[Row]) -> tuple[list[Row], list[Row]]:
    rows, uses = [], []
    for component in components:
        if component.contract is None:
            continue
        contract, manifest = component.contract.value, component.manifest.value if component.manifest else None
        written = {row.assumption_id for row in contract.assumptions}
        index = assumption_index(contract, manifest) if manifest else {
            row.assumption_id: row for row in contract.assumptions}
        for name, row in sorted(index.items()):
            rows.append({
                "component": component.key, "assumption_id": name, "kind": row.kind.value, "statement": row.statement,
                "guarantor": row.guarantor.value, "guarantor_detail": row.guarantor_detail,
                "formal_role": row.formal_role.value, "lean_expr": row.lean_expr, "origin": row.origin.value,
                "source_refs": list(row.source_refs), "about": plain(row.describes), "keepers": plain(row.keepers),
                "a_change_would_be_noticed": row.pinned, "text_sha256": row.text_sha256,
                "sources": [(component.contract if name in written else component.manifest).source],
            })
        for model in models:
            if manifest is None or model["component"] != component.key or model["status"] != "modeled":
                continue
            scoped = contract.function(model["function_id"])
            conditions = {item for row in (scoped.preconditions if scoped else ()) for item in row.assumption_ids}
            own = set(manifest.function(model["function_id"]).assumption_ids)
            for name in model["assumption_ids"]:
                how = ("precondition" if name in conditions else "own_model" if name in own else
                       "whole_component" if name in index and index[name].formal_role is FormalRole.AMBIENT
                       and name in written else "called_function")
                uses.append({"component": component.key, "assumption_id": name, "user_kind": "function",
                             "user_id": model["function_id"], "function_key": model["function_key"], "how": how,
                             "sources": component.sources})
    return rows, uses


class _Shipped:
    """Lean the target ships. It names lines of files, and sometimes only plain names."""

    def __init__(self, records: LeanRecords) -> None:
        self.rows: list[Row] = []
        self.known = bool(records.shipped)
        self._lines: dict[str, list[Row]] = defaultdict(list)
        self._names: set[str] = set()
        summaries = [row.value for row in records.shipped_summary]
        built = {key: summaries[0].get(key) for key in ("status", "build_verified", "leanchecker_verified")} if summaries else {}
        checked = [row.source for row in records.shipped_summary]
        for parsed in records.shipped:
            for item in parsed.value.get("files", ()):
                common = {"path": item.get("path"), "symbol": "", **{key: item.get(key) for key in (
                    "coverage_status", "model_fidelity", "excerpt_verified", "lean_modules", "laws", "notes",
                    "expected_sha256", "observed_sha256")}, "project": built, "sources": [parsed.source, *checked]}
                for start, end in item.get("modeled_line_ranges") or [[0, 0]]:
                    row = {**common, "start_line": start, "end_line": end}
                    self.rows.append(row)
                    if start:
                        self._lines[str(item.get("path"))].append(row)
            for kind in ("projections", "whole_value_models"):
                for item in parsed.value.get(kind, ()):
                    for name in item.get("symbols", ()):
                        if name in self._names:
                            continue
                        self._names.add(name)
                        self.rows.append({"path": "", "start_line": 0, "end_line": 0, "symbol": name, "stated_as": kind,
                                          "lean_modules": item.get("lean_modules"), "assumptions": item.get("assumptions"),
                                          "note": "only a plain name, so it is unclear which function is meant",
                                          "project": built, "sources": [parsed.source, *checked]})

    def of(self, wanted: Wanted) -> tuple[str, list[Row]]:
        if not self.known:
            return "unknown", []
        rows = [row for row in self._lines.get(wanted.path or "", ()) if wanted.start is not None
                and row["start_line"] <= (wanted.end or wanted.start) and row["end_line"] >= wanted.start]
        if rows:
            return "yes" if all(row["excerpt_verified"] for row in rows) else "source_not_verified", rows
        name = wanted.qualified_name.split("(")[0].rsplit("::", 1)[-1]
        return "name_only" if name in self._names else "no", []


def _unread(inputs: Inputs, components: Iterable[Component]) -> bool:
    """Whether a model may exist that could not be read. A component that failed has none."""
    if any(row.status in (NOT_READABLE, NO_READABLE_MODEL) for row in components):
        return True
    names = {(row.job, row.name) for row in (LEAN_COMPONENT_CONTRACT, LEAN_MODEL_MANIFEST, LEAN_MODEL_GENERATION_TOOL_IO)}
    rows = [row for row in inputs.sources.values() if (row["job"], row["artifact"]) in names]
    generation = [row for row in rows if row["artifact"] == LEAN_MODEL_GENERATION_TOOL_IO.name]
    return any(row["status"] == "unreadable" for row in rows) or all(row["status"] == "missing" for row in generation)


class _Reasons:
    """Why a function has no model."""

    def __init__(self, records: LeanRecords, unread: bool) -> None:
        self.unread = unread
        self.failed = [row.key for row in records.components if row.contract is None]
        self.replaced: dict[str, list[tuple[str, BoundaryFunction]]] = defaultdict(list)
        for component in records.components:
            for row in (component.manifest.value.boundary_functions if component.manifest else ()):
                for body in row.bodies:
                    self.replaced[_body(component.profile, body.key)].append((component.key, row))
        self.bundled = [(row.key, row.contract.value.bundled) for row in records.components if row.contract]
        self.excluded: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for component in records.components:
            for row in (component.contract.value.exclusions if component.contract else ()):
                self.excluded[row.subject].append((component.key, row.reason))

    def of(self, subject: Subject) -> list[Row]:
        rows = [{"code": row["not_modeled_reason"], "component": row["component"], "detail": row["not_modeled_detail"]}
                for row in subject.models if row["status"] != "modeled"]
        wanted = subject.wanted
        rows += [{"code": "left_to_an_assumption", "component": key,
                  "detail": ("the models of this component replace this function's code with: " + ", ".join(row.assumption_ids)
                             if row.assumption_ids else
                             "a setting names this function, and no model of this component calls it")
                  + (". The compiled code can return, which contradicts " + ", ".join(row.said_to_end)
                     if row.contradicted else "")}
                 for key, row in self.replaced.get(subject.key, ())]
        for name in dict.fromkeys((wanted.name, wanted.qualified_name, wanted.path or "")):
            rows += [{"code": "excluded_by_contract", "component": key, "detail": reason}
                     for key, reason in self.excluded.get(name, ())]
        rows += [{"code": "third_party_code", "component": key, "detail": f"it belongs to {found.title}, a copy of a library"}
                 for key, bundled in self.bundled if (found := bundled_library(wanted.path, wanted.qualified_name, bundled))]
        if not subject.models:
            rows.append({"code": "no_contract", "component": None, "detail": "no contract read here covers this function"})
            if self.failed:
                rows.append({"code": "may_be_in_a_failed_component", "component": None,
                             "detail": "these components were not published, and nothing says which functions they "
                                       "cover: " + ", ".join(self.failed)})
        if self.unread:
            rows.append({"code": "input_not_read", "component": None,
                         "detail": "a contract, manifest or the generation summary is missing or unreadable"})
        return rows


def _weakest(models: Sequence[Row]) -> str | None:
    levels = [row["level"] for row in models if row["level"] is not None]
    return min(levels, key=_LEVELS.index) if levels else None


def _add_unlisted(collector: _Collector, evidence: BinaryEvidence, inputs: Inputs) -> None:
    inventories = [row.value for row in collector.records.inventories]
    functions = [row for inventory in inventories for row in inventory.functions]
    found, unknown = unlisted(evidence, frozenset(row.linkage_name for row in functions),
                              frozenset((row.linkage_name, row.source_path) for row in functions if row.source_path))
    for (name, path), rows in sorted(found.items()):
        debug = rows[0][1]
        wanted = Wanted(name, None, debug.qualified_name, path, debug.line, None)
        key = f"{BUILT}|{name}@{path}"
        collector.subjects[key] = Subject(key, BUILT, wanted, False, None, placement=placement_of(wanted, rows))
        collector.subjects[key].sources += [source for image, _row in rows for source in image.sources
                                            if source not in collector.subjects[key].sources]
        if inventories:
            inputs.gap("built_function_not_in_inventory", key,
                       "the function is in " + ", ".join(sorted({image.name for image, _row in rows}))
                       + ", but the Lean inventory does not list it")
    if unknown:
        inputs.gap("built_functions_of_unknown_source", "build",
                   f"{unknown} functions in the built files have no verified place in the source, so it is not known "
                   "whether the inventory should list them")


def _check_snapshots(records: LeanRecords, fingerprint: str | None, inputs: Inputs) -> None:
    for parsed in records.inventories:
        content = parsed.value.snapshot.content_sha256
        if fingerprint is None or content is None:
            inputs.gap("source_state_not_compared", parsed.source["path"],
                       "nothing says whether the inventory is of the same source as this run's build")
        elif content != fingerprint:
            inputs.gap("other_source_state", parsed.source["path"],
                       "the inventory is of another source state than this run, so matches with the build may be wrong")


def _function_row(subject: Subject, shipped: _Shipped, reasons: _Reasons, links: Links, evidence: BinaryEvidence) -> Row:
    wanted, models = subject.wanted, subject.models
    modeled = [row for row in models if row["status"] == "modeled"]
    target_lean, lines = shipped.of(wanted)
    kind = (MODEL if modeled else CONTRACT_ONLY if models
            else TARGET_LEAN if lines else UNKNOWN if reasons.unread or not shipped.known else NONE)
    found = subject.placement.found if subject.placement else []
    return {
        "function_key": subject.key, "build_profile": subject.profile, "linkage_name": wanted.name or None,
        "unit": wanted.unit, "qualified_name": wanted.qualified_name, "path": wanted.path,
        "start_line": wanted.start, "end_line": wanted.end, "compiler_generated": subject.compiler_generated,
        "in_inventory": subject.in_inventory, "kind": kind, "target_lean": target_lean,
        "target_lean_lines": [[row["start_line"], row["end_line"]] for row in lines],
        "components": sorted({row["component"] for row in models}), "level": _weakest(modeled),
        "disagrees": any(row["disagrees"] for row in modeled), "why_no_model": [] if modeled else reasons.of(subject),
        "assumption_ids": sorted({name for row in modeled for name in row["assumption_ids"]}),
        "binary_status": build_summary(subject.placement)["status"], "build": build_summary(subject.placement),
        "compiled": compiled_versions(subject.placement, evidence),
        "source_file": links.files.get(wanted.path or ""), "declared_symbols": links.symbols(wanted),
        "debug_symbols": sorted({row.identity for item in found for row in item.debug}),
        "sources": [*subject.sources, *(source for row in lines for source in row["sources"][:1])],
    }


def _totals(rows: Sequence[Row], components: Sequence[Row]) -> list[Row]:
    groups: dict[tuple[str, str], list[Row]] = defaultdict(list)
    for row in rows:
        groups["all", ""].append(row)
        groups["file", row["path"] or "(no source file)"].append(row)
        for name in row["components"] or ["(no contract)"]:
            groups["component", name].append(row)
    for component in components:
        groups.setdefault(("component", component["component"]), [])
    counted = ("kind", "level", "binary_status", "target_lean")
    return [{"scope": scope, "name": name, "functions": len(group),
             "without_contract": sum(not row["components"] for row in group),
             "disagreeing_models": sum(row["disagrees"] for row in group),
             **{f"by_{column}": dict(sorted(Counter(str(row[column]) for row in group if row[column] is not None).items()))
                for column in counted}}
            for (scope, name), group in sorted(groups.items())]


def build_functions(inputs: Inputs, source_fingerprint: str | None = None, *, required: bool = False) -> FunctionPart | None:
    """Every row of the function part, or ``None`` when no job left Lean about functions and it is not ``required``."""
    records = load_lean(inputs)
    if not (records.found or required):
        return None
    collector = _Collector(inputs, records)
    # Names of contract functions the inventory misses are looked up too.
    named = [row.wanted for row in collector.subjects.values()]
    named += [_wanted(row) for component in records.components if component.contract
              for row in component.contract.value.functions if row.linkage_name]
    evidence = load_binaries(inputs, symbol_names(named) | {MAIN})
    models = collector.models(evidence)
    report_evidence_gaps(evidence, inputs)
    matcher = Matcher(evidence)
    for subject in collector.subjects.values():
        if subject.wanted.name:
            subject.placement = matcher.place(subject.wanted)
    if not records.inventories:
        inputs.gap("no_inventory", "job_lean_model_generation",
                   "without an inventory, functions are listed from debug information only")
    _check_snapshots(records, source_fingerprint, inputs)
    _add_unlisted(collector, evidence, inputs)
    shipped, links = _Shipped(records), Links(inputs)
    reasons = _Reasons(records, _unread(inputs, records.components))
    subjects = dict(sorted(collector.subjects.items()))
    rows = [_function_row(subject, shipped, reasons, links, evidence) for subject in subjects.values()]
    for row in rows:
        if row["kind"] == MODEL and row["binary_status"] in (IN_NONE, UNCLEAR):
            absent = row["binary_status"] == IN_NONE
            inputs.gap("modeled_function_in_no_binary" if absent else "modeled_function_unclear_in_binaries",
                       row["function_key"], "the function has a model, but " + (
                           "no program or library of this build contains it" if absent else
                           "the evidence does not say whether a program contains it: "
                           + ", ".join(_unclear(subjects[row["function_key"]].placement))))
    components = _component_rows(records.components, models, subjects, matcher, inputs)
    assumptions, uses = _assumption_rows(records.components, models)
    tables = {
        builder.COMPONENTS.name: components, builder.FUNCTION_ROWS.name: rows, builder.MODELS.name: models,
        builder.SHIPPED.name: shipped.rows, builder.ASSUMPTIONS.name: assumptions, builder.ASSUMPTION_USES.name: uses,
        builder.BINARIES.name: binary_rows(evidence), builder.FLAGS.name: flag_rows(evidence),
        builder.PLACEMENTS.name: [item for subject in subjects.values() if subject.placement
                                  for item in placement_rows(subject.key, subject.placement, evidence)],
        builder.TOTALS.name: _totals(rows, components),
        builder.SOURCES.name: list(inputs.sources.values()), builder.GAPS.name: list(inputs.gaps),
    }
    return FunctionPart(tables, subjects, records, tuple(sorted({row.value.build_profile for row in records.inventories})))


def _unclear(placement: Placement | None) -> list[str]:
    if placement is None:
        return ["it was not checked"]
    return sorted({str(row.reason) for row in placement.found if row.status == UNCLEAR}
                  | (set(placement.elsewhere.values()) - RULED_OUT))
