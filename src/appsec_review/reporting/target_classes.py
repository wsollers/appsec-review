"""Compare the target class of each component of a finished run with the class today's rules give it.

Reads the sealed tagging records, source and graph of the run, writes nothing and calls no model. "Before" are the
recorded classes with the classes that linked programs hand down. "After" derives the classes again from the same
recorded facts and adds what linked libraries, calls of listening code and message handlers show.
``--new-components`` names instead the components that a fresh run of the same source would get in addition.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

from appsec_review.config.collation import parse_collation_settings
from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.config.loader import load_config
from appsec_review.config.owasp import parse_resolved_settings
from appsec_review.graph.settings import run_configuration
from appsec_review.jobs.job_security_tagging.collation import PRODUCER, SOCKET_USE_RULE, collect_facets
from appsec_review.jobs.job_security_tagging.model_pass import PRODUCER as MODEL_PRODUCER
from appsec_review.jobs.job_security_tagging.producers import (
    TAG_INDEX, AcceptedIndexes, read_project_sources, resolve_scope,
)
from appsec_review.jobs.job_security_tagging.taxonomy import load_capability_rules, load_vocabulary
from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
from appsec_review.jobs.job_target_catalog.source_components import SourceComponents, source_components
from appsec_review.jobs.job_owasp_control_assessment.build_files import accepted_build_files
from appsec_review.observability.events import PipelineLog
from appsec_review.owasp_workbench.engine import build_applicability, classify_components, select_profiles
from appsec_review.owasp_workbench.evidence import EvidenceResolver, accepted_inputs
from appsec_review.owasp_workbench.linked_classes import (
    CLI_CLASS, LIBRARY_CLASS, apply_linked_classes, build_graph, inherit, own_classes, read_facts,
)
from appsec_review.owasp_workbench.question_sets import question_sets
from appsec_review.owasp_workbench.standards import load_catalogs
from appsec_review.retrieval.core import RetrievalCore, RetrievalLimits
from appsec_review.retrieval.source_resolution import read_source_bytes
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import run_folder

ROOT = Path(__file__).resolve().parents[3]
TAGGING, ASSESSMENT = "job_security_tagging", "job_owasp_control_assessment"
_DERIVED = frozenset({PRODUCER, MODEL_PRODUCER, "tag-crosswalk"})  # what tagging makes from the collected facts
_LINK_KEYS = ("inherited_target_classes", "service_evidence", "target_class_links", "class_gap")


class _NoLog(PipelineLog):
    """Reading the indexes normally adds records to the log of the run. Here the run stays as it is."""

    def write(self, event_type: str, **_: Any) -> dict[str, Any]:  # type: ignore[override]
        return {"event_type": event_type}


@dataclass(frozen=True, slots=True)
class Row:
    component: str
    before: tuple[str, ...]
    after: tuple[str, ...]
    controls_before: int
    controls_after: int
    why: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Settings:
    tagging: Mapping[str, Any]   # the taxonomy of this repository
    collation: Any
    assessment: Any
    levels: Mapping[str, Any]     # the ASVS level and MASVS profile the run asked about
    standards: Mapping[str, Any]
    declared: tuple[Any, ...]


def _settings(run: Path) -> _Settings:
    """The settings the run froze, with the tag rules of this repository. Without frozen ones, this repository's."""
    config = load_config(ROOT / "appsec-review.toml")
    frozen = run_configuration(run) or {}

    def job(name: str) -> Mapping[str, Any]:
        found = (frozen.get("jobs") or {}).get(name) or {}
        return found.get("settings") or config.job(name).settings

    named = frozen.get("declared_entry_points")
    declared = parse_declared_entry_points(named) if named else (
        None if frozen else config.job(TAGGING).declared_entry_points)
    return _Settings(config.job(TAGGING).settings, parse_collation_settings(job(TAGGING).get("collation")),
                     parse_resolved_settings(job(ASSESSMENT)),
                     {"asvs_level": int(job(ASSESSMENT)["asvs_level"]),
                      "masvs_profile": str(job(ASSESSMENT)["masvs_profile"])}, config.job(ASSESSMENT).settings["standards"],
                     () if declared is None else declared.entries)


def _own_classes_now(indexes: AcceptedIndexes, settings: _Settings) -> tuple[dict[str, tuple[str, ...]],
                                                                             dict[str, tuple[str, ...]]]:
    """What collation makes today of the facts the run recorded, and where sockets were found that it missed before."""
    taxonomy, limit = settings.tagging["taxonomy"], settings.tagging["max_entities_per_shard"]
    vocabulary = load_vocabulary(ROOT / taxonomy["vocabulary_path"], taxonomy["vocabulary_sha256"])
    rules = load_capability_rules(ROOT / taxonomy["capability_rules_path"], taxonomy["capability_rules_sha256"],
                                  vocabulary)
    scope, _ = resolve_scope(indexes, limit)
    scope = replace(scope, dispositions=settings.collation.source_dispositions)
    scope = replace(scope, listing=read_project_sources(indexes, scope, limit)[0])
    facts = [row.payload for shard in indexes.manifest["indexes"] if shard["name"] == TAG_INDEX
             for row in indexes.each_row(shard, ("tag_assignment",), settings.tagging["max_assignments"])
             if row is not None and row.payload.get("schema") == "appsec-review/tag-assignment/1"
             and (row.payload.get("producer") or {}).get("name") not in _DERIVED]
    records, _, document = collect_facets(indexes, scope, vocabulary, rules, settings.collation, facts, limit,
                                          settings.declared)
    sockets = {record["subject"]["component_id"]: tuple(
        f"{item['location']['path']}:{item['span']['start_line']} opens a listening or bound socket"
        for item in record["evidence"]) for record in records
        if (record.get("producer") or {}).get("rule_id") == SOCKET_USE_RULE}
    return {item["component_id"]: tuple(item["target_classes"]) for item in document["components"]}, sockets


def _with_classes(component: Mapping[str, Any], classes: Sequence[str]) -> dict[str, Any]:
    """The component with these collation classes; records of classes it keeps stay as they are."""
    records, known = [], set()
    for record in component["routing_context"]:
        tag = str(record.get("name") or record.get("tag"))
        if tag.startswith("target:") and record.get("basis") == "derived":
            if tag not in classes:
                continue
            known.add(tag)
        records.append(record)
    cid = component["component_id"]
    records += [{"name": tag, "basis": "derived", "identity": None, "assignment_id": f"derived again: {cid} {tag}"}
                for tag in classes if tag not in known]
    return {**component, "routing_context": records}


def compare(run: Path, target: Path | None = None) -> tuple[list[Row], list[str]]:
    """One row for each component, in the order of the run, and what the class step could not settle.

    ``target`` is where the reviewed source is, if it is not where the run recorded it. Every file that is read is
    checked against the digest in the run.
    """
    settings = _settings(run)
    indexes = AcceptedIndexes(run)
    core = RetrievalCore(run.parent, run.name, manifest_path=indexes.manifest_path,
                         manifest_sha256=indexes.manifest_sha256, limits=RetrievalLimits(), log=_NoLog(run))
    if target is not None:
        indexes.manifest["target_root"] = str(target)
        core.target_root = target
    try:
        return _compare(core, indexes, settings)
    finally:
        core.close()


def _compare(core: RetrievalCore, indexes: AcceptedIndexes, settings: _Settings) -> tuple[list[Row], list[str]]:
    typed = settings.assessment
    inputs = accepted_inputs(core, replace(typed, handler_questions=False), manifest_path=indexes.manifest_path)
    components = [{key: value for key, value in item.items() if key not in _LINK_KEYS} for item in inputs["components"]]
    scope = accept_manifest(core.run_root, manifest_path=indexes.manifest_path, manifest_sha256=core.manifest_sha256,
                            dispositions=typed.source_dispositions, selection=core.selection)
    resolver = EvidenceResolver(core, scope, max_source_lines=typed.max_source_lines)
    resolver.reads_late = typed.handler_questions
    handlers: Sequence[Mapping[str, Any]] = ()
    if typed.handler_questions:
        handlers = question_sets(resolver, [source for source in scope.source_files
                                            if getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY],
                                 None, inputs["evidence"]).handlers

    before = [dict(item) for item in components]
    own = own_classes(before)
    graph = build_graph(read_facts(resolver, before))
    inherit(before, graph, own, resolver._is_first_party)
    for item in before:  # a class of its own used to keep every other one out
        if set(own[item["component_id"]]) - {LIBRARY_CLASS} == {CLI_CLASS}:
            item.pop("inherited_target_classes", None)
    now, sockets = _own_classes_now(indexes, settings)
    after = [_with_classes(item, now.get(item["component_id"], ())) for item in components]
    builds, missing = accepted_build_files(SimpleNamespace(
        run_root=core.run_root, inputs=lambda artifact: resolve_artifact_inputs(core.run_root, artifact)))
    limitations = [*missing, *apply_linked_classes(resolver, after, handlers, builds)]

    catalogs = load_catalogs(ROOT, settings.standards)
    selection = select_profiles(catalogs, **settings.levels)

    def judged(items: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Mapping[str, Any]], Counter[str]]:
        found = classify_components(items, max_components=max(128, len(items)), assessment_mode="assessment")
        rows = build_applicability(catalogs, found, selection, assessment_mode="assessment")
        return ({item["component_id"]: item for item in found},
                Counter(row["component_id"] for row in rows if row["outcome"] in {"applicable", "conditional"}))

    old, old_controls = judged(before)
    new, new_controls = judged(after)
    return [Row(cid, tuple(old[cid]["target_classes"]), tuple(new[cid]["target_classes"]), old_controls[cid],
                new_controls[cid], sockets.get(cid, ()) + _why(new[cid])) for cid in (item["component_id"] for item in components)], limitations


def _why(component: Mapping[str, Any]) -> tuple[str, ...]:
    if gap := component.get("class_gap"):
        return (f"no class: {gap['reason']}" + (f" ({gap['detail']})" if gap.get("detail") else ""),)
    return tuple(f"{item['tag']} {item['basis']}: " + "; ".join(item["facts"])
                 for item in component["tag_citations"] if item.get("facts"))


def lines(rows: Sequence[Row]) -> Iterator[str]:
    changed = [row for row in rows if row.before != row.after]
    total = sum(row.controls_after - row.controls_before for row in rows)
    yield (f"{len(rows)} components, {len(changed)} with another class; without a class {sum(not row.before for row in rows)}"
           f" before and {sum(not row.after for row in rows)} after; applicable controls {total:+d}")
    for row in rows:
        yield (f"{'* ' if row.before != row.after else '  '}{row.component}  {', '.join(row.before) or 'none'} -> "
               f"{', '.join(row.after) or 'none'}  controls {row.controls_before} -> {row.controls_after}"
               f" ({row.controls_after - row.controls_before:+d})")
        yield from (f"      {item}" for item in row.why)


def new_components(run: Path, target: Path | None = None) -> tuple[int, SourceComponents]:
    """How many components the run has, and those that today's rules find in its source in addition."""
    catalog = load_accepted_catalog(run)
    root = target or Path(AcceptedIndexes(run).manifest["target_root"])
    return len(catalog["components"]), source_components(
        catalog["files"], catalog["components"], root=root, read=lambda path, sha256: read_source_bytes(
            run, root, target_snapshot=catalog["source_fingerprint"], path=path, sha256=sha256))


def new_lines(known: int, found: SourceComponents) -> Iterator[str]:
    records = found.records(known)
    yield f"{known} components in the run, {len(records)} more from listening source without a project file"
    for record, facts in zip(records, found.roots.values(), strict=True):
        yield f"* {record['component_id']}  {record['root']}"
        yield from (f"      {fact}" for fact in facts)
    yield from (f"stays without a component, code that others call: {path}" for path in found.shared)
    yield from (f"stays without a component, in the top folder: {path}" for path in found.top)
    yield from (f"stays without a component: {gap}" for gap in found.gaps)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="compare-target-classes", description=__doc__)
    parser.add_argument("--run", type=run_folder, required=True, help="run directory, e.g. runs/2026-11-15-0005")
    parser.add_argument("--json", action="store_true", help="print one JSON list instead of text")
    parser.add_argument("--target", type=Path, help="folder with the reviewed source, if it is not where the run recorded "
                        "it, e.g. outside the container that made the run")
    parser.add_argument("--new-components", action="store_true", help="print only the components that a fresh run of this "
                        "source would get in addition; as text")
    options = parser.parse_args(argv)
    if options.target is not None and not options.target.is_dir():
        parser.error(f"--target is not a folder: {options.target}")
    if options.new_components:
        print("\n".join(new_lines(*new_components(options.run.resolve(), options.target and options.target.resolve()))))
        return 0
    rows, limitations = compare(options.run.resolve(), options.target and options.target.resolve())
    print(json.dumps([{name: getattr(row, name) for name in Row.__slots__} for row in rows], indent=2)
          if options.json else "\n".join(lines(rows)))
    for item in limitations:  # apart from the list that --json prints
        print(f"not settled: {item}", file=sys.stderr if options.json else sys.stdout)
    return 0
