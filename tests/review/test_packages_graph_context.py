"""Schema v4 package graph context and per-unit hunt strategy sources (code-graph plan section 7.5)."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import random
from types import SimpleNamespace
from typing import Any, Iterable

import jsonschema
import pytest

from appsec_review.graph.contract import Family
from appsec_review.guidance.routing import hunt_panel
from appsec_review.jobs.job_inference_security_review import job as review_job
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.retrieval import (
    EntityRecord, IndexBuilder, IndexIdentity, RelationKind as IndexRelation, RelationRecord, SourceLocation,
    index_fingerprint, write_manifest,
)
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.models import Lane
from appsec_review.review.packages import (
    PACKAGE_SCHEMA, GraphContext, PackageSettings, assemble_packages,
)
from appsec_review.review.scope import accept_manifest
from appsec_review.storage import atomic_json, file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT, FixtureRun, build_accepted_index_set, point_latest_handoff
from tests.review.test_graph_admissibility import graph_entity, results_for

ALONE = PackageSettings(lead_cluster_lines=0)   # per-lead context: leads of one site do not share a package here

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
PARSE = "native/src/parse.c"
GRAPH_ROLES = {"entry_point", "sink", "path", "guard", "range"}
PERSONAS = {"memory_safety_native": ("func:exec:unmanaged-memory",), "business_logic_abuse": (),
            "generalist": ()}


def _location(fixture: FixtureRun, path: str, needle: str, occurrence: int = 0) -> SourceLocation:
    source = fixture.target / path
    text = source.read_text(encoding="utf-8")
    start = -1
    for _ in range(occurrence + 1):
        start = text.index(needle, start + 1)
    line = text[:start].count("\n") + 1
    column = start - (text.rfind("\n", 0, start) + 1) + 1
    return SourceLocation(SNAPSHOT, path, file_sha256(source), start, start + len(needle), line, line, column,
                          column + len(needle), {}, "codeql-location-exact", 1.0)


def _span(location: SourceLocation) -> dict[str, Any]:
    return {"path": location.path, "start_byte": location.start_byte, "end_byte": location.end_byte}


def graph_facts(fixture: FixtureRun, *, entry_points: bool = True) -> tuple[dict[str, list[EntityRecord]],
                                                                            list[RelationRecord], dict[str, str]]:
    """Graph facts for the native unit, keyed by family; the CodeQL lead correlates one path."""
    ids: dict[str, str] = {}
    by_family: dict[str, list[EntityRecord]] = {family.value: [] for family in Family}

    def add(key: str, entity: EntityRecord) -> None:
        ids[key] = entity.identity.value
        by_family[entity.identity.kind.value].append(entity)

    param_s, param_n = _location(fixture, PARSE, "char *s"), _location(fixture, PARSE, "int n")
    strcpy, multiply = _location(fixture, PARSE, "strcpy(b, s)"), _location(fixture, PARSE, "n * 4")
    if entry_points:
        add("entry_s", graph_entity(Family.ENTRY_POINT, {**_span(param_s), "source_class": "remote"},
                                    results_for(Family.ENTRY_POINT, "remote"), param_s, snapshot=SNAPSHOT))
        add("entry_n", graph_entity(Family.ENTRY_POINT, {**_span(param_n), "source_class": "argv"},
                                    results_for(Family.ENTRY_POINT, "argv"), param_n, snapshot=SNAPSHOT))
    add("sink_strcpy", graph_entity(Family.SINK_SITE, {**_span(strcpy), "sink_class": "memory_write",
                                                       "argument_index": 0},
                                    results_for(Family.SINK_SITE), strcpy, snapshot=SNAPSHOT))
    add("sink_multiply", graph_entity(Family.SINK_SITE, {**_span(multiply), "sink_class": "integer_conversion",
                                                         "argument_index": 0},
                                      {**results_for(Family.SINK_SITE), "sink_class": "integer_conversion"},
                                      multiply, snapshot=SNAPSHOT))
    # More memory-write sinks so a small context bound must choose by class round-robin.
    for number, needle in enumerate(("char b[8]", "b, s", "b[8]")):
        location = _location(fixture, PARSE, needle)
        add(f"sink_extra_{number}", graph_entity(Family.SINK_SITE, {**_span(location), "sink_class": "memory_write",
                                                                     "argument_index": number + 1},
                                                 results_for(Family.SINK_SITE), location, snapshot=SNAPSHOT))
    entry_n = ids.get("entry_n", "asr:entry_point:" + "6" * 64)
    entry_s = ids.get("entry_s", "asr:entry_point:" + "7" * 64)
    add("path_bridged", graph_entity(
        Family.DATAFLOW_PATH, {"source_identity": entry_n, "sink_identity": ids["sink_multiply"],
                               "step_locations_sha256": "1" * 64},
        results_for(Family.DATAFLOW_PATH, "argv", sink=ids["sink_multiply"], entry=entry_n), multiply,
        snapshot=SNAPSHOT))
    add("path_broken", graph_entity(
        Family.DATAFLOW_PATH, {"source_identity": entry_s, "sink_identity": ids["sink_strcpy"],
                               "step_locations_sha256": "2" * 64},
        results_for(Family.DATAFLOW_PATH, "remote", sink=ids["sink_strcpy"], entry=entry_s), strcpy,
        snapshot=SNAPSHOT))
    add("guard_multiply", graph_entity(
        Family.GUARD_FACT, {"sink_identity": ids["sink_multiply"], "condition_path": PARSE,
                            "condition_start_byte": multiply.start_byte, "condition_end_byte": multiply.end_byte},
        results_for(Family.GUARD_FACT, sink=ids["sink_multiply"]), multiply, snapshot=SNAPSHOT))
    add("guard_strcpy", graph_entity(
        Family.GUARD_FACT, {"sink_identity": ids["sink_strcpy"], "condition_path": PARSE,
                            "condition_start_byte": strcpy.start_byte, "condition_end_byte": strcpy.end_byte},
        results_for(Family.GUARD_FACT, sink=ids["sink_strcpy"]), strcpy, snapshot=SNAPSHOT))
    add("range_multiply", graph_entity(
        Family.RANGE_FACT, {"sink_identity": ids["sink_multiply"], "operand_index": 0},
        results_for(Family.RANGE_FACT, sink=ids["sink_multiply"]), multiply, snapshot=SNAPSHOT))
    relations = [
        RelationRecord(IndexRelation.DERIVED_FROM, ids["path_bridged"], fixture.ids["codeql_high"], True, 1.0,
                       payload={"code_flow": 0, "state": "bridged", "matched_steps": 2, "ambiguous_steps": 0,
                                "unmatched_steps": 0}),
        RelationRecord(IndexRelation.DERIVED_FROM, ids["path_broken"], fixture.ids["codeql_high"], False, 0.5,
                       "sink step matches no sink_site", payload={"code_flow": 1, "state": "broken"}),
        RelationRecord(IndexRelation.GUARDS, ids["guard_multiply"], ids["sink_multiply"], True, 1.0),
    ]
    return by_family, relations, ids


def attach_graph(fixture: FixtureRun, *, entry_points: bool = True, reverse: bool = False) -> dict[str, str]:
    """Publish one graph shard per family into the fixture run and re-accept the manifest."""
    run_root = fixture.run_root
    by_family, relations, ids = graph_facts(fixture, entry_points=entry_points)
    pointer_path = run_root / "data" / "indices" / "accepted.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    manifest_path = run_root / pointer["manifest_path"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]
    for family in ("sink_site", "entry_point", "dataflow_path", "guard_fact", "range_fact"):
        shard_id = f"cpp-native-{family}"
        entities = list(by_family[family])
        rows = [item for item in relations if item.source_id in {entity.identity.value for entity in entities}]
        if reverse:
            entities.reverse()
            rows.reverse()
        fingerprint = index_fingerprint(name="graph", target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}],
                                        tool_identity={"family": family}, parser_identity="fixture/1",
                                        normalizer_identity="graph-normalize/1", mapping_identity="fixture/1")
        path = run_root / "data" / "indices" / "graph" / shard_id / f"{fingerprint}.sqlite"
        builder = IndexBuilder(path, name="graph", fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for entity in entities:
            builder.add_entity(entity)
        for relation in rows:
            builder.add_relation(relation)
        unavailable = family == "entry_point" and not entities
        coverage = ((f"graph:native:{family}", "unavailable", "export query timed out") if unavailable
                    else (f"graph:native:{family}", "complete", None))
        builder.add_coverage(*coverage)
        identities.append(IndexIdentity("graph", "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                        path.relative_to(run_root).as_posix(),
                                        {"job": "job_code_graph_index", "family": family,
                                         "build_unit_id": "native-main"},
                                        (coverage[2],) if coverage[2] else (), shard_id))
    from appsec_review.runtime.artifacts import seal_tree, unseal_tree
    idx_current = run_root / "jobs" / "job_review_data_indexing" / "default" / "current"
    attempt_dir = idx_current.resolve() if idx_current.exists() else manifest_path.parents[2]
    if (attempt_dir / "out").exists():
        unseal_tree(attempt_dir / "out")
    write_manifest(manifest_path, run_id=fixture.run_id, target_snapshot=SNAPSHOT, target_root=fixture.target,
                   indexes=identities, upstream_manifests=manifest.get("upstream_manifests", ()))
    for art_name in ("accepted_index_manifest", "index_manifest"):
        art_dir = attempt_dir / "out" / art_name
        if art_dir.is_dir():
            targets = sorted(art_dir.rglob("*.json")) or [art_dir / manifest_path.name]
            for target_file in targets:
                target_file.write_bytes(manifest_path.read_bytes())
    sha = file_sha256(manifest_path)
    reference = {"path": pointer["manifest_path"], "sha256": sha, "size_bytes": manifest_path.stat().st_size}
    result_path = attempt_dir / "result.json"
    if result_path.is_file():
        result = json.loads(result_path.read_text(encoding="utf-8"))
        outputs = dict(result.get("outputs", {}))
        for output in outputs.values():
            if isinstance(output, dict) and output.get("index_manifest", {}).get("path") == pointer["manifest_path"]:
                output["index_manifest"] = reference
        atomic_json(result_path, {**result, "outputs": outputs})
    atomic_json(pointer_path, {**pointer, "manifest_sha256": sha})
    if (attempt_dir / "out").exists():
        seal_tree(attempt_dir / "out")
    return ids


@pytest.fixture(scope="module")
def graph_fixture(tmp_path_factory) -> tuple[FixtureRun, dict[str, str]]:
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("graphpkg"))
    return fixture, attach_graph(fixture)


@pytest.fixture(scope="module")
def graph_assembly(graph_fixture):
    fixture, _ids = graph_fixture
    return assemble_packages(accept_manifest(fixture.run_root), ALONE)


def _lead(assembly, fixture: FixtureRun, key: str) -> dict:
    [document] = [item.document() for item in assembly.packages
                  if item.kind == "finding_lead" and fixture.ids[key] in item.lead_ids]
    return document


def _native_hunt(assembly, *, stored: bool = False) -> dict:
    # The hunt body references its unit context (schema v7); the resolved document carries the entries, the
    # stored body is what the package schema validates. Operation-scoped hunts are a separate kind of row.
    hunts = [item.document() if stored else item.resolved() for item in assembly.packages
             if item.kind == "hunt" and item.document()["scope"]["build_unit_id"] == "native-main"
             and not item.document()["scope"].get("operation")]
    assert len(hunts) == 1
    return hunts[0]


def _graph_entries(document: dict) -> list[dict]:
    return [entry for entry in document["context"] if entry["role"] in GRAPH_ROLES]


def test_every_v4_package_validates_and_names_its_graph_families(graph_assembly) -> None:
    validator = jsonschema.Draft202012Validator(SCHEMA)
    for package in graph_assembly.packages:
        document = package.document()
        validator.validate(document)
        assert document["schema"] == PACKAGE_SCHEMA == "appsec-review/review-package/7"
        assert document["retrieval"]["graph_families"] == sorted(set(document["retrieval"]["graph_families"]))
        assert "graph" in document["retrieval"]["indexes"]
    bad = _native_hunt(graph_assembly, stored=True)
    bad["retrieval"]["graph_families"] = ["aliases"]
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad)
    stale = _native_hunt(graph_assembly, stored=True)
    stale["context"].append({"id": "asr:sink_site:" + "0" * 64, "kind": "sink_site", "role": "sink_class"})
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(stale)                      # a hunt body embeds no context entry at all (v7)
    for entry in _native_hunt(graph_assembly)["context"]:
        assert entry["role"] != "sink_class"           # the unit context carries only the schema's roles


def test_codeql_lead_embeds_its_correlated_path_sink_guards_and_ranges(graph_fixture, graph_assembly) -> None:
    fixture, ids = graph_fixture
    document = _lead(graph_assembly, fixture, "codeql_high")
    found = {(entry["id"], entry["role"], entry["kind"]) for entry in _graph_entries(document)}
    assert found == {
        (ids["path_bridged"], "path", "dataflow_path"), (ids["sink_multiply"], "sink", "sink_site"),
        (ids["entry_n"], "entry_point", "entry_point"), (ids["guard_multiply"], "guard", "guard_fact"),
        (ids["range_multiply"], "range", "range_fact")}
    # A broken correlation is never embedded as if it were the lead's path, nor its sink's guard.
    assert ids["path_broken"] not in json.dumps(document) and ids["guard_strcpy"] not in json.dumps(document)
    assert set(ids[key] for key in ("path_bridged", "guard_multiply")) <= set(document["retrieval"]["entity_ids"])
    assert document["retrieval"]["graph_families"] == ["dataflow_path", "entry_point", "guard_fact", "range_fact",
                                                       "sink_site"]
    graph_gaps = [gap for gap in document["coverage_gaps"] if gap["producer"] == "code_graph"]
    assert [(gap["state"], "call_site, flow_summary" in gap["reason"]) for gap in graph_gaps] == [
        ("unavailable", True)]
    # A source-SAST lead in the same build unit has no correlated path, so package-neighborhood/3 keeps the call-depth
    # bound: it selects the sink, guard and range facts located on its own line (and in its function) by location.
    sast = _lead(graph_assembly, fixture, "sast_critical")
    assert sast["retrieval"]["graph_families"] == document["retrieval"]["graph_families"]
    assert not [entry for entry in _graph_entries(sast) if entry["id"] == ids["path_bridged"]]
    neighborhood = sast["neighborhood"]
    assert neighborhood["rule"] == "appsec-review/package-neighborhood/3"
    assert neighborhood["bound"] == {"kind": "call_depth", "paths": [], "call_depth": neighborhood["call_depth"]}
    assert neighborhood["slice"] is None
    assert ids["sink_strcpy"] in {row["ref"] for row in neighborhood["sinks"]}
    assert ids["guard_strcpy"] in {row["ref"] for row in neighborhood["guards"]}
    assert {row["ref"] for row in neighborhood["sinks"]} <= set(sast["retrieval"]["entity_ids"])
    guard = next(row for row in neighborhood["guards"] if row["ref"] == ids["guard_strcpy"])
    assert guard["summary"].startswith("none guard") and "adequate" not in guard["summary"]
    # A lead in a unit with no graph facts gets no family and a named gap.
    python = _lead(graph_assembly, fixture, "sast_high")
    assert python["retrieval"]["graph_families"] == []
    assert any(gap["producer"] == "code_graph" and gap["state"] == "unavailable" for gap in python["coverage_gaps"])


def test_leads_of_one_site_merge_their_neighborhoods_into_the_shared_package(graph_fixture) -> None:
    """T-5025: sast_critical (parse.c:3, call-depth bound) and codeql_high (parse.c:5, path bound) in one package;
    the merged neighborhood carries the sink, guard and range facts of both, is bounded by the correlated path,
    recomposes the slice over it, and never embeds the broken correlation.

    With the graph facts the two are distinct weakness classes (CWE-120 memory corruption against the
    ``integer_conversion`` sink on line 5), so ``cluster_leads`` keeps them apart; the merge itself is exercised on
    the assembler directly."""
    from appsec_review.review.lead_families import collect_leads
    from appsec_review.review.packages import _Assembler
    fixture, ids = graph_fixture
    scope = accept_manifest(fixture.run_root)
    assembly = assemble_packages(scope)
    by_lead = {lead: item for item in assembly.packages if item.kind == "finding_lead" for lead in item.lead_ids}
    expected_cluster = {fixture.ids["sast_critical"], fixture.ids["sast_duplicate"], fixture.ids["codeql_high"]}
    assert set(by_lead[fixture.ids["codeql_high"]].lead_ids) == expected_cluster
    assert set(by_lead[fixture.ids["sast_critical"]].lead_ids) == expected_cluster
    collection = collect_leads(scope)
    leads = {lead.observation_id: lead for lead in collection.leads}
    assembler = _Assembler(scope, PackageSettings(), collection)
    package = assembler.finding_leads((leads[fixture.ids["sast_critical"]], leads[fixture.ids["codeql_high"]]))
    assert fixture.ids["sast_critical"] in package.lead_ids
    document = package.document()
    entries = {(entry["id"], entry["role"]) for entry in _graph_entries(document)}
    assert {(ids["path_bridged"], "path"), (ids["sink_multiply"], "sink"), (ids["guard_multiply"], "guard"),
            (ids["range_multiply"], "range"), (ids["entry_n"], "entry_point")} <= entries
    neighborhood = document["neighborhood"]
    # Flow rows carry the "path" role, so the broken correlation may be listed as a flow the call-depth side
    # touches; it never bounds the package or its slice. Only the verified correlation does.
    assert neighborhood["bound"]["kind"] == "dataflow_path" and neighborhood["bound"]["paths"] == [ids["path_bridged"]]
    assert {ids["sink_strcpy"], ids["sink_multiply"]} <= {row["ref"] for row in neighborhood["sinks"]}
    assert {ids["guard_strcpy"], ids["guard_multiply"]} <= {row["ref"] for row in neighborhood["guards"]}
    assert neighborhood["slice"] is not None and neighborhood["slice"]["paths"] == sorted(neighborhood["bound"]["paths"])
    assert not {row["ref"] for row in neighborhood["corroboration"]} & set(package.lead_ids)
    assert all(row["ref"] in document["retrieval"]["entity_ids"]
               for name in ("sinks", "guards", "ranges") for row in neighborhood[name])
    jsonschema.Draft202012Validator(SCHEMA).validate(document)


def test_hunt_graph_context_is_bounded_round_robin_by_class(graph_fixture) -> None:
    fixture, ids = graph_fixture
    scope = accept_manifest(fixture.run_root)
    wide = _native_hunt(assemble_packages(scope, ALONE))
    every = _graph_entries(wide)
    assert {entry["id"] for entry in every} == {ids[key] for key in ids if key.startswith(("sink_", "entry_"))}
    assert all(entry["role"] in {"sink", "entry_point"} for entry in every)
    non_graph = len(wide["context"]) - len(every)
    bound = non_graph + 3
    narrow = _native_hunt(assemble_packages(scope, PackageSettings(lead_cluster_lines=0, max_context_entries=bound)))
    # The unit context lists everything, the entries a package embeds first.
    chosen = [entry for entry in narrow["context"][:bound] if entry in _graph_entries(narrow)]
    assert len(narrow["context"]) == len(wide["context"]) and len(chosen) == 3
    # Buckets in (role, class) order: entry_point/argv, entry_point/remote, sink/integer_conversion, ...
    assert {entry["id"] for entry in chosen} == {ids["entry_n"], ids["entry_s"], ids["sink_multiply"]}
    assert narrow["truncation"]["omitted_context"] == 0
    [truncated] = [gap for gap in narrow["coverage_gaps"] if "context entries shown" in gap["reason"]]
    assert truncated["reason"].startswith(f"{bound} of {len(wide['context'])} context entries shown")
    again = _native_hunt(assemble_packages(scope, PackageSettings(lead_cluster_lines=0, max_context_entries=bound)))
    assert again == narrow


def test_package_ids_are_stable_under_shuffled_graph_input(graph_fixture, graph_assembly, tmp_path) -> None:
    fixture, _ids = graph_fixture
    scope = accept_manifest(fixture.run_root)
    generator = random.Random(11)

    def shuffled(values: Iterable) -> tuple:
        values = list(values)
        generator.shuffle(values)
        return tuple(values)
    collection = collect_leads(scope)
    scrambled = replace(scope, shards=shuffled(scope.shards))
    again = assemble_packages(scrambled, ALONE, collection=replace(collection, leads=shuffled(collection.leads)))
    assert [item.package_id for item in again.packages] == [item.package_id for item in graph_assembly.packages]
    assert again.manifest_bytes == graph_assembly.manifest_bytes
    # The same facts inserted in reverse order in another run give the same graph context.
    other = build_accepted_index_set(tmp_path / "reversed")
    attach_graph(other, reverse=True)
    rebuilt = assemble_packages(accept_manifest(other.run_root), ALONE)
    volatile = {"package_id", "manifest_sha256", "input_fingerprint"}
    left = sorted(json.dumps({key: value for key, value in item.document().items() if key not in volatile},
                             sort_keys=True) for item in rebuilt.packages)
    right = sorted(json.dumps({key: value for key, value in item.document().items() if key not in volatile},
                              sort_keys=True) for item in graph_assembly.packages)
    assert left == right


def test_graph_context_reads_only_accepted_graph_shards(graph_fixture) -> None:
    fixture, ids = graph_fixture
    context = GraphContext(accept_manifest(fixture.run_root))
    assert context.available and len(context.shards) == 5
    assert context.correlated[fixture.ids["codeql_high"]] == {ids["path_bridged"]}
    assert {item.families for item in context.shards} == {frozenset({family}) for family in (
        "sink_site", "entry_point", "dataflow_path", "guard_fact", "range_fact")}


def _route(document: dict, available: tuple[str, ...]) -> dict:
    ctx = SimpleNamespace(source_languages={}, build_unit_languages={}, entity_name=lambda identity: None,
                          covers=PERSONAS, available_sources=available,
                          core=SimpleNamespace(find=lambda **kwargs: {"results": []}),
                          settings=SimpleNamespace(teams=SimpleNamespace(red_per_team=3)))
    work = teams.PackageWork("hunt-" + "1" * 64, Lane.HUNT, "1" * 64, document, (0, "hunt"),
                             "1" * 64, (), None)
    return teams.route(ctx, work)


def test_entry_down_launches_only_when_the_unit_has_an_accepted_entry_point_family(graph_fixture, tmp_path) -> None:
    fixture, _ids = graph_fixture
    hunt = _native_hunt(assemble_packages(accept_manifest(fixture.run_root), ALONE))
    families = hunt["retrieval"]["graph_families"]
    sources = review_job.available_sources(hunt["retrieval"]["query_sets"], families)
    assert {"source_sink_facts", "entry_point_catalog"} <= set(sources) and "symbol_links" not in sources
    routing = _route(hunt, review_job.run_sources(hunt["retrieval"]["query_sets"]))
    assert [cell["strategy"] for cell in routing["panel"]][:2] == ["sink_up", "entry_down"]
    assert not any(item["strategy"] in {"sink_up", "entry_down"} for item in routing["strategy_gaps"])

    # The same unit whose entry-point export is unavailable keeps sink_up and falls back for entry_down.
    degraded = build_accepted_index_set(tmp_path / "no-entry")
    attach_graph(degraded, entry_points=False)
    hunt = _native_hunt(assemble_packages(accept_manifest(degraded.run_root), ALONE))
    families = hunt["retrieval"]["graph_families"]
    assert "entry_point" not in families and "sink_site" in families
    sources = review_job.available_sources(hunt["retrieval"]["query_sets"], families)
    assert "entry_point_catalog" not in sources and "source_sink_facts" in sources
    panel = hunt_panel(PERSONAS, unit_tags={}, available_sources=sources)
    assert [cell["strategy"] for cell in panel["cells"]][:2] == ["sink_up", "persona_sweep"]
    assert {"gap_class": "coverage_gap", "strategy": "entry_down",
            "reason": "required_source_unavailable:entry_point_catalog"} in panel["gaps"]
    routing = _route(hunt, ())
    assert {"strategy": "entry_down", "reason": "required_source_unavailable:entry_point_catalog",
            "gap_class": "coverage_gap"} in routing["strategy_gaps"]
    unavailable = [gap for gap in hunt["coverage_gaps"] if gap["producer"] == "code_graph"]
    assert any("entry_point" in gap["reason"] and gap["state"] == "unavailable" for gap in unavailable)


def test_without_a_graph_index_packages_name_the_gap_and_unlock_nothing(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    assembly = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    assert any(gap["producer"] == "code_graph" and gap["scope"] == "run" and gap["state"] == "missing"
               for gap in assembly.manifest["gaps"])
    for package in assembly.packages:
        document = package.document()
        assert document["retrieval"]["graph_families"] == [] and not _graph_entries(document)
        assert any(gap["producer"] == "code_graph" and gap["state"] == "missing" for gap in document["coverage_gaps"])
        if package.kind == "hunt":
            assert review_job.available_sources(document["retrieval"]["query_sets"], []) == ()
            routing = _route(document, ())
            assert {item["strategy"] for item in routing["strategy_gaps"]} >= {"sink_up", "entry_down"}


# -- item 4: the entry chain prefers a remote entry in a caller over a file read in the lead's own function --------

def _hand_built_graph(*, caller_entry_class: str = "remote", depth_two: bool = False):
    """handle_request reads a popen pipe with fgets (entry class ``file``); serve_once calls it and reads the socket."""
    from collections import defaultdict
    from appsec_review.review.packages import GraphContext, _Call, _Fact, _Symbol
    graph = object.__new__(GraphContext)
    handle, serve, main = ("asr:symbol:" + "1" * 64, "asr:symbol:" + "2" * 64, "asr:symbol:" + "3" * 64)
    fgets = _Fact("asr:entry_point:" + "a" * 64, "entry_point", "src/request.cpp", "file", None, None, "s" * 64, 141, handle,
                  "fgets output argument [file], L141")
    recv = _Fact("asr:entry_point:" + "b" * 64, "entry_point", "src/request.cpp", caller_entry_class, None, None, "s" * 64, 169,
                 main if depth_two else serve, f"recv output argument [{caller_entry_class}], L169")
    call = _Call("asr:call_site:" + "c" * 64, serve, "serve_once", handle, "handle_request", "src/request.cpp", 175, "s" * 64,
                 "serve_once -> handle_request (direct)")
    upper = _Call("asr:call_site:" + "d" * 64, main, "main", serve, "serve_once", "src/main.cpp", 20, "s" * 64,
                  "main -> serve_once (direct)")
    graph.facts = {fgets.identity: fgets, recv.identity: recv}
    graph.calls = [call, upper]
    graph.symbols = {handle: _Symbol(handle, "handle_request", "src/request.cpp", 100, "f" * 64, "s" * 64),
                     serve: _Symbol(serve, "serve_once", "src/request.cpp", 165, "f" * 64, "s" * 64),
                     main: _Symbol(main, "main", "src/main.cpp", 10, "f" * 64, "s" * 64)}
    graph.by_function = defaultdict(list, {fgets.function: [fgets], recv.function: [recv]})
    graph.calls_by_callee_symbol = defaultdict(list, {handle: [call], serve: [upper]})
    graph.calls_by_callee_name = defaultdict(list, {"handle_request": [call], "serve_once": [upper]})
    graph.calls_by_id = {call.identity: call, upper.identity: upper}
    return graph, {"handle": handle, "fgets": fgets.identity, "recv": recv.identity, "call": call.identity, "upper": upper.identity}


def test_the_entry_chain_prefers_a_remote_entry_in_a_caller_over_a_file_read_in_the_lead_function() -> None:
    """Run 2026-11-16-0005 showed ``fgets output argument [file], L141`` (the popen pipe) as the chain entry of the
    handle_request and session_touch packages while ``recv`` in serve_once was the remote entry one call up."""
    graph, ids = _hand_built_graph()
    hops, entries, reached, by_name = graph.entry_chain([(ids["handle"], "handle_request")], depth=3)
    assert reached and not by_name
    assert [row.ref for row in hops] == [ids["call"]] and hops[0].extra == {"depth": 1}
    assert [row.ref for row in entries] == [ids["recv"]]
    # Two levels up still wins over the in-function file read; beyond the depth limit the file read stands.
    deeper, _ids = _hand_built_graph(depth_two=True)
    hops, entries, reached, _named = deeper.entry_chain([(ids["handle"], "handle_request")], depth=3)
    assert reached and [row.extra["depth"] for row in hops] == [1, 2] and entries[0].summary.startswith("recv")
    hops, entries, reached, _named = deeper.entry_chain([(ids["handle"], "handle_request")], depth=1)
    assert reached and hops == [] and [row.ref for row in entries] == [ids["fgets"]]
    # A caller that only reads another file does not replace the lead function's own file read.
    files_only, _ids = _hand_built_graph(caller_entry_class="file")
    hops, entries, reached, _named = files_only.entry_chain([(ids["handle"], "handle_request")], depth=3)
    assert reached and hops == [] and [row.ref for row in entries] == [ids["fgets"]]
    # Within one function the strongest reach lists first and the file read stays as a secondary entry.
    ordered = graph.entry_order([graph.facts[ids["fgets"]], graph.facts[ids["recv"]]])
    assert [fact.identity for fact in ordered] == [ids["recv"], ids["fgets"]]
