"""Schema v5 finding-lead memory and caller context (svf-alias-producer.md section 7)."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from appsec_review.graph.contract import Family
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord,
    index_fingerprint, write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.memory_context import SVF_PRODUCER, is_c_family
from appsec_review.review.fact_summary import is_own_declaration
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import (
    PACKAGE_SCHEMA, GraphContext, PackageSettings, _function_name, assemble_packages,
)
from appsec_review.review.scope import ScopeGap, accept_manifest
from appsec_review.storage import atomic_json, file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT, FixtureRun, build_accepted_index_set, point_latest_handoff
from tests.review.test_graph_admissibility import graph_entity
from tests.review.test_packages_graph_context import PARSE, _location, attach_graph

ALONE = PackageSettings(lead_cluster_lines=0)   # per-lead context: leads of one site do not share a package here

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text(encoding="utf-8"))
IO = "native/src/io.c"
MEMORY_ROLES = {"points_to", "indirect_call", "memory_object"}


def _publish(fixture: FixtureRun, shards: list[tuple[str, str, dict[str, Any], list[EntityRecord],
                                                     list[RelationRecord], tuple[str, str, str | None]]]) -> None:
    """Append shards to the fixture's accepted manifest and re-bind the accepted pointer."""
    run_root = fixture.run_root
    pointer_path = run_root / "data" / "indices" / "accepted.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    manifest_path = run_root / pointer["manifest_path"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]
    for name, shard_id, producer, entities, relations, coverage in shards:
        fingerprint = index_fingerprint(name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"shard": shard_id}],
                                        tool_identity=producer, parser_identity="fixture/1",
                                        normalizer_identity="fixture/1", mapping_identity="fixture/1")
        path = run_root / "data" / "indices" / name / shard_id / f"{fingerprint}.sqlite"
        builder = IndexBuilder(path, name=name, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for entity in entities:
            builder.add_entity(entity)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage(*coverage)
        identities.append(IndexIdentity(name, "appsec-review/retrieval-index/2", builder.build(), fingerprint,
                                        path.relative_to(run_root).as_posix(), producer,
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


def _svf_record(kind: EntityKind, key: str, payload: dict[str, Any], location) -> EntityRecord:
    identity = LogicalIdentity.derive(kind, SNAPSHOT, {"fixture": key})
    base = {"schema": "appsec-review/svf-alias-record/1", "producer": "svf", "tool_version": "3.3.0",
            "scope_id": "cpp-scope-native", "module_id": "m-native", "module_label": "build/native",
            "module_kind": "link", "module_closed_world": True, "open_world_reasons": [], "complete": True}
    return EntityRecord(identity, key, key, key, {**base, **payload}, location)


def svf_shard(fixture: FixtureRun, *, open_world: bool = False):
    """SVF records at parse.c line 3 (``strcpy(b, s)``): two pointer sites and the stack object ``b``."""
    strcpy = _location(fixture, PARSE, "strcpy(b, s)")
    reasons = ["dynamic_loading"] if open_world else []
    common = {"function": "p", "function_demangled": "p", "module_closed_world": not open_world,
              "open_world_reasons": reasons}
    destination = _svf_record(EntityKind.POINTS_TO_SET, "dst", {
        **common, "role": "call_arg", "operand": 0, "callee": "strcpy", "points_to": ["obj:stack:b"]}, strcpy)
    source = _svf_record(EntityKind.POINTS_TO_SET, "src", {
        **common, "role": "call_arg", "operand": 1, "callee": "strcpy", "points_to": ["obj:global:input"]}, strcpy)
    buffer = _svf_record(EntityKind.MEMORY_OBJECT, "obj-b", {
        "schema": "appsec-review/svf-memory-object/1", "object_key": "obj:stack:b", "kind": "stack", "name": "b",
        "allocator": None, "accessors": [{"site": destination.identity.value, "class": "pass"}],
        "accessor_counts": {"free": 0, "write": 0, "read": 0, "compare": 0, "pass": 1}, "accessor_total": 1,
        "truncated": False, **common}, _location(fixture, PARSE, "char b[8]"))
    relations = [RelationRecord(RelationKind.REFERENCES, destination.identity.value, buffer.identity.value, True, 1.0,
                                None, {"rule": "svf-memory-object/1", "class": "pass"})]
    return ("analysis", "svf-cpp-scope-native", {"job": "job_svf_alias_analysis", "scope_id": "cpp-scope-native"},
            [destination, source, buffer], relations, ("svf:cpp:native:build/native", "complete", None)), {
        "dst": destination.identity.value, "src": source.identity.value, "obj": buffer.identity.value}


def _symbol(fixture: FixtureRun, name: str, needle: str) -> EntityRecord:
    identity = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fixture": name})
    return EntityRecord(identity, name, name, f"function {name}", {
        "producer": "codeql-export", "kind": "function", "qualified_name": name, "exact": True, "gaps": []},
        _location(fixture, PARSE, needle))


def _call(fixture: FixtureRun, caller: str, callee: str, path: str, needle: str, *, caller_symbol: str | None = None,
          callee_symbol: str | None = None, **secondary: str) -> EntityRecord:
    location = _location(fixture, path, needle)
    return graph_entity(Family.CALL_SITE, {"caller_symbol": f"fixture:{caller}", "path": path,
                                           "start_byte": location.start_byte,
                                           "end_byte": location.end_byte, "callee_name": callee},
                        {"caller": {"symbol": caller_symbol, "display": caller},
                         "callee": {"symbol": callee_symbol, "display": callee,
                                    "dispatch": "secondary_only" if secondary else "direct",
                                    "candidate_count": 1}, "argument_count": 0, "in_loop": False,
                         **({"secondary": secondary} if secondary else {})},
                        location, snapshot=SNAPSHOT)


def _call_index(calls: list[EntityRecord]):
    return ("graph", "cpp-native-call_site", {"job": "job_code_graph_index", "family": "call_site",
                                              "build_unit_id": "native-main"},
            calls, [], ("graph:native:call_site", "complete", None))


def call_shard(fixture: FixtureRun):
    """call_site facts: r() calls p() (depth 1) and q() calls r() (depth 2); both callees lack symbols.

    clangd adds the definition of q() as a call from the namespace around it.
    """
    depth_one = _call(fixture, "r", "p", IO, "return 0;")
    depth_two = _call(fixture, "q", "r", PARSE, "n * 4")
    unrelated = _call(fixture, "q", "strlen", PARSE, "return n")
    definition = _call(fixture, "ns", "ns::q", PARSE, "int q", producer="clangd")
    return _call_index([depth_one, depth_two, unrelated, definition]), {
        "depth_one": depth_one.identity.value, "depth_two": depth_two.identity.value,
        "unrelated": unrelated.identity.value}


@pytest.fixture(scope="module")
def memory_fixture(tmp_path_factory):
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("mem"))
    attach_graph(fixture)
    svf, svf_ids = svf_shard(fixture)
    calls, call_ids = call_shard(fixture)
    _publish(fixture, [svf, calls])
    return fixture, {**svf_ids, **call_ids}


def _lead(assembly, fixture: FixtureRun, key: str) -> dict:
    [document] = [item.document() for item in assembly.packages
                  if item.kind == "finding_lead" and fixture.ids[key] in item.lead_ids]
    return document


def _roles(document: dict, roles: set[str]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for entry in document["context"]:
        if entry["role"] in roles:
            found.setdefault(entry["role"], set()).add(entry["id"])
    return found


def _gaps(document: dict, producer: str) -> list[dict]:
    return [gap for gap in document["coverage_gaps"] if gap["producer"] == producer]


def test_any_scanners_cpp_lead_gets_the_svf_records_at_its_line_and_their_objects(memory_fixture) -> None:
    fixture, ids = memory_fixture
    assembly = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    document = _lead(assembly, fixture, "sast_critical")   # a Semgrep strcpy lead at parse.c:3
    assert document["schema"] == PACKAGE_SCHEMA == "appsec-review/review-package/7"
    assert _roles(document, MEMORY_ROLES) == {"points_to": {ids["dst"], ids["src"]}, "memory_object": {ids["obj"]}}
    assert _gaps(document, SVF_PRODUCER) == []
    assert {ids["dst"], ids["src"], ids["obj"]} <= set(document["retrieval"]["entity_ids"])
    jsonschema.Draft202012Validator(SCHEMA).validate(document)


def test_callers_follow_the_enclosing_function_to_the_configured_depth(memory_fixture) -> None:
    fixture, ids = memory_fixture
    deep = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    callers = _roles(_lead(deep, fixture, "sast_critical"), {"caller"})["caller"]
    assert callers == {ids["depth_one"], ids["depth_two"]}
    gaps = _gaps(_lead(deep, fixture, "sast_critical"), "code_graph_callers")
    assert any(gap["state"] == "ambiguous" and "unqualified function name" in gap["reason"] for gap in gaps)
    shallow = assemble_packages(accept_manifest(fixture.run_root), PackageSettings(lead_cluster_lines=0, caller_depth=1))
    assert _roles(_lead(shallow, fixture, "sast_critical"), {"caller"})["caller"] == {ids["depth_one"]}
    capped = assemble_packages(accept_manifest(fixture.run_root), PackageSettings(lead_cluster_lines=0, max_callers=1))
    document = _lead(capped, fixture, "sast_critical")
    assert _roles(document, {"caller"})["caller"] == {ids["depth_one"]}
    assert any(gap["state"] == "truncated" and "max_callers=1" in gap["reason"]
               for gap in _gaps(document, "code_graph_callers"))


def test_a_function_no_call_site_reaches_is_a_named_gap(memory_fixture) -> None:
    fixture, _ids = memory_fixture
    assembly = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    document = _lead(assembly, fixture, "codeql_high")       # parse.c:5 is in q(), which nothing in the graph calls
    assert "caller" not in _roles(document, {"caller"})
    [gap] = [item for item in _gaps(document, "code_graph_callers") if item["state"] == "unavailable"]
    assert gap["reason"].startswith("callers may exist: ") and gap["reason"].endswith(". It has no call of q")
    called = _lead(assembly, fixture, "sast_critical")       # parse.c:3 is in p(), which r() calls
    assert not [item for item in _gaps(called, "code_graph_callers") if item["state"] == "unavailable"]


def test_a_shortened_package_still_says_that_no_caller_was_found(memory_fixture) -> None:
    fixture, _ids = memory_fixture
    settings = PackageSettings(lead_cluster_lines=0, max_context_entries=1)
    document = _lead(assemble_packages(accept_manifest(fixture.run_root), settings), fixture, "codeql_high")
    assert document["unit_context"] is not None and document["neighborhood"]["callers"] == []
    [gap] = [item for item in _gaps(document, "code_graph_callers") if item["state"] == "unavailable"]
    assert gap["reason"].startswith("callers may exist: ") and gap["reason"].endswith(". It has no call of q")


def test_the_calls_of_a_lambda_are_looked_up_and_its_missing_callers_named(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    name = "ns::p::<lambda@2>"
    closure = _symbol(fixture, name, "void p")
    made = _call(fixture, name, "strcpy", PARSE, "strcpy(b, s)", caller_symbol=closure.identity.value)
    _publish(fixture, [_call_index([closure, made])])
    document = _lead(assemble_packages(accept_manifest(fixture.run_root), ALONE), fixture, "sast_critical")
    assert document["neighborhood"]["function"]["name"] == name
    assert [row["ref"] for row in document["neighborhood"]["callees"]] == [made.identity.value]
    [gap] = [item for item in _gaps(document, "code_graph_callers") if item["state"] == "unavailable"]
    assert gap["reason"].endswith(f". It lists calls of {name} as operator()")


def test_the_calls_of_a_namesake_do_not_hide_that_a_function_has_no_caller(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    attach_graph(fixture)
    lonely, called = _symbol(fixture, "A::run", "void p"), _symbol(fixture, "B::run", "int q")
    # A second producer's symbol for the definition of B::run, without calls of its own.
    twin = replace(called, identity=LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fixture": "twin"}))
    call = _call(fixture, "main", "B::run", IO, "return 0;", callee_symbol=called.identity.value)
    _publish(fixture, [_call_index([lonely, called, twin, call])])
    graph = GraphContext(accept_manifest(fixture.run_root))
    alone, both = (lonely.identity.value, "run"), {(item.identity.value, "run") for item in (called, twin)}
    [reason] = graph.uncalled({alone, *both, (None, "run")})
    assert reason.endswith(". It ties the calls named run (1) to other functions")


def test_every_statement_about_missing_callers_reaches_the_view_whole(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    attach_graph(fixture)
    lost, method, again, closure = (f"CCommandProcessorFragment_Vulkan::{tail}" for tail in (
        "Cmd_RenderText_FillExecuteBuffer", "Cmd_IndicesRequiredNumNotify", "Cmd_TextTextures_Destroy",
        "Cmd_Init::<lambda@6701>"))
    huge = "ns::" * 200 + "f"
    alone = {name: _symbol(fixture, name, "void p") for name in (lost, method, again, closure, huge)}
    other = _symbol(fixture, "B::Cmd_IndicesRequiredNumNotify", "int q")
    second = replace(_symbol(fixture, again, "int q"),
                     identity=LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fixture": "second"}))
    calls = [_call(fixture, "main", item.name, IO, needle, callee_symbol=item.identity.value)
             for item, needle in ((other, "return 0;"), (second, "return 0"))]
    _publish(fixture, [_call_index([*alone.values(), other, second, *calls])])
    accepted = accept_manifest(fixture.run_root)
    graph, core = GraphContext(accepted), RetrievalCore(fixture.runs_dir, fixture.run_id)
    package = _lead(assemble_packages(accepted, ALONE), fixture, "sast_critical")
    for name, end in {lost: f". It has no call of {lost}", closure: f". It lists calls of {closure} as operator()",
                      method: ". It ties the calls named Cmd_IndicesRequiredNumNotify (1) to other functions",
                      again: f". It ties calls (1) to another {again}", huge: "::ns::ns::f"}.items():
        symbol = alone[name].identity.value
        [reason] = graph.uncalled({(symbol, _function_name(graph.symbols[symbol]))})
        gap = ScopeGap("code_graph_callers", "native-main", "unavailable", reason).record()
        view = build_view({**package, "coverage_gaps": [gap]}, core, ViewLimits(48 * 1024, 160, 6))
        line = view.document["material_gaps"][0]["text"]
        assert line == f"code_graph_callers: unavailable: {reason}" and len(line) <= 300 and line.endswith(end), line
        assert reason.startswith("callers may exist: the graph can miss calls in lambdas, ")


def test_without_a_graph_a_package_says_that_callers_were_not_looked_up(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    _publish(fixture, [svf_shard(fixture)[0]])               # SVF names the function p() on the lead's line
    document = _lead(assemble_packages(accept_manifest(fixture.run_root), ALONE), fixture, "sast_critical")
    [gap] = _gaps(document, "code_graph_callers")
    assert (gap["state"], "not looked up" in gap["reason"]) == ("unavailable", True)


@pytest.mark.parametrize("caller, callee, producer, declaration", [
    ("ns::Buffer", "ns::Buffer::copy", "clangd", True),
    ("ns::Buffer::copy", "ns::Buffer::grow", "clangd", False),
    ("Game", "Buffer::Buffer", "clangd", False),                 # a field that constructs another class
    ("ns::Buffer", "ns::Buffer::copy", "llvm-ir", False),
])
def test_only_the_declaration_form_of_a_clangd_row_is_not_a_call(caller, callee, producer, declaration) -> None:
    row = {"result": {"caller": {"display": caller}, "callee": {"display": callee, "dispatch": "secondary_only"},
                      "secondary": {"producer": producer}}}
    assert is_own_declaration(row) is declaration


@pytest.mark.parametrize("often, once", [("p", "q"), ("q", "p")])
def test_the_functions_of_a_package_share_the_caller_limit(tmp_path, often: str, once: str) -> None:
    fixture = build_accepted_index_set(tmp_path)
    attach_graph(fixture)
    frequent = [_call(fixture, f"user{number}", often, IO, "return 0;") for number in range(4)]
    single = _call(fixture, "only", once, IO, "return 0;")
    _publish(fixture, [_call_index([*frequent, single])])
    graph = GraphContext(accept_manifest(fixture.run_root))
    callers, omitted, _by_name = graph.callers({(None, "p"), (None, "q")}, depth=1, limit=2)
    assert single.identity.value in {entry.id for entry in callers}
    assert (len(callers), omitted) == (2, 3)


def test_a_line_without_pointer_sites_and_non_c_leads_are_handled_honestly(memory_fixture) -> None:
    fixture, _ids = memory_fixture
    assembly = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    codeql = _lead(assembly, fixture, "codeql_high")         # parse.c:5 holds no SVF record
    assert not _roles(codeql, MEMORY_ROLES)
    [gap] = _gaps(codeql, SVF_PRODUCER)
    assert gap["state"] == "unavailable" and "no SVF pointer site or indirect call at native/src/parse.c:5" in gap["reason"]
    python = _lead(assembly, fixture, "sast_high")            # svc/api/handler.py
    assert not _roles(python, MEMORY_ROLES) and _gaps(python, SVF_PRODUCER) == []
    io = _lead(assembly, fixture, "sast_suppressed")           # io.c is in no SVF module
    assert "is in no analyzed SVF module" in _gaps(io, SVF_PRODUCER)[0]["reason"]


def test_memory_context_bound_keeps_objects_first_and_names_the_truncation(memory_fixture) -> None:
    fixture, ids = memory_fixture
    assembly = assemble_packages(accept_manifest(fixture.run_root), PackageSettings(lead_cluster_lines=0, max_memory_context_entries=1))
    document = _lead(assembly, fixture, "sast_critical")
    assert _roles(document, MEMORY_ROLES) == {"memory_object": {ids["obj"]}}
    assert any(gap["state"] == "truncated" and "max_memory_context_entries=1" in gap["reason"]
               for gap in _gaps(document, SVF_PRODUCER))


def test_reassembly_is_byte_identical(memory_fixture) -> None:
    fixture, _ids = memory_fixture
    first = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    second = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    assert [item.body for item in first.packages] == [item.body for item in second.packages]


def test_without_svf_shards_a_cpp_lead_names_the_missing_producer(tmp_path_factory) -> None:
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("nosvf"))
    assembly = assemble_packages(accept_manifest(fixture.run_root), ALONE)
    [gap] = _gaps(_lead(assembly, fixture, "sast_critical"), SVF_PRODUCER)
    assert gap["state"] == "missing" and "opt-in" in gap["reason"]


def test_open_world_records_are_kept_with_a_partial_gap(tmp_path_factory) -> None:
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("openw"))
    svf, ids = svf_shard(fixture, open_world=True)
    _publish(fixture, [svf])
    document = _lead(assemble_packages(accept_manifest(fixture.run_root), ALONE), fixture, "sast_critical")
    assert _roles(document, {"points_to"})["points_to"] == {ids["dst"], ids["src"]}
    [gap] = _gaps(document, SVF_PRODUCER)
    assert gap["state"] == "partial" and "dynamic_loading" in gap["reason"] and "never rule out" in gap["reason"]


def test_c_family_detection() -> None:
    assert is_c_family("a/b.cpp") and is_c_family("x.H") and is_c_family("k.c")
    assert not is_c_family("a.py") and not is_c_family(None) and not is_c_family("Makefile")
