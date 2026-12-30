"""The packages of the paid lanes name the trust boundary and the threat model's checks of their files."""
from __future__ import annotations

from dataclasses import replace
from functools import cache
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest

from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, write_manifest
from appsec_review.retrieval.boundary_members import BOUNDARY_SCHEMA
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.cells import _grant_exploration_row
from appsec_review.review.hunt_plan import BriefInputs, FileFact, build_brief, gather_inputs
from appsec_review.review.hunt_plan_settings import BriefBounds
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import ASSEMBLY_RULE, PackageSettings, _with_model_checks, assemble_packages, publish_packages, rank_hunt_candidates
from appsec_review.review.scope import accept_manifest
from appsec_review.review.threat_links import Fact, ThreatLinks
from appsec_review.review.units import ReviewUnit
from appsec_review.storage import file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT, build_accepted_index_set

SCHEMAS = Path(__file__).parents[2] / "docs/schemas"
PARSE, IO, HANDLER, UTIL = "native/src/parse.c", "native/src/io.c", "svc/api/handler.py", "svc/api/util.py"
SETTINGS = replace(PackageSettings(), hunt_max_units="all")


def boundary(name: str, *paths: str, total: int | None = None) -> dict:
    return {"fact_type": "threat_boundary", "query_set": "threat_boundaries", "gaps": [], "result": {
        "schema": BOUNDARY_SCHEMA, "boundary_id": name, "name": f"boundary {name}", "trust_level": "untrusted", "component_ids": [],
        "source_paths": sorted(paths), "evidence_paths": sorted(paths)[:1], "component_links": [],
        "source_path_count": len(paths) if total is None else total}}


def check(path: str, start: int, end: int) -> dict:
    return {"fact_type": "model_check", "query_set": "threat_boundaries", "gaps": [], "subject_path": path, "result": {
        "path": path, "file_sha256": "a" * 64, "start_line": start, "end_line": end,
        "interactions": ["handshake"], "proves": ["shared key held"], "flow_ids": [], "entry_point_ids": [],
        "boundary_ids": ["tb-native"], "enclosing_symbols": [], "evidence_refs": [], "component_ids": [],
        "component_basis": None, "authority": "routing_context"}}


def fact_id(number: int) -> LogicalIdentity:
    return LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"threat": number})


def run_with(base: Path, facts: list[dict]):
    """The accepted fixture run with one more shard, which holds ``facts`` of the accepted threat model."""
    fixture = build_accepted_index_set(base)
    pointer = json.loads((fixture.run_root / "data/indices/accepted.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture.run_root / pointer["manifest_path"]).read_text(encoding="utf-8"))
    identities = [IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))}) for raw in manifest["indexes"]]
    target = fixture.run_root / "data/indices/qs-threat.sqlite"
    builder = IndexBuilder(target, name="precomputed", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="qs-threat")
    for number, payload in enumerate(facts):
        builder.add_entity(EntityRecord(fact_id(number), str(number), f"threat_boundaries {payload['fact_type']}", "", payload))
    builder.add_coverage("threat_boundaries", "complete", None)
    identities.append(IndexIdentity("precomputed", "appsec-review/retrieval-index/2", builder.build(), "b" * 64,
                                    target.relative_to(fixture.run_root).as_posix(),
                                    {"job": "job_review_data_indexing", "query_set": "threat_boundaries"}, (), "qs-threat"))
    manifest_path = fixture.run_root / "data/indices/manifests/threat.json"
    write_manifest(manifest_path, run_id=fixture.run_id, target_snapshot=SNAPSHOT, target_root=fixture.target,
                   indexes=identities, upstream_manifests=manifest.get("upstream_manifests", ()))
    scope = accept_manifest(fixture.run_root, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))
    return fixture, scope, manifest_path


@pytest.fixture(scope="module")
def linked(tmp_path_factory):
    fixture, scope, manifest = run_with(tmp_path_factory.mktemp("threat-links"), [
        boundary("tb-native", PARSE, IO), boundary("tb-service", HANDLER, UTIL), boundary("tb-public", HANDLER),
        check(PARSE, 2, 4)])
    return SimpleNamespace(fixture=fixture, scope=scope, manifest=manifest,
                           assembly=assemble_packages(scope, settings=SETTINGS, collection=collect_leads(scope)))


def lead_package(assembly, lead: str) -> dict:
    return next(item for item in assembly.packages if item.kind == "finding_lead" and lead in item.lead_ids).resolved()


def native_hunts(linked) -> list[dict]:
    """The hunts of the native component, whose unit holds both of its files; resolving checks the unit context."""
    component = lead_package(linked.assembly, linked.fixture.ids["sast_critical"])["scope"]["component_id"]
    found = [item.resolved() for item in linked.assembly.packages if item.kind == "hunt"
             and item.document()["scope"]["component_id"] == component]
    assert found
    return found


def roles(document: dict, role: str) -> set[str]:
    return {entry["id"] for entry in document["context"] if entry["role"] == role}


# Trust boundaries ----------------------------------------------------------------------------------------------------


def test_a_lead_names_the_only_boundary_of_its_file(linked) -> None:
    package = lead_package(linked.assembly, linked.fixture.ids["sast_critical"])
    assert package["scope"]["trust_boundary_id"] == "tb-native"
    assert package["scope"]["trust_boundaries"] == {
        "state": "unique", "package_files": 1, "total": 1, "basis": "member_files", "reason": None,
        "candidates": [{"boundary_id": "tb-native", "files": 1, "evidence_files": 0}]}
    assert roles(package, "trust_boundary") == {fact_id(0).value}
    assert fact_id(0).value in package["retrieval"]["entity_ids"]


def test_a_file_in_two_boundaries_names_both_and_chooses_none(linked) -> None:
    package = lead_package(linked.assembly, linked.fixture.ids["sast_high"])
    links = package["scope"]["trust_boundaries"]
    assert package["scope"]["trust_boundary_id"] is None
    assert (links["state"], links["total"]) == ("ambiguous", 2)
    assert {item["boundary_id"] for item in links["candidates"]} == {"tb-public", "tb-service"}
    assert "more than one trust boundary" in links["reason"]
    assert roles(package, "trust_boundary") == {fact_id(1).value, fact_id(2).value}


def test_a_lead_without_a_source_file_says_why_it_has_no_boundary(linked) -> None:
    package = lead_package(linked.assembly, linked.fixture.ids["sast_unlocated"])
    assert package["scope"]["trust_boundary_id"] is None
    assert package["scope"]["trust_boundaries"]["state"] == "unknown"
    assert package["scope"]["trust_boundaries"]["reason"] == "the package names no source file"


def test_a_hunt_and_its_unit_context_name_the_same_boundary(linked) -> None:
    for document in native_hunts(linked):                 # merging refuses a unit context with another boundary
        assert document["scope"]["trust_boundary_id"] == "tb-native"
        assert fact_id(0).value in roles(document, "trust_boundary")


def test_the_view_shows_the_boundary_and_its_name(linked, tmp_path: Path) -> None:
    core = RetrievalCore(linked.fixture.runs_dir, linked.fixture.run_id, manifest_path=linked.manifest)
    package = lead_package(linked.assembly, linked.fixture.ids["sast_critical"])
    view = build_view(package, core, ViewLimits(48 * 1024, 160, 6)).document
    jsonschema.Draft202012Validator(json.loads((SCHEMAS / "review-package-view.schema.json").read_text(
        encoding="utf-8"))).validate(view)
    assert view["scope"]["trust_boundary_id"] == "tb-native"
    assert view["scope"]["trust_boundaries"]["state"] == "unique"
    assert [row["trust_boundary"] for row in view["other_context"] if row["role"] == "trust_boundary"] == [
        {"boundary_id": "tb-native", "name": "boundary tb-native", "trust_level": "untrusted"}]


def test_without_boundary_facts_the_packages_say_so(tmp_path: Path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    scope = accept_manifest(fixture.run_root)
    assembly = assemble_packages(scope, settings=SETTINGS, collection=collect_leads(scope))
    package = lead_package(assembly, fixture.ids["sast_critical"])
    assert package["scope"]["trust_boundary_id"] is None
    assert package["scope"]["trust_boundaries"]["reason"] == "the run has no accepted trust boundary facts"
    assert [gap for gap in assembly.manifest["gaps"] if gap["producer"] == "threat_boundaries"
            and gap["state"] == "missing"]


def test_a_cut_file_list_leaves_the_boundary_open(tmp_path: Path) -> None:
    fixture, scope, _manifest = run_with(tmp_path, [boundary("tb-native", PARSE), boundary("tb-cut", UTIL, total=9)])
    assembly = assemble_packages(scope, settings=SETTINGS, collection=collect_leads(scope))
    package = lead_package(assembly, fixture.ids["sast_critical"])
    assert package["scope"]["trust_boundary_id"] is None
    assert package["scope"]["trust_boundaries"]["state"] == "unknown"
    assert "was cut" in package["scope"]["trust_boundaries"]["reason"]
    assert [gap["scope"] for gap in package["coverage_gaps"] if gap["producer"] == "threat_boundaries"] == ["tb-cut"]


def test_a_boundary_from_the_flows_of_an_operation_is_kept() -> None:
    links = ThreatLinks(available=True, files={"a.c": {"tb-file": True}})
    placed = links.place(SimpleNamespace(), ["a.c"], flow_boundary="tb-flow")
    assert (placed.boundary_id, placed.record["basis"], placed.record["state"]) == ("tb-flow", "data_flow", "unique")
    assert placed.record["reason"] == "from the operation's data flow; the candidates are from the file map"
    assert [item["boundary_id"] for item in placed.record["candidates"]] == ["tb-file"]
    elsewhere = links.place(SimpleNamespace(), ["b.c"], flow_boundary="tb-flow").record
    assert (elsewhere["state"], elsewhere["reason"]) == (
        "none", "from the operation's data flow; no accepted trust boundary lists a file of this package")
    assert links.place(SimpleNamespace(), ["a.c"], flow_boundary="tb-file").record["reason"] is None


# Room in a full hunt package -----------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def crowded(tmp_path_factory):
    """Twelve boundaries that hold the native files, each with a cut file list, and thirty leads in one of the files."""
    names = [f"tb-{number:02}" for number in range(12)]
    fixture, scope, manifest = run_with(tmp_path_factory.mktemp("crowded"), [
        *(boundary(name, PARSE, total=9) for name in names), check(PARSE, 2, 4)])
    collection = collect_leads(scope)
    template = next(lead for lead in collection.leads if lead.observation_id == fixture.ids["sast_critical"])
    extra = [replace(template, observation_id="asr:tool_observation:" + hashlib.sha256(f"more-{number}".encode()).hexdigest(),
                     reported_severity="medium", duplicate_of=None, flow_ids=(), related=(), coverage_gaps=(), advisory=None,
                     control_assessment=None, start_line=2 + number % 3, message=f"more {number}") for number in range(30)]
    collection = replace(collection, leads=tuple(sorted((*collection.leads, *extra), key=lambda lead: lead.observation_id)))

    @cache
    def hunt(limit: int, links: bool = True, scope=scope):
        found = [item for item in assemble_packages(scope if links else accept_manifest(fixture.run_root),
                                                    settings=replace(SETTINGS, max_package_bytes=limit),
                                                    collection=collection).packages
                 if item.kind == "hunt" and extra[0].observation_id in {
                     lead["observation_id"] for lead in item.unit_context.document.get("scanner_leads", ())}]
        package, = found
        return package

    return SimpleNamespace(names=names, hunt=hunt, core=RetrievalCore(
        fixture.runs_dir, fixture.run_id, manifest_path=manifest))


def link_gaps(document: dict) -> list[dict]:
    return [gap for gap in document["coverage_gaps"] if gap["producer"] == "threat_boundaries" and gap["state"] == "truncated"]


def test_no_lead_leaves_a_hunt_while_boundary_candidates_are_listed(crowded) -> None:
    whole = crowded.hunt(64 * 1024)
    assert len(whole.document()["scope"]["trust_boundaries"]["candidates"]) == 8
    assert len(link_gaps(whole.document())) == 12
    size, reduced, shortened = len(whole.body), 0, 0
    for limit in range(size - 400, size - 6000, -1000):
        package = crowded.hunt(limit)
        document = package.document()
        links = document["scope"]["trust_boundaries"]
        if document["truncation"]["omitted_leads"]:
            shortened += 1
            assert "candidates" not in links and len(link_gaps(document)) == 1
        if "candidates" not in links:
            reduced += 1
            assert links == {"state": "ambiguous", "total": 12, "basis": None, "reason": (
                "the files of this package are in more than one trust boundary; omitted_rows.jsonl lists them")}
            merged, = link_gaps(document)
            assert "file lists of 12 trust boundaries" in merged["reason"]
            listed = package.unit_context.document["scope"]["trust_boundaries"]["candidates"]
            assert [item["boundary_id"] for item in listed] == crowded.names
            assert {gap["scope"] for gap in package.unit_context.document["coverage_gaps"]} >= set(crowded.names)
    assert reduced > shortened > 0
    first_cut = next(limit for limit in range(size - 2000, 0, -500)
                     if crowded.hunt(limit).document()["truncation"]["omitted_leads"])
    without = crowded.hunt(first_cut, links=False).document()["truncation"]["omitted_leads"]
    assert crowded.hunt(first_cut).document()["truncation"]["omitted_leads"] - without <= 2


def test_the_view_drops_candidates_before_leads_and_lists_every_one(crowded) -> None:
    package = crowded.hunt(64 * 1024).resolved()
    full = build_view(package, crowded.core, ViewLimits(48 * 1024, 160, 6))
    assert [row["boundary_id"] for row in full.files["omitted_rows.jsonl"] if row["section"] == "trust_boundaries"
            ] == crowded.names[8:]
    size = len(json.dumps(full.document, sort_keys=True, ensure_ascii=False).encode("utf-8"))
    dropped = 0
    for limit in range(size - 100, size // 2, -1500):
        view = build_view(package, crowded.core, ViewLimits(limit, 160, 6))
        if view.document["omitted"].get("leads"):
            assert "candidates" not in view.document["scope"]["trust_boundaries"]
        if view.document["omitted"].get("trust_boundaries"):
            dropped += 1
            assert view.document["omitted"]["trust_boundaries"] == 8
            assert {row["boundary_id"] for row in view.files["omitted_rows.jsonl"]
                    if row["section"] == "trust_boundaries"} == set(crowded.names)
    assert dropped


def test_the_view_of_a_hunt_shows_a_check_and_says_that_it_is_a_place_to_look(linked) -> None:
    core = RetrievalCore(linked.fixture.runs_dir, linked.fixture.run_id, manifest_path=linked.manifest)
    rows = [row for package in native_hunts(linked)
            for row in build_view(package, core, ViewLimits(48 * 1024, 160, 6)).files["unit_context.jsonl"]
            if row["role"] == "model_check"]
    assert rows
    assert {(row["path"], row["line"], row["end_line"]) for row in rows} == {(PARSE, 2, 4)}
    assert {row["model_check"]["note"] for row in rows} == {
        "a place to look, not evidence that the check is right or wrong"}


def test_publication_accepts_the_packages(linked, tmp_path: Path) -> None:
    assert linked.assembly.manifest["assembly_rule"] == ASSEMBLY_RULE == "appsec-review/assemble-review-packages/20"
    publish_packages(linked.assembly, tmp_path / "packages")


# Checks the threat model names ---------------------------------------------------------------------------------------


def signal_of(units, path: str):
    return next(signal for item in units if path in item.unit.paths
                for signal in item.unit.signals if signal.signal == "model_check")


def test_a_unit_with_a_check_ranks_higher_and_carries_the_check(linked) -> None:
    ranked = rank_hunt_candidates(linked.scope, SETTINGS, None).ranked
    assert signal_of(ranked, PARSE).value == SETTINGS.rank_weights.model_check > 0
    assert signal_of(ranked, HANDLER).value == 0
    for document in native_hunts(linked):
        assert roles(document, "model_check") == {fact_id(3).value}
        assert fact_id(3).value in document["retrieval"]["entity_ids"]
        assert {"signal": "model_check", "state": "available", "value": SETTINGS.rank_weights.model_check,
                "reason": None} in document["rank"]["basis"]


def test_without_threat_facts_the_check_signal_is_unknown(tmp_path: Path) -> None:
    scope = accept_manifest(build_accepted_index_set(tmp_path).run_root)
    signal = signal_of(rank_hunt_candidates(scope, SETTINGS, None).ranked, PARSE)
    assert (signal.value, signal.reason) == (None, "producer_unavailable")


def test_a_check_inside_an_operation_gives_its_points_to_the_operation() -> None:
    def unit(key: str, *lines: int) -> ReviewUnit:
        operation = {"path": "a.c", "start_line": lines[0], "end_line": lines[1]} if lines else None
        return ReviewUnit(key, "component:1", None, None, key, ("a.c",), (), (), (), (), operation)

    links = ThreatLinks(available=True, checks={"a.c": (Fact(fact_id(1).value, "b" * 64, {"start_line": 12, "end_line": 14}),)})
    units = _with_model_checks([unit("whole"), unit("near", 10, 20), unit("far", 30, 40)], links, 250)
    assert [item.signals[-1].value for item in units] == [0, 250, 0]
    assert [len(item.context) for item in units] == [1, 1, 0]
    alone = _with_model_checks([unit("whole"), unit("far", 30, 40)], links, 250)
    assert [item.signals[-1].value for item in alone] == [250, 0]


def brief_of(inputs: BriefInputs) -> dict:
    return dict(build_brief(inputs, BriefBounds(max_functions=20, max_files=20, max_leads=20), agents=2, max_areas=4,
                            hunt_max_units="all").document)


def no_graph() -> SimpleNamespace:
    return SimpleNamespace(available=False, facts={}, symbols={})


def test_the_brief_lists_the_checks_of_a_file_first(linked) -> None:
    ranked = rank_hunt_candidates(linked.scope, SETTINGS, None).ranked
    document = brief_of(gather_inputs(linked.scope, None, ranked, no_graph(), rank_weights=SETTINGS.rank_weights))
    assert document["files"][0]["path"] == PARSE
    assert document["files"][0]["model_checks"] == {"total": 1, "omitted": 0, "checks": [
        {"lines": [2, 4], "interactions": ["handshake"], "proves": ["shared key held"]}]}
    assert not [row for row in document["files"][1:] if "model_checks" in row]
    assert [rule for rule in document["answer"]["rules"] if rule.startswith("model_checks ")]


def test_a_shortened_check_list_says_how_many_are_left_out() -> None:
    checks = tuple({"start_line": number, "end_line": number, "interactions": [f"i{n}" for n in range(number)],
                    "proves": []} for number in range(1, 7))
    file = FileFact("a.c", "asr:source_file:sha256:" + "1" * 64, "C", None, None, None, 0, 0, 0, (), (), None, checks)
    empty = BriefInputs("run", "0" * 64, (), {"C": 1}, (), (file,), (), (), (), ())
    row = brief_of(empty)["files"][0]["model_checks"]
    assert (row["total"], row["omitted"], len(row["checks"])) == (6, 2, 4)
    assert row["checks"][0] == {"lines": [6, 6], "interactions": ["i0", "i1", "i2", "i3"], "proves": [],
                                "omitted": {"interactions": 2}}


def test_a_check_outside_the_listed_files_is_a_gap_of_the_brief(tmp_path: Path) -> None:
    _fixture, scope, _manifest = run_with(tmp_path, [check("gone/auth.c", 1, 2)])
    inputs = gather_inputs(scope, None, (), no_graph(), rank_weights=SETTINGS.rank_weights)
    assert [gap for gap in inputs.gaps if gap.startswith("threat_boundaries: 1 checks")]


# The retrieval tool the review cells ask -----------------------------------------------------------------------------


def test_a_cell_may_follow_the_boundary_of_its_package_whatever_files_the_record_shows(tmp_path: Path) -> None:
    many = [f"a/{number:02}.c" for number in range(20)]
    fixture, scope, manifest = run_with(tmp_path, [boundary("tb-native", PARSE, *many)])
    package = lead_package(assemble_packages(scope, settings=SETTINGS, collection=collect_leads(scope)),
                           fixture.ids["sast_critical"])
    core = RetrievalCore(fixture.runs_dir, fixture.run_id, manifest_path=manifest)
    row, = core.query_threat_boundaries(boundary_id=package["scope"]["trust_boundary_id"])["results"]
    shown = row["payload"]["result"]
    assert PARSE not in shown["source_paths"] and shown["source_paths_omitted"] == 5

    def granted(entities: list[str]) -> set[str]:
        found: set[str] = set()
        _grant_exploration_row("query_threat_boundaries", row, SimpleNamespace(entity_in_scope=set(entities).__contains__),
                               set(), found, {PARSE})
        return found

    assert granted(package["retrieval"]["entity_ids"]) == {fact_id(0).value}
    assert granted([item for item in package["retrieval"]["entity_ids"]
                    if item not in roles(package, "trust_boundary")]) == set()


# Leads without a source file -----------------------------------------------------------------------------------------


def test_a_lead_from_an_undecided_archive_says_so_in_its_menu_entry_and_view(linked) -> None:
    lead_id = linked.fixture.ids["sast_unlocated"]
    collection = collect_leads(linked.scope)
    collection = replace(collection, leads=tuple(
        replace(lead, unlocated_disposition="undecided", unlocated_detail="no published package matches " + "x" * 500)
        if lead.observation_id == lead_id else lead for lead in collection.leads))
    assembly = assemble_packages(linked.scope, settings=SETTINGS, collection=collection)
    package = lead_package(assembly, lead_id)
    entry, = package["lead_menu"]
    assert entry["unlocated_disposition"] == "undecided"
    assert entry["unlocated_detail"].startswith("no published package") and len(entry["unlocated_detail"]) == 400
    schema = json.loads((SCHEMAS / "review-packages.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator({**schema["$defs"]["inference_lead"], "$defs": schema["$defs"]}).validate(entry)

    core = RetrievalCore(linked.fixture.runs_dir, linked.fixture.run_id, manifest_path=linked.manifest)
    view = build_view(package, core, ViewLimits(48 * 1024, 160, 6)).document
    jsonschema.Draft202012Validator(json.loads((SCHEMAS / "review-package-view.schema.json").read_text(
        encoding="utf-8"))).validate(view)
    assert view["leads"][0]["unlocated_disposition"] == "undecided"
    context = next(item.unit_context.document for item in assembly.packages if item.kind == "hunt" and any(
        lead["observation_id"] == lead_id for lead in item.unit_context.document.get("scanner_leads", ())))
    jsonschema.Draft202012Validator(json.loads((SCHEMAS / "review-package-unit-context.schema.json").read_text(
        encoding="utf-8"))).validate(context)
    assert {lead["observation_id"] for lead in context["scanner_leads"] if "unlocated_disposition" in lead} == {lead_id}
    located = lead_package(assembly, linked.fixture.ids["sast_critical"])["lead_menu"][0]
    assert not {"unlocated_disposition", "unlocated_detail"} & set(located)
