"""The packages of the paid lanes name the trust boundary and the threat model's checks of their files."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest

from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, write_manifest
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.packages import ASSEMBLY_RULE, PackageSettings, assemble_packages, publish_packages
from appsec_review.review.scope import accept_manifest
from appsec_review.review.threat_links import ThreatLinks
from appsec_review.storage import file_sha256
from tests.fixtures.inference_review.builder import SNAPSHOT, build_accepted_index_set

SCHEMAS = Path(__file__).parents[2] / "docs/schemas"
PARSE, IO, HANDLER, UTIL = "native/src/parse.c", "native/src/io.c", "svc/api/handler.py", "svc/api/util.py"
SETTINGS = replace(PackageSettings(), hunt_max_units="all")


def boundary(name: str, *paths: str, total: int | None = None) -> dict:
    return {"fact_type": "threat_boundary", "query_set": "threat_boundaries", "gaps": [], "result": {
        "boundary_id": name, "name": f"boundary {name}", "trust_level": "untrusted", "component_ids": [],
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
    assert (placed.boundary_id, placed.record["basis"], placed.record["reason"]) == ("tb-flow", "data_flow", None)
    assert [item["boundary_id"] for item in placed.record["candidates"]] == ["tb-file"]


def test_publication_accepts_the_packages(linked, tmp_path: Path) -> None:
    assert linked.assembly.manifest["assembly_rule"] == ASSEMBLY_RULE == "appsec-review/assemble-review-packages/19"
    publish_packages(linked.assembly, tmp_path / "packages")
