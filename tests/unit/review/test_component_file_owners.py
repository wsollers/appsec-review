"""Review stages file a lead under the component whose project lists the file, as security tagging decided."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_inference_security_review.file_owners import missing_source_lists, with_file_owners
from appsec_review.jobs.job_security_tagging.producers import ownership_rules
from appsec_review.jobs.project_sources import ProjectListing
from appsec_review.review.behavior import graph_operations
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.packages import assemble_packages
from appsec_review.review.scope import MAX_SHARED_OWNERS, Component, accept_manifest
from appsec_review.review.scoring.evidence_source import AcceptedEvidenceSource
from appsec_review.review.units import build_units
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.unit.review_behavior.support import COMPONENT, Scope as BehaviorScope, graph_row

SVC, NATIVE = "component:0001", "component:0002"
PARSE, IO = "native/src/parse.c", "native/src/io.c"
CLASSES = {SVC: ["target:web-api"], NATIVE: ["target:cli"]}


@pytest.fixture(scope="module")
def accepted(tmp_path_factory):
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("owners"), facets=True, publish_v1_packages=False)
    return fixture, accept_manifest(fixture.run_root)


def saved(folder: Path, scope, listing, classes=CLASSES, *, solutions=(), **changes) -> list[Path]:
    """Tagging's scope and collation documents for ``scope`` with these project source lists."""
    owners = {path: tuple(sorted(ids)) for path, ids in listing.items()}
    document = {
        "schema": "appsec-review/tag-scope/3", "target_snapshot": scope.target_snapshot, "project": {"logical_id": "p"},
        "components": [{"component_id": item.component_id, "logical_id": item.identity, "root": item.root,
                        "manifest": None, "ecosystem": "msbuild-solution" if item.component_id in solutions else "native"}
                       for item in scope.components],
        "ownership_rules": ownership_rules(),
        "project_sources": ProjectListing(owners, frozenset(item for ids in owners.values() for item in ids)).record(),
        **changes}
    collation = {"components": [{"component_id": key, "target_classes": value} for key, value in classes.items()]}
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "scope.json").write_text(json.dumps(document), encoding="utf-8")
    (folder / "collation.json").write_text(json.dumps(collation), encoding="utf-8")
    return [folder / "scope.json", folder / "collation.json", folder / "tag-assignments.json"]


def answers(scope) -> dict:
    return {item.path: scope.component_for(item.path) for item in scope.source_files}


def test_lead_in_a_project_listed_file_reaches_the_tags_of_that_component(accepted, tmp_path):
    fixture, scope = accepted
    listed = with_file_owners(scope, saved(tmp_path, scope, {PARSE: (SVC, NATIVE)}))
    assert [item.component_id for item in listed.components_for(PARSE)] == [SVC, NATIVE]

    assembly = assemble_packages(listed)
    leads = [item.resolved() for item in assembly.packages
             if item.kind == "finding_lead" and fixture.ids["sast_critical"] in item.lead_ids]
    [lead] = leads
    assert lead["scope"]["component_id"] == SVC
    named = {entry["id"] for entry in lead["context"] if entry["role"] == "component"}
    assert named == {fixture.ids["component:svc"], fixture.ids["component:native"]}
    contexts = [item.document for item in assembly.unit_contexts
                if fixture.ids[PARSE] in item.document["scope"]["source_ids"]]
    assert contexts
    for context in contexts:
        assert context["scope"]["component_id"] == SVC
        assert context["facets"]["target_classes"] == ["target:web-api"]
        # The component's own tags and the file's own tags both route the unit.
        assert {"mechanism:cli"} <= {row["tag"] for row in context["facets"]["tags"]}
        assert fixture.ids["component:native"] in context["entity_ids"]


def test_shared_file_scores_with_the_tags_of_every_owner(accepted, tmp_path):
    _, scope = accepted
    listed = with_file_owners(scope, saved(tmp_path, scope, {PARSE: (SVC, NATIVE)}))

    def classes(value):
        return {item.tag for item in AcceptedEvidenceSource(None, value).tags(set(), {PARSE}, set())
                if item.tag.startswith("target:")}

    assert classes(scope) == {"target:cli"}
    assert classes(listed) == {"target:cli", "target:web-api"}


@pytest.mark.parametrize("classes, first", [
    ({SVC: ["target:library"], NATIVE: ["target:cli", "target:network-service"]}, NATIVE),
    ({SVC: ["target:network-service"], NATIVE: []}, SVC),
    ({SVC: ["target:test-only"], NATIVE: []}, NATIVE),
    ({}, NATIVE),  # equally unknown: the component whose folder holds the file
])
def test_most_exposed_owner_comes_first_in_any_order(accepted, tmp_path, classes, first):
    _, scope = accepted
    for name, components in (("a", scope.components), ("b", tuple(reversed(scope.components)))):
        value = replace(scope, components=components)
        listed = with_file_owners(value, saved(tmp_path / name, value, {PARSE: (NATIVE, SVC)}, classes))
        assert listed.component_for(PARSE).component_id == first
        assert {item.component_id for item in listed.components_for(PARSE)} == {SVC, NATIVE}
        assert listed.component_for(IO).component_id == NATIVE


def test_runs_without_source_lists_keep_their_packages_and_say_so_in_the_job_only(accepted, tmp_path):
    _, scope = accepted
    old = saved(tmp_path, scope, {PARSE: (SVC,)}, schema="appsec-review/tag-scope/2")
    for documents in ([], old):
        assert with_file_owners(scope, documents) is scope
        [gap] = missing_source_lists(replace(scope, gaps=()))
        assert (gap.producer, gap.scope, gap.state) == ("security_tagging", "project_sources", "missing")
    empty = with_file_owners(scope, saved(tmp_path / "empty", scope, {}))
    assert answers(empty) == answers(scope) and empty.gaps == scope.gaps and missing_source_lists(empty) == ()
    collection = collect_leads(scope)
    assert build_units(empty, collection, unit_max_files=20) == build_units(scope, collection, unit_max_files=20)


@pytest.mark.parametrize("changes", [
    {"target_snapshot": "target-" + "9" * 64},
    {"ownership_rules": {"version": "other"}},
    {"components": [{"component_id": "x", "logical_id": "unknown", "root": ".", "manifest": None, "ecosystem": None}]},
])
def test_source_lists_that_do_not_match_the_scope_are_a_named_gap(accepted, tmp_path, changes):
    _, scope = accepted
    result = with_file_owners(scope, saved(tmp_path, scope, {PARSE: (SVC,)}, **changes))
    assert answers(result) == answers(scope)
    [gap] = set(result.gaps) - set(scope.gaps)
    assert (gap.producer, gap.scope, gap.state) == ("security_tagging", "project_sources", "stale")


def test_a_run_tagged_before_inline_files_were_cpp_keeps_its_owners(accepted, tmp_path):
    _, scope = accepted
    scope = replace(scope, components=tuple(replace(item, root="gen") for item in scope.components[:2]))
    earlier = {"version": ownership_rules()["version"],
               "tables_sha256": "3f3aa79a09d895a9c7df1d94a91b496707052a464f7091f56007336e6f940261"}
    old, new = (with_file_owners(scope, saved(tmp_path / name, scope, {PARSE: (SVC,)}, **changes))
                for name, changes in (("old", {"ownership_rules": earlier}), ("new", {})))
    assert old.gaps == new.gaps == scope.gaps
    assert [item.component_id for item in old.file_owners(PARSE)] == [SVC]
    assert old.file_owners("gen/a.h") == new.file_owners("gen/a.h") != ()
    assert old.file_owners("gen/a.inl") == () != new.file_owners("gen/a.inl")


def test_two_solutions_in_one_folder_leave_the_file_to_the_listing_project(accepted, tmp_path):
    _, scope = accepted
    solutions = [Component(name, "native", f"solution-{name}") for name in ("sln-a", "sln-b")]
    scope = replace(scope, components=(replace(scope.components[0], root="gen"), *solutions))
    listed = with_file_owners(scope, saved(tmp_path, scope, {PARSE: (SVC,)}, solutions=("sln-a", "sln-b")))
    assert [item.component_id for item in listed.components_for(PARSE)] == [SVC]
    assert listed.component_for(IO) == scope.component_for(IO)


def test_other_owners_in_a_unit_are_bounded_with_the_most_exposed_first(accepted):
    _, scope = accepted
    many = tuple(Component(f"c{number:02}", "gen", f"i{number:02}") for number in range(40))
    shared = replace(scope, file_owners=lambda path: many if path == PARSE else ())
    found = shared.shared_owners("c00", [IO, PARSE])
    assert [item.component_id for item in found] == [NATIVE, *(f"c{n:02}" for n in range(1, MAX_SHARED_OWNERS))]


def test_operation_that_names_another_owner_is_kept_and_a_stranger_is_not(accepted):
    class Shared(BehaviorScope):
        def component_for(self, path):
            return Component("server", "gen", COMPONENT)

        def owns(self, component_id, path):
            return replace(accepted[1], components=self.components,
                           file_owners=lambda _: (self.component_for(path),)).owns(component_id, path)

    kept, gaps = graph_operations(Shared([graph_row()]), limit=9)
    assert [item.component_id for item in kept] == ["server"] and not gaps
    row = graph_row()
    row["payload"]["scope"]["component_id"] = "stranger"
    dropped, gaps = graph_operations(Shared([row]), limit=9)
    assert not dropped and gaps[0].state == "ambiguous"
