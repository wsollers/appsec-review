"""Project source lists, folder ownership, marked records and read order on the real resolver."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256

import pytest

from appsec_review.owasp_workbench import evidence
from appsec_review.review.scope import Component


SQL = "def lookup(cursor):\n    return cursor.execute('SELECT 1')\n"
SDK = '<Project Sdk="Microsoft.NET.Sdk"></Project>'


def project(*items):
    return "<Project>" + "".join(f'<ClCompile Include="{item}" />' for item in items) + "</Project>"


@pytest.fixture
def product(accepted):
    """Build accepted components from ``{component id: manifest path}`` over ``sources``."""
    def make(sources, manifests, *, rows=(), shards=()):
        records = [{"identity": f"component-{name}", "kind": "component", "index": "components",
                    "shard_id": "default", "location": None,
                    "payload": {"component_id": name, "root": path.rpartition("/")[0] or ".", "manifest": path,
                                "manifest_sha256": sha256(sources[path].encode()).hexdigest()}}
                   for name, path in manifests.items()]
        boundary = accepted(sources, extra_rows=(*records, *rows), extra_shards=shards)
        boundary.scope.components = tuple(
            Component(row["payload"]["component_id"], row["payload"]["root"], row["identity"]) for row in records)
        return boundary
    return make


def owners(boundary, path):
    return boundary.resolver.path_owners(path).owners


def assess(boundary, settings, monkeypatch):
    monkeypatch.setattr(evidence, "accept_manifest", lambda *args, **kwargs: boundary.scope)
    monkeypatch.setattr(evidence, "EvidenceResolver", lambda *args, **kwargs: boundary.resolver)
    return evidence.accepted_inputs(boundary.resolver.core, settings, manifest_path=boundary.scope.manifest_path)


def test_listed_file_without_folder_owner_is_assessed_and_the_rest_is_counted(product, settings, monkeypatch):
    boundary = product({"build/app.vcxproj": project(r"..\shared\net.py"), "shared/net.py": SQL,
                        "shared/loose.py": SQL}, {"app": "build/app.vcxproj"})
    result = assess(boundary, settings, monkeypatch)
    assert result["components"][0]["paths"] == ["build/app.vcxproj", "shared/net.py"]
    [item] = result["evidence"]
    assert item["reference"]["locator"]["path"] == "shared/net.py"
    assert item["reference"]["component_id"] == "app"
    [gap] = [text for text in result["limitations"] if "belong to no component" in text]
    assert gap.startswith("1 accepted source files") and "first_party 1" in gap


def test_file_listed_by_two_projects_belongs_to_both_and_outranks_the_folder(product):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "b/b.vcproj": '<File RelativePath="..\\lib\\x.py">',
                        "lib/lib.vcxproj": project("y.py"), "lib/x.py": SQL, "lib/y.py": SQL, "lib/z.py": SQL},
                       {"a": "a/a.vcxproj", "b": "b/b.vcproj", "lib": "lib/lib.vcxproj"})
    assert owners(boundary, "lib/x.py") == ("a", "b")
    assert owners(boundary, "lib/y.py") == owners(boundary, "lib/z.py") == ("lib",)
    assert boundary.resolver.materialize(boundary.files[3].identity, component_id="b")
    with pytest.raises(ValueError, match="different or unresolved component"):
        boundary.resolver.materialize(boundary.files[3].identity, component_id="lib")


@pytest.mark.parametrize(("name", "text"), [
    ("lib/lib.csproj", SDK), ("lib/CMakeLists.txt", "add_library(lib x.py)"),
    ("lib/lib.vcxproj", project("y.py", "$(Generated)/x.py")),
])
def test_folder_owner_that_does_not_state_every_source_keeps_its_claim(product, name, text):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), name: text, "lib/x.py": SQL},
                       {"a": "a/a.vcxproj", "lib": name})
    assert owners(boundary, "lib/x.py") == ("a", "lib")


def test_a_component_without_a_project_file_has_no_claim_to_a_listed_file(product):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "lib/main.txt": "", "lib/x.py": SQL, "lib/y.py": SQL},
                       {"a": "a/a.vcxproj", "lib": "lib/main.txt"})
    row = next(row for row in boundary.rows if row["identity"] == "component-lib")
    row["payload"].update(manifest=None, manifest_sha256=None)
    assert owners(boundary, "lib/x.py") == ("a",)
    assert owners(boundary, "lib/y.py") == ("lib",)


def test_case_differences_match_once_and_ambiguous_or_escaping_entries_do_not(product):
    boundary = product({"a/a.vcxproj": project(r"..\LIB\Net.PY", "../lib/TWIN.py", "../../lib/out.py", "../lib/twin.py"),
                        "lib/net.py": SQL, "lib/Twin.py": SQL, "lib/twin.py": SQL, "lib/out.py": SQL},
                       {"a": "a/a.vcxproj"})
    assert owners(boundary, "lib/net.py") == ("a",)
    assert owners(boundary, "lib/twin.py") == ("a",)
    assert owners(boundary, "lib/Twin.py") == ()
    assert owners(boundary, "lib/out.py") == ()


def test_shared_items_and_wildcards_are_followed_and_macros_are_counted(product):
    boundary = product({
        "a/a.vcxproj": '<Project><Import Project="..\\s\\s.vcxitems" /><ClCompile Include="..\\w\\*.py" />'
                       '<ClCompile Include="$(Sdk)\\m.py" /></Project>',
        "s/s.vcxitems": project("$(MSBuildThisFileDirectory)one.py"),
        "s/one.py": SQL, "w/two.py": SQL, "m.py": SQL}, {"a": "a/a.vcxproj"})
    assert owners(boundary, "s/one.py") == owners(boundary, "w/two.py") == ("a",)
    assert owners(boundary, "m.py") == ()
    [text] = boundary.resolver.project_files().limitations()
    assert "1 source-list entries in 1 projects" in text


def test_changed_project_manifest_is_an_integrity_failure(product, settings, monkeypatch):
    boundary = product({"a/a.vcxproj": project("x.py"), "a/x.py": SQL}, {"a": "a/a.vcxproj"})
    boundary.data["a/a.vcxproj"] = project("other.py").encode()
    with pytest.raises(ValueError, match="changed after indexing"):
        assess(boundary, settings, monkeypatch)


def test_two_resolvers_agree_on_ownership_and_references(product):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "b/b.vcxproj": project("../lib/x.py"),
                        "lib/x.py": SQL}, {"b": "b/b.vcxproj", "a": "a/a.vcxproj"})
    second = evidence.EvidenceResolver(boundary.resolver.core, boundary.scope)
    second._entity = boundary.resolver._entity
    identity = boundary.files[2].identity
    for component_id in ("a", "b"):
        value = boundary.resolver.materialize(identity, component_id=component_id)
        assert second.resolve(value["reference"], component_id=component_id) == value


def tag(path, mark, *, basis="component-root", component_id=None):
    return {"identity": "tag", "kind": "tag_assignment", "index": "tags", "shard_id": "default", "location": None,
            "payload": {"tag": "cwe:89", "component_ownership": mark, "component_ownership_basis": basis,
                        **({"component_id": component_id} if component_id else {}),
                        "subject": {"kind": "file", "path": path}}}


@pytest.mark.parametrize("mark", ["ambiguous", "shared", "unowned"])
def test_marked_record_takes_the_owners_of_its_first_party_source(product, mark):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "lib/x.py": SQL}, {"a": "a/a.vcxproj"})
    assert boundary.resolver._component_ids(tag("lib/x.py", mark)) == ("a",)


@pytest.mark.parametrize("change", ["disposition-basis", "excluded-source", "unknown-source", "no-source", "other-mark"])
def test_marked_record_without_a_first_party_source_stays_rejected(product, change):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "lib/x.py": SQL}, {"a": "a/a.vcxproj"})
    row = tag("lib/x.py", "unowned")
    if change == "disposition-basis":
        row["payload"]["component_ownership_basis"] = "source-disposition:third_party"
    elif change == "excluded-source":
        boundary.scope.source_files = tuple(replace(item, disposition="third_party") for item in boundary.files)
    elif change == "unknown-source":
        row["payload"]["subject"]["path"] = "lib/missing.py"
    elif change == "no-source":
        row["payload"]["subject"] = {"kind": "file"}
    else:
        row["payload"]["component_ownership"] = "not_applicable"
    with pytest.raises(ValueError, match="unresolved component ownership"):
        boundary.resolver._component_ids(row)


def test_component_derived_from_a_displaced_folder_yields_to_the_listing(product):
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "lib/lib.vcxproj": project("y.py"),
                        "lib/x.py": SQL, "lib/y.py": SQL}, {"a": "a/a.vcxproj", "lib": "lib/lib.vcxproj"})
    assert boundary.resolver._component_ids(tag("lib/x.py", "owned", component_id="lib")) == ("a",)
    with pytest.raises(ValueError, match="disagrees with source scope"):
        boundary.resolver._component_ids(tag("lib/y.py", "owned", component_id="a"))


def test_byte_budget_reads_highest_review_priority_first_and_counts_the_rest(accepted, settings):
    def ranked(path, rank):
        return {"identity": f"priority-{path}", "kind": "priority_item", "index": "priority", "shard_id": "default",
                "payload": {"scope": "file", "path": path, "rank": rank}, "location": None}
    sources = {"a.py": SQL, "b.py": SQL, "c.py": SQL}
    bounded = replace(settings, max_discovery_bytes=len(SQL))
    shard = {"name": "priority", "shard_id": "default", "sha256": "4" * 64,
             "producer": {"job": "job_review_prioritization"}}
    for rows, expected, order in (((ranked("c.py", 1), ranked("b.py", 2)), "c.py", "review-priority order"),
                                  ((), "a.py", "path order because no accepted review priority")):
        boundary = accepted(sources, extra_rows=rows, extra_shards=(shard,))
        items, gaps = evidence.component_evidence(boundary.resolver, "api", boundary.files, bounded)
        assert [item["reference"]["locator"]["path"] for item in items] == [expected]
        [gap] = [text for text in gaps if "byte budget" in text]
        assert "2 supported source files not read" in gap and order in gap


def test_one_index_location_past_the_end_of_its_source_is_omitted_and_counted(accepted, settings):
    boundary = accepted({"app.py": SQL}, hints=(("app.py", 1, 2),))
    hint = deepcopy(next(row for row in boundary.rows if row["kind"] == "sink_site"))
    hint["identity"], hint["location"]["end_line"] = "past-the-end", 99
    boundary.rows.append(hint)
    items, gaps = evidence.component_evidence(boundary.resolver, "api", boundary.files, settings)
    assert [item["reference"]["locator"]["lines"] for item in items] == [[1, 2]]
    assert any("ends after its verified source; 1 location omitted" in gap for gap in gaps)


def test_shared_files_tag_records_reach_every_owner_within_the_component_cap(product, settings, monkeypatch):
    shard = {"name": "tags", "shard_id": "default", "sha256": "5" * 64, "producer": {"job": "job_security_tagging"}}
    rows = [{**tag("lib/x.py", "shared"), "identity": f"tag-{number}"} for number in range(3)]
    boundary = product({"a/a.vcxproj": project("../lib/x.py"), "b/b.vcxproj": project("../lib/x.py"),
                        "lib/x.py": SQL}, {"a": "a/a.vcxproj", "b": "b/b.vcxproj"}, rows=rows, shards=(shard,))
    result = assess(boundary, replace(settings, max_evidence_per_component=2), monkeypatch)
    for component in result["components"]:
        assert [item["identity"] for item in component["routing_context"]] == ["tag-0", "tag-1"]
        assert (f"{component['component_id']}: tag record cap reached; 1 file-level tag records omitted"
                in result["limitations"])
