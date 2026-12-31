"""Component ownership for tagging: folder owners plus the projects whose source list names the file."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

import pytest

from appsec_review.config.collation import CollationSettings
from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.jobs.job_security_tagging.cloud import build_cloud
from appsec_review.jobs.job_security_tagging.collation import collect_facets
from appsec_review.jobs.job_security_tagging.crosswalk import evaluate
from appsec_review.jobs.job_security_tagging.producers import Row, collect_graph_facts, collect_observation_facts
from appsec_review.jobs.job_security_tagging.taxonomy import assignment
from appsec_review.jobs import project_sources
from appsec_review.jobs.project_sources import ProjectListing
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.review.dispositions import SourceDispositions

from .helpers import SNAPSHOT, fact, msbuild, product, shard, taxonomy

LISTEN = """#include <winsock2.h>

int serve(SOCKET s) {
  char buffer[64];
  listen(s, 4);
  SOCKET c = accept(s, 0, 0);
  return recv(c, buffer, sizeof buffer, 0);
}
"""
PLAIN = "int add(int a, int b) { return a + b; }\n"
QUERY = b"query(user_input)\n"


def owner(scope, path):
    decision = scope.ownership(path)
    return decision.status, decision.component_ids


def collate(indexes, scope, inputs=(), **overrides):
    vocabulary, rules, _ = taxonomy()
    settings = overrides.pop("settings", CollationSettings())
    return collect_facets(indexes, scope, vocabulary, rules, settings, list(inputs), 1000, **overrides)


def component_facets(records, component_id):
    return {record["tag"]: record for record in records
            if record["subject"]["kind"] == "component" and record["subject"]["component_id"] == component_id}


def test_generated_project_owns_the_sources_it_lists_and_its_component_gets_their_facets():
    indexes, scope, gaps = product({
        "game/gen/vs/server.vcxproj": "\ufeff" + msbuild(r"..\..\Net\Listen.cpp"),
        "game/gen/vs/server.vcxproj.filters": msbuild(r"..\..\Net\Loose.cpp"),
        "game/net/listen.cpp": LISTEN, "game/net/loose.cpp": PLAIN}, {"server": "game/gen/vs/server.vcxproj"})
    assert gaps == []
    assert owner(scope, "game/net/listen.cpp") == ("owned", ("server",))
    assert owner(scope, "game/net/loose.cpp") == ("unowned", ())
    records, _, _ = collate(indexes, scope)
    facets = component_facets(records, "server")
    assert {"mechanism:networked-listener", "target:network-service"} <= set(facets)
    known = {record["assignment_id"]: record for record in records}
    support = known[facets["mechanism:networked-listener"]["derived_from"][0]]
    location = support["evidence"][0]["location"]
    assert location["path"] == "game/net/listen.cpp"
    assert "listen(" in LISTEN.splitlines()[location["start_line"] - 1]


def test_shared_file_counts_for_every_listing_project_and_keeps_its_folder_owner():
    sources = msbuild("../core/net.cpp")
    indexes, scope, gaps = product({"client/client.vcxproj": sources, "server/server.vcxproj": sources,
                                    "core/core.vcxproj": msbuild("own.cpp"), "core/own.cpp": PLAIN,
                                    "core/net.cpp": LISTEN},
                                   {"client": "client/client.vcxproj", "server": "server/server.vcxproj",
                                    "core": "core/core.vcxproj"})
    assert gaps == []
    assert owner(scope, "core/net.cpp") == ("shared", ("client", "core", "server"))
    assert owner(scope, "core/own.cpp") == ("owned", ("core",))
    [subject] = scope.subjects("source_file", "file", "core/net.cpp")
    assert subject["component_id"] is None and subject["component_candidates"] == ["client", "core", "server"]
    records, _, document = collate(indexes, scope)
    for component_id in ("client", "core", "server"):
        assert "target:network-service" in component_facets(records, component_id)
    vocabulary, _, _ = taxonomy()
    node = next(item for item in build_cloud(vocabulary, [
        record for record in records if record["subject"]["kind"] == "source_file"])["nodes"]
        if item["node"] == "mechanism:networked-listener")
    assert node["component_count"] == 3


def test_folder_owned_component_keeps_its_results():
    files = {"app/app.vcxproj": msbuild("main.cpp"), "app/main.cpp": LISTEN, "app/unlisted.cpp": PLAIN}
    indexes, scope, _ = product(files, {"app": "app/app.vcxproj"})
    folder_only = replace(scope, listing=ProjectListing())
    assert collate(indexes, scope) == collate(indexes, folder_only)
    for path in files:
        assert scope.ownership(path) == folder_only.ownership(path)


def test_three_projects_in_one_folder_are_settled_by_their_lists():
    data = QUERY.decode()
    files = {"src/client.vcxproj": msbuild("draw.cpp", "common.inl"), "src/server.vcxproj": msbuild("net.cpp", "common.inl"),
             "src/tests.vcxproj": msbuild("check.cpp"), "src/draw.cpp": data, "src/net.cpp": data,
             "src/check.cpp": data, "src/common.inl": data, "src/loose.inl": data,
             "src/loose.inc": data}
    names = {name: f"src/{name}.vcxproj" for name in ("client", "server", "tests")}
    rows = [fact(path=path, component=None, language="cpp", data=QUERY)
            for path in files if not path.endswith("vcxproj")]
    indexes, scope, _ = product(files, names, extra=[(shard(), rows)])
    assert owner(scope, "src/draw.cpp") == ("owned", ("client",))
    assert owner(scope, "src/net.cpp") == ("owned", ("server",))
    assert owner(scope, "src/common.inl") == ("shared", ("client", "server"))
    assert owner(scope, "src/loose.inl") == ("shared", ("client", "server", "tests"))
    assert owner(scope, "src/loose.inc") == ("ambiguous", ())
    vocabulary, rules, _ = taxonomy()
    _, gaps = collect_graph_facts(indexes, scope, vocabulary, rules, 1000)
    ambiguous = [gap for gap in gaps if gap.startswith("graph-capability:component_ownership:")]
    loose = next(row for row in rows if row.location["path"] == "src/loose.inc")
    assert len(ambiguous) == 1 and loose.identity in ambiguous[0] and ambiguous[0].endswith("ambiguous")


def test_two_solutions_in_one_folder_never_own_or_blur_a_projects_files():
    data = QUERY.decode()
    files = {"game/All.sln": "solution", "game/Tools.sln": "solution",
             "game/gen/server.vcxproj": msbuild("../net/listen.cpp"), "game/net/listen.cpp": data,
             "game/net/loose.cpp": data}
    rows = [fact(path=path, component=None, language="cpp", data=QUERY)
            for path in ("game/net/listen.cpp", "game/net/loose.cpp")]
    indexes, scope, _ = product(files, {"all": "game/All.sln", "tools": "game/Tools.sln",
                                        "server": "game/gen/server.vcxproj"}, extra=[(shard(), rows)])
    assert owner(scope, "game/net/listen.cpp") == ("owned", ("server",))
    loose = scope.ownership("game/net/loose.cpp")
    assert (loose.status, loose.basis) == ("unowned", "solution-root-without-project")
    assert owner(scope, "game/All.sln") == ("owned", ("all",))
    vocabulary, rules, _ = taxonomy()
    records, gaps = collect_graph_facts(indexes, scope, vocabulary, rules, 1000)
    counted = Counter(record["tag"] for record in records if record["subject"]["component_id"] == "server")
    assert counted and set(counted.values()) == {1}
    [gap] = [item for item in gaps if item.startswith("graph-capability:component_ownership:")]
    assert gap.endswith("unowned: no project lists the file and only solution files share its folder")


def test_solution_beside_a_project_does_not_blur_an_unlisted_file():
    _, scope, _ = product({"app/All.sln": "solution", "app/app.vcxproj": msbuild("main.cpp"), "app/main.cpp": PLAIN,
                           "app/detail.inl": PLAIN}, {"all": "app/All.sln", "app": "app/app.vcxproj"})
    assert owner(scope, "app/main.cpp") == owner(scope, "app/detail.inl") == ("owned", ("app",))


@pytest.mark.parametrize(("text", "unreadable", "reason"), [
    (msbuild("x.cpp"), True, "could not be read"),
    (msbuild(), False, "lists no source file"),
    ('<Project><ClCompile Include="x.cpp" /><Item', False, "not well-formed XML"),
    (msbuild("missing.cpp"), False, "none of its 1 source-list entries is an accepted source file"),
    (msbuild("x.cpp", "../../../outside.cpp"), False, "1 source-list entries leave the target"),
    (msbuild("x.cpp", r"$(Sdk)\y.cpp"), False, "1 source-list entries use build macros"),
])
def test_incomplete_project_list_is_a_named_gap(text, unreadable, reason):
    manifest = "gen/app.vcxproj"
    _, scope, gaps = product({manifest: text, "gen/x.cpp": PLAIN}, {"app": manifest},
                             unreadable=[manifest] if unreadable else [])
    assert any(gap.startswith(f"project-sources:{manifest}: ") and reason in gap for gap in gaps), gaps
    assert owner(scope, "gen/x.cpp") == ("owned", ("app",))


def _importing(path):
    return msbuild("main.cpp").replace("</Project>", f'<Import Project="{path}" /></Project>')


@pytest.mark.parametrize("path, owners, reason", [
    ("..\\Build\\gen.props", ("client",), ""),
    ("$(SolutionDir)build\\gen.props", (), "1 source-list entries use build macros"),
    ("..\\build\\none.props", (), "1 imported settings files are not in the reviewed source"),
    ("$(VCTargetsPath)\\Microsoft.Cpp.props", (), ""),
    ("$(VCTargetsPath)\\Gen.props", (), "1 source-list entries use build macros"),
], ids=["read", "macro", "absent", "toolchain", "toolchain-copy"])
def test_sources_of_an_imported_settings_file_are_the_projects_or_a_named_gap(path, owners, reason):
    _, scoped, gaps = product({"game/client.vcxproj": _importing(path), "game/main.cpp": PLAIN, "gen/x.cpp": PLAIN,
                               "build/gen.props": msbuild("..\\gen\\x.cpp")}, {"client": "game/client.vcxproj"})
    assert scoped.listing.owners.get("gen/x.cpp", ()) == owners
    named = [gap for gap in gaps if gap.startswith("project-sources:")]
    assert reason in named[0] if reason else not named
    # The project still states its own sources, so file ownership and paid answers built on it do not change.
    assert scoped.listing.explicit == {"client"}
    assert (scoped.listing.unfollowed_entries, scoped.listing.unfollowed_manifests) == (0, 0)


def test_only_too_many_shared_items_make_a_projects_own_list_incomplete(monkeypatch):
    monkeypatch.setattr(project_sources, "_MAX_IMPORTS", 3)

    def listing(*imports):
        files = {"game/client.vcxproj": msbuild("main.cpp").replace("</Project>", "".join(
            f'<Import Project="{path}" />' for path in imports) + "</Project>"), "game/main.cpp": PLAIN}
        for number in range(6):
            files |= {f"s/s{number}.vcxitems": msbuild(f"s{number}.cpp"), f"s/s{number}.cpp": PLAIN,
                      f"build/x{number}.props": "<Project />"}
        return product(files, {"client": "game/client.vcxproj"})[1].listing

    many = listing("$(SolutionDir)build\\x*.props", *(f"..\\build\\x{number}.props" for number in range(6)),
                   *(f"..\\s\\s{number}.vcxitems" for number in range(3)))
    assert many.explicit == {"client"} and (many.unfollowed_entries, many.unfollowed_manifests) == (0, 0)
    assert set(many.owners) == {"game/main.cpp", "s/s0.cpp", "s/s1.cpp", "s/s2.cpp"}
    assert any("imported settings files are beyond the limit of 3" in gap for gap in many.gaps())

    shared = listing(*(f"..\\s\\s{number}.vcxitems" for number in range(6)))
    assert shared.explicit == frozenset() and (shared.unfollowed_entries, shared.unfollowed_manifests) == (3, 1)


def test_each_project_file_is_read_once():
    files = {f"gen/p{number}.vcxproj": msbuild("../src/x.cpp") for number in range(4)} | {"src/x.cpp": PLAIN}
    indexes, scope, _ = product(files, {f"p{number}": f"gen/p{number}.vcxproj" for number in range(4)})
    assert Counter(item["path"] for item in indexes.source_reads) == {f"gen/p{number}.vcxproj": 1 for number in range(4)}
    assert len(scope.ownership("src/x.cpp").component_ids) == 4


def test_declared_entry_point_in_a_listed_file_counts_for_the_project():
    entry = DeclaredEntryPoint("shared/packet.cpp", "on_packet", "data")
    source = "int on_packet(const char *data, int size) {\n  return data[0] + size;\n}\n"
    indexes, scope, _ = product({"gen/client.vcxproj": msbuild("../shared/packet.cpp"),
                                 "gen/server.vcxproj": msbuild("../shared/packet.cpp"),
                                 "gen/other.vcxproj": msbuild("../shared/plain.cpp"),
                                 "shared/packet.cpp": source, "shared/plain.cpp": PLAIN},
                                {name: f"gen/{name}.vcxproj" for name in ("client", "server", "other")})
    records, _, _ = collate(indexes, scope, declared=(entry,))
    declared, _, _ = collate(indexes, scope)
    for name in ("client", "server"):
        gained = set(component_facets(records, name)) - set(component_facets(declared, name))
        assert "trust:user-tainted" in gained, gained
    assert component_facets(records, "other").keys() == component_facets(declared, "other").keys()


def test_scanner_finding_in_a_shared_file_names_every_owner_and_joins_their_crosswalk_groups():
    path = "shared/db.cpp"
    observation = Row(LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"native": path}).value,
                      "tool_observation", path, "sql", {
                          "producer": "codeql", "rule_id": "cpp/sql-injection",
                          "rule": {"properties": {"tags": ["external/cwe/cwe-089"]}}},
                      {"path": path, "file_sha256": "2" * 64, "start_line": 1, "end_line": 1})
    indexes, scope, _ = product({"gen/a.vcxproj": msbuild("../shared/db.cpp"), "gen/b.vcxproj": msbuild("../shared/db.cpp"),
                                 path: PLAIN}, {"a": "gen/a.vcxproj", "b": "gen/b.vcxproj"},
                                extra=[(shard("observations", "default", "f"), [observation])])
    vocabulary, rules, crosswalk = taxonomy()
    records, _ = collect_observation_facts(indexes, scope, vocabulary, rules, 100)
    [record] = [item for item in records if item["tag"] == "cwe:89"]
    assert record["subject"]["component_ownership"] == "shared"
    assert record["subject"]["component_candidates"] == ["a", "b"]
    component_rule = replace(crosswalk, rules=tuple({**rule, "scope": "component"} for rule in crosswalk.rules))
    groups = []
    evaluate(component_rule, vocabulary, records,
             scope_subject=lambda kind, key, group: groups.append((kind, key)) or [scope.component_subject(key)])
    assert set(groups) == {("component", "a"), ("component", "b")}


def test_full_component_drops_a_shared_file_only_for_itself():
    files = {"gen/a.vcxproj": msbuild("../s/one.cpp", "../s/two.cpp"), "gen/b.vcxproj": msbuild("../s/two.cpp"),
             "s/one.cpp": PLAIN, "s/two.cpp": LISTEN}
    indexes, scope, _ = product(files, {"a": "gen/a.vcxproj", "b": "gen/b.vcxproj"})
    records, gaps, _ = collate(indexes, scope, settings=CollationSettings(max_files_per_component=2))
    assert "collation:file_bound: s/two.cpp: max_files_per_component 2 reached" in gaps
    assert "target:network-service" in component_facets(records, "b")
    assert "target:network-service" not in component_facets(records, "a")


def test_package_capability_of_a_shared_manifest_reaches_every_owner():
    path = "shared/net.cpp"
    indexes, scope, _ = product({"gen/a.vcxproj": msbuild("../shared/net.cpp"), "gen/b.vcxproj": msbuild("../shared/net.cpp"),
                                 path: PLAIN}, {"a": "gen/a.vcxproj", "b": "gen/b.vcxproj"})
    vocabulary, _, _ = taxonomy()
    [subject] = scope.subjects("tool_observation", "package", path)
    package = assignment(vocabulary=vocabulary, tag="func:authn:jwt", basis="declared", subject=subject,
                         producer={"name": "sbom"}, evidence=[{"ref": "package"}])
    records, _, _ = collate(indexes, scope, [package])
    for name in ("a", "b"):
        assert "role:auth" in component_facets(records, name)


def test_graph_fact_is_dropped_only_when_folder_and_list_both_contradict_its_scope():
    data = QUERY.decode()
    files = {"lib/lib.vcxproj": msbuild("own.cpp"), "lib/own.cpp": data, "app/app.vcxproj": msbuild("../lib/shared.cpp"),
             "lib/shared.cpp": data, "other/other.vcxproj": msbuild("o.cpp"), "other/o.cpp": data}
    names = {"lib": "lib/lib.vcxproj", "app": "app/app.vcxproj", "other": "other/other.vcxproj"}
    _, scope, _ = product(files, names)
    assert not scope.disagrees("lib/shared.cpp", "lib") and not scope.disagrees("lib/shared.cpp", "app")
    assert scope.disagrees("lib/shared.cpp", "other") and not scope.disagrees("lib/shared.cpp", None)


def test_excluded_source_stays_out_of_a_listing_projects_components():
    path = "third_party/net.cpp"
    indexes, scope, _ = product({"gen/a.vcxproj": msbuild("../third_party/net.cpp"), path: LISTEN},
                                {"a": "gen/a.vcxproj"},
                                dispositions=SourceDispositions(vendored=("third_party/**",)))
    [subject] = scope.subjects("source_file", "file", path)
    assert subject["component_ownership_basis"].startswith("source-disposition:")
    records, _, _ = collate(indexes, scope, settings=CollationSettings(
        source_dispositions=SourceDispositions(vendored=("third_party/**",))))
    assert "target:network-service" not in component_facets(records, "a")


def test_listing_survives_its_scope_document():
    _, scope, _ = product({"gen/a.vcxproj": msbuild("../s/x.cpp"), "gen/b.vcxproj": msbuild("../s/x.cpp", "../s/y.cpp"),
                           "s/x.cpp": PLAIN, "s/y.cpp": PLAIN}, {"a": "gen/a.vcxproj", "b": "gen/b.vcxproj"})
    restored = ProjectListing.from_record(scope.listing.record())
    assert (restored.owners, restored.explicit) == (scope.listing.owners, scope.listing.explicit)


@pytest.mark.parametrize("entry, owners", [
    ("$(ConsoleSdk)bin\\Profiler*.DLL", {"client"}),
    ("$(ConsoleSdk)src\\hook.cpp", {"client", "server"}),
    ("$(ExtraFiles)", {"client", "server"}),
], ids=["built-file", "source", "unknown-type"])
def test_a_built_file_in_an_unknown_folder_leaves_the_source_list_complete(entry, owners):
    copied = f'<None Include="{entry}" />'
    files = {"game/client.cpp": "int a;\n", "game/server.cpp": "int b;\n",
             "game/client.vcxproj": msbuild("client.cpp").replace("</Project>", copied + "</Project>"),
             "game/server.vcxproj": msbuild("server.cpp").replace("</Project>", copied + "</Project>")}
    _, scoped, gaps = product(files, {"client": "game/client.vcxproj", "server": "game/server.vcxproj"})
    assert set(scoped.ownership("game/client.cpp").component_ids) == owners
    assert bool([gap for gap in gaps if "build macros" in gap]) == (len(owners) == 2)
