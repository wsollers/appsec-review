"""DFD assembly (T-107): elements, flows, boundaries, entry points, actors and unknowns from lane facts.

Facts are real contract records and the reference data is the checkout's. The builders here are
stateless and are reused by the threat, document and validation tests.
"""
from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
from pathlib import Path
import random
from typing import Any

import pytest

from appsec_review.interchange import GapCode
from appsec_review.threat_model.assemble import (
    NOT_COMPILED_SCOPE, OPEN_LIST_HELD_SCOPE, PARTLY_HELD_SCOPE, PARTLY_SETTLED_SCOPE, SHARED_BUILD_SCOPE, UNOWNED_SCOPE,
    UNSETTLED_SCOPE, Assembly, assemble, evidence_files,
)
from appsec_review.threat_model.contract import (
    AssetKind, AssetSensitivity, AssumptionCategory, AssumptionState, Basis, BoundaryKind, ElementKind, EntryPoint, Fact,
    FactKind, HoldersIncomplete, Interaction, LaneResult, Limits, NameBasis, RoleKind, SecurityProperty, TrustLevel,
    UnknownKind, canonical, cite, element_id,
)
from appsec_review.threat_model.reference import Reference, load_reference
from appsec_review.threat_model.lanes.declarations import extract_declarations
from appsec_review.threat_model.lanes.interactions import interactions
from appsec_review.threat_model.lanes.structure import structure
from appsec_review.threat_model.view import BuildPresence, CapturedBuild
from tests.threat_model_support import FakeEvidenceView, record, span

ROOT = Path(__file__).resolve().parents[1]
LIMITS = Limits()


@lru_cache(maxsize=1)
def reference() -> Reference:
    return load_reference(ROOT)  # immutable reference data, read once per worke


def _structure(kind: FactKind, name: str, unit: str | None, built: bool, paths: tuple[str, ...],
               roots: tuple[str, ...], test_only: bool, entity: str | None) -> Fact:
    evidence = cite(record("job_target_catalog", "build_units", "build_action", entity or f"ent:{kind.value}:{unit}:{name}"),
                    Basis.DECLARED, "structure.declared_build_point")
    attributes: dict[str, Any] = {"build_unit_id": unit, "artifact_path": f"bin/{name}" if built else None,
                                  "component_ids": (), "source_paths": paths, "source_roots": roots, "built": built}
    if test_only:
        attributes["test_only"] = True
    return Fact(kind, {"build_unit_id": unit, "name": name}, name, Basis.DECLARED, (evidence,), attributes)


def process(name: str, *, unit: str | None = "unit-a", built: bool = True, paths: tuple[str, ...] = (),
            roots: tuple[str, ...] = ("",), test_only: bool = False, entity: str | None = None) -> Fact:
    return _structure(FactKind.PROCESS, name, unit, built, paths, roots, test_only, entity)


def library(name: str, *, unit: str | None = "unit-lib", paths: tuple[str, ...] = (),
            roots: tuple[str, ...] = ()) -> Fact:
    return _structure(FactKind.LIBRARY, name, unit, True, paths, roots, False, None)


def link(source: Fact, target: Fact) -> Fact:
    ends = {"input": source.native_identity, "output": target.native_identity}
    evidence = cite(record("job_artifact_indexing", "artifact_relationships", "LINKS_INTO",
                           f"rel:{source.name}:{target.name}"), Basis.DECLARED, "structure.link_relation")
    return Fact(FactKind.LINK, ends, f"{source.name} -> {target.name}", Basis.DECLARED, (evidence,), ends)


def site(interaction: Interaction, path: str, line: int = 1, *, unit: str | None = None,
         basis: Basis = Basis.VERIFIED_SEMANTIC, source_class: str | None = None, symbol: str | None = "handler") -> Fact:
    evidence = cite(record("job_code_graph_index", "code_graph_facts", "entry_point",
                           f"ent:{interaction.value}:{path}:{line}", at=span(path, line)), basis, "graph.fixture")
    identity = {"interaction": interaction.value, "path": path, "start_line": line, "enclosing_symbol": symbol}
    return Fact(FactKind.INTERACTION, identity, f"{interaction.value} {path}:{line}", basis, (evidence,), {
        "interaction": interaction.value, "path": path, "source_class": source_class, "sink_class": None,
        "callee": None, "enclosing_symbol": symbol, "build_unit_id": unit, "component_id": None})


def built(*facts: Fact, limits: Limits = LIMITS) -> Assembly:
    return assemble((LaneResult(tuple(facts)),), reference(), limits)


def pid(fact: Fact) -> str:
    return element_id("proc", fact.native_identity)


def kinds_about(assembly: Assembly, subject: str) -> set[UnknownKind]:
    return {item.kind for item in assembly.unknowns if subject in item.subject_ids}


def test_external_entity_and_boundary_are_derived_from_an_evidenced_crossing() -> None:
    server, receive = process("server"), site(Interaction.NETWORK_RECEIVE, "server/net.c", 40, source_class="remote")
    assembly = built(server, receive)

    proc, peer = sorted(assembly.elements, key=lambda item: item.kind is not ElementKind.PROCESS)
    assert (proc.id, proc.kind, proc.name_basis, proc.basis) == (pid(server), ElementKind.PROCESS,
                                                                 NameBasis.ARTIFACT_NAME, Basis.DECLARED)
    assert proc.attributes["built"] is True and proc.attributes["artifact_path"] == "bin/server"
    assert (peer.kind, peer.name, peer.name_basis, peer.basis) == (
        ElementKind.EXTERNAL_ENTITY, "Remote network peer", NameBasis.DERIVED, Basis.DERIVED)
    assert peer.id == element_id("ext", {"process": proc.id, "key": "remote_network_peer"})
    assert peer.evidence == receive.evidence  # the crossing is the entity's evidence

    (flow,), (boundary,) = assembly.flows, assembly.boundaries
    assert (flow.source, flow.target, flow.interaction) == (peer.id, proc.id, Interaction.NETWORK_RECEIVE)
    assert flow.basis is Basis.VERIFIED_SEMANTIC and flow.evidence == receive.evidence
    assert dict(flow.attributes) == {"direction": "inbound", "site_count": 1, "ownership": "source_root"}
    assert flow.crosses == (boundary.id,)
    assert (boundary.kind, boundary.inside, boundary.basis) == (BoundaryKind.NETWORK, (proc.id,), Basis.DERIVED)
    assert boundary.evidence == flow.evidence

    (entry,) = assembly.entry_points
    assert entry.id == element_id("ep", {"process": proc.id, "fact": receive.native_identity})
    assert (entry.process, entry.source_class, entry.enclosing_symbol) == (proc.id, "remote", "handler")
    (actor,) = assembly.actors
    assert actor.external_entity == peer.id and actor.evidence == peer.evidence
    assert kinds_about(assembly, proc.id) == {
        UnknownKind.RUNTIME_ROLE_UNKNOWN, UnknownKind.DEPLOYMENT_NOT_DESCRIBED, UnknownKind.PEER_UNIDENTIFIED,
        UnknownKind.PROTOCOL_UNKNOWN, UnknownKind.AUTHENTICATION_NOT_LOCATED}
    assert assembly.gaps == ()


def test_outbound_crossing_runs_from_the_process_and_is_no_entry_point() -> None:
    client = process("client")
    assembly = built(client, site(Interaction.NETWORK_CONNECT, "client/http.c", 9))

    (flow,) = assembly.flows
    assert flow.source == pid(client) and flow.attributes["direction"] == "outbound"
    assert [item.name for item in assembly.elements if item.kind is ElementKind.EXTERNAL_ENTITY] == [
        "Unidentified remote service"]
    assert assembly.entry_points == ()


def test_no_boundary_exists_without_a_crossing_flow() -> None:
    facts = [process("server"), process("tool", unit="unit-b", roots=("tools/",)),
             site(Interaction.NETWORK_LISTEN, "server/main.c", 5), site(Interaction.NETWORK_RECEIVE, "server/net.c", 8),
             site(Interaction.FILE_READ, "tools/load.c", 3), site(Interaction.DATASTORE_QUERY, "server/db.c", 4),
             site(Interaction.ARGUMENT_READ, "server/main.c", 1)]
    for limits in (LIMITS, Limits(max_flows=1), Limits(max_flows=2)):
        assembly = built(*facts, limits=limits)
        crossed = {boundary for flow in assembly.flows for boundary in flow.crosses}
        assert {boundary.id for boundary in assembly.boundaries} == crossed
        elements = {item.id for item in assembly.elements}
        for boundary in assembly.boundaries:
            flows = [flow for flow in assembly.flows if boundary.id in flow.crosses]
            assert flows and set(boundary.inside) <= elements
            assert {item.ref for item in boundary.evidence} <= {item.ref for flow in flows for item in flow.evidence}
        for flow in assembly.flows:
            assert {flow.source, flow.target} <= elements
    full = built(*facts)
    assert len(full.flows) == 5 and len(full.boundaries) == 3  # the two network flows share one boundary
    assert sorted(item.kind for item in full.boundaries) == [BoundaryKind.FILE_CONTENT, BoundaryKind.LOCAL_USER,
                                                             BoundaryKind.NETWORK]


def test_library_folds_transitively_and_an_unlinked_library_is_an_unknown() -> None:
    server = process("server")
    core, net, loose = library("core"), library("net"), library("loose")
    assembly = built(server, core, net, loose, link(net, core), link(core, net), link(core, server))

    (element,) = assembly.elements  # libraries are never elements
    assert element.id == pid(server) and element.attributes["libraries"] == ("core", "net")
    statements = [item for item in assembly.unknowns if item.statement.startswith("library ")]
    assert [(item.kind, item.statement, item.subject_ids) for item in statements] == [
        (UnknownKind.RUNTIME_ROLE_UNKNOWN, "library loose is not shown to link into any process", ())]
    assert statements[0].would_resolve == ("job_artifact_indexing/artifact_relationships",
                                           "job_cpp_compiled_analysis/cpp_build_graph")


def _owners(assembly: Assembly, fact: Fact, candidates: list[Fact]) -> list[str]:
    entries = {item.id for item in assembly.entry_points}
    return [item.name for item in candidates
            if element_id("ep", {"process": pid(item), "fact": fact.native_identity}) in entries]


def test_interaction_is_owned_by_build_unit_then_source_path_then_longest_root() -> None:
    whole = process("whole", unit="unit-a", roots=("",))
    listed = process("listed", unit="unit-b", paths=("shared/io.c",), roots=("b/",))
    deep = process("deep", unit="unit-c", roots=("b/deep/",))
    candidates = [whole, listed, deep]
    by_unit = site(Interaction.NETWORK_RECEIVE, "b/deep/x.c", 1, unit="unit-a")
    by_path = site(Interaction.NETWORK_RECEIVE, "shared/io.c", 2)
    by_longest_root = site(Interaction.NETWORK_RECEIVE, "b/deep/y.c", 3)
    by_root = site(Interaction.NETWORK_RECEIVE, "b/z.c", 4)
    by_target_root = site(Interaction.NETWORK_RECEIVE, "other/q.c", 5)
    unknown_unit = site(Interaction.NETWORK_RECEIVE, "b/deep/w.c", 6, unit="unit-missing")
    assembly = built(*candidates, by_unit, by_path, by_longest_root, by_root, by_target_root, unknown_unit)

    assert _owners(assembly, by_unit, candidates) == ["whole"]  # the build unit wins over the deeper root
    assert _owners(assembly, by_path, candidates) == ["listed"]  # a listed source wins over the "" root
    assert _owners(assembly, by_longest_root, candidates) == ["deep"]
    assert _owners(assembly, by_root, candidates) == ["listed"]
    assert _owners(assembly, by_target_root, candidates) == ["whole"]  # "" matches everything and is weakest
    assert _owners(assembly, unknown_unit, candidates) == ["deep"]  # a unit nothing declares falls through
    assert len(assembly.entry_points) == 6


def _one_unit() -> list[Fact]:
    """One build unit that holds three executables and a library two of them link."""
    server, client = process("server", paths=("src/net.c",), roots=("",)), process("client", paths=("src/ui.c",))
    proto = library("proto", unit="unit-a", paths=("src/proto.c",))
    return [server, client, process("tool"), proto, link(proto, server), link(proto, client)]


def _flows_of(assembly: Assembly, fact: Fact) -> list[tuple[int, str]]:
    return [(flow.attributes["site_count"], flow.attributes["ownership"]) for flow in assembly.flows
            if pid(fact) in (flow.source, flow.target)]


def test_build_unit_match_is_narrowed_by_source_path_when_one_candidate_lists_it() -> None:
    server, client, tool, *rest = _one_unit()
    listed = site(Interaction.NETWORK_RECEIVE, "src/net.c", 10, unit="unit-a")
    in_library = site(Interaction.NETWORK_RECEIVE, "src/proto.c", 20, unit="unit-a")
    assembly = built(server, client, tool, *rest, listed, in_library)

    candidates = [server, client, tool]
    assert _owners(assembly, listed, candidates) == ["server"]  # not every executable of the unit
    assert _owners(assembly, in_library, candidates) == ["server", "client"]  # the listing library's processes
    assert _flows_of(assembly, server) == [(2, "source_path")]
    assert _flows_of(assembly, client) == [(1, "source_path")]
    assert _flows_of(assembly, tool) == []
    assert UnknownKind.BOUNDARY_NOT_ESTABLISHED in kinds_about(assembly, pid(tool))


def test_a_site_several_programs_could_contain_belongs_to_none_and_is_counted_once() -> None:
    server, client, tool, *rest = _one_unit()
    unlisted = site(Interaction.NETWORK_RECEIVE, "src/shared.c", 5, unit="unit-a")
    listed = site(Interaction.NETWORK_RECEIVE, "src/net.c", 10, unit="unit-a")
    by_root = site(Interaction.FILE_READ, "src/other.c", 7)
    assembly = built(server, client, tool, *rest, unlisted, listed, by_root)

    candidates = [server, client, tool]
    assert _owners(assembly, unlisted, candidates) == []
    assert _owners(assembly, listed, candidates) == ["server"]
    assert _flows_of(assembly, server) == [(1, "source_path")]
    assert _flows_of(assembly, client) == _flows_of(assembly, tool) == []
    (gap,) = [item for item in assembly.gaps if item["scope_id"] == "assembly.build_wide_interactions"]
    assert gap["reason"].startswith("2 of 3 interaction sites are known only by the build")
    # With one program there is nothing to decide. A flow says the weakest rule among its sites.
    assert _flows_of(built(server, unlisted, listed), server) == [(2, "build_unit")]


def test_a_program_without_known_sources_is_no_candidate_for_the_files_of_its_build() -> None:
    server, stray = process("server", paths=("src/net.c",)), process("stray")
    unlisted = site(Interaction.NETWORK_RECEIVE, "src/shared.c", 5, unit="unit-a")
    assert _owners(built(server, stray, unlisted), unlisted, [server, stray]) == []
    stray = replace(stray, attributes={**stray.attributes, "sources_unknown": True})
    assembly = built(server, stray, unlisted)
    assert _owners(assembly, unlisted, [server, stray]) == ["server"]
    assert _flows_of(assembly, stray) == []


def test_unowned_interactions_aggregate_into_unknowns() -> None:
    server = process("server", roots=("src/",))
    orphans = [site(Interaction.NETWORK_RECEIVE, "vendor/a.c", 1), site(Interaction.NETWORK_RECEIVE, "vendor/b.c", 2),
               site(Interaction.NETWORK_RECEIVE, "vendor/sub/c.c", 3), site(Interaction.FILE_READ, "tools/t.c", 4)]
    assembly = built(server, *orphans)

    unresolved = sorted(item.statement for item in assembly.unknowns
                        if item.kind is UnknownKind.FLOW_ENDPOINT_UNRESOLVED)
    assert unresolved == ["1 file_read interaction sites under tools are not attributed to any process",
                          "3 network_receive interaction sites under vendor are not attributed to any process"]
    assert assembly.flows == () and assembly.entry_points == () and assembly.boundaries == ()
    assert [item.id for item in assembly.elements] == [pid(server)]
    assert UnknownKind.BOUNDARY_NOT_ESTABLISHED in kinds_about(assembly, pid(server))


def test_interactions_of_an_unlinked_library_are_unowned() -> None:
    assembly = built(process("server", roots=("src/",)), library("loose", roots=("lib/",)),
                     site(Interaction.NETWORK_RECEIVE, "lib/net.c", 1))

    assert assembly.flows == ()
    assert [item.statement for item in assembly.unknowns if item.kind is UnknownKind.FLOW_ENDPOINT_UNRESOLVED] == [
        "1 network_receive interaction sites under lib are not attributed to any process"]


def test_shared_library_interaction_reaches_every_linking_process() -> None:
    server, client = process("server", roots=("server/",)), process("client", unit="unit-b", roots=("client/",))
    common, inner = library("common", roots=("common/",)), library("inner", roots=("inner/",))
    shared = site(Interaction.NETWORK_RECEIVE, "inner/packet.c", 12)
    assembly = built(server, client, common, inner, link(inner, common), link(common, server), link(common, client),
                     shared)

    assert _owners(assembly, shared, [server, client]) == ["server", "client"]
    assert sorted(flow.target for flow in assembly.flows) == sorted([pid(server), pid(client)])
    assert all(flow.attributes["site_count"] == 1 and flow.evidence == shared.evidence for flow in assembly.flows)
    assert len({flow.source for flow in assembly.flows}) == 2  # an external entity per process
    assert len(assembly.boundaries) == 2 and len(assembly.actors) == 2


def test_datastore_interaction_yields_a_store_without_a_boundary_and_an_unknown() -> None:
    server = process("server")
    assembly = built(server, site(Interaction.DATASTORE_QUERY, "server/db.c", 7),
                     site(Interaction.DATASTORE_QUERY, "server/db.c", 30), site(Interaction.FILE_WRITE, "server/log.c", 2))

    stores = {item.name: item for item in assembly.elements if item.kind is ElementKind.DATA_STORE}
    assert sorted(stores) == ["Data store queried by server", "Files written by server"]
    assert all(item.basis is Basis.DERIVED and item.name_basis is NameBasis.DERIVED for item in stores.values())
    queried = stores["Data store queried by server"]
    assert queried.id == element_id("store", {"process": pid(server), "interaction": "datastore_query"})
    (flow,) = [item for item in assembly.flows if item.target == queried.id]
    assert flow.source == pid(server) and flow.crosses == () and flow.attributes["site_count"] == 2
    assert assembly.boundaries == () and assembly.actors == () and assembly.entry_points == ()
    for store in stores.values():
        (about,) = [item for item in assembly.unknowns if store.id in item.subject_ids]
        assert about.kind is UnknownKind.DATASTORE_UNIDENTIFIED
        assert about.would_resolve == ("job_dependency_intelligence/dependency_context",
                                       "job_deployment_inventory/deployment_inventory")
    assert UnknownKind.BOUNDARY_NOT_ESTABLISHED in kinds_about(assembly, pid(server))


def test_multi_module_binary_decomposes_into_high_level_subsystems_under_enclosing_process_boundary() -> None:
    daemon = process(
        "rsync",
        paths=(
            "clientserver.c",
            "authenticate.c",
            "receiver.c",
            "generator.c",
            "checksum.c",
            "main.c",
        ),
        roots=(".",),
    )
    assembly = built(
        daemon,
        site(Interaction.NETWORK_LISTEN, "clientserver.c", 120),
        site(Interaction.AUTH_VERIFY, "authenticate.c", 48),
        site(Interaction.NETWORK_RECEIVE, "authenticate.c", 52, source_class="remote"),
        site(Interaction.FILE_WRITE, "receiver.c", 210),
        site(Interaction.FILE_READ, "generator.c", 90),
    )

    procs = [el for el in assembly.elements if el.kind is ElementKind.PROCESS]
    proc_names = sorted(el.name for el in procs)
    assert len(procs) >= 3
    assert any("Network Ingress" in name for name in proc_names)
    assert any("Authentication" in name for name in proc_names)
    assert any("File Transfer" in name for name in proc_names)

    from appsec_review.threat_model.contract import BoundaryKind
    proc_boundaries = [b for b in assembly.boundaries if b.kind is BoundaryKind.PROCESS]
    assert len(proc_boundaries) == 1
    assert set(el.id for el in procs) <= set(proc_boundaries[0].inside)

    peer_ext = [
        el for el in assembly.elements
        if el.kind is ElementKind.EXTERNAL_ENTITY and "network" in el.name.lower()
    ]
    assert len(peer_ext) == 1, "decomposed subsystems share one network peer instead of duplicating actors"



SHARED = "net/messages.cpp"  # a file both builds compile
UNREADABLE = "the build's records do not settle a preprocessor condition around the code"


def _two_builds() -> tuple[Fact, Fact]:
    """A client, and a server that splits into subsystems, whose captured builds both compiled ``SHARED``."""
    def program(name: str, scope: str, paths: tuple[str, ...]) -> Fact:
        fact = process(name, unit=f"u-{name}", paths=paths, roots=())
        return replace(fact, attributes={**fact.attributes, "codeql_scope_ids": (scope,),
                                         "unit_source_paths": (*paths, SHARED, "other/shared.cpp")})
    return program("client", "scope-c", ("client/main.cpp",)), program("server", "scope-s", (
        "server/listener.cpp", "server/authenticate.cpp", "server/receiver.cpp", "server/generator.cpp"))


def _split_sites() -> tuple[Fact, ...]:
    return (site(Interaction.NETWORK_LISTEN, "server/listener.cpp", 1),
            site(Interaction.AUTH_VERIFY, "server/authenticate.cpp", 2))


def _handler(line: int, *, contained: tuple[str, ...] = (), excluded: tuple[str, ...] = (),
             unknown: tuple[str, ...] = (), sender: str = "logged_in_user", path: str = SHARED) -> Fact:
    fact = site(Interaction.NETWORK_RECEIVE, path, line, source_class=sender)
    return replace(fact, attributes={**fact.attributes, "build_presence": {
        "contained": contained, "excluded": excluded, "unknown": {scope: UNREADABLE for scope in unknown},
        "proven": ()}})


def _line(entry: EntryPoint) -> int:
    return int(entry.evidence[0].entity_id.rsplit(":", 1)[1])


def _names_with(assembly: Assembly, line: int, interaction: Interaction = Interaction.NETWORK_RECEIVE) -> list[str]:
    names = {item.id: item.name for item in assembly.elements}
    return sorted(names[item.process] for item in assembly.entry_points
                  if item.interaction is interaction and _line(item) == line)


def test_a_split_program_keeps_the_files_its_build_compiled() -> None:
    # Without presence facts nothing says which of the two programs has a file both builds compiled.
    assembly = built(*_two_builds(), *_split_sites(), site(Interaction.NETWORK_RECEIVE, "other/shared.cpp", 7))
    assert sum("server" in item.name for item in assembly.elements if item.kind is ElementKind.PROCESS) == 2
    assert _names_with(assembly, 7) == []


def test_a_handler_in_a_shared_file_goes_to_each_program_whose_build_has_its_lines() -> None:
    assembly = built(*_two_builds(), *_split_sites(),
                     _handler(10, contained=("scope-s",), excluded=("scope-c",)),
                     _handler(20, contained=("scope-c",), excluded=("scope-s",)),
                     _handler(30, contained=("scope-c", "scope-s")),
                     _handler(40, excluded=("scope-c", "scope-s")),
                     _handler(50, excluded=("scope-c",), unknown=("scope-s",)),
                     _handler(60, contained=("scope-c",), unknown=("scope-s",)))
    (on_server,) = _names_with(assembly, 10)
    assert "server" in on_server and "Network Ingress" in on_server, "the part its kind of module belongs to"
    assert _names_with(assembly, 20) == ["client"]
    assert _names_with(assembly, 30) == ["client", on_server]
    assert _names_with(assembly, 40) == _names_with(assembly, 50) == []
    assert _names_with(assembly, 60) == ["client"]

    assert len({item.id for item in assembly.entry_points}) == len(assembly.entry_points)
    counts = {item.name: item.attributes.get("shared_entry_point_count") for item in assembly.elements
              if item.kind is ElementKind.PROCESS}
    assert counts["client"] == counts[on_server] == 1 and sum(filter(None, counts.values())) == 2
    flows = {(item.target, item.attributes["ownership"]): item.attributes["site_count"] for item in assembly.flows
             if item.interaction is Interaction.NETWORK_RECEIVE}
    assert sorted(flows.values()) == [2, 3] and {rule for _, rule in flows} == {"build_presence"}

    gaps = {item["scope_id"]: item["reason"] for item in assembly.gaps}
    assert gaps[NOT_COMPILED_SCOPE].startswith("1 of 8 interaction sites") and f"{SHARED} (1)" in gaps[NOT_COMPILED_SCOPE]
    assert gaps[UNSETTLED_SCOPE].startswith("for 1 of 8 interaction sites") and f"1: {UNREADABLE}" in gaps[UNSETTLED_SCOPE]
    assert gaps[PARTLY_SETTLED_SCOPE].startswith("1 of 8 interaction sites")


def test_unusable_records_do_not_take_a_site_from_the_only_program_that_can_have_it() -> None:
    client, _server = _two_builds()
    assembly = built(client, _handler(5, unknown=("scope-c",)))
    assert _names_with(assembly, 5) == ["client"]
    assert PARTLY_SETTLED_SCOPE in {item["scope_id"] for item in assembly.gaps}


def _tools_of_one_build(*names: str) -> tuple[Fact, ...]:
    """Programs one captured build made, none of which lists ``SHARED``."""
    return tuple(replace(fact, attributes={**fact.attributes, "codeql_scope_ids": ("scope-t",)}) for fact in (
        process(name, unit="u-tools", paths=(f"{name}/main.cpp",), roots=()) for name in names))


def test_a_build_with_several_possible_programs_does_not_take_a_site_from_a_certain_one() -> None:
    client, server = _two_builds()
    assembly = built(client, server, *_tools_of_one_build("tool-a", "tool-b"),
                     _handler(10, contained=("scope-c", "scope-t"), excluded=("scope-s",)),
                     _handler(20, contained=("scope-c",), excluded=("scope-s", "scope-t")),
                     _handler(30, contained=("scope-t",), excluded=("scope-c", "scope-s")))
    assert _names_with(assembly, 10) == _names_with(assembly, 20) == ["client"]
    assert _names_with(assembly, 30) == []
    gaps = {item["scope_id"]: item["reason"] for item in assembly.gaps}
    assert gaps[PARTLY_SETTLED_SCOPE].startswith("1 of 3 interaction sites") and f"{SHARED} (1)" in gaps[PARTLY_SETTLED_SCOPE]
    assert gaps[SHARED_BUILD_SCOPE].startswith("1 of 3 interaction sites")


def test_a_build_of_no_known_program_does_not_settle_that_an_open_build_lacks_the_site() -> None:
    assembly = built(*_two_builds(), _handler(10, contained=("scope-x",), unknown=("scope-s",)))
    assert _names_with(assembly, 10) == []
    assert {UNSETTLED_SCOPE} == {item["scope_id"] for item in assembly.gaps
                                 if item["scope_id"] in {UNSETTLED_SCOPE, UNOWNED_SCOPE}}


def test_a_sender_is_not_doubted_because_of_a_site_that_may_be_in_another_program_too() -> None:
    client, server = _two_builds()
    assembly = built(client, server, *_tools_of_one_build("tool-a", "tool-b"),
                     _handler(10, contained=("scope-c", "scope-t"), sender="server_only"),
                     _handler(20, contained=("scope-c",)), _handler(30, contained=("scope-s",)))
    assert {item.source_class for item in assembly.entry_points} == {"server_only", "logged_in_user"}
    assert not any("declared for a logged-in user" in item.statement for item in assembly.unknowns)


def test_the_declared_sender_is_qualified_only_in_the_program_a_server_feeds() -> None:
    client, server = _two_builds()
    user, only_client, only_server, both = "logged_in_user", _handler(20, contained=("scope-c",)), _handler(
        10, contained=("scope-s",)), _handler(30, contained=("scope-c", "scope-s"))
    fed = _handler(70, contained=("scope-c",), sender="server_only")

    def senders(assembly: Assembly) -> dict[tuple[str, int], str | None]:
        names = {item.id: item.name.split(" ")[0] for item in assembly.elements}
        return {(names[item.process], _line(item)): item.source_class
                for item in assembly.entry_points}

    assembly = built(client, server, only_client, only_server, both, fed)
    found = senders(assembly)
    qualified = "logged_in_user (declared); in this program more likely the server it connects to"
    assert found == {("client", 20): qualified, ("client", 30): qualified, ("client", 70): "server_only",
                     ("server", 10): user, ("server", 30): user}
    (said,) = [item for item in assembly.unknowns if "declared for a logged-in user" in item.statement]
    assert "2 entry points of client" in said.statement and said.subject_ids == (pid(client),)

    # Without a program that is shown to be the server, the declared value stays and only the doubt is stated.
    alone = built(client, server, only_client, both, fed)
    assert senders(alone)["client", 20] == user
    assert any("the declared sender is kept" in item.statement for item in alone.unknowns)
    # Nothing shows that a server feeds the client: nothing is changed or doubted.
    silent = built(client, server, only_client, only_server, both)
    assert set(senders(silent).values()) == {user}
    assert not any("declared for a logged-in user" in item.statement for item in silent.unknowns)


def test_a_package_peer_stands_only_for_code_of_its_own_language_and_manifest() -> None:
    server, tool = process("server", roots=("server/",)), process("tool", unit="u-tool", roots=("tools/",))
    other = process("other", unit="u-other", roots=("elsewhere/",))
    package = replace(hint_fact(FactKind.EXTERNAL_ENTITY, "http-library", entity_type="http_peer",
                                package="pkg:pypi/http-library@1"), attributes={
        "name": "http-library", "entity_type": "http_peer", "package": "pkg:pypi/http-library@1",
        "ecosystems": ("pypi",), "manifests": ("tools/upload/requirements.txt",)})
    assembly = built(server, tool, other, package,
                     site(Interaction.NETWORK_RECEIVE, "server/net.cpp", 1),
                     site(Interaction.NETWORK_CONNECT, "tools/upload/send.py", 2),
                     site(Interaction.NETWORK_CONNECT, "elsewhere/fetch.py", 3))
    names = {item.id: item.name for item in assembly.elements}
    peers = {(names[item.source], names[item.target]) for item in assembly.flows}
    assert peers == {("Remote network peer", "server"), ("tool", "http-library"), ("other", "Unidentified remote service")}


def _rich_facts() -> list[Fact]:
    server = process("server", paths=("server/main.c",), roots=("server/",))
    client = process("client", unit="unit-b", roots=("client/",))
    common, loose = library("common", roots=("common/",)), library("loose")
    weak = site(Interaction.NETWORK_RECEIVE, "server/net.c", 40, basis=Basis.OBSERVED_SYNTAX)
    return [server, client, process("server", roots=("server/",), entity="ent:second-reading"), common, loose,
            link(common, server), link(common, client), weak,
            site(Interaction.NETWORK_LISTEN, "server/accept.c", 6, unit="unit-a"),
            site(Interaction.NETWORK_RECEIVE, "server/net.c", 40), site(Interaction.NETWORK_LISTEN, "server/main.c", 5),
            site(Interaction.NETWORK_CONNECT, "client/http.c", 9), site(Interaction.FILE_READ, "common/config.c", 3),
            site(Interaction.DATASTORE_QUERY, "server/db.c", 7), site(Interaction.PROCESS_SPAWN, "client/run.c", 2),
            site(Interaction.LOCAL_IPC, "client/ipc.c", 4), site(Interaction.ENVIRONMENT_READ, "vendor/env.c", 1),
            site(Interaction.ARGUMENT_READ, "client/main.c", 1, basis=Basis.OBSERVED_SYNTAX)]


def test_assembly_is_independent_of_lane_and_fact_order() -> None:
    facts = _rich_facts()
    expected = canonical(built(*facts))
    assert len(built(*facts).flows) == 9 and len(built(*facts).elements) == 2 + 7
    ownership = _ownership(built(*facts), pid(facts[0]))
    # listen: a listed source and a unit-wide site, so the weaker rule; the rest by source root
    assert ownership == {"network_listen": "build_unit", "network_receive": "source_root",
                         "file_read": "source_root", "datastore_query": "source_root"}
    for seed in range(6):
        shuffled = list(facts)
        random.Random(seed).shuffle(shuffled)
        cut = seed * 3
        lanes = [LaneResult(tuple(shuffled[:cut])), LaneResult(tuple(shuffled[cut:]))]
        if seed % 2:
            lanes.reverse()
        shuffled_assembly = assemble(lanes, reference(), LIMITS)
        assert canonical(shuffled_assembly) == expected
        assert _ownership(shuffled_assembly, pid(facts[0])) == ownership


def _ownership(assembly: Assembly, process_id: str) -> dict[str, str]:
    return {flow.interaction.value: flow.attributes["ownership"] for flow in assembly.flows
            if process_id in (flow.source, flow.target)}


def test_facts_of_one_identity_merge_with_the_strongest_basis() -> None:
    assembly = built(*_rich_facts())
    server = next(item for item in assembly.elements if item.name == "server")
    assert len(server.evidence) == 2  # two readings of one process identity, one element
    receive = next(item for item in assembly.flows if item.interaction is Interaction.NETWORK_RECEIVE)
    assert receive.basis is Basis.VERIFIED_SEMANTIC and receive.attributes["site_count"] == 1
    assert [item.basis for item in receive.evidence] == [Basis.VERIFIED_SEMANTIC]  # one reference, strongest reading
    for records in (assembly.elements, assembly.flows, assembly.boundaries, assembly.entry_points, assembly.actors,
                    assembly.unknowns):
        assert [item.id for item in records] == sorted({item.id for item in records})


def test_only_catalog_facts_yield_processes_with_role_and_boundary_unknowns() -> None:
    tool = process("tool", built=False)
    checker = process("checker", unit="unit-b", built=False, test_only=True)
    assembly = built(tool, checker)

    assert sorted(item.id for item in assembly.elements) == sorted([pid(tool), pid(checker)])
    for element in assembly.elements:
        assert (element.kind, element.basis, element.name_basis) == (ElementKind.PROCESS, Basis.DECLARED,
                                                                     NameBasis.DECLARED_NAME)
        assert element.attributes["built"] is False and element.attributes["artifact_path"] is None
        assert kinds_about(assembly, element.id) == {
            UnknownKind.RUNTIME_ROLE_UNKNOWN, UnknownKind.DEPLOYMENT_NOT_DESCRIBED,
            UnknownKind.BOUNDARY_NOT_ESTABLISHED}
    assert next(item for item in assembly.elements if item.id == pid(checker)).attributes["test_only"] is True
    assert "test_only" not in next(item for item in assembly.elements if item.id == pid(tool)).attributes
    assert (assembly.flows, assembly.boundaries, assembly.entry_points, assembly.actors, assembly.gaps) == ((),) * 5
    role = next(item for item in assembly.unknowns if item.kind is UnknownKind.RUNTIME_ROLE_UNKNOWN
                and pid(tool) in item.subject_ids)
    assert role.statement == ("whether tool runs as a service, a command-line tool or a test helper "
                              "is not established")
    deployment = next(item for item in assembly.unknowns if item.kind is UnknownKind.DEPLOYMENT_NOT_DESCRIBED)
    assert deployment.would_resolve == ("job_deployment_inventory/deployment_inventory",)


def test_no_facts_yield_an_empty_model_with_one_unknown() -> None:
    for lanes in ((), (LaneResult(),)):
        assembly = assemble(lanes, reference(), LIMITS)
        (only,) = assembly.unknowns
        assert only.kind is UnknownKind.NO_ELEMENT_ESTABLISHED and only.subject_ids == ()
        assert only.would_resolve == ("job_artifact_indexing/artifact_catalog", "job_target_catalog/build_units")
        assert (assembly.elements, assembly.flows, assembly.boundaries, assembly.entry_points, assembly.actors,
                assembly.gaps) == ((),) * 6


def test_interactions_without_any_process_are_unowned_and_no_element_exists() -> None:
    assembly = built(site(Interaction.NETWORK_RECEIVE, "src/net.c", 1, unit="unit-a"))

    assert assembly.elements == () and assembly.flows == ()
    assert sorted(item.kind for item in assembly.unknowns) == [UnknownKind.FLOW_ENDPOINT_UNRESOLVED,
                                                               UnknownKind.NO_ELEMENT_ESTABLISHED]


def test_flow_and_entry_point_limits_are_truncated_gaps() -> None:
    facts = [process("server"), site(Interaction.FILE_READ, "a.c", 1, basis=Basis.OBSERVED_SYNTAX),
             site(Interaction.NETWORK_RECEIVE, "b.c", 2), site(Interaction.ARGUMENT_READ, "c.c", 3,
                                                               basis=Basis.OBSERVED_SYNTAX),
             site(Interaction.ARGUMENT_READ, "d.c", 4, basis=Basis.OBSERVED_SYNTAX)]
    full = built(*facts)
    assert (len(full.flows), len(full.entry_points), full.gaps) == (3, 4, ())

    assembly = built(*facts, limits=Limits(max_flows=1, max_entry_points=2))
    (flow,) = assembly.flows
    assert flow.interaction is Interaction.NETWORK_RECEIVE  # the strongest basis is kept first
    assert len(assembly.boundaries) == 1 and len(assembly.elements) == 2
    assert len(assembly.entry_points) == 2
    assert assembly.entry_points[0].id < assembly.entry_points[1].id
    assert Basis.VERIFIED_SEMANTIC in {item.basis for item in assembly.entry_points}
    assert sorted((gap["code"], gap["scope_id"], gap["unit_id"]) for gap in assembly.gaps) == [
        (GapCode.TRUNCATED.value, "assembly.max_entry_points", "assembly.dfd"),
        (GapCode.TRUNCATED.value, "assembly.max_flows", "assembly.dfd")]


def hint_fact(
    kind: FactKind,
    name: str,
    *,
    basis: Basis = Basis.DECLARED,
    rule: str = "declarations.fixture",
    path: str | None = None,
    **attributes: Any,
) -> Fact:
    at = span(path, 1) if path else None
    ev = cite(record("job_dependency_intelligence", "dependency_context", kind.value, f"ent:{kind.value}:{name}", at=at),
              basis, rule)
    attrs = dict(attributes)
    if path is not None:
        attrs.setdefault("path", path)
    return Fact(kind, {"kind": kind.value, "name": name}, name, basis, (ev,), attrs)


def test_named_data_stores_external_entities_storage_and_supply_chain_boundaries() -> None:
    api = process("api", unit="u-api", roots=("api/",))
    ci = process("builder", unit="u-ci", roots=("ci/",))
    idle = process("idle", unit="u-idle", roots=("idle/",))
    pg = hint_fact(
        FactKind.DATA_STORE, "orders-postgres", basis=Basis.OBSERVED_SYNTAX, store_type="sql",
        package="psycopg", build_unit_id="u-api", path="api/db.py",
    )
    vault = hint_fact(
        FactKind.DATA_STORE, "app-vault", basis=Basis.DECLARED, store_type="secret",
        build_unit_id="u-api", supplied_document="doc:arch-overview",
    )
    idp = hint_fact(
        FactKind.EXTERNAL_ENTITY, "corp-oidc", basis=Basis.OBSERVED_SYNTAX, entity_type="idp",
        build_unit_id="u-api", path="api/auth.py",
    )
    runner = hint_fact(
        FactKind.EXTERNAL_ENTITY, "github-runner", basis=Basis.DECLARED, entity_type="ci_runner",
        build_unit_id="u-ci", supplied_document="doc:ci-spec",
    )
    unused_hint_boundary = hint_fact(
        FactKind.BOUNDARY_HINT, "Unused deployment boundary",
        boundary_kind="deployment_exposure", build_unit_id="u-idle",
    )
    used_hint_boundary = hint_fact(
        FactKind.BOUNDARY_HINT, "API Edge DMZ", boundary_kind="network", build_unit_id="u-api",
    )

    assembly = built(
        api, ci, idle, pg, vault, idp, runner, unused_hint_boundary, used_hint_boundary,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/routes.py", 12),
        site(Interaction.AUTH_VERIFY, "api/auth.py", 20),
        site(Interaction.DATASTORE_QUERY, "api/db.py", 35),
        site(Interaction.SECRET_READ, "api/secrets.py", 8),
        site(Interaction.NETWORK_SEND, "api/webhook.py", 44),
        site(Interaction.NETWORK_CONNECT, "ci/fetch.py", 15),
    )

    stores = {e.name: e for e in assembly.elements if e.kind is ElementKind.DATA_STORE}
    assert {"orders-postgres", "app-vault"} <= set(stores)
    pg_id, vault_id = stores["orders-postgres"].id, stores["app-vault"].id
    assert any(f.interaction is Interaction.DATASTORE_QUERY and f.target == pg_id for f in assembly.flows)
    assert any(f.interaction is Interaction.SECRET_READ and f.source == vault_id for f in assembly.flows)

    exts = {e.name: e for e in assembly.elements if e.kind is ElementKind.EXTERNAL_ENTITY}
    assert {"corp-oidc", "github-runner"} <= set(exts)
    assert any(f.interaction is Interaction.AUTH_VERIFY and f.source == exts["corp-oidc"].id for f in assembly.flows)
    send_flow = next(f for f in assembly.flows if f.interaction is Interaction.NETWORK_SEND)
    assert send_flow.target in {e.id for e in exts.values()} and send_flow.crosses
    ci_flow = next(f for f in assembly.flows if f.source == pid(ci) and f.interaction is Interaction.NETWORK_CONNECT)
    assert ci_flow.target == exts["github-runner"].id

    b_by_kind: dict[BoundaryKind, list[Any]] = {}
    for b in assembly.boundaries:
        assert b.name
        b_by_kind.setdefault(b.kind, []).append(b)
    assert BoundaryKind.STORAGE in b_by_kind
    storage_inside = {sid for b in b_by_kind[BoundaryKind.STORAGE] for sid in b.inside}
    assert {pg_id, vault_id} <= storage_inside
    assert BoundaryKind.SUPPLY_CHAIN in b_by_kind
    assert b_by_kind[BoundaryKind.SUPPLY_CHAIN][0].id in ci_flow.crosses
    # Uncrossed non-STORAGE/non-SUBSYSTEM boundary hint is dropped cleanly.
    assert BoundaryKind.DEPLOYMENT_EXPOSURE not in b_by_kind
    assert assembly.supplied_documents == ("doc:arch-overview", "doc:ci-spec")


def test_secret_read_synthesizes_secret_store_when_unconfigured() -> None:
    api = process("api")
    assembly = built(api, site(Interaction.SECRET_READ, "api/config.py", 9))

    (store,) = [e for e in assembly.elements if e.kind is ElementKind.DATA_STORE]
    assert "Secret store" in store.name
    (storage_b,) = [b for b in assembly.boundaries if b.kind is BoundaryKind.STORAGE]
    assert storage_b.inside == (store.id,)
    (flow,) = assembly.flows
    assert flow.source == store.id and flow.target == pid(api) and storage_b.id in flow.crosses


def test_assets_preserve_declared_basis_and_synthesize_baseline_assets() -> None:
    api = process("api")
    declared_asset = hint_fact(
        FactKind.ASSET_HINT, "Customer PII Records", basis=Basis.DECLARED,
        asset_kind="application_data", sensitivity="restricted_secret",
        cia_concerns=["confidentiality", "integrity"], holder_hint="api",
    )
    observed_asset = hint_fact(
        FactKind.ASSET_HINT, "JWT Signing Key", basis=Basis.VERIFIED_SEMANTIC,
        asset_kind="cryptographic_material", sensitivity="restricted_secret",
        cia_concerns=["confidentiality", "integrity"], holder_hint="api",
    )
    assembly = built(
        api, declared_asset, observed_asset,
        site(Interaction.AUTH_VERIFY, "api/auth.py", 10),
        site(Interaction.PROCESS_SPAWN, "api/exec.py", 22),
    )

    by_name = {a.name: a for a in assembly.assets}
    assert by_name["Customer PII Records"].basis is Basis.DECLARED
    assert by_name["JWT Signing Key"].basis is Basis.VERIFIED_SEMANTIC
    assert any(a.asset_kind is AssetKind.CREDENTIAL_SECRET and a.basis is Basis.DERIVED for a in assembly.assets)
    assert any(
        a.asset_kind is AssetKind.CODE_EXECUTION_INTEGRITY
        and set(a.cia_concerns) == {SecurityProperty.INTEGRITY, SecurityProperty.AVAILABILITY}
        for a in assembly.assets
    )
    element_ids = {e.id for e in assembly.elements}
    assert all(set(a.held_by) <= element_ids and a.held_by for a in assembly.assets)


def _asset_holders(assembly: Assembly) -> dict[str, tuple[str, ...]]:
    return {asset.name: asset.held_by for asset in assembly.assets}


def test_an_asset_nothing_places_has_no_holder_and_raises_no_priority() -> None:
    from appsec_review.threat_model.threats import enumerate_threats

    model = (
        process("api", paths=("api/main.cpp",), roots=("api/",)),
        process("tool", unit="u-tool", paths=("tool/main.cpp",), roots=("tool/",)),
        hint_fact(FactKind.DATA_STORE, "crash-secrets", store_type="secret_store"),
        site(Interaction.NETWORK_RECEIVE, "api/main.cpp", 10),
        site(Interaction.SECRET_READ, "tool/main.cpp", 4, unit="u-tool"),
    )
    lost = hint_fact(FactKind.ASSET_HINT, "Session Key", path="elsewhere/session.h",
                     asset_kind="cryptographic_material", sensitivity="restricted_secret")
    plain = hint_fact(FactKind.ASSET_HINT, "Widget", path="elsewhere/widget.h", asset_kind="application_data",
                      sensitivity="internal")
    before, after = built(*model), built(*model, lost, plain)

    assert _asset_holders(after)["Session Key"] == () and _asset_holders(after)["Widget"] == ()
    (gap,) = [gap for gap in after.gaps if gap["scope_id"] == "assembly.assets_without_holder"]
    assert gap["code"] == GapCode.LOCATION_UNRESOLVED.value
    assert "2 of 2 assets (1 sensitive)" in str(gap)

    def priorities(assembly: Assembly) -> dict[str, Any]:
        return {threat.id: threat.priority for threat in enumerate_threats(assembly, reference(), LIMITS)[0]}
    assert priorities(before) == priorities(after)


def test_an_asset_is_held_by_the_program_its_file_or_component_shows() -> None:
    api = process("api", paths=("api/login.cpp",), roots=("api/",))
    tool = process("tool", unit="u-tool", paths=("tool/main.cpp",), roots=("tool/",))
    core = library("core", unit="u-core", paths=("core/keys.cpp",), roots=("core/",))
    core = Fact(core.kind, core.native_identity, core.name, core.basis, core.evidence,
                {**dict(core.attributes), "component_ids": ("component:core",)})
    assembly = built(
        api, tool, core, link(core, tool),
        hint_fact(FactKind.ASSET_HINT, "listed", path="api/login.cpp"),
        hint_fact(FactKind.ASSET_HINT, "header", path="api/login.h"),
        hint_fact(FactKind.ASSET_HINT, "linked", component_id="component:core"),
        hint_fact(FactKind.ASSET_HINT, "document", path="api/README.md"),
    )

    holders = _asset_holders(assembly)
    assert holders["listed"] == holders["header"] == (pid(api),)
    assert holders["linked"] == (pid(tool),)
    assert holders["document"] == ()


def test_an_asset_of_a_component_is_held_by_each_program_whose_build_compiled_a_file_only_it_lists() -> None:
    def asset(name: str, *sources: str) -> Fact:
        extra = {"component_sources": sources} if sources else {}
        return hint_fact(FactKind.ASSET_HINT, name, component_id=f"component:{name}", **extra)

    assembly = built(*_two_builds(), *_split_sites(),
                     asset("both", SHARED, "never/compiled.cpp"), asset("client only", "client/main.cpp"),
                     asset("not compiled", "never/compiled.cpp"), asset("no own file"),
                     hint_fact(FactKind.ASSET_HINT, "nowhere"),
                     hint_fact(FactKind.ASSET_HINT, "settings", path="etc/settings.ini"),
                     hint_fact(FactKind.ASSET_HINT, "source", path="editor/panel.cpp"))
    names = {item.id: item.name for item in assembly.elements}
    holders = {name: sorted(names[key] for key in held) for name, held in _asset_holders(assembly).items()}
    client, server = holders["both"]
    assert client == "client" and "server" in server and holders["client only"] == ["client"]
    assert [holders[name] for name in ("not compiled", "no own file", "nowhere", "settings", "source")] == [[]] * 5
    (reason,) = [gap["reason"] for gap in assembly.gaps if gap["scope_id"] == "assembly.assets_without_holder"]
    assert reason.startswith("5 of 7 assets")
    for said in ("For 2 of them only a component is known", "For 1 of them the evidence names no file",
                 "For 1 of them it names only files that are not program source",
                 "For 1 of them no program is shown to have their source files"):
        assert said in reason


def test_an_asset_in_a_shared_file_is_held_by_each_program_whose_build_has_a_place_it_cites() -> None:
    def asset(name: str, *places: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]) -> Fact:
        return hint_fact(FactKind.ASSET_HINT, name, path=SHARED, build_presence=tuple(
            {"path": SHARED, "contained": contained, "excluded": excluded,
             "unknown": {scope: UNREADABLE for scope in unknown}, "proven": ()}
            for contained, excluded, unknown in places))

    assembly = built(*_two_builds(), *_split_sites(),
                     asset("server's", (("scope-s",), ("scope-c",), ())),
                     asset("either's", (("scope-s",), ("scope-c",), ()), (("scope-c",), ("scope-s",), ())),
                     asset("nobody's", ((), ("scope-c", "scope-s"), ())),
                     asset("open", ((), ("scope-c",), ("scope-s",))))
    names = {item.id: item.name for item in assembly.elements}
    holders = {name: sorted(names[key] for key in held) for name, held in _asset_holders(assembly).items()}
    (server,) = holders["server's"]
    assert "server" in server and "Network Ingress" in server
    assert holders["either's"] == ["client", server]
    assert holders["nobody's"] == holders["open"] == []
    (reason,) = [gap["reason"] for gap in assembly.gaps if gap["scope_id"] == "assembly.assets_without_holder"]
    assert reason.startswith("2 of 4 assets")
    assert "For 1 of them no captured build compiled" in reason and "For 1 of them the builds' records" in reason


def test_an_asset_that_another_build_may_hold_too_keeps_its_holder_and_is_counted() -> None:
    def asset(name: str, *places: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]], path: str = SHARED) -> Fact:
        return hint_fact(FactKind.ASSET_HINT, name, path=path, build_presence=tuple(
            {"path": SHARED, "contained": contained, "excluded": excluded,
             "unknown": {scope: UNREADABLE for scope in unknown}, "proven": ()}
            for contained, excluded, unknown in places))

    client, server = _two_builds()
    assembly = built(client, server, *_tools_of_one_build("tool-a", "tool-b"),
                     asset("settled", (("scope-c",), ("scope-s", "scope-t"), ())),
                     asset("open", (("scope-c",), (), ("scope-s",))),
                     asset("open elsewhere", (("scope-c",), ("scope-s",), ()), ((), ("scope-c",), ("scope-s",))),
                     asset("ambiguous", (("scope-c", "scope-t"), ("scope-s",), ())),
                     # What no build recorded about another cited file is not "no build compiled it".
                     asset("half known", ((), ("scope-c", "scope-s", "scope-t"), ()), path="unknown/other.cpp"))
    names = {item.id: item.name for item in assembly.elements}
    holders = {name: [names[key] for key in held] for name, held in _asset_holders(assembly).items()}
    assert holders == {"half known": []} | dict.fromkeys(("settled", "open", "open elsewhere", "ambiguous"), ["client"])
    gaps = {item["scope_id"]: item["reason"] for item in assembly.gaps}
    assert gaps[PARTLY_HELD_SCOPE].startswith("3 of 5 assets") and f"{SHARED} (3)" in gaps[PARTLY_HELD_SCOPE]
    assert "no captured build compiled" not in gaps["assembly.assets_without_holder"]


@pytest.mark.parametrize("odd_recorded, others_recorded", ((True, True), (True, False), (False, False)))
def test_a_program_with_a_place_beyond_the_evidence_limit_holds_the_asset_too(
        odd_recorded: bool, others_recorded: bool) -> None:
    """One build made both tools. Which places are left out depends on their ids, so the odd one is tried in turn."""
    left_out = 0
    for odd in range(8):
        view = FakeEvidenceView()
        for number in range(8):
            path = "tool-b/main.cpp" if number == odd else "tool-a/main.cpp"
            view.add(record("job_target_catalog", "declaration_symbols", "symbol", f"sym:{number}",
                            {"symbol": "UserPiiRepository", "component_id": "component:tools"}, at=span(path, number + 1)))
            if odd_recorded if number == odd else others_recorded:
                view.add_build_presence((path, number + 1, number + 1), BuildPresence(contained=("scope-t",)))
        lane = extract_declarations(view, reference(), Limits(max_evidence_refs_per_element=5))
        assembly = assemble((LaneResult(_tools_of_one_build("tool-a", "tool-b")), lane), reference(), LIMITS)
        names = {item.id: item.name for item in assembly.elements}
        ((asset, held),) = _asset_holders(assembly).items()
        assert sorted(names[key] for key in held) == ["tool-a", "tool-b"], (odd, asset)
        assert PARTLY_HELD_SCOPE not in {item["scope_id"] for item in assembly.gaps}
        left_out += len(evidence_files(next(item for item in assembly.assets if item.name == asset).evidence)) == 1
    assert left_out, "no case had its odd place left out of the evidence"


def test_an_open_place_beyond_the_evidence_limit_is_counted_with_its_file() -> None:
    def asset(name: str, *uncited: str) -> Fact:
        return replace(hint_fact(FactKind.ASSET_HINT, name, path=SHARED, uncited_paths=uncited, build_presence=(
            {"path": SHARED, "contained": ("scope-c",) if name == "held" else (), "excluded": ("scope-s",),
             "unknown": {}, "proven": ()},
            *({"path": path, "contained": (), "excluded": ("scope-c",), "unknown": {"scope-s": UNREADABLE}, "proven": ()}
              for path in uncited))), name=name.split()[0])

    assembly = built(*_two_builds(), asset("held", "other/open.cpp"),
                     asset("key 1", "other/one.cpp"), asset("key 2", "other/two.cpp"))
    gaps = {item["scope_id"]: item["reason"] for item in assembly.gaps}
    assert gaps[PARTLY_HELD_SCOPE].startswith("1 of 3 assets") and "other/open.cpp (1)" in gaps[PARTLY_HELD_SCOPE]
    # Same name and same cited file, but not the same files: two assets.
    assert sum(item.name == "key" for item in assembly.assets) == 2


def test_merged_assets_keep_the_doubt_of_each_of_them() -> None:
    def asset(number: int, contained: tuple[str, ...], excluded: tuple[str, ...], unknown: tuple[str, ...]) -> Fact:
        return replace(hint_fact(FactKind.ASSET_HINT, f"key-{number}", path=SHARED, build_presence=(
            {"path": SHARED, "contained": contained, "excluded": excluded,
             "unknown": {scope: UNREADABLE for scope in unknown}, "proven": ()},)), name="key")

    for order in ((1, 2), (2, 1)):
        for held in ((), ("scope-c",)):
            assembly = built(*_two_builds(), asset(order[0], held, ("scope-s",), ()),
                             asset(order[1], held, (), ("scope-s",)))
            said = " ".join(item["reason"] for item in assembly.gaps)
            assert sum(item.name == "key" for item in assembly.assets) == 1
            assert "1 of 1 assets have a holder" in said if held else "For 1 of them the builds' records" in said


def test_an_open_project_list_keeps_the_known_holder_and_says_others_may_hold_the_asset() -> None:
    def asset(name: str, *open_paths: str, **attributes: Any) -> Fact:
        return hint_fact(FactKind.ASSET_HINT, name, **attributes, **({"open_paths": open_paths} if open_paths else {}))

    def recorded(contained: tuple[str, ...], excluded: tuple[str, ...], unknown: tuple[str, ...] = ()) -> tuple[Any, ...]:
        return ({"path": SHARED, "contained": contained, "excluded": excluded,
                 "unknown": {scope: UNREADABLE for scope in unknown}, "proven": ()},)

    main, listed = "client/main.cpp", {"component_id": "component:c", "component_sources": ("client/main.cpp",)}
    client, server = _two_builds()
    assembly = built(client, server,
                     asset("component", **listed), asset("component, open", main, **listed),
                     asset("file", path=main), asset("file, open", main, path=main),
                     asset("nobody, open", "never/compiled.cpp", path="never/compiled.cpp"),
                     # The builds recorded these places, so what a project's text leaves open does not matter.
                     asset("recorded", SHARED, path=SHARED, build_presence=recorded(("scope-c",), ("scope-s",))),
                     asset("unsettled", SHARED, path=SHARED, build_presence=recorded(("scope-c",), (), ("scope-s",))))
    marks = {item.name: (item.held_by, item.holders_incomplete and item.holders_incomplete.value) for item in assembly.assets}
    held = (pid(client),)
    assert marks == {
        "component": (held, None), "component, open": (held, "project_file_list_open"),
        "file": (held, None), "file, open": (held, "project_file_list_open"), "nobody, open": ((), None),
        "recorded": (held, None), "unsettled": (held, "build_records_unsettled")}
    gaps = {item["scope_id"]: item["reason"] for item in assembly.gaps}
    assert gaps[OPEN_LIST_HELD_SCOPE].startswith("2 of 7 assets") and gaps[PARTLY_HELD_SCOPE].startswith("1 of 7 assets")
    assert OPEN_LIST_HELD_SCOPE not in {item["scope_id"] for item in built(client, server, asset("file", path=main)).gaps}


@pytest.mark.parametrize("order", ((1, 2), (2, 1)))
def test_merged_assets_keep_that_a_project_list_is_open(order: tuple[int, int]) -> None:
    found = [replace(hint_fact(FactKind.ASSET_HINT, f"key-{number}", path="client/main.cpp", **extra), name="key")
             for number, extra in zip(order, ({}, {"open_paths": ("client/main.cpp",)}))]
    (merged,) = built(*_two_builds(), *found).assets
    assert merged.held_by and merged.holders_incomplete is HoldersIncomplete.PROJECT_FILE_LIST_OPEN


def test_no_program_alone_has_a_servers_handlers_while_another_may_have_files_nobody_listed() -> None:
    client, server = _two_builds()
    tool = process("tool", unit="u-tool", paths=("tool/main.cpp",), roots=())
    sites = (_handler(20, contained=("scope-c",)), _handler(10, contained=("scope-s",)),
             _handler(70, contained=("scope-c",), sender="server_only"))

    def doubted(*programs: Fact) -> bool:
        return any("declared for a logged-in user" in item.statement for item in built(*programs, *sites).unknowns)
    assert doubted(client, server, tool)
    assert not doubted(client, server, replace(tool, attributes={**tool.attributes, "project_list_open": True}))


def test_the_asset_limit_leaves_out_generic_application_data_first_and_says_so() -> None:
    api = process("api", paths=("api/main.cpp",))
    generic = [hint_fact(FactKind.ASSET_HINT, f"class-{number}", asset_kind="application_data",
                         sensitivity="internal") for number in range(12)]
    secrets = [hint_fact(FactKind.ASSET_HINT, f"key-{number}", asset_kind="cryptographic_material",
                         sensitivity="restricted_secret") for number in range(3)]
    assembly = built(
        api, *generic, *secrets, site(Interaction.AUTH_VERIFY, "api/main.cpp", 10),
        site(Interaction.PROCESS_SPAWN, "api/main.cpp", 20), limits=Limits(max_assets=6))

    names = [asset.name for asset in assembly.assets]
    assert {"key-0", "key-1", "key-2"} <= set(names) and len(names) == 6
    assert {AssetKind.CREDENTIAL_SECRET, AssetKind.CODE_EXECUTION_INTEGRITY} <= {
        asset.asset_kind for asset in assembly.assets if asset.basis is Basis.DERIVED}
    (gap,) = [gap for gap in assembly.gaps if gap["scope_id"] == "assembly.max_assets"]
    dropped = 12 - sum(name.startswith("class-") for name in names)
    assert f"{dropped} application_data (internal)" in str(gap) and "secret" not in str(gap)


def test_an_assumption_about_nothing_known_names_no_subject() -> None:
    assembly = built(process("api"), hint_fact(
        FactKind.ASSUMPTION_HINT, "clock", statement="Clocks agree.", component_id="component:absent"))
    (found,) = [item for item in assembly.assumptions if item.statement == "Clocks agree."]
    assert found.subject_ids == ()
    assert "assembly.assumptions_without_subject" in {gap["scope_id"] for gap in assembly.gaps}


def test_roles_and_role_privilege_ambiguous_unknowns() -> None:
    api = process("api")
    declared_role = hint_fact(
        FactKind.ROLE_HINT, "Billing Admin", basis=Basis.DECLARED,
        role_kind="administrator", trust_level="privileged",
        description="Manages tenant invoices.", component_id="api",
    )
    assembly = built(
        api, declared_role,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/public.py", 10),
        site(Interaction.RPC_HANDLE, "api/internal_rpc.py", 20),
        site(Interaction.ARGUMENT_READ, "api/main.py", 5),
        site(Interaction.AUTH_VERIFY, "api/auth.py", 30),
    )

    kinds = {r.kind for r in assembly.roles}
    assert {
        RoleKind.PRIVILEGED_ADMINISTRATOR,
        RoleKind.AUTHENTICATED_USER,
        RoleKind.SERVICE_IDENTITY,
        RoleKind.LOCAL_OPERATOR,
    } <= kinds
    by_name = {r.name: r for r in assembly.roles}
    assert by_name["Billing Admin"].basis is Basis.DECLARED
    actor_ids = {a.id for a in assembly.actors}
    ep_ids = {ep.id for ep in assembly.entry_points}
    b_ids = {b.id for b in assembly.boundaries}
    for role in assembly.roles:
        assert set(role.actor_ids) <= actor_ids
        assert set(role.allowed_entry_point_ids) <= ep_ids
        assert set(role.boundary_ids) <= b_ids
    ambiguous = [u for u in assembly.unknowns if u.kind is UnknownKind.ROLE_PRIVILEGE_AMBIGUOUS]
    assert ambiguous


def test_assumptions_never_promote_declared_only_to_verified() -> None:
    api = process("api")
    declared_claiming_verified = hint_fact(
        FactKind.ASSUMPTION_HINT, "mTLS enforced at ingress", basis=Basis.DECLARED,
        category="cryptography", state="verified",
        statement="Ingress proxy terminates mTLS and strips spoofed client headers.",
        rationale="Declared in architecture doc.",
        impact_if_false="Callers can spoof tenant identities.",
        validation_guidance="Inspect Envoy config.",
        subject_hint="api",
    )
    evidenced_assumption = hint_fact(
        FactKind.ASSUMPTION_HINT, "Pinned TLS 1.3 cipher config", basis=Basis.VERIFIED_SEMANTIC,
        category="cryptography", state="evidence_supported",
        statement="TLS listener enforces TLS 1.3 only.",
        subject_hint="api",
    )
    assembly = built(
        api, declared_claiming_verified, evidenced_assumption,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/http.py", 12),
        site(Interaction.SECRET_READ, "api/keys.py", 4),
    )

    decl = next(a for a in assembly.assumptions if "Ingress proxy terminates mTLS" in a.statement)
    assert decl.basis is Basis.DECLARED
    assert decl.state is AssumptionState.UNVERIFIED_STATIC_SCOPE

    evid = next(a for a in assembly.assumptions if "TLS listener enforces TLS 1.3" in a.statement)
    assert evid.basis is Basis.VERIFIED_SEMANTIC
    assert evid.state is AssumptionState.EVIDENCE_SUPPORTED

    categories = {a.category for a in assembly.assumptions}
    assert {
        AssumptionCategory.TRUST_BOUNDARY,
        AssumptionCategory.DATA_PROTECTION,
        AssumptionCategory.CRYPTOGRAPHY_KEY_MANAGEMENT,
        AssumptionCategory.IDENTITY_AUTHENTICATION,
    } <= categories
    valid_subjects = (
        {e.id for e in assembly.elements}
        | {f.id for f in assembly.flows}
        | {b.id for b in assembly.boundaries}
        | {ep.id for ep in assembly.entry_points}
        | {ac.id for ac in assembly.actors}
        | {asst.id for asst in assembly.assets}
        | {r.id for r in assembly.roles}
    )
    assert all(set(a.subject_ids) <= valid_subjects for a in assembly.assumptions)
    assert any(u.kind is UnknownKind.ASSUMPTION_UNVERIFIED for u in assembly.unknowns)


def test_new_collection_limits_emit_truncated_gaps() -> None:
    api = process("api")
    facts: list[Fact] = [
        api,
        hint_fact(FactKind.DATA_STORE, "store-1", store_type="sql"),
        hint_fact(FactKind.DATA_STORE, "store-2", store_type="cache"),
        hint_fact(FactKind.DATA_STORE, "store-3", store_type="nosql"),
        hint_fact(FactKind.EXTERNAL_ENTITY, "ext-1", entity_type="idp"),
        hint_fact(FactKind.EXTERNAL_ENTITY, "ext-2", entity_type="http_peer"),
        hint_fact(FactKind.EXTERNAL_ENTITY, "ext-3", entity_type="third_party_api"),
        hint_fact(FactKind.ASSET_HINT, "asset-1", holder_hint="api"),
        hint_fact(FactKind.ASSET_HINT, "asset-2", holder_hint="api"),
        hint_fact(FactKind.ROLE_HINT, "role-1", component_id="api"),
        hint_fact(FactKind.ROLE_HINT, "role-2", component_id="api"),
        hint_fact(FactKind.ASSUMPTION_HINT, "assump-1", statement="Assumption one.", subject_hint="api"),
        hint_fact(FactKind.ASSUMPTION_HINT, "assump-2", statement="Assumption two.", subject_hint="api"),
        site(Interaction.HTTP_REQUEST_HANDLE, "api/http.py", 1),
        site(Interaction.ARGUMENT_READ, "api/cli.py", 2),
        site(Interaction.FILE_READ, "api/cfg.py", 3),
        site(Interaction.DATASTORE_QUERY, "api/db.py", 4),
    ]
    tight = Limits(
        max_data_stores=2,
        max_external_entities=2,
        max_boundaries=1,
        max_assets=1,
        max_roles=1,
        max_assumptions=1,
    )
    assembly = built(*facts, limits=tight)

    assert len([e for e in assembly.elements if e.kind is ElementKind.DATA_STORE]) == 2
    assert len([e for e in assembly.elements if e.kind is ElementKind.EXTERNAL_ENTITY]) <= 2
    assert len(assembly.boundaries) == 1
    assert len(assembly.assets) == 1
    assert len(assembly.roles) == 1
    assert len(assembly.assumptions) == 1
    scopes = {gap["scope_id"] for gap in assembly.gaps}
    assert {
        "assembly.max_data_stores",
        "assembly.max_external_entities",
        "assembly.max_boundaries",
        "assembly.max_assets",
        "assembly.max_roles",
        "assembly.max_assumptions",
    } <= scopes


def test_multilang_unowned_script_and_web_sites_bind_to_scoped_processes_without_native_fanout() -> None:
    from appsec_review.threat_model.threats import enumerate_threats

    def native_proc(name: str, unit: str, root: str, *paths: str) -> Fact:
        base = process(name, unit=unit, built=False, paths=paths, roots=(root,))
        return Fact(
            base.kind, base.native_identity, base.name, base.basis, base.evidence,
            {**dict(base.attributes), "component_ids": ("component:0001",)},
        )

    def comp_site(interaction: Interaction, path: str, line: int) -> Fact:
        base = site(interaction, path, line)
        return Fact(
            base.kind, base.native_identity, base.name, base.basis, base.evidence,
            {**dict(base.attributes), "component_id": "component:0001"},
        )

    cpp_root = native_proc("smoke_server", "u-root", "", "src/main.cpp", "src/store.cpp")
    cpp_app = native_proc("camera-api", "u-app", "app/", "app/src/api.cpp")
    cpp_game = native_proc("studio-udp-server", "u-game", "gameserver/", "gameserver/src/udp_server.cpp")

    cpp_site = comp_site(Interaction.NETWORK_RECEIVE, "src/main.cpp", 25)
    py_storage = comp_site(Interaction.DATASTORE_QUERY, "storage/catalog.py", 918)
    py_app = comp_site(Interaction.FILE_READ, "app/identity.py", 74)
    js_web = comp_site(Interaction.SECRET_READ, "web/public/camera.js", 33)

    assembly = built(cpp_root, cpp_app, cpp_game, cpp_site, py_storage, py_app, js_web)
    procs_by_name = {el.name: el for el in assembly.elements if el.kind is ElementKind.PROCESS}

    assert {"smoke_server", "camera-api", "studio-udp-server",
            "storage (Python)", "app (Python)", "web (JavaScript)"} == set(procs_by_name)
    for synth_name in ("storage (Python)", "app (Python)", "web (JavaScript)"):
        assert procs_by_name[synth_name].basis is Basis.DERIVED
        assert procs_by_name[synth_name].name_basis is NameBasis.DERIVED

    elem_by_id = {el.id: el for el in assembly.elements}
    flow_pairs = {
        (elem_by_id[fl.source].name, elem_by_id[fl.target].name)
        for fl in assembly.flows
    }
    assert ("storage (Python)", "Data store queried by storage (Python)") in flow_pairs
    assert ("Secret store read by web (JavaScript)", "web (JavaScript)") in flow_pairs
    assert ("File supplier", "app (Python)") in flow_pairs
    # Native C++ processes never inherit unrelated Python/JS flows via component_id or root=""
    for native_name in ("camera-api", "studio-udp-server"):
        assert not any(native_name in pair for pair in flow_pairs)

    threats, _ = enumerate_threats(assembly, reference(), LIMITS)
    js_refs = {ref.ref for ref in js_web.evidence}
    js_threats = [t for t in threats if any(item.ref in js_refs for item in t.evidence)]
    assert js_threats and len({t.template_id for t in js_threats}) == len(js_threats)


def _graph_receive(path: str, line: int, *, scope_id: str) -> Any:
    return record("job_code_graph_index", "code_graph_facts", "entry_point", f"ent:{path}:{line}", {
        "family": "entry_point", "exact": True, "producer": {"name": "codeql-export"}, "coverage_status": "complete",
        "cross_check": {"state": "not_covered"}, "admissibility": {"direct_eligible": True},
        "scope": {"scope_id": scope_id, "language": "cpp", "build_unit_id": None, "component_id": None},
        "result": {"source_class": "remote", "api_or_parameter": {"api": "recv"},
                   "enclosing_function": {"display": "net::serve"}}}, at=span(path, line))


def test_a_script_build_without_a_compile_graph_owns_the_native_network_reads_it_compiled() -> None:
    """Nothing but the build's capture says what a script compiled: no compile graph, no root."""
    view = FakeEvidenceView()
    for name in ("server", "client"):
        view.add(record("job_artifact_indexing", "artifact_catalog", "executable", f"ent:{name}", {
            "workspace_path": f"out/{name}.exe", "sha256": "e" * 64, "size_bytes": 1, "kind": "executable",
            "build_unit_id": f"script_{name}", "mapping": "exact-workspace-path", "scope_role": "deliverable",
            "delivery_status": "delivered", "artifact_origin": "build-output"}, name=f"{name}.exe"))
        plan = record("job_codeql_analysis", "codeql_plan_and_summary", "plan.json", "plan.json")
        view.add_captured_build(CapturedBuild(
            f"script_{name}", f"scope-{name}", (f"src/{name}/net.cpp", "src/shared/log.cpp"), (plan,)))
    # The graph names the CodeQL scope; a tree-sitter call names only its file.
    view.add(_graph_receive("src/server/net.cpp", 10, scope_id="scope-server"))
    view.add(_graph_receive("src/shared/log.cpp", 20, scope_id="scope-client"))
    view.add_call("recv", record("job_tree_sitter_ast", "tree_sitter_ast", "ast_node", "ent:ast", {
        "language": "C/C++", "build_unit_id": None, "scope_id": "scope-ts",
        "syntax": {"category": "call_expression", "written_name": "recv"}}, at=span("src/client/net.cpp", 30)))
    limits = Limits()
    assembly = assemble([structure(view, limits), interactions(view, reference(), limits)], reference(), limits)
    names = {process.id: process.name for process in assembly.elements if process.kind is ElementKind.PROCESS}
    inbound = {names[flow.target]: (flow.attributes["site_count"], flow.attributes["ownership"])
               for flow in assembly.flows if flow.target in names}
    assert inbound == {"server": (1, "build_unit"), "client": (2, "build_unit")}
    assert not [gap for gap in assembly.gaps if gap["scope_id"] == "assembly.unowned_interactions"]


def test_sites_known_only_by_a_build_of_several_programs_are_a_counted_gap() -> None:
    assembly = built(process("server", unit="unit-a"), process("client", unit="unit-a"), process("tool", unit="unit-b"),
                     site(Interaction.NETWORK_RECEIVE, "app/net.cpp", unit="unit-a"),
                     site(Interaction.FILE_READ, "app/run.cpp", unit="unit-b"))
    (gap,) = [item for item in assembly.gaps if item["scope_id"] == "assembly.build_wide_interactions"]
    assert gap["reason"].startswith("1 of 2 interaction sites are known only by the build that compiled them")


def test_sites_without_an_owner_are_one_named_gap_with_their_count_and_kind() -> None:
    assembly = built(process("server", unit="unit-a", roots=("app/",)),
                     site(Interaction.NETWORK_RECEIVE, "app/net.cpp"),
                     site(Interaction.NETWORK_RECEIVE, "lib/one.cpp"), site(Interaction.NETWORK_RECEIVE, "lib/two.cpp"),
                     site(Interaction.FILE_READ, "tools/run.cpp"))
    (gap,) = [item for item in assembly.gaps if item["scope_id"] == "assembly.unowned_interactions"]
    assert gap["code"] == GapCode.LOCATION_UNRESOLVED.value
    assert gap["reason"].startswith("3 of 4 interaction sites belong to no known process")
    assert "network_receive" in gap["reason"] and "file_read" in gap["reason"]


def test_the_same_asset_seen_twice_is_one_asset_unless_its_owner_is_unknown() -> None:
    def seen(number: int, path: str, sensitivity: str = "internal"):
        fact = hint_fact(FactKind.ASSET_HINT, f"hint{number}", path=path, asset_kind="application_data",
                         sensitivity=sensitivity)
        return replace(fact, name="PlayerRecord")

    assembly = built(
        process("server", unit="u1", paths=("server/a.cpp", "server/b.cpp"), roots=("server/",)),
        process("tool", unit="u2", roots=("tool/",)),
        seen(1, "server/a.cpp"), seen(2, "server/b.cpp", "confidential"),
        seen(3, "other/x.h"), seen(4, "other/x.h"), seen(5, "other/y.h"),
    )

    records = [asset for asset in assembly.assets if asset.name == "PlayerRecord"]
    assert sorted((len(asset.held_by), len(asset.evidence)) for asset in records) == [(0, 1), (0, 2), (1, 2)]
    (held,) = [asset for asset in records if asset.held_by]
    assert held.sensitivity is AssetSensitivity.CONFIDENTIAL


def test_a_shared_key_check_is_not_taken_for_a_check_of_the_user() -> None:
    server = process("server")
    receive = site(Interaction.NETWORK_RECEIVE, "server/net.c", 40, source_class="remote")
    login = site(Interaction.AUTH_VERIFY, "server/login.c", 7)
    shared_key = site(Interaction.AUTH_VERIFY, "server/tls.c", 9)
    shared_key = replace(shared_key, attributes={**shared_key.attributes, "proves": "shared_key"})

    def outcome(*sites: Fact) -> tuple[Any, list[str], list[str]]:
        assembly = built(server, receive, *sites)
        flow = next(item for item in assembly.flows if item.interaction is Interaction.AUTH_VERIFY)
        return (flow, [item.statement for item in assembly.unknowns
                       if item.kind is UnknownKind.AUTHENTICATION_NOT_LOCATED],
                [role.name for role in assembly.roles if role.name.startswith("Authenticated caller")])

    flow, open_questions, authenticated = outcome(shared_key)
    assert flow.attributes["proves"] == ("shared_key",) and "not who the user is" in flow.data
    assert len(open_questions) == 1 and "tied to a user account is not located" in open_questions[0]
    assert not authenticated
    flow, open_questions, authenticated = outcome(shared_key, login)
    assert flow.attributes["proves"] == ("identity", "shared_key") and not open_questions and authenticated
