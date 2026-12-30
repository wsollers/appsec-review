"""Deterministic threat enumeration (T-107): candidate threats from the real template catalog."""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import replace

import pytest

from appsec_review.interchange import GapCode
from appsec_review.threat_model.assemble import BUILD_STATE_SCOPE, Assembly
from appsec_review.threat_model.contract import (
    Asset, AssetKind, AssetSensitivity, Basis, ControlAssessmentState, ElementKind, EvidenceRecord, Fact, FactKind, Interaction, Limits,
    Mitigation, MitigationState, Origin, PriorityFactorKind, Publication,
    Threat, ThreatPriority, ThreatState, canonical, cite, element_id, shown_assets,
)
from appsec_review.threat_model.documents import build_documents, plain
from appsec_review.threat_model.index_view import IndexEvidenceView
from appsec_review.threat_model.pieces import assign_pieces, link_piece_threats
from appsec_review.threat_model.lanes.interactions import interactions
from appsec_review.threat_model.lanes.declarations import extract_declarations
from appsec_review.threat_model.render import _stride_catalog_rows
from appsec_review.threat_model.threats import _SECRET_TEMPLATES, bind_boundary_controls, enumerate_threats
from appsec_review.threat_model.validate import resolve_citations, validate_documents
from tests.test_threat_model_assembly import LIMITS, built, hint_fact, process, reference, site
from tests.threat_model_support import FakeEvidenceView, record, span


def _assembly() -> Assembly:
    return built(process("server"), site(Interaction.NETWORK_RECEIVE, "server/net.c", 40),
                 site(Interaction.NETWORK_RECEIVE, "server/net.c", 90), site(Interaction.NETWORK_CONNECT, "server/up.c", 9),
                 site(Interaction.ARGUMENT_READ, "server/main.c", 3), site(Interaction.DATASTORE_QUERY, "server/db.c", 7),
                 site(Interaction.FILE_WRITE, "server/log.c", 2))


def test_each_crossing_gets_exactly_the_templates_the_catalog_selects() -> None:
    assembly = _assembly()
    flow_only, gaps = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=False)
    all_threats, all_gaps = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=True)

    kinds = {boundary.id: boundary.kind for boundary in assembly.boundaries}
    expected = 0
    for flow in assembly.flows:
        selected = {item.template_id: item for item in reference().templates_for(
            flow.interaction, kinds[flow.crosses[0]], flow.attributes["direction"])} if flow.crosses else {}
        raised = [item for item in all_threats if item.flow_ids == (flow.id,)]
        assert raised == [item for item in flow_only if item.flow_ids == (flow.id,)]
        assert sorted(item.template_id for item in raised) == sorted(selected)
        for threat in raised:
            template = selected[threat.template_id]
            assert threat.id == element_id("threat", {"template": template.template_id, "flow": flow.id})
            assert (threat.state, threat.stride, threat.title, threat.question, threat.obligations) == (
                ThreatState.CANDIDATE, template.stride, template.title, template.question, template.obligations)
            assert threat.element_ids == tuple(sorted((flow.source, flow.target)))
            assert threat.boundary_ids == flow.crosses and threat.related_controls == ()
            assert threat.precondition and threat.impact_summary
            assert json.loads(canonical(threat.crosswalk)) == {
                key: list(values) for key, values in reference().crosswalk_for(template.template_id).items()}
        expected += len(selected)
    assert len(flow_only) == expected and expected == 6 + 5 + 3  # receive, connect and argument templates
    element_threats = [item for item in all_threats if not item.flow_ids]
    assert element_threats and len(all_threats) == len(flow_only) + len(element_threats)
    assert [item.id for item in all_threats] == sorted(item.id for item in all_threats)
    assert gaps == () and all_gaps == ()


def test_candidate_threat_cites_the_flow_evidence() -> None:
    assembly = _assembly()
    threats, _ = enumerate_threats(assembly, reference(), LIMITS)

    flows = {flow.id: flow for flow in assembly.flows}
    elems = {elem.id: elem for elem in assembly.elements}
    assert threats
    for threat in threats:
        assert threat.evidence
        if threat.flow_ids:
            assert threat.evidence == flows[threat.flow_ids[0]].evidence
        else:
            assert len(threat.element_ids) == 1 and threat.element_ids[0] in elems
    receive = next(flow for flow in assembly.flows if flow.interaction is Interaction.NETWORK_RECEIVE)
    assert len(receive.evidence) == 2  # both receive sites are cited by each of its threats


def test_mitigation_state_is_never_absent() -> None:
    threats, _ = enumerate_threats(_assembly(), reference(), LIMITS)

    assert threats and all(item.mitigation == Mitigation(MitigationState.NOT_EXAMINED) for item in threats)
    published = {json.loads(canonical(item))["mitigation"]["state"] for item in threats}
    assert published == {"not_examined"}
    # The closed vocabulary covers corroborated states without ever claiming a control is "absent".
    assert "absent" not in {item.value for item in MitigationState}
    assert {item.value for item in MitigationState} == {
        "evidence_found",
        "partially_mitigated",
        "gap_identified",
        "not_found_in_evidence",
        "not_examined",
    }


def test_attacker_position_is_offered_as_candidates_only() -> None:
    assembly = _assembly()
    threats, _ = enumerate_threats(assembly, reference(), LIMITS)

    assert assembly.actors
    by_peer = {actor.external_entity: actor for actor in assembly.actors}
    for peer, actor in by_peer.items():
        offered = {position for threat in threats if peer in threat.element_ids
                   for position in threat.crosswalk["attacker_positions"]}
        assert set(actor.attacker_position_candidates) == offered and offered
    for record in (*assembly.flows, *assembly.elements, *assembly.entry_points, *threats):
        published = json.loads(canonical(record))
        assert "attacker_position" not in published and "attacker_positions" not in published
        assert "attacker_position" not in published.get("attributes", {})
    for flow in assembly.flows:
        assert set(flow.attributes) == {"direction", "site_count", "ownership"}


def test_flows_without_a_crossing_yield_no_threat() -> None:
    assembly = built(process("server"), site(Interaction.DATASTORE_QUERY, "server/db.c", 7),
                     site(Interaction.FILE_WRITE, "server/log.c", 2))

    assert len(assembly.flows) == 2 and all(flow.crosses == () for flow in assembly.flows)
    assert enumerate_threats(assembly, reference(), LIMITS) == ((), ())


def test_threat_limit_reached_is_a_truncated_gap() -> None:
    assembly = _assembly()
    full, _ = enumerate_threats(assembly, reference(), LIMITS)
    threats, gaps = enumerate_threats(assembly, reference(), Limits(max_threats=2))

    order = list(type(full[0].priority))
    kept = sorted(full, key=lambda item: (order.index(item.priority), item.id))[:2]
    assert list(threats) == sorted(kept, key=lambda item: item.id)
    (gap,) = gaps
    assert f"{len(full) - 2} were left out: " in str(gap)
    assert (gap["code"], gap["scope_id"], gap["unit_id"]) == (GapCode.TRUNCATED.value, "threats.max_threats",
                                                             "threats.enumerate")
    assert enumerate_threats(assembly, reference(), Limits(max_threats=len(full)))[1] == ()


def test_a_program_with_very_many_assets_does_not_repeat_them_all_in_each_threat() -> None:
    assembly = _assembly()
    (program, *_) = [e.id for e in assembly.elements if e.kind is ElementKind.PROCESS]
    secret = next(iter(assembly.assets))
    crowd = tuple(replace(secret, id=element_id("asset", {"n": number}), name=f"Record{number}", held_by=(program,),
                          asset_kind=AssetKind.APPLICATION_DATA, sensitivity=AssetSensitivity.INTERNAL)
                  for number in range(150))
    key = replace(secret, id=element_id("asset", {"n": "key"}), name="Signing key", held_by=(program,),
                  asset_kind=AssetKind.CREDENTIAL_SECRET, sensitivity=AssetSensitivity.RESTRICTED_SECRET)
    threats, _ = enumerate_threats(replace(assembly, assets=(*crowd, key)), reference(), LIMITS)

    listed = [threat for threat in threats if program in threat.element_ids]
    assert listed and all(len(threat.asset_ids) == 151 and threat.asset_ids[0] == key.id for threat in listed)

    # Only when the lists together do not fit are they cut, from the end, and the threat says so.
    small, _ = enumerate_threats(replace(assembly, assets=(*crowd, key)), reference(), Limits(max_core_bundle_kb=64))
    assert [threat.id for threat in small] == [threat.id for threat in threats]
    for whole, cut in zip(threats, small):
        assert cut.asset_ids == whole.asset_ids[:100] and cut.priority is whole.priority
        assert (len(whole.asset_ids) > 100) == ("lists the first 100" in str(cut.impact_summary))


def test_a_threat_names_the_assets_of_its_own_files_first_and_counts_them() -> None:
    assembly = _assembly()
    (program, *_) = [e.id for e in assembly.elements if e.kind is ElementKind.PROCESS]
    flow = next(item for item in assembly.flows if item.interaction is Interaction.NETWORK_RECEIVE)

    def asset(name: str, path: str, sensitivity: AssetSensitivity) -> Asset:
        found = cite(record("job_evidence_collection", "static_tool_observations", "tool_observation", f"ent:{name}",
                            at=span(path, 1)), Basis.OBSERVED_SYNTAX, "declarations.fixture")
        return Asset(element_id("asset", {"n": name}), name, (program,), Basis.OBSERVED_SYNTAX, (found,),
                     AssetKind.CREDENTIAL_SECRET, sensitivity)
    near = [asset("near internal", "server/net.c", AssetSensitivity.INTERNAL),
            asset("near secret", "server/net.c", AssetSensitivity.CONFIDENTIAL)]
    far = [asset(f"far {number}", "server/far.c", AssetSensitivity.CONFIDENTIAL) for number in range(12)]
    threats, _ = enumerate_threats(replace(assembly, assets=(*far, *near)), reference(), LIMITS)

    names = {item.id: item.name for item in (*near, *far)}
    threat = next(item for item in threats if item.flow_ids == (flow.id,) and item.template_id not in _SECRET_TEMPLATES)
    assert [names[item] for item in threat.asset_ids[:2]] == ["near secret", "near internal"]
    assert len(threat.asset_ids) == 14 and threat.relevant_asset_count == 2
    assert "Of the 14 assets held there, 2 are tied to" in str(threat.impact_summary)
    shown = shown_assets(plain(threat))
    assert shown[:2] == list(threat.asset_ids[:2]) and shown[-1] == "4 more of 14"


def _factors(threat: Threat) -> dict[PriorityFactorKind, tuple[int, str]]:
    return {item.factor: (item.points, item.reason) for item in threat.priority_factors}


def _captured(fact: Fact, scope: str) -> Fact:
    return replace(fact, attributes={**fact.attributes, "codeql_scope_ids": (scope,)})


def _ranked(*facts: Fact) -> dict[tuple[str, str], Threat]:
    """The threats by the name of their program and their template."""
    assembly = built(*facts)
    names = {item.id: item.name for item in assembly.elements if item.kind is ElementKind.PROCESS}
    return {(names[element], f"{threat.template_id}:{len(threat.flow_ids)}"): threat
            for threat in enumerate_threats(assembly, reference(), LIMITS)[0] for element in threat.element_ids
            if element in names}


def _score(threat: Threat) -> int:
    return sum(item.points for item in threat.priority_factors)


def test_code_that_receives_from_another_machine_ranks_above_local_code() -> None:
    facts = (_captured(process("server", unit="u-s", paths=("server/net.c",), roots=("server/",)), "scope-s"),
             _captured(process("local", unit="u-l", paths=("local/main.c",), roots=("local/",)), "scope-l"),
             site(Interaction.NETWORK_RECEIVE, "server/net.c", 4), site(Interaction.ARGUMENT_READ, "local/main.c", 5),
             # Third-party code is a trust boundary too, but nobody sends anything through it.
             site(Interaction.CODE_LOAD, "local/main.c", 6))
    ranked = _ranked(*facts)
    origin = PriorityFactorKind.INPUT_ORIGIN
    remote = [item for (name, key), item in ranked.items() if name == "server" and key.endswith(":1")]
    local = [item for (name, key), item in ranked.items() if name == "local"]
    assert remote and local
    assert {_factors(item)[origin][0] for item in remote} == {5} and {_factors(item)[origin][0] for item in local} == {1}
    assert all("local input only" in _factors(item)[origin][1] for item in local)
    shared = {key for name, key in ranked if name == "server"} & {key for name, key in ranked if name == "local"}
    assert shared and all(_score(ranked["server", key]) > _score(ranked["local", key]) for key in shared)


_NEAR = ("server/listener.cpp", "server/authenticate.cpp", "server/session.cpp")
_SPLITTING = (*_NEAR, "server/receiver.cpp", "server/generator.cpp", "server/checksum.cpp")


def _program_ranks(paths: tuple[str, ...], *sites: Fact) -> dict[str, dict[tuple[str, str], Threat]]:
    """The threats of one captured program by the kind of flow (or the part) and the template."""
    assembly = built(_captured(process("server", unit="u-s", paths=paths, roots=()), "scope-s"), *sites)
    parts = {item.id: item.name for item in assembly.elements if item.kind is ElementKind.PROCESS}
    flows = {item.id: item.interaction.value for item in assembly.flows}
    ranked: dict[str, dict[tuple[str, str], Threat]] = {"parts": {}, "flows": {}}
    for threat in enumerate_threats(assembly, reference(), LIMITS)[0]:
        if threat.flow_ids:
            ranked["flows"][flows[threat.flow_ids[0]], str(threat.template_id)] = threat
        elif threat.element_ids[0] in parts:
            ranked["parts"][parts[threat.element_ids[0]], str(threat.template_id)] = threat
    return ranked


def test_showing_a_program_in_parts_does_not_make_what_it_receives_local() -> None:
    kind = PriorityFactorKind.INPUT_ORIGIN
    sites = (site(Interaction.NETWORK_RECEIVE, "server/listener.cpp", 4),
             site(Interaction.PROCESS_SPAWN, "server/authenticate.cpp", 5))
    whole, split = _program_ranks(_NEAR, *sites), _program_ranks(_SPLITTING, *sites)
    assert len({name for name, _ in whole["parts"]}) == 1 and len({name for name, _ in split["parts"]}) == 2

    # A flow ranks the same however the model shows its program.
    assert whole["flows"].keys() == split["flows"].keys()
    for key, threat in split["flows"].items():
        assert threat.priority is whole["flows"][key].priority, key
        assert _factors(threat)[kind][0] == (5 if key[0] == "network_receive" else 2)

    # The part that receives the input stays above the part that shares a process with it.
    (ingress,) = {name for name, _ in split["parts"] if "Network Ingress" in name}
    (other,) = {name for name, _ in split["parts"]} - {ingress}
    points = {name: {_factors(item)[kind] for (part, _), item in split["parts"].items() if part == name}
              for name in (ingress, other)}
    assert points[ingress] == {(4, "receives input from another machine or another user")}
    ((shared, reason),) = points[other]
    assert shared == 3 and reason.startswith(f"{ingress}, another part of the same program, receives input")


def test_a_program_in_parts_without_remote_input_stays_local() -> None:
    kind = PriorityFactorKind.INPUT_ORIGIN
    split = _program_ranks(_SPLITTING, site(Interaction.ARGUMENT_READ, "server/listener.cpp", 4),
                           site(Interaction.PROCESS_SPAWN, "server/authenticate.cpp", 5))
    assert len({name for name, _ in split["parts"]}) == 2
    found = {_factors(item)[kind] for group in split.values() for item in group.values()}
    assert found == {(1, "takes local input only")}


def test_an_unknown_sender_of_one_part_is_unknown_for_the_others_too() -> None:
    kind = PriorityFactorKind.INPUT_ORIGIN
    split = _program_ranks(_SPLITTING, site(Interaction.ARGUMENT_READ, "server/listener.cpp", 4,
                                            source_class="remote (possible)"),
                           site(Interaction.PROCESS_SPAWN, "server/authenticate.cpp", 5))
    reasons = {_factors(item)[kind] for (name, _), item in split["parts"].items() if "Network Ingress" not in name}
    ((points, reason),) = reasons
    assert points == 2 and reason.startswith("unknown: for ") and "another part of the same program" in reason


def test_two_programs_of_the_same_name_do_not_share_what_one_of_them_receives() -> None:
    def program(unit: str, folder: str) -> Fact:
        return process("server", unit=unit, paths=tuple(path.replace("server/", folder) for path in _SPLITTING), roots=())
    assembly = built(program("u-a", "a/"), program("u-b", "b/"),
                     site(Interaction.NETWORK_RECEIVE, "a/listener.cpp", 4),
                     site(Interaction.PROCESS_SPAWN, "a/authenticate.cpp", 5),
                     site(Interaction.ARGUMENT_READ, "b/listener.cpp", 4),
                     site(Interaction.PROCESS_SPAWN, "b/authenticate.cpp", 5))
    files = {item.id: item.attributes["source_modules"][0][:2] for item in assembly.elements
             if item.kind is ElementKind.PROCESS}
    points = {(files[element], _factors(threat)[PriorityFactorKind.INPUT_ORIGIN][0])
              for threat in enumerate_threats(assembly, reference(), LIMITS)[0] for element in threat.element_ids
              if element in files}
    assert {value for folder, value in points if folder == "b/"} == {1}
    assert {value for folder, value in points if folder == "a/"} == {5, 4, 3, 2}


def test_a_sender_that_is_only_possibly_remote_is_unknown_not_local() -> None:
    def origin(source_class: str | None) -> tuple[int, str]:
        (threat, *_) = [item for (_, key), item in _ranked(
            process("tool"), site(Interaction.ARGUMENT_READ, "tool/main.c", 5, source_class=source_class),
        ).items() if key.endswith(":1")]
        return _factors(threat)[PriorityFactorKind.INPUT_ORIGIN]
    assert origin("remote")[0] == 5
    assert origin("remote (possible)")[0] == 2 and origin("remote (possible)")[1].startswith("unknown")
    assert origin(None)[0] == 1


_SERVER = _captured(process("server", unit="u-s", paths=("server/net.c",), roots=()), "scope-s")
_SERVER_SITE = site(Interaction.NETWORK_RECEIVE, "server/net.c", 4, unit="u-s")


def _tool(interaction: Interaction, **attributes: object) -> dict[tuple[str, str], Threat]:
    """The threats of a program that is only declared, next to a server whose build was captured."""
    fact = process("tool", unit="u-t", built=False, paths=("tool/main.c",), roots=())
    ranked = _ranked(_SERVER, replace(fact, attributes={**fact.attributes, **attributes}), _SERVER_SITE,
                     site(interaction, "tool/main.c", 4, unit="u-t"))
    return {key: item for key, item in ranked.items() if key[0] == "tool"}


def test_code_its_own_captured_build_leaves_out_ranks_lower_but_is_still_listed() -> None:
    kind = PriorityFactorKind.REVIEWED_BUILDS
    outside = _tool(Interaction.ARGUMENT_READ, codeql_scope_ids=("scope-t",), capture_match="absent")
    inside, tests = _tool(Interaction.ARGUMENT_READ, codeql_scope_ids=("scope-t",)), _tool(
        Interaction.ARGUMENT_READ, test_only=True)
    assert outside.keys() == inside.keys() == tests.keys() != set()
    for key, item in outside.items():
        assert _factors(item)[kind] == (-3, "not in the reviewed builds")
        assert _factors(tests[key])[kind] == (-3, "test code") and _factors(inside[key])[kind][0] == 0
        assert _score(item) == _score(inside[key]) - 3 == _score(tests[key])


@pytest.mark.parametrize("interaction, attributes, reason", [
    (Interaction.NETWORK_RECEIVE, {}, "no build of its own build unit was captured"),
    (Interaction.ARGUMENT_READ, {}, "no build of its own build unit was captured"),
    (Interaction.NETWORK_RECEIVE, {"codeql_scope_ids": ("scope-t",), "capture_match": "absent"}, "takes remote input"),
    (Interaction.NETWORK_CONNECT, {"codeql_scope_ids": ("scope-t",), "capture_match": "absent"},
     "contacts another machine"),
    (Interaction.ARGUMENT_READ, {"codeql_scope_ids": ("scope-t",), "capture_match": "other_language"}, "its language"),
    (Interaction.ARGUMENT_READ, {"codeql_scope_ids": ("scope-t",), "capture_match": "unconfirmed"}, "do not settle"),
], ids=["remote", "local", "absent-remote", "absent-outbound", "language", "unconfirmed"])
def test_a_program_no_build_is_known_to_leave_out_is_unknown_and_loses_nothing(
        interaction: Interaction, attributes: dict[str, object], reason: str) -> None:
    kind = PriorityFactorKind.REVIEWED_BUILDS
    found, inside = _tool(interaction, **attributes), _tool(interaction, codeql_scope_ids=("scope-t",))
    assert found.keys() == inside.keys() != set()
    for key, item in found.items():
        points, why = _factors(item)[kind]
        assert points == 0 and why.startswith("unknown: ") and reason in why
        assert _score(item) == _score(inside[key])


def test_a_test_program_that_contacts_another_machine_still_ranks_lower() -> None:
    found = _tool(Interaction.NETWORK_CONNECT, codeql_scope_ids=("scope-t",), capture_match="absent", test_only=True)
    assert {_factors(item)[PriorityFactorKind.REVIEWED_BUILDS] for item in found.values()} == {(-3, "test code")}


def _in_component(fact: Fact, component: str | None) -> Fact:
    return replace(fact, attributes={**fact.attributes, "component_id": component})


def _origins(ranked: dict[tuple[str, str], Threat], folder: str) -> set[tuple[int, str]]:
    return {_factors(item)[PriorityFactorKind.INPUT_ORIGIN] for (name, _), item in ranked.items()
            if name.startswith(f"{folder} (")}


@pytest.mark.parametrize("component", ["shop", None])
def test_a_folder_beside_one_that_receives_remote_input_is_unknown_not_local(component: str | None) -> None:
    def service(folder: str) -> dict[tuple[str, str], Threat]:
        return _ranked(*(_in_component(item, component) for item in (
            site(Interaction.HTTP_REQUEST_HANDLE, "api/views.py", 3, unit=None),
            site(Interaction.DATASTORE_QUERY, f"{folder}/orders.py", 5, unit=None),
            site(Interaction.DESERIALIZE, f"{folder}/orders.py", 9, unit=None))))
    split, together = service("models"), service("api")
    assert {points for points, _ in _origins(split, "models")} == {2}
    said = "in the same component and language" if component else "in the same language (no component is recorded for"
    assert all(why.startswith("unknown: no build says which program") and "api (" in why and said in why
               for _, why in _origins(split, "models"))
    flows = {(key, item.priority) for ranked in (together,) for (_, key), item in ranked.items() if item.flow_ids}
    apart = {(key, item.priority) for (_, key), item in split.items() if item.flow_ids}
    assert apart == flows != set()


def test_a_local_script_of_another_component_language_or_build_does_not_rise() -> None:
    view = _in_component(site(Interaction.HTTP_REQUEST_HANDLE, "api/views.py", 3, unit=None), "shop")
    def script(path: str, component: str) -> Fact:
        return _in_component(site(Interaction.PROCESS_SPAWN, path, 5, unit=None), component)
    seen = {(1, "only local input is seen in this code; no build says which program it belongs to")}
    assert _origins(_ranked(view, script("tools/pack.py", "tooling")), "tools") == seen
    assert _origins(_ranked(view, script("tools/pack.ps1", "shop")), "tools") == seen
    # A program with a build unit is known to be another one.
    built_api = _captured(process("api", unit="u-a", paths=("api/views.py",), roots=()), "scope-a")
    assert _origins(_ranked(built_api, view, script("tools/pack.py", "shop")), "tools") == seen


def test_a_program_whose_project_list_is_open_is_unknown_not_local() -> None:
    kind = PriorityFactorKind.INPUT_ORIGIN
    closed, open_ = _tool(Interaction.PROCESS_SPAWN), _tool(Interaction.PROCESS_SPAWN, project_list_open=True)
    assert closed.keys() == open_.keys() != set()
    assert {_factors(item)[kind] for item in closed.values()} == {(1, "takes local input only")}
    for item in open_.values():
        points, why = _factors(item)[kind]
        assert points == 2 and why.startswith("unknown: ") and "could be followed" in why
    received = _tool(Interaction.NETWORK_RECEIVE, project_list_open=True)
    assert 5 in {_factors(item)[kind][0] for item in received.values()}, "what is seen still counts"


def test_programs_with_an_unknown_build_state_are_a_named_gap() -> None:
    def gaps(*facts: Fact) -> list[str]:
        return [item["reason"] for item in built(*facts).gaps if item["scope_id"] == BUILD_STATE_SCOPE]
    tool = process("tool", unit="u-t", built=False, paths=("tool/main.c",), roots=())
    (reason,) = gaps(_SERVER, tool)
    assert reason.startswith("for 1 of 2 programs") and "1: no build of its own build unit was captured" in reason
    assert gaps(_SERVER) == [] == gaps(tool), "without any captured build there is nothing to compare with"


def test_an_unrelated_native_build_does_not_lower_the_folders_of_a_script_service() -> None:
    sites = (site(Interaction.HTTP_REQUEST_HANDLE, "api/views.py", 3, unit=None),
             site(Interaction.DATASTORE_QUERY, "models/orders.py", 5, unit=None),
             site(Interaction.DESERIALIZE, "models/orders.py", 9, unit=None))
    alone, beside = _ranked(*sites), _ranked(_SERVER, *sites)
    kind = PriorityFactorKind.REVIEWED_BUILDS
    assert alone and any("models" in name for name, _ in alone)
    for key, item in alone.items():
        assert beside[key].priority is item.priority
        assert _factors(beside[key])[kind] == (0, "unknown: no build unit is recorded for it")


def test_each_threat_records_the_factors_that_set_its_priority() -> None:
    threats, _ = enumerate_threats(_with_key(_assembly(), "server/net.c"), reference(), LIMITS)
    for threat in threats:
        score = _score(threat)
        assert threat.priority is (
            ThreatPriority.PRIORITY_1_IMMEDIATE if score >= 6 else ThreatPriority.PRIORITY_2_ELEVATED if score >= 4
            else ThreatPriority.PRIORITY_3_STANDARD if score >= 2 else ThreatPriority.PRIORITY_4_BACKGROUND)
        assert {PriorityFactorKind.INPUT_ORIGIN, PriorityFactorKind.REVIEWED_BUILDS} <= _factors(threat).keys()


def _with_key(assembly: Assembly, path: str) -> Assembly:
    """The assembly with a signing key at ``path``, held by its program."""
    (program,) = [e.id for e in assembly.elements if e.kind is ElementKind.PROCESS]
    found = cite(record("job_evidence_collection", "static_tool_observations", "tool_observation", "ent:key",
                        at=span(path, 1)), Basis.OBSERVED_SYNTAX, "declarations.fixture")
    key = Asset(element_id("asset", {"n": "key"}), "Signing key", (program,), Basis.OBSERVED_SYNTAX, (found,),
                AssetKind.CREDENTIAL_SECRET, AssetSensitivity.RESTRICTED_SECRET)
    return replace(assembly, assets=(key,))


def _raised_by(assembly: Assembly, path: str) -> set[str]:
    """Templates of the threats that rank higher when the program holds a key at ``path``."""
    before = {t.id: _score(t) for t in enumerate_threats(replace(assembly, assets=()), reference(), LIMITS)[0]}
    after = enumerate_threats(_with_key(assembly, path), reference(), LIMITS)[0]
    return {str(threat.template_id) for threat in after if _score(threat) > before[threat.id]}


def test_a_secret_raises_only_threats_about_secrets_and_threats_in_its_own_file() -> None:
    assembly = _assembly()
    by_flow = {flow.id: flow.interaction for flow in assembly.flows}
    receive = {str(threat.template_id) for threat in enumerate_threats(assembly, reference(), LIMITS)[0]
               if threat.flow_ids and by_flow[threat.flow_ids[0]] is Interaction.NETWORK_RECEIVE}

    assert _raised_by(assembly, "server/keys.c") == {"argument-secret-exposure"}
    assert _raised_by(assembly, "server/net.c") == {"argument-secret-exposure", *receive}
    assert _raised_by(assembly, "server\\net.c") == _raised_by(assembly, "server/net.c")


def test_a_file_beyond_the_listed_evidence_still_ties_a_secret_to_a_flow() -> None:
    limits = Limits(max_evidence_refs_per_element=1)
    assembly = built(process("server"), site(Interaction.NETWORK_RECEIVE, "server/a.c", 1),
                     site(Interaction.NETWORK_RECEIVE, "server/b.c", 2), limits=limits)
    (flow,) = assembly.flows
    assert len(flow.evidence) == 1 and assembly.evidence_files[flow.id] == ("server/a.c", "server/b.c")

    assert _raised_by(assembly, "server/a.c") == _raised_by(assembly, "server/b.c") != set()


def test_threats_on_a_secret_read_stay_at_the_top() -> None:
    assembly = built(process("server"), site(Interaction.SECRET_READ, "server/keys.c", 5),
                     site(Interaction.NETWORK_RECEIVE, "server/net.c", 40))
    reads = {flow.id for flow in assembly.flows if flow.interaction is Interaction.SECRET_READ}
    threats, _ = enumerate_threats(assembly, reference(), LIMITS)

    top = {threat.id for threat in threats if threat.priority is ThreatPriority.PRIORITY_1_IMMEDIATE}
    on_reads = {threat.id for threat in threats if reads & set(threat.flow_ids)}
    assert on_reads and on_reads <= top
    # The rest of the top is about the received input, or about the store the secret is read from.
    others = [_factors(threat) for threat in threats if threat.id in top - on_reads]
    assert all(found[PriorityFactorKind.INPUT_ORIGIN][0] >= 4 or PriorityFactorKind.ASSET in found for found in others)


def test_the_templates_about_secrets_are_in_the_catalog() -> None:
    assert _SECRET_TEMPLATES <= {template.template_id for template in (*reference().templates, *reference().element_templates)}


def _mitigation_fact(
    name: str,
    *,
    basis: Basis = Basis.VERIFIED_SEMANTIC,
    state_hint: str = "evidence_found",
    path: str = "server/guard.py",
    **attributes: object,
) -> Fact:
    ev = cite(
        record("job_code_graph_index", "code_graph_facts", "guard", f"ent:mit:{name}", at=span(path, 10)),
        basis,
        "mitigation.fixture",
    )
    attrs = {"state_hint": state_hint, "path": path, **attributes}
    return Fact(FactKind.MITIGATION_HINT, {"name": name}, name, basis, (ev,), attrs)


def test_new_interactions_and_element_stride_templates_enumerate_cleanly() -> None:
    srv = process("api", roots=("api/",))
    db = hint_fact(FactKind.DATA_STORE, "orders-db", basis=Basis.OBSERVED_SYNTAX, store_type="sql", path="api/db.py")
    assembly = built(
        srv,
        db,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/http.py", 10),
        site(Interaction.RPC_HANDLE, "api/rpc.py", 20),
        site(Interaction.NETWORK_SEND, "api/egress.py", 30),
        site(Interaction.AUTH_VERIFY, "api/auth.py", 40),
        site(Interaction.SECRET_READ, "api/secret.py", 50),
        site(Interaction.DESERIALIZE, "api/serde.py", 60),
        site(Interaction.DATASTORE_QUERY, "api/db.py", 70),
        site(Interaction.FILE_WRITE, "api/audit.py", 80),
    )

    with_elements, _ = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=True)
    flow_only, _ = enumerate_threats(assembly, reference(), LIMITS, emit_element_stride_threats=False)

    flow_template_ids = {t.template_id for t in flow_only}
    assert {
        "http-request-caller-identity",
        "rpc-caller-authentication",
        "network-send-confidentiality",
        "auth-verify-credential-spoofing",
        "secret-read-material-disclosure",
        "deserialize-gadget-execution",
    } <= flow_template_ids

    elem_threats = [t for t in with_elements if not t.flow_ids]
    elem_template_ids = {t.template_id for t in elem_threats}
    assert {
        "process-identity-spoofing",
        "process-boundary-elevation",
        "datastore-at-rest-confidentiality",
        "datastore-query-parameterization",
        "file-write-path-and-content",
        "external-entity-actor-repudiation",
    } <= elem_template_ids
    for et in elem_threats:
        assert et.id == element_id("threat", {"element": et.element_ids[0], "template": et.template_id})
        assert et.boundary_ids


def test_permission_question_is_not_mitigated_by_a_nearby_guard_and_advisory() -> None:
    assembly = _assembly()
    guard = _mitigation_fact("unrelated-guard", path="server/unrelated.c", control_id="V8.2.1")
    advisory = _mitigation_fact("dependency-advisory", path="server/deps.json", state_hint="gap_identified",
                                mitigation_kind="dependency_hygiene")
    bound = bind_boundary_controls(assembly, (guard, advisory), LIMITS)
    flow = next(f for f in bound.flows if f.interaction is Interaction.NETWORK_RECEIVE)
    threats, _ = enumerate_threats(bound, reference(), LIMITS, mitigation_facts=(guard, advisory))
    permission = next(t for t in threats if t.template_id == "receive-operation-permission")
    assert permission.flow_ids == (flow.id,)
    assert {row["control_id"] for row in flow.attributes["boundary_controls"]} == {"V8.2.1", "dependency_hygiene"}
    assert all(row["state"] == "context_only" for row in flow.attributes["boundary_controls"])
    assert not set(flow.evidence).intersection((*guard.evidence, *advisory.evidence))
    assert not permission.mitigation.evidence and not permission.related_controls
    assert permission.control_assessments and any(a.expected.requirement_id == "V8.2.1" for a in permission.control_assessments)
    for assessment in permission.control_assessments:
        assert assessment.state is ControlAssessmentState.CANNOT_VERIFY and not assessment.evidence_refs
        assert assessment.missing_fact and assessment.supplier_role and assessment.established is None


def test_only_an_admitted_path_and_its_bounding_guard_establish_partial_support() -> None:
    def graph(kind, identity, result, line):
        return record("job_code_graph_index", "code_graph_facts", kind, identity, {
            "family": kind, "producer": {"name": "codeql-export"}, "exact": True, "coverage_status": "complete",
            "admissibility": {"direct_eligible": True}, "cross_check": {"state": "agree"},
            "scope": {"scope_id": "native", "build_unit_id": "unit-a"}, "result": result,
        }, at=span("server/net.c", line))

    sink = {"sink_site": "sink:dispatch", "sink_class": "memory_write"}
    path = graph("dataflow_path", "path:receive", {
        "source": {"entry_point": "entry:receive", "source_class": "remote"}, "sink": sink,
        "guards": ["guard:size"]}, 20)
    entry = graph("entry_point", "entry:receive", {
        "source_class": "remote", "api_or_parameter": {"api": "recv"}}, 6)
    guard = graph("guard_fact", "guard:size", {
        "sink": sink, "guard_state": "dominating", "polarity": "true_branch", "constrains_sink_operand": True,
        "destination": {"object_bytes": 16}, "comparison": {"operator": "<=", "operands": [
            {"role": "lhs", "kind": "variable"}, {"role": "rhs", "kind": "constant", "value": 16}]}}, 14)
    facts = interactions(FakeEvidenceView().add(entry, path, guard), reference(), LIMITS).facts
    assembly = built(process("server"), *facts)
    hints = tuple(f for f in facts if f.kind is FactKind.MITIGATION_HINT)
    bound = bind_boundary_controls(assembly, hints, LIMITS)
    threats, _ = enumerate_threats(bound, reference(), LIMITS, mitigation_facts=hints)
    length = next(t for t in threats if t.template_id == "receive-length-and-index-checks")
    supported, = (a for a in length.control_assessments if a.state is ControlAssessmentState.PARTIALLY_SUPPORTED)
    assert (supported.expected.requirement_id, supported.expected.failure_mode) == ("V1.4.1", "FM-BUFFER-WRITE")
    assert "16-byte destination" in supported.established and "lower bounds" in supported.missing_fact
    assert {e.entity_id for e in length.mitigation.evidence} == {"entry:receive", "path:receive", "guard:size"}
    assert not next(t for t in threats if t.template_id == "receive-operation-permission").mitigation.evidence
    _, surviving, gaps = resolve_citations(bound, threats, lambda ev: ev.entity_id != "guard:size")
    changed = next(t for t in surviving if t.id == length.id)
    assert gaps and not changed.mitigation.evidence
    assert all(a.state is ControlAssessmentState.CANNOT_VERIFY and not a.established for a in changed.control_assessments)
    capped, _ = enumerate_threats(bound, reference(), replace(LIMITS, max_mitigation_refs_per_threat=1),
                                  mitigation_facts=hints)
    capped_length = next(t for t in capped if t.id == length.id)
    assert not capped_length.mitigation.evidence
    assert capped_length.control_assessments[0].supplier_role == "Review operator"


def test_unmapped_control_requires_evidence_without_inventing_a_requirement() -> None:
    threats, _ = enumerate_threats(_assembly(), reference(), LIMITS)
    peer = next(t for t in threats if t.template_id == "receive-peer-identity")
    (assessment,) = peer.control_assessments
    assert assessment.expected is None and assessment.unmapped_reason
    assert assessment.state is ControlAssessmentState.CANNOT_VERIFY
    assert assessment.supplier_role and assessment.missing_fact and not assessment.evidence_refs


def test_independently_assessed_route_supports_function_permission_not_object_ownership() -> None:
    subject_id = "d" * 64
    identity = "ASVS:5.0.0:V8.2.1"
    locator = {"path": "api/orders.py", "kind": "source", "file_sha256": "f" * 64,
               "lines": [12, 12], "columns": [1, 18]}
    obligation = {
        "control_identity": identity, "supported": True, "subject_id": subject_id, "obligation_id": "row:" + subject_id,
        "procedure": {"recognizer": "python_http_operation/1"}, "subject": {
            "name": "GET /orders -> orders", "subject_id": subject_id, "locator": locator,
            "operation": {"locator": {**locator, "lines": [13, 16]}},
            "scope": {"target_snapshot": "target", "component_id": "api", "build_unit_id": "unit-a"}},
    }
    verdict = {"obligation": obligation, "outcome": "satisfied", "supporting": [{"source_identity": "orders"}],
               "citation_checks": [{"resolution": "resolved", "subject_binding": True}]}
    row = {"row_id": "row", "control_identity": identity, "control_status": "satisfied",
           "target_snapshot": "target", "component_id": "api", "assessment_mode": "assessment",
           "obligations": [{**verdict, "final_outcome": "satisfied", "disposition": "independently_assessed",
                            "independent_assessment": verdict}]}
    view = FakeEvidenceView().add_owasp("control-result", replace(record(
        "job_owasp_control_assessment", "owasp_workbench", "owasp_control-result", "index/controls.json", row),
        artifact_pointer="/records/0"))
    facts = extract_declarations(view, reference(), LIMITS).facts
    assembly = built(process("server"), site(Interaction.NETWORK_RECEIVE, "api/socket.c", 22), *facts)
    threats, _ = enumerate_threats(assembly, reference(), LIMITS, mitigation_facts=facts)
    route = next(t for t in threats if t.template_id == "http-request-authorization-check")
    function, obj = route.control_assessments
    assert function.expected.requirement_id == "V8.2.1" and function.state is ControlAssessmentState.PARTIALLY_SUPPORTED
    assert subject_id in function.established and function.evidence_refs
    assert obj.expected.requirement_id == "V8.2.2" and obj.state is ControlAssessmentState.CANNOT_VERIFY
    receive = next(t for t in threats if t.template_id == "receive-operation-permission")
    assert all(a.state is ControlAssessmentState.CANNOT_VERIFY for a in receive.control_assessments)


def test_priority_scoring_rich_linkages_and_end_to_end_document_validation() -> None:
    srv = process("api", roots=("api/",))
    db = hint_fact(FactKind.DATA_STORE, "vault-db", basis=Basis.OBSERVED_SYNTAX, store_type="secret", path="api/vault.py")
    raw = built(
        srv,
        db,
        site(Interaction.HTTP_REQUEST_HANDLE, "api/http.py", 12),
        site(Interaction.AUTH_VERIFY, "api/auth.py", 24),
        site(Interaction.SECRET_READ, "api/vault.py", 36),
        site(Interaction.DESERIALIZE, "api/serde.py", 48),
        site(Interaction.ARGUMENT_READ, "api/cli.py", 5),
    )
    decomposed = assign_pieces(raw, reference(), LIMITS)

    hints = (
        _mitigation_fact(
            "deser-gap",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="gap_identified",
            path="api/serde.py",
            interaction_hints=["deserialize"],
        ),
        _mitigation_fact(
            "cli-hardened",
            basis=Basis.VERIFIED_SEMANTIC,
            state_hint="evidence_found",
            path="api/cli.py",
            interaction_hints=["argument_read"],
        ),
    )
    threats, threat_gaps = enumerate_threats(decomposed, reference(), LIMITS, mitigation_facts=hints)
    linked_asm, linked_threats, link_gaps = link_piece_threats(decomposed, threats, LIMITS)

    without_hints, _ = enumerate_threats(decomposed, reference(), LIMITS)
    assert {t.id: t.priority for t in linked_threats} == {t.id: t.priority for t in without_hints}
    assert len({t.priority for t in linked_threats}) > 1
    assert any(t.asset_ids for t in linked_threats)
    assert any(t.role_ids for t in linked_threats)
    assert any(t.assumption_ids for t in linked_threats)
    assert all(t.piece_ids for t in linked_threats)
    assert all(t.precondition and t.impact_summary for t in linked_threats)

    origin = Origin("run-threats", "attempt-1", "snap-1", dict(reference().sha256s))
    docs = build_documents(
        origin, linked_asm, linked_threats, (), [*linked_asm.gaps, *threat_gaps, *link_gaps],
    )
    validate_documents(plain(docs.dfd), plain(docs.threat_model), plain(docs.evidence), plain(docs.result))


_SERVER_FILES = ("server/net.c", "server/rpc.c", "server/other.c")


def _failure(path: str = "server/net.c", start: int = 30, end: int = 60, **more: object) -> dict:
    return {"obligation_id": f"{path}:{start}", "path": path, "start_line": start, "end_line": end,
            "function": "dispatch", "mechanisms": ["no size limit"], **more}


def _gap_row(*failures: dict, requirement: str = "V15.2.2", component: str = "component:net", number: int = 1,
             **more: object) -> dict:
    return {"gap_id": f"owasp-gap:{number}", "component_id": component, "control_identity": f"ASVS:5.0.0:{requirement}",
            "asvs_id": requirement, "verdict": "not_satisfied", "verification_status": "independently_assessed",
            "subject_spans": [{"path": "server/net.c", "start_line": 40}],
            **({"failures": list(failures)} if failures else {}), **more}


def _gap_facts(*rows: dict) -> tuple[Fact, ...]:
    """The facts of an ``owasp-control-gaps.json`` with these rows, read the way the job reads it."""
    path = "jobs/job_owasp_control_assessment/default/current/out/owasp_control_gaps/owasp-control-gaps.json"
    payload = IndexEvidenceView._normalize_owasp_control_gaps_payload(
        {"schema": "appsec-review/owasp-control-gap/1", "control_gaps": list(rows)})
    view = FakeEvidenceView().add_artifact(EvidenceRecord(
        path, "owasp_control_gaps", "owasp-control-gaps.json", payload,
        Publication("job_owasp_control_assessment", "owasp_control_gaps", None, None, "a" * 64)))
    facts = extract_declarations(view, reference(), LIMITS).facts
    return tuple(fact for fact in facts if fact.kind is FactKind.MITIGATION_HINT)


def _answer(path: str = "server/net.c", start: int = 30, end: int = 60, *, requirement: str = "V15.2.2",
            component: str = "component:net", outcome: str = "satisfied", review: dict | None = None,
            subject: dict | None = None, **more: object) -> dict:
    """One answered question about a function, as a control-result row holds it."""
    question = {"control_identity": f"ASVS:5.0.0:{requirement}", "supported": True, "subject_id": f"{path}:{start}",
                "obligation_id": f"{component}:{requirement}:{path}:{start}", "subject": {
                    "source_subject": {"kind": "function", "name": "dispatch", "complete": True, **(subject or {})},
                    "locator": {"kind": "source", "path": path, "lines": [start, end]},
                    "scope": {"component_id": component}}}
    verdict = {"obligation": question, "outcome": outcome, "supporting": [{"source_identity": "code"}],
               "citation_checks": [{"resolution": "resolved", "subject_binding": True}]}
    return {**verdict, "final_outcome": outcome, "disposition": "independently_assessed",
            "independent_assessment": {**verdict, **(review or {})}, **more}


def _result_view(*answers: dict) -> FakeEvidenceView:
    """One control-result row for each answer, or for all of them when they share the control."""
    rows: dict[tuple[str, str], list[dict]] = {}
    for answer in answers:
        question = answer["obligation"]
        rows.setdefault((question["subject"]["scope"]["component_id"], question["control_identity"]), []).append(answer)
    view = FakeEvidenceView()
    for number, ((component, control), found) in enumerate(rows.items()):
        view.add_owasp("control-result", replace(record(
            "job_owasp_control_assessment", "owasp_workbench", "owasp_control-result", "index/controls.json", {
                "row_id": f"row-{number}", "control_identity": control, "control_status": "cannot_verify",
                "target_snapshot": "target", "component_id": component, "assessment_mode": "assessment",
                "obligations": found}), artifact_pointer=f"/records/{number}"))
    return view


def _result_facts(*answers: dict) -> tuple[Fact, ...]:
    facts = extract_declarations(_result_view(*answers), reference(), LIMITS).facts
    return tuple(fact for fact in facts if fact.kind is FactKind.MITIGATION_HINT)


def _raised(rows: Sequence[dict], *facts: Fact, limits: Limits = LIMITS,
            answers: Sequence[dict] = ()) -> tuple[Assembly, Mapping[str, Threat]]:
    """The model of the facts and its threats by id, with the control failures in ``rows``."""
    hints = (*_gap_facts(*rows), *(_result_facts(*answers) if answers else ()))
    assembly = built(*(facts or (
        process("server", paths=_SERVER_FILES), site(Interaction.NETWORK_RECEIVE, "server/net.c", 40),
        site(Interaction.NETWORK_RECEIVE, "server/net.c", 90), site(Interaction.RPC_HANDLE, "server/rpc.c", 12),
        site(Interaction.FILE_WRITE, "server/net.c", 50))), *hints, limits=limits)
    assembly = bind_boundary_controls(assembly, hints, limits)
    threats, _ = enumerate_threats(assembly, reference(), limits, mitigation_facts=hints)
    return assembly, {item.id: item for item in threats}


def test_a_verified_failure_raises_and_is_cited_by_the_threat_about_its_function() -> None:
    # The second row is the same function under another component, as a file of two components gives.
    assembly, threats = _raised([_gap_row(_failure()), _gap_row(_failure(), component="component:b", number=2)])
    _, before = _raised([])
    assert threats.keys() == before.keys()
    raised, = (item for item in threats.values() if item.mitigation.state is MitigationState.GAP_IDENTIFIED)
    # The template of the process itself expects the same control, but names no place of its own.
    assert "process-compute-exhaustion" in {item.template_id for item in threats.values()}
    assert raised.template_id == "receive-resource-exhaustion" and raised.flow_ids
    assert _score(raised) == _score(before[raised.id]) + 2 and raised.priority < before[raised.id].priority
    factor, = (item for item in raised.priority_factors if item.factor is PriorityFactorKind.MITIGATION)
    assert factor.reason == "verified control failure: ASVS:5.0.0:V15.2.2 in dispatch at server/net.c:30"
    citation, = raised.mitigation.evidence
    assert (citation.publication.job, citation.locator) in {
        ("job_owasp_control_assessment", "owasp-gap:1"), ("job_owasp_control_assessment", "owasp-gap:2")}
    row, = (item for item in raised.control_assessments if item.expected.requirement_id == "V15.2.2")
    assert row.state is ControlAssessmentState.CANNOT_VERIFY and "server/net.c:30" in row.missing_fact
    for item in threats.values():
        if item.id != raised.id:
            assert (item.priority, item.priority_factors, item.mitigation.evidence) == (
                before[item.id].priority, before[item.id].priority_factors, ())

    docs = build_documents(Origin("run-threats", "attempt-1", "snap-1", dict(reference().sha256s)),
                           assembly, tuple(threats.values()), (), [])
    validate_documents(plain(docs.dfd), plain(docs.threat_model), plain(docs.evidence), plain(docs.result))
    unfounded = plain(docs.threat_model)
    changed = next(item for item in unfounded["threats"] if item["id"] == raised.id)
    changed["mitigation"] = {"state": "gap_identified", "evidence": []}
    with pytest.raises(ValueError):
        validate_documents(plain(docs.dfd), unfounded, plain(docs.evidence), plain(docs.result))


@pytest.mark.parametrize("row", [
    pytest.param(_gap_row(_failure(start=100, end=140)), id="another-function"),
    pytest.param(_gap_row(_failure("server/other.c")), id="another-file"),
    pytest.param(_gap_row(_failure(), requirement="V16.5.3"), id="another-control"),
    pytest.param(_gap_row(_failure(), control_identity="ASVS:4.0.3:V15.2.2"), id="another-release"),
    pytest.param(_gap_row(_failure(), component="component:other"), id="another-component"),
    pytest.param(_gap_row(), id="no-function-named"),
    pytest.param(_gap_row(_failure(untrusted_input="not_shown")), id="input-not-shown"),
    pytest.param(_gap_row(_failure(untrusted_input="not_shown"), _failure("server/other.c")), id="other-place-shown"),
    pytest.param(_gap_row(_failure(), verification_status="dissent"), id="not-agreed"),
])
def test_a_failure_elsewhere_raises_no_threat(row: dict) -> None:
    facts = (_in_component(process("server", paths=_SERVER_FILES), "component:net"),
             site(Interaction.NETWORK_RECEIVE, "server/net.c", 40), site(Interaction.RPC_HANDLE, "server/rpc.c", 12))
    _, before = _raised([], *facts)
    _, threats = _raised([row], *facts)
    assert {key: (item.priority, item.priority_factors) for key, item in threats.items()} == {
        key: (item.priority, item.priority_factors) for key, item in before.items()}
    assert not any(item.mitigation.evidence for item in threats.values())
    _, matching = _raised([_gap_row(_failure())], *facts)
    assert any(item.mitigation.evidence for item in matching.values())


def test_a_failed_function_is_found_beyond_the_evidence_a_flow_may_cite() -> None:
    limits = replace(LIMITS, max_evidence_refs_per_element=3)
    facts = (process("server", paths=_SERVER_FILES),
             *(site(Interaction.NETWORK_RECEIVE, "server/net.c", line) for line in range(10, 400, 10)))
    for line in range(10, 400, 60):
        assembly, threats = _raised([_gap_row(_failure(start=line, end=line + 5))], *facts, limits=limits)
        assert all(len(flow.evidence) <= 3 for flow in assembly.flows)
        assert [item.template_id for item in threats.values()
                if item.mitigation.state is MitigationState.GAP_IDENTIFIED] == ["receive-resource-exhaustion"]


def test_a_missing_object_check_in_a_message_handler_concerns_the_operations_a_sender_can_trigger() -> None:
    """Handlers of received messages are asked V8.2.2 as well, so its answers belong to this threat only."""
    _, before = _raised([])
    _, failed = _raised([_gap_row(_failure(), requirement="V8.2.2")])
    _, checked = _raised([], answers=[_answer(requirement="V8.2.2")])
    for threats, state, points in ((failed, MitigationState.GAP_IDENTIFIED, 2),
                                   (checked, MitigationState.PARTIALLY_MITIGATED, 0)):
        concerned, = (item for item in threats.values() if item.mitigation.evidence)
        assert (concerned.template_id, concerned.mitigation.state) == ("receive-operation-permission", state)
        assert _score(concerned) == _score(before[concerned.id]) + points


def test_a_failure_whose_citation_is_lost_gives_no_points() -> None:
    assembly, threats = _raised([_gap_row(_failure())])
    _, before = _raised([])
    raised, = (item for item in threats.values() if item.mitigation.evidence)
    _, kept, gaps = resolve_citations(assembly, tuple(threats.values()),
                                      lambda ev: ev.publication.job != "job_owasp_control_assessment")
    found = next(item for item in kept if item.id == raised.id)
    assert (found.priority, found.priority_factors) == (before[raised.id].priority, before[raised.id].priority_factors)
    assert found.mitigation.state is MitigationState.NOT_FOUND_IN_EVIDENCE and not found.mitigation.evidence
    assert found.control_assessments == before[raised.id].control_assessments
    assert raised.id in {gap["scope_id"] for gap in gaps}


def test_a_satisfied_control_is_shown_with_its_place_and_lowers_no_threat() -> None:
    # The same function under a second component is one place, not two.
    assembly, threats = _raised([], answers=[_answer(), _answer(component="component:b")])
    _, before = _raised([])
    assert {key: (item.priority, item.priority_factors) for key, item in threats.items()} == {
        key: (item.priority, item.priority_factors) for key, item in before.items()}
    shown, = (item for item in threats.values() if item.mitigation.evidence)
    assert shown.template_id == "receive-resource-exhaustion"
    row, = (item for item in shown.control_assessments if item.expected.requirement_id == "V15.2.2")
    assert row.state is ControlAssessmentState.PARTIALLY_SUPPORTED
    assert row.established.count("ASVS:5.0.0:V15.2.2 in dispatch at server/net.c:30") == 1
    assert "Only for the named code, not for the threat" in row.established and "every other operation" in row.missing_fact
    proof, = (item for item in shown.mitigation.evidence if item.rule == "owasp.reviewed_function")
    assert proof.locator in {"/records/0/obligations/0/final_outcome", "/records/1/obligations/0/final_outcome"}
    assert {item.ref for item in shown.mitigation.evidence} == set(row.evidence_refs)

    docs = build_documents(Origin("run-threats", "attempt-1", "snap-1", dict(reference().sha256s)),
                           assembly, tuple(threats.values()), (), [])
    model = plain(docs.threat_model)
    validate_documents(plain(docs.dfd), model, plain(docs.evidence), plain(docs.result))
    assert "Only for the named code, not for the threat" in str(_stride_catalog_rows(
        item for item in model["threats"] if item["id"] == shown.id))


@pytest.mark.parametrize("answers", [
    pytest.param([_answer(start=100, end=140)], id="another-function"),
    pytest.param([_answer(final_outcome="depends_on_switch", disposition="depends_on_switch")], id="only-as-shipped"),
    pytest.param([_answer("server/other.c")], id="another-file"),
    pytest.param([_answer(requirement="V16.5.3")], id="another-control"),
    pytest.param([_answer(component="component:other")], id="another-component"),
    pytest.param([_answer(outcome="not_applicable")], id="not-applicable"),
    pytest.param([_answer(disposition="pending")], id="not-reviewed"),
    pytest.param([_answer(review={"outcome": "not_satisfied"})], id="reviewer-disagrees"),
    pytest.param([_answer(review={"gaps": ["a caller is not visible"]})], id="reviewer-names-a-gap"),
    pytest.param([_answer(contradictory=[{"source_identity": "code"}])], id="contradicted"),
    pytest.param([_answer(supporting=[])], id="nothing-cited"),
    pytest.param([_answer(subject={"complete": False})], id="function-cut-off"),
    pytest.param([_answer(), _answer(outcome="cannot_verify", disposition="pending")], id="second-question-open"),
    pytest.param([_answer(), _answer(outcome="cannot_verify", component="component:b")], id="open-for-another-component"),
    pytest.param([_answer(), _answer(outcome="not_satisfied", component="component:b")], id="failed-without-a-gap-row"),
    pytest.param([_answer(outcome="cannot_verify", component="component:b"), _answer()], id="open-row-comes-first"),
])
def test_an_answer_that_is_open_or_about_other_code_is_not_shown(answers: Sequence[dict]) -> None:
    facts = (_in_component(process("server", paths=_SERVER_FILES), "component:net"),
             site(Interaction.NETWORK_RECEIVE, "server/net.c", 40), site(Interaction.RPC_HANDLE, "server/rpc.c", 12))
    _, threats = _raised([], *facts, answers=answers)
    assert not any(item.mitigation.evidence for item in threats.values())
    _, matching = _raised([], *facts, answers=[_answer()])
    assert any(item.mitigation.evidence for item in matching.values())


def test_a_failure_wins_over_a_satisfied_answer() -> None:
    _, same = _raised([_gap_row(_failure())], answers=[_answer(component="component:b")])
    raised, = (item for item in same.values() if item.mitigation.evidence)
    assert raised.mitigation.state is MitigationState.GAP_IDENTIFIED
    assert not any(row.evidence_refs for row in raised.control_assessments)

    assembly, beside = _raised([_gap_row(_failure())], answers=[_answer(start=80, end=95)])
    both, = (item for item in beside.values() if item.mitigation.evidence)
    assert both.mitigation.state is MitigationState.GAP_IDENTIFIED and both.priority_factors == raised.priority_factors
    row, = (item for item in both.control_assessments if item.expected.requirement_id == "V15.2.2")
    assert "server/net.c:80" in row.established and "server/net.c:30" in row.missing_fact
    docs = build_documents(Origin("run-threats", "attempt-1", "snap-1", dict(reference().sha256s)),
                           assembly, tuple(beside.values()), (), [])
    validate_documents(plain(docs.dfd), plain(docs.threat_model), plain(docs.evidence), plain(docs.result))


def test_satisfied_answers_never_push_a_failed_function_out_of_the_cited_evidence() -> None:
    limits = replace(LIMITS, max_evidence_refs_per_element=3)
    facts = (process("server", paths=_SERVER_FILES),
             *(site(Interaction.NETWORK_RECEIVE, "server/net.c", line) for line in range(10, 400, 10)))
    answers = [_answer(start=line, end=line + 5) for line in range(10, 390, 10)]
    assembly, threats = _raised([_gap_row(_failure(start=390, end=395))], *facts, limits=limits, answers=answers)
    assert all(len(flow.evidence) <= 3 for flow in assembly.flows)
    raised, = (item for item in threats.values() if item.mitigation.state is MitigationState.GAP_IDENTIFIED)
    assert any(row.evidence_refs for row in raised.control_assessments)


def test_control_results_do_not_change_the_pieces_of_a_program() -> None:
    limits = replace(LIMITS, max_evidence_refs_per_element=3)
    facts = (process("server", paths=("server/net.c", "server/database.c")),
             *(site(Interaction.NETWORK_RECEIVE, "server/net.c", line) for line in (10, 20, 30)),
             *(site(Interaction.NETWORK_RECEIVE, "server/database.c", line) for line in range(10, 610, 10)))
    rows = [_gap_row(*(_failure(start=line, end=line + 5) for line in (10, 20, 30)))]
    pieces, cited = [], []
    for found in ([], rows):
        assembly, _ = _raised(found, *facts, limits=limits)
        cited.append({item.locator.split(":")[0] for flow in assembly.flows for item in flow.evidence})
        assembly = assign_pieces(assembly, reference(), limits)
        pieces.append([(item.id, item.piece_ids) for item in (*assembly.elements, *assembly.flows)])
    assert "server/database.c" in cited[0] and cited[1] == {"server/net.c"}
    assert pieces[0] == pieces[1]


@pytest.mark.parametrize("passed", [False, True])
def test_control_results_do_not_move_the_peer_of_a_program_to_another_piece(passed: bool) -> None:
    facts = (process("server", paths=("server/net.c", "server/database.c")),
             *(site(Interaction.NETWORK_RECEIVE, "server/net.c", line) for line in range(10, 610, 10)),
             site(Interaction.NETWORK_RECEIVE, "server/database.c", 40))
    place = {"path": "server/database.c", "start": 40, "end": 45}
    models = []
    for rows, answers in (([], ()), ([] if passed else [_gap_row(_failure(**place))], [_answer(**place)] * passed)):
        assembly, _ = _raised(rows, *facts, answers=answers)
        assembly = assign_pieces(assembly, reference(), LIMITS)
        cited = {(item.locator or "").split(":")[0] for flow in assembly.flows for item in flow.evidence}
        models.append((cited, [(item.id, item.piece_ids) for item in (*assembly.elements, *assembly.flows)],
                       [(item.id, item.crosses) for item in assembly.flows],
                       [(item.id, item.element_ids) for item in assembly.pieces]))
    without, judged = models
    assert "server/database.c" not in without[0] and "server/database.c" in judged[0]
    assert without[1:] == judged[1:]


_MANY = (_in_component(process("server", paths=_SERVER_FILES), "component:net"),
         *(site(Interaction.NETWORK_RECEIVE, "server/net.c", line) for line in range(10, 610, 10)))


@pytest.mark.parametrize("unrelated", [{"requirement": "V16.5.3"}, {"component": "component:other"}])
@pytest.mark.parametrize("passed", [False, True])
def test_unrelated_results_take_no_place_from_the_one_that_concerns_the_threat(unrelated: dict, passed: bool) -> None:
    lines = range(10, 170, 10)
    assert len(lines) == LIMITS.max_evidence_refs_per_element == 16
    if passed:
        answers = [*(_answer(start=line, end=line + 5, **unrelated) for line in lines), _answer(start=600, end=605)]
        assembly, threats = _raised([], *_MANY, answers=answers)
    else:
        rows = [_gap_row(*(_failure(start=line, end=line + 5) for line in lines), number=2, **unrelated),
                _gap_row(_failure(start=600, end=605))]
        assembly, threats = _raised(rows, *_MANY)
    _, before = _raised([], *_MANY)
    concerned, = (item for item in threats.values() if item.mitigation.evidence)
    assert concerned.template_id == "receive-resource-exhaustion"
    assert _score(concerned) == _score(before[concerned.id]) + (0 if passed else 2)
    row, = (item for item in concerned.control_assessments if item.expected.requirement_id == "V15.2.2")
    assert "in dispatch at server/net.c:600" in (row.established if passed else row.missing_fact)
    assert all(len(flow.evidence) <= 16 for flow in assembly.flows)


def test_all_matching_failures_and_satisfied_places_are_counted() -> None:
    limits = LIMITS.max_mitigation_refs_per_threat
    failures = [_failure(start=line, end=line + 5) for line in range(10, 310, 10)]
    assembly, threats = _raised([_gap_row(item, number=number) for number, item in enumerate(failures)], *_MANY)
    raised, = (item for item in threats.values() if item.mitigation.state is MitigationState.GAP_IDENTIFIED)
    factor, = (item for item in raised.priority_factors if item.factor is PriorityFactorKind.MITIGATION)
    assert factor.reason.endswith("at server/net.c:10 and 29 more") and len(raised.mitigation.evidence) == limits // 2

    answers = [_answer(start=line, end=line + 5) for line in range(10, 310, 10)]
    assembly, threats = _raised([], *_MANY, answers=answers)
    shown, = (item for item in threats.values() if item.mitigation.evidence)
    row, = (item for item in shown.control_assessments if item.expected.requirement_id == "V15.2.2")
    listed = row.established.count("in dispatch at ")
    assert 0 < listed == limits // 2
    # A report cuts the text after 512 characters: the scope and the count must be before the places.
    cut = row.established[:200]
    assert cut.startswith("Only for the named code, not for the threat: ")
    assert f"{30 - listed} more satisfied places are not listed (reference limit)" in cut

    _, threats = _raised([], *_MANY, answers=answers, limits=replace(LIMITS, max_mitigation_refs_per_threat=1))
    row, = (item for item in threats[shown.id].control_assessments if item.expected.requirement_id == "V15.2.2")
    assert row.state is ControlAssessmentState.CANNOT_VERIFY
    assert row.missing_fact.startswith("30 satisfied places are not listed (reference limit). ")


def test_the_record_limit_drops_satisfied_functions_first_and_names_lost_failures() -> None:
    view = _result_view(*(_answer(start=line, end=line + 5) for line in range(10, 310, 10)))
    path = "jobs/job_owasp_control_assessment/default/current/out/owasp_control_gaps/owasp-control-gaps.json"
    view.add_artifact(EvidenceRecord(path, "owasp_control_gaps", "owasp-control-gaps.json",
        IndexEvidenceView._normalize_owasp_control_gaps_payload({
            "schema": "appsec-review/owasp-control-gap/1", "control_gaps": [
                _gap_row(_failure(start=line, end=line + 5), number=line) for line in (400, 410, 420)]}),
        Publication("job_owasp_control_assessment", "owasp_control_gaps", None, None, "a" * 64)))

    def read(limit: int) -> tuple[int, str]:
        result = extract_declarations(view, reference(), replace(LIMITS, max_declaration_records=limit))
        reason, = (gap["reason"] for gap in result.gaps if gap["scope_id"] == "declarations.max_declaration_records")
        return sum("failed_places" in fact.attributes for fact in result.facts), reason

    kept, reason = read(10)
    assert kept == 3 and "functions with a satisfied control" in reason and "verified control failures" not in reason
    kept, reason = read(2)
    assert kept < 3 and f"{3 - kept} verified control failures" in reason
