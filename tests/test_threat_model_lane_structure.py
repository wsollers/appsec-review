"""The structure lane (T-107): processes, libraries and links from accepted build evidence.

Payloads use the keys the producers publish (see the module docstring of the lane).
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import random
from typing import Any

import pytest

from appsec_review.interchange import GapCode
from appsec_review.threat_model.assemble import assemble
from appsec_review.threat_model.contract import (
    Basis, ElementKind, EvidenceRecord, Fact, FactKind, InputState, LaneResult, Limits, canonical, cite,
)
from appsec_review.threat_model.lanes.structure import (
    CAPTURE_INPUTS, IMPORT_INPUT, INPUTS, PROJECT_INPUT, SYMBOL_INPUT, structure,
)
from appsec_review.threat_model.msbuild_projects import read_build_projects
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.view import CapturedBuild, Page
from tests.threat_model_support import FakeEvidenceView, record

CATALOG, INDEXING = "job_target_catalog", "job_artifact_indexing"
BUILD, CPP = "job_language_build", "job_cpp_compiled_analysis"
UNIT = "native-cmake-0001"


def _point(name: str, kind: str, *sources: str) -> dict[str, Any]:
    return {"name": name, "kind": kind, "evidence": "CMakeLists.txt:3", "sources": sorted(sources),
            "include_dirs": []}


def _unit(*points: dict[str, Any], unit: str = UNIT, root: str = ".") -> EvidenceRecord:
    return record(CATALOG, "build_units", "build_action", f"ent:unit:{unit}", {
        "build_unit_id": unit, "root": root, "family": "native", "build_system": "cmake",
        "markers": [{"path": "CMakeLists.txt", "sha256": "d" * 64, "size_bytes": 120}],
        "provenance": "deterministic-marker", "build_points": list(points)}, name="cmake")


def _component(component_id: str, root: str) -> EvidenceRecord:
    return record(CATALOG, "components", "component", f"ent:{component_id}", {
        "component_id": component_id, "root": root, "manifest": None, "manifest_sha256": None})


def _artifact(path: str, kind: str = "executable", *, unit: str = UNIT, producer: str = INDEXING,
              output_kind: str = "artifact_catalog") -> EvidenceRecord:
    family = "library" if "library" in kind else "executable"
    return record(producer, output_kind, family, f"ent:{producer}:{unit}:{path}", {
        "workspace_path": path, "sha256": "e" * 64, "size_bytes": 4096, "kind": kind, "build_unit_id": unit,
        "mapping": "exact-workspace-path", "scope_role": "deliverable", "delivery_status": "delivered",
        "artifact_origin": "build-output"}, name=path.rsplit("/", 1)[-1])


def _link(source: EvidenceRecord, target: EvidenceRecord) -> EvidenceRecord:
    return record(INDEXING, "artifact_relationships", "LINKS_INTO", f"rel:{source.entity_id}>{target.entity_id}", {
        "source_id": source.entity_id, "target_id": target.entity_id, "build_unit_id": UNIT,
        "observation_count": 1,
        "observations": [{"invocation_index": 0, "input_index": 1, "origin": "trace", "tool": "ld"}]})


def _facts(result: LaneResult, kind: FactKind) -> list[Fact]:
    return [fact for fact in result.facts if fact.kind is kind]


def _gaps(result: LaneResult, code: GapCode) -> list[str]:
    return [gap["scope_id"] for gap in result.gaps if gap["code"] == code.value]


class ShuffledView(FakeEvidenceView):
    """Returns each page in a seeded arbitrary order instead of entity-id order."""

    def __init__(self, seed: int) -> None:
        super().__init__()
        self._random = random.Random(seed)

    def entities(self, producer: str, output_kind: str, kind: str, *, limit: int) -> Page:
        page = super().entities(producer, output_kind, kind, limit=limit)
        records = list(page.records)
        self._random.shuffle(records)
        return Page(tuple(records), page.truncated)


def test_built_executable_becomes_a_process_citing_the_artifact() -> None:
    artifact = _artifact("build/bin/server.exe")
    result = structure(FakeEvidenceView().add(artifact), Limits())
    (process,) = result.facts
    assert (process.kind, process.name, process.basis) == (FactKind.PROCESS, "server", Basis.DECLARED)
    assert dict(process.native_identity) == {"build_unit_id": UNIT, "name": "server"}
    assert [(ref.entity_id, ref.rule) for ref in process.evidence] == [(artifact.entity_id, "structure.built_artifact")]
    assert dict(process.attributes) == {
        "build_unit_id": UNIT, "artifact_path": "build/bin/server.exe", "component_ids": (), "source_paths": (),
        "source_roots": (), "built": True}
    read = {(row.producer, row.output_kind): row for row in result.ledger}
    assert read[(INDEXING, "artifact_catalog")].records_read == 1
    assert read[(INDEXING, "artifact_catalog")].state is InputState.READ


def test_declared_executable_is_a_process_with_declared_basis_when_nothing_was_built() -> None:
    view = FakeEvidenceView().add(
        _unit(_point("server", "executable", "services/net/src/main.c", "services/net/src/io.c"),
              _point("net_check", "test_program", "services/net/tests/check.c"), root="services/net"),
        _component("component:0001", "."), _component("component:0002", "services"),
        _component("component:0003", "services/netx"))
    (server,) = _facts(structure(view, Limits()), FactKind.PROCESS)
    assert (server.basis, server.evidence[0].basis, server.evidence[0].rule) == (
        Basis.DECLARED, Basis.DECLARED, "structure.declared_build_point")
    assert dict(server.attributes) == {
        "build_unit_id": UNIT, "artifact_path": None, "component_ids": ("component:0002",),
        "source_paths": ("services/net/src/io.c", "services/net/src/main.c"),
        "source_roots": ("services/net/",), "built": False}


def test_declared_and_built_executable_of_one_unit_are_one_process_with_both_citations() -> None:
    unit, artifact = _unit(_point("server", "executable", "src/main.c")), _artifact("build/server")
    other = _artifact("build/server", unit="native-cmake-0002")
    result = structure(FakeEvidenceView().add(unit, artifact, other), Limits())
    first, second = _facts(result, FactKind.PROCESS)
    assert dict(first.native_identity) == {"build_unit_id": UNIT, "name": "server"}
    assert {ref.entity_id: ref.rule for ref in first.evidence} == {
        unit.entity_id: "structure.declared_build_point", artifact.entity_id: "structure.built_artifact"}
    assert (first.attributes["built"], first.attributes["artifact_path"], first.attributes["source_roots"]) == (
        True, "build/server", ("",))
    assert first.attributes["source_paths"] == ("src/main.c",)
    declared_only = structure(FakeEvidenceView().add(unit), Limits()).facts[0]
    assert declared_only.native_identity == first.native_identity, "identity does not depend on what was built"
    assert second.native_identity["build_unit_id"] == "native-cmake-0002" and len(second.evidence) == 1


def test_library_folds_into_the_processes_it_links_into() -> None:
    server, worker = _artifact("build/server"), _artifact("build/worker")
    core, util = _artifact("build/libcore.a", "static-library"), _artifact("build/libutil.so.1", "shared-library")
    obj = record(INDEXING, "artifact_catalog", "object_file", "ent:obj", {"workspace_path": "build/main.o"})
    view = FakeEvidenceView().add(
        _unit(_point("core", "static_library", "src/core.c")), server, worker, core, util, obj,
        _link(core, server), _link(core, worker), _link(util, core), _link(obj, server), _link(server, worker),
        _link(core, core))
    result = structure(view, Limits())
    libraries = _facts(result, FactKind.LIBRARY)
    assert [fact.name for fact in libraries] == ["core", "util"]
    assert (libraries[0].attributes["built"], libraries[0].attributes["source_paths"], len(libraries[0].evidence)) == (
        True, ("src/core.c",), 2)
    links = {(fact.attributes["input"]["name"], fact.attributes["output"]["name"]): fact
             for fact in _facts(result, FactKind.LINK)}
    assert sorted(links) == [("core", "server"), ("core", "worker"), ("util", "core")]
    link = links[("core", "server")]
    assert dict(link.attributes["input"]) == {"build_unit_id": UNIT, "name": "core"}
    assert dict(link.attributes["output"]) == {"build_unit_id": UNIT, "name": "server"}
    assert link.attributes["input"] == libraries[0].native_identity
    assert [(ref.entity_kind, ref.rule) for ref in link.evidence] == [("LINKS_INTO", "structure.link_relation")]
    assert link.evidence[0].entity_id == _link(core, server).entity_id


def test_library_with_no_link_evidence_yields_no_link() -> None:
    view = FakeEvidenceView().add(_artifact("build/server"), _artifact("build/libcore.a", "static-library"))
    view.set_status(INDEXING, "artifact_relationships", InputState.READ)
    result = structure(view, Limits())
    assert [(fact.kind, fact.name) for fact in result.facts] == [(FactKind.LIBRARY, "core"), (FactKind.PROCESS, "server")]
    assert result.unknowns == ()
    assert _gaps(result, GapCode.EMPTY_RESULT) == [f"{INDEXING}/artifact_relationships"]


def test_absent_build_inputs_are_named_gaps_and_declared_units_still_yield_processes() -> None:
    view = FakeEvidenceView().add(_unit(_point("server", "bin", "src/main.rs")), _component("component:0001", "."))
    view.set_status(BUILD, "build_actions", InputState.DISABLED)
    view.set_status(CPP, "cpp_build_graph", InputState.PARTIAL, coverage="partial", upstream_gap_count=2)
    result = structure(view, Limits())
    (process,) = result.facts
    assert (process.kind, process.attributes["built"], process.attributes["component_ids"]) == (
        FactKind.PROCESS, False, ("component:0001",))
    assert sorted(_gaps(result, GapCode.INPUT_UNAVAILABLE)) == [INDEXING, INDEXING, BUILD]
    assert _gaps(result, GapCode.PRODUCER_REPORTED_GAP) == [f"{CPP}/cpp_build_graph"]
    assert _gaps(result, GapCode.EMPTY_RESULT) == [f"{CPP}/cpp_build_graph"]
    assert all(gap["unit_id"] == "facts.structure" for gap in result.gaps) and len(result.gaps) == 5
    states = {(row.producer, row.output_kind): (row.state, row.records_read) for row in result.ledger}
    assert states == {
        (CATALOG, "build_units"): (InputState.READ, 1), (CATALOG, "components"): (InputState.READ, 1),
        (INDEXING, "artifact_catalog"): (InputState.ABSENT, 0),
        (INDEXING, "artifact_relationships"): (InputState.ABSENT, 0),
        (BUILD, "build_actions"): (InputState.DISABLED, 0), (CPP, "cpp_build_graph"): (InputState.PARTIAL, 0),
        **dict.fromkeys((*CAPTURE_INPUTS, IMPORT_INPUT, SYMBOL_INPUT, PROJECT_INPUT), (InputState.ABSENT, 0))}
    assert [(row.producer, row.output_kind) for row in result.ledger] == [
        *INPUTS, *CAPTURE_INPUTS, IMPORT_INPUT, SYMBOL_INPUT, PROJECT_INPUT]
    assert not any(query[1] in {INDEXING, BUILD} for query in view.queries), "an unreadable input is never queried"


def test_process_limit_reached_is_a_truncated_gap() -> None:
    names = ["delta", "alpha", "charlie", "bravo"]
    core = _artifact("build/libcore.a", "static-library")
    artifacts = {name: _artifact(f"build/{name}") for name in names}
    view = FakeEvidenceView().add(core, *artifacts.values(), *(_link(core, item) for item in artifacts.values()))
    result = structure(view, Limits(max_processes=2), unit_id="facts.custom")
    assert [fact.name for fact in _facts(result, FactKind.PROCESS)] == ["alpha", "bravo"]
    assert [fact.attributes["output"]["name"] for fact in _facts(result, FactKind.LINK)] == ["alpha", "bravo"]
    assert len(_facts(result, FactKind.LIBRARY)) == 1, "the bound is on processes only"
    assert _gaps(result, GapCode.TRUNCATED) == ["structure.max_processes"]
    assert result.gaps[-1]["unit_id"] == "facts.custom"
    assert _gaps(structure(view, Limits(max_processes=4)), GapCode.TRUNCATED) == []


def test_query_bound_reached_is_a_truncated_gap_naming_the_query() -> None:
    view = FakeEvidenceView().add(_artifact("build/server"), _artifact("build/worker"),
                                  _artifact("build/libcore.a", "static-library"))
    result = structure(view, Limits(max_query_rows=1))
    assert _gaps(result, GapCode.TRUNCATED) == ["structure.artifact_catalog.executable"]
    assert [fact.name for fact in _facts(result, FactKind.PROCESS)] == ["server"]
    assert view.queries and all(query[-1] == 1 for query in view.queries)
    assert {(row.producer, row.output_kind): row.records_read for row in result.ledger}[
        (INDEXING, "artifact_catalog")] == 2


def _populate(view: FakeEvidenceView) -> FakeEvidenceView:
    server, worker = _artifact("build/server"), _artifact("build/worker", unit="native-cmake-0002")
    core = _artifact("build/libcore.a", "static-library")
    again = _artifact("out/server", producer=BUILD, output_kind="build_actions")
    return view.add(
        _unit(_point("server", "executable", "src/main.c", "src/io.c"), _point("core", "library", "src/core.c")),
        _unit(_point("worker", "executable", "worker/main.c"), unit="native-cmake-0002", root="worker"),
        _component("component:0001", "."), _component("component:0002", "worker"),
        server, worker, core, again, _link(core, server), _link(core, worker),
        *_compiled_graph("build/server", "src/gen.c", "src/main.c"))


def _compiled_graph(output: str, *sources: str) -> list[EvidenceRecord]:
    def cpp(kind: str, entity_id: str, payload: dict[str, Any]) -> EvidenceRecord:
        return record(CPP, "cpp_build_graph", kind, entity_id, {**payload, "project_id": "cpp:.", "shard_id": "cpp-x"})

    executable = cpp("executable", "ent:cpp:exe", {"kind": "executable", "path": output, "sha256": "f" * 64})
    records = [executable]
    for index, source in enumerate(sources):
        unit = cpp("compile_unit", f"ent:cpp:tu:{index}", {
            "compile_unit_id": f"tu{index}", "target_path": source, "output_path": f"build/{index}.o",
            "arguments": ["clang", "-c", source], "command_sha256": "9" * 64})
        obj = cpp("object_file", f"ent:cpp:obj:{index}", {"kind": "object", "path": f"build/{index}.o"})
        records += [unit, obj,
                    cpp("COMPILES_TO", f"rel:c:{index}", {"source_id": unit.entity_id, "target_id": obj.entity_id,
                                                          "mapping": "compile-database-output"}),
                    cpp("LINKS_INTO", f"rel:l:{index}", {"source_id": obj.entity_id, "target_id": executable.entity_id,
                                                         "mapping": "captured-link-command"})]
    return records


def test_result_is_independent_of_record_order() -> None:
    expected = structure(_populate(FakeEvidenceView()), Limits(max_evidence_refs_per_element=2))
    assert len(expected.facts) == 5 and expected.gaps == ()
    for seed in range(5):
        shuffled = structure(_populate(ShuffledView(seed)), Limits(max_evidence_refs_per_element=2))
        assert canonical(shuffled) == canonical(expected)
    assert [(fact.kind.value, fact.name) for fact in expected.facts] == [
        ("library", "core"), ("link", "core -> server"), ("link", "core -> worker"), ("process", "server"),
        ("process", "worker")]
    assert all(len(fact.evidence) <= 2 for fact in expected.facts)


def test_compiled_graph_artifact_joins_the_named_process_and_supplies_sources() -> None:
    graph = _compiled_graph("build/server", "src/gen.c", "../outside.c")
    joined = structure(FakeEvidenceView().add(_unit(_point("server", "executable", "src/main.c")), *graph), Limits())
    (process,) = joined.facts
    assert dict(process.native_identity) == {"build_unit_id": UNIT, "name": "server"}
    assert (process.attributes["built"], process.attributes["source_paths"]) == (True, ("src/gen.c", "src/main.c"))
    assert {ref.rule for ref in process.evidence} == {"structure.declared_build_point", "structure.built_artifact"}
    (alone,) = structure(FakeEvidenceView().add(*graph), Limits()).facts
    assert dict(alone.native_identity) == {"project_id": "cpp:.", "name": "server"}
    assert (alone.attributes["build_unit_id"], alone.attributes["source_roots"]) == (None, ())


def test_nothing_established_is_an_empty_result_gap() -> None:
    intake = record(INDEXING, "artifact_catalog", "executable", "ent:intake", {
        "workspace_path": "vendor/tool.exe", "kind": "executable", "artifact_origin": "target-intake",
        "target_relative_path": "vendor/tool.exe", "scope_role": "unknown", "delivery_status": "unknown"})
    view = FakeEvidenceView().add(
        _unit(_point("all", "phony_or_aggregate"), _point("objs", "object_library", "src/a.c"),
              _point("", "executable"), {"kind": "executable"}), intake)
    result = structure(view, Limits())
    assert result.facts == () and _gaps(result, GapCode.EMPTY_RESULT) == ["structure"]
    assert result.gaps[-1]["code"] == GapCode.EMPTY_RESULT.value
    nothing_read = structure(FakeEvidenceView(), Limits())
    assert nothing_read.facts == () and _gaps(nothing_read, GapCode.EMPTY_RESULT) == []
    assert len(_gaps(nothing_read, GapCode.INPUT_UNAVAILABLE)) == 6


REDACTED_REASON = (" names or paths were redacted or truncated by the index; affected processes are identified "
                   "by record, not by name")


def _withheld(view: FakeEvidenceView) -> tuple[FakeEvidenceView, list[str]]:
    """Evidence as the index stores it after ``sanitize_producer_data`` withheld names and paths."""
    unit = _unit({**_point("<redacted>", "executable"), "sources": ["src/a.c", "<redacted>", "<truncated>"]},
                 _point("<redacted>", "executable", "src/b.c"), _point("server", "executable", "src/main.c"),
                 _point("<redacted>", "phony_or_aggregate"))
    # A real entity id is a digest; the helper's id embeds the path, so these two are given their own.
    hidden = replace(_artifact("<redacted>"), entity_id="ent:artifact:hidden")
    nested = replace(_artifact("build/<truncated>"), entity_id="ent:artifact:nested")
    compiled = record(CPP, "cpp_build_graph", "executable", "ent:cpp:hidden", {
        "kind": "executable", "path": "<redacted>", "project_id": "cpp:."})
    source = record(CPP, "cpp_build_graph", "compile_unit", "ent:cpp:tu:hidden", {"target_path": "<truncated>"})
    view.add(unit, hidden, nested, _artifact("build/server"), compiled, source)
    return view, [f"{unit.entity_id}#0", f"{unit.entity_id}#1", hidden.entity_id, nested.entity_id, compiled.entity_id]


def test_redacted_names_are_identified_by_record_and_reported() -> None:
    view, records = _withheld(FakeEvidenceView())
    result = structure(view, Limits())
    processes = _facts(result, FactKind.PROCESS)
    (server,) = [fact for fact in processes if fact.name != "redacted-name"]
    assert dict(server.native_identity) == {"build_unit_id": UNIT, "name": "server"} and server.attributes["built"]
    withheld = {fact.native_identity["record"]: fact for fact in processes if fact.name == "redacted-name"}
    assert sorted(withheld) == sorted(records), "five withheld names are five processes, never one"
    assert len({canonical(fact.native_identity) for fact in processes}) == len(processes) == 6
    assert all(set(fact.native_identity) == {"build_unit_id", "record"} for record_id, fact in withheld.items()
               if record_id != "ent:cpp:hidden")
    assert dict(withheld["ent:cpp:hidden"].native_identity) == {"project_id": "cpp:.", "record": "ent:cpp:hidden"}
    first, second = withheld[records[0]], withheld[records[1]]
    assert (first.attributes["source_paths"], first.attributes["built"]) == (("src/a.c",), False)
    assert second.attributes["source_paths"] == ("src/b.c",)
    for record_id in records[2:]:
        assert (withheld[record_id].attributes["built"], withheld[record_id].attributes["artifact_path"]) == (True, None)
    text = canonical(result).decode("utf-8")
    assert "<redacted>" not in text and "<truncated>" not in text

    (gap,) = [gap for gap in result.gaps if gap["scope_id"] == "structure.redacted"]
    # Two build-point names, two source entries, two artifact catalog paths, one compiled path, one
    # compile-unit path. A withheld name of a point that is no process or library changes nothing.
    assert gap["reason"] == "8" + REDACTED_REASON
    assert (gap["code"], gap["unit_id"], gap["retryable"]) == (
        GapCode.PROVENANCE_UNAVAILABLE.value, "facts.structure", False)
    assert _gaps(result, GapCode.PROVENANCE_UNAVAILABLE) == ["structure.redacted"]
    for seed in range(3):
        assert canonical(structure(_withheld(ShuffledView(seed))[0], Limits())) == canonical(result)


def test_evidence_without_withheld_values_reports_no_redaction_gap() -> None:
    result = structure(_populate(FakeEvidenceView()), Limits())
    assert _gaps(result, GapCode.PROVENANCE_UNAVAILABLE) == []
    assert all("record" not in fact.native_identity for fact in result.facts if fact.kind is not FactKind.LINK)


def test_cmake_add_subdirectory_duplicates_dedupe_and_test_executables_are_excluded() -> None:
    root_unit = _unit(
        _point("smoke_server", "executable", "src/main.cpp", "src/protocol.cpp"),
        _point("camera-api", "executable", "app/src/api.cpp"),
        _point("studio-udp-server", "executable", "gameserver/src/udp_server.cpp"),
        _point("intake", "static_library", "app/src/economy.cpp"),
        _point("udp-protocol", "executable", "gameserver/src/udp_protocol_test.cpp"),
        _point("save-crash-policy", "executable", "app/src/save_crash_test.cpp"),
        unit="cmake-root",
        root=".",
    )
    app_unit = _unit(
        _point("camera-api", "executable", "app/src/api.cpp"),
        _point("intake", "static_library", "app/src/economy.cpp"),
        _point("save-crash-policy", "executable", "app/src/save_crash_test.cpp"),
        unit="cmake-app",
        root="app",
    )
    game_unit = _unit(
        _point("studio-udp-server", "executable", "gameserver/src/udp_server.cpp"),
        _point("udp-protocol", "executable", "gameserver/src/udp_protocol_test.cpp"),
        unit="cmake-game",
        root="gameserver",
    )
    built_camera = _artifact("build/app/camera-api", unit="cmake-root")
    built_test = _artifact("build/gameserver/udp-protocol", unit="cmake-root")
    view = FakeEvidenceView().add(
        root_unit, app_unit, game_unit, built_camera, built_test, _component("component:0001", "."),
    )

    result = structure(view, Limits())
    procs = {fact.name: fact for fact in _facts(result, FactKind.PROCESS)}
    libs = {fact.name: fact for fact in _facts(result, FactKind.LIBRARY)}

    assert len(_facts(result, FactKind.PROCESS)) == 3
    assert set(procs) == {"smoke_server", "camera-api", "studio-udp-server"}
    assert len(_facts(result, FactKind.LIBRARY)) == 1
    assert set(libs) == {"intake"}

    assert procs["camera-api"].attributes["build_unit_id"] == "cmake-app"
    assert procs["camera-api"].attributes["source_roots"] == ("app/",)
    assert procs["camera-api"].attributes["built"] is True
    assert {ref.entity_id for ref in procs["camera-api"].evidence} == {
        root_unit.entity_id, app_unit.entity_id, built_camera.entity_id,
    }
    assert procs["studio-udp-server"].attributes["build_unit_id"] == "cmake-game"
    assert procs["studio-udp-server"].attributes["source_roots"] == ("gameserver/",)
    assert libs["intake"].attributes["build_unit_id"] == "cmake-app"


def _capture(unit: str, scope: str | None, *paths: str, problem: str | None = None) -> CapturedBuild:
    plan = record("job_codeql_analysis", "codeql_plan_and_summary", "plan.json", "plan.json")
    return CapturedBuild(unit, scope, paths, (plan,), problem)


def test_program_of_a_captured_build_carries_its_scope_and_the_sources_of_the_whole_build() -> None:
    view = FakeEvidenceView().add(_artifact("out/server.exe", unit="script_server"),
                                  _artifact("out/other.exe", unit="script_other"))
    view.add_captured_build(_capture("script_server", "scope-cpp", "src/net.cpp", "src/net.h"))
    result = structure(view, Limits())
    server, other = (next(fact for fact in result.facts if fact.name == name) for name in ("server", "other"))
    assert server.attributes["codeql_scope_ids"] == ("scope-cpp",)
    assert server.attributes["unit_source_paths"] == ("src/net.cpp", "src/net.h")
    assert server.attributes["source_paths"] == (), "a list per build is not a list per program"
    assert "structure.captured_build_sources" in {ref.rule for ref in server.evidence}
    assert not {"codeql_scope_ids", "unit_source_paths"} & set(other.attributes)


def test_a_capture_adds_only_its_scope_to_a_program_whose_own_sources_are_known() -> None:
    view = FakeEvidenceView().add(_unit(_point("server", "executable", "src/main.c")))
    view.add_captured_build(_capture(UNIT, "scope-cpp", "src/main.c", "src/other.c"))
    (server,) = _facts(structure(view, Limits()), FactKind.PROCESS)
    assert server.attributes["source_paths"] == ("src/main.c",)
    assert server.attributes["codeql_scope_ids"] == ("scope-cpp",) and "unit_source_paths" not in server.attributes


@pytest.mark.parametrize("sources, captured, problem, expected", [
    (("tool/main.c",), ("src/main.c",), None, "absent"),
    (("SRC/Main.c",), ("src/main.c",), None, None),
    (("tool/run.py",), ("src/main.c",), None, "other_language"),
    (("tool/main.c", "tool/run.py"), ("src/main.c",), None, "other_language"),
    (("tool/main.c", "tool/README"), ("src/main.c",), None, "absent"),
    (("tool/README",), ("src/main.c", "src/NOTES"), None, "unconfirmed"),
    ((), ("src/main.c",), None, "unconfirmed"),
    (("tool/main.c",), (), None, "unconfirmed"),
    (("tool/main.c",), ("src/main.c",), "the scope is incomplete", "unconfirmed"),
], ids=["absent", "same-file", "language", "mixed", "no-language-extra", "no-language", "no-files", "empty", "problem"])
def test_a_declared_program_says_why_the_capture_of_its_build_unit_does_not_show_it(
        sources: tuple[str, ...], captured: tuple[str, ...], problem: str | None, expected: str | None) -> None:
    view = FakeEvidenceView().add(_unit(_point("tool", "executable", *sources)))
    view.add_captured_build(_capture(UNIT, "scope-cpp", *captured, problem=problem))
    (tool,) = _facts(structure(view, Limits()), FactKind.PROCESS)
    assert tool.attributes.get("capture_match") == expected


def test_the_capture_of_another_build_unit_says_nothing_about_a_declared_program() -> None:
    view = FakeEvidenceView().add(_unit(_point("tool", "executable", "tool/main.c")))
    view.add_captured_build(_capture("native-cmake-0002", "scope-cpp", "src/main.c"))
    (tool,) = _facts(structure(view, Limits()), FactKind.PROCESS)
    assert "capture_match" not in tool.attributes and not tool.attributes.get("codeql_scope_ids")


def test_an_unusable_capture_is_a_named_gap_with_its_reason() -> None:
    view = FakeEvidenceView().add(_artifact("out/server.exe", unit="script_server"))
    view.add_captured_build(_capture("script_server", None, problem="no CodeQL scope read the sources"))
    view.set_status("job_codeql_analysis", "codeql_plan_and_summary", InputState.READ)
    (gap,) = [item for item in structure(view, Limits()).gaps if item["scope_id"] == "structure.captured_builds"]
    assert gap["code"] == GapCode.PROVENANCE_UNAVAILABLE.value
    assert "build script_server" in gap["reason"] and "no CodeQL scope read the sources" in gap["reason"]


def _msbuild(unit: str, **projects: tuple[str, ...]) -> EvidenceRecord:
    made = _unit(*(_point(name, "project", *sources) for name, sources in projects.items()), unit=unit)
    return replace(made, payload={**made.payload, "build_system": "msbuild"})


def _captured_programs(*units: EvidenceRecord) -> dict[str, Fact]:
    view = FakeEvidenceView().add(*units, *(
        _artifact(f"out/{name}.exe", unit="script_build") for name in ("Client", "Server")))
    view.add_captured_build(_capture(
        "script_build", "scope-cpp", "client/main.cpp", "server/main.cpp", "engine/net.cpp", "other/x.cpp"))
    return {fact.name: fact for fact in _facts(structure(view, Limits()), FactKind.PROCESS)}


def test_built_programs_take_the_sources_of_the_msbuild_project_of_their_name() -> None:
    programs = _captured_programs(_msbuild(
        "msbuild-1", client=("client/main.cpp",), server=("server/main.cpp",), engine=("engine/net.cpp",)))
    client, server = programs["Client"].attributes, programs["Server"].attributes
    assert client["source_paths"] == ("client/main.cpp",) and server["source_paths"] == ("server/main.cpp",)
    # Which program links the library is not known, so its file stays with the whole build.
    assert client["unit_source_paths"] == ("client/main.cpp", "engine/net.cpp", "other/x.cpp")
    assert server["unit_source_paths"] == ("engine/net.cpp", "other/x.cpp", "server/main.cpp")
    assert "structure.project_sources" in {ref.rule for ref in programs["Client"].evidence}


def test_projects_of_one_name_with_different_files_prove_nothing() -> None:
    programs = _captured_programs(_msbuild("msbuild-1", Client=("client/main.cpp",)),
                                  _msbuild("msbuild-2", Client=("server/main.cpp",)))
    assert programs["Client"].attributes["source_paths"] == ()
    assert len(programs["Client"].attributes["unit_source_paths"]) == 4


def test_a_project_list_cut_by_the_index_does_not_rule_out_other_files() -> None:
    many = tuple(f"client/f{index:03}.cpp" for index in range(500))
    programs = _captured_programs(_msbuild("msbuild-1", Client=many, Server=("server/main.cpp",)))
    assert "server/main.cpp" in programs["Client"].attributes["unit_source_paths"]
    assert "client/main.cpp" in programs["Server"].attributes["unit_source_paths"], "no project lists it"


def _project_file(kind: str, *references: str, extra: str = "") -> str:
    return (f"<Project><PropertyGroup><ConfigurationType>{kind}</ConfigurationType></PropertyGroup><ItemGroup>"
            + "".join(f'<ProjectReference Include="{item}">{extra}</ProjectReference>' for item in references)
            + "</ItemGroup></Project>")


def _described(files: dict[str, tuple[str, tuple[str, ...]]], settings: dict[str, str] | None = None) -> FakeEvidenceView:
    """Client and Server built by one script; the projects as ``build-targets.json`` lists them."""
    document = {"targets": [{
        "build_unit_id": "msbuild-1", "build_system": "msbuild",
        "build_points": [{"kind": "project", "name": name, "evidence": "all.sln:2",
                          "descriptor": f"{name.lower()}/{name}.vcxproj", "sources": list(sources)}
                         for name, (_, sources) in files.items()],
        "descriptor_package": {"documents": [
            {"path": f"{name.lower()}/{name}.vcxproj", "content": text} for name, (text, _) in files.items()]}}]}
    record = replace(_artifact("out/x.exe"), entity_id="build-targets.json", name="build-targets.json")
    view = FakeEvidenceView().add(*(_artifact(f"out/{name}.exe", unit="script_build") for name in ("Client", "Server")))
    view.add_captured_build(_capture(
        "script_build", "scope-cpp", "client/main.cpp", "server/main.cpp", "net/net.cpp", "engine/e.cpp", "loose/x.cpp"))
    return view.add_build_project(*read_build_projects(document, record, settings))


def _items(*entries: str, imports: str = "") -> str:
    listed = "".join(f'<ClCompile Include="{item}" />' for item in entries)
    shared = f'<Import Project="{imports}" Label="Shared" />' if imports else ""
    return _project_file("Application").replace("</Project>", f"<ItemGroup>{listed}</ItemGroup>{shared}</Project>")


def test_a_project_entry_in_another_case_is_the_known_file() -> None:
    client, server = _described({
        "Client": (_items("main.cpp", r"..\Net\NET.cpp"), ("client/main.cpp",)),
        "Server": (_items("main.cpp", r"..\net\net.cpp"), ("net/net.cpp", "server/main.cpp"))}).build_projects()
    assert client.sources == ("client/main.cpp", "net/net.cpp") and client.open_names == ()
    assert server.sources == ("net/net.cpp", "server/main.cpp")


@pytest.mark.parametrize("client, names", [
    (_items("main.cpp", r"$(SolutionDir)net\Net.cpp"), ("net.cpp",)),
    (_items("main.cpp", "$(SolutionDir)Net.cpp"), ("*net.cpp",)),
    (_items("main.cpp", "@(Shared->'%(Filename).cpp')"), ("*",)),
    (_items("main.cpp", r"@(Shared->'net\%(Filename).cpp')"), ("*",)),
    (_items("main.cpp", imports=r"..\Net\Net.vcxitems"), ("net/*",)),
    (_items("main.cpp", imports=r"$(SolutionDir)src\Net\Net.vcxitems"), ("*net/*",)),
    (_items("main.cpp").replace("</Project>", ""), ("*",)),
], ids=["folder-macro", "bare-macro", "item-list", "item-list-folder", "shared-items", "shared-items-macro", "damaged"])
def test_a_file_another_project_may_name_is_not_said_to_be_the_servers_alone(client: str, names: tuple[str, ...]) -> None:
    def view(text: str) -> FakeEvidenceView:
        return _described({"Client": (text, ("client/main.cpp",)),
                           "Server": (_items("main.cpp", r"..\net\net.cpp"), ("net/net.cpp", "server/main.cpp"))})

    def possible(text: str) -> tuple[str, ...]:
        (found,) = [fact for fact in _facts(structure(view(text), Limits()), FactKind.PROCESS) if fact.name == "Client"]
        return found.attributes["unit_source_paths"]

    assert "net/net.cpp" not in possible(_items("main.cpp")), "control: only the server has it"
    found = possible(client)
    assert "net/net.cpp" in found
    assert view(client).build_projects()[0].open_names == names
    assert ("server/main.cpp" in found) is (names == ("*",)), "a file no open entry fits stays the server's"


@pytest.mark.parametrize("entry, reference, captured, expected", [
    ("main.cpp", "", False, None), ("$(X)net.cpp", "", False, True), ("main.cpp", "$(X)net.cpp", False, True),
    ("$(X)net.cpp", "", True, None),
], ids=["closed", "open", "open-library", "captured"])
def test_a_program_known_only_by_an_open_project_list_says_it_may_have_more_files(
        entry: str, reference: str, captured: bool, expected: bool | None) -> None:
    library = _items(reference or "engine.cpp").replace("Application", "StaticLibrary")
    client = _items("main.cpp", entry).replace(
        "</Project>", r'<ItemGroup><ProjectReference Include="..\engine\engine.vcxproj" /></ItemGroup></Project>')
    described = _described({"Client": (client, ("client/main.cpp",)), "engine": (library, ("engine/e.cpp",))})
    view = described if captured else FakeEvidenceView().add(
        _artifact("out/Client.exe", unit="script_build")).add_build_project(*described.build_projects())
    (program,) = [fact for fact in _facts(structure(view, Limits()), FactKind.PROCESS) if fact.name == "Client"]
    assert program.attributes["source_paths"] == ("client/main.cpp",)
    assert program.attributes.get("project_list_open") is expected


_NET_SETTINGS = '<Project><ItemGroup><ClCompile Include="..\\Net\\net.cpp" /></ItemGroup></Project>'


def _import(path: str, *, guard: str = "") -> str:
    condition = f""" Condition="exists('{guard}')" """ if guard else ""
    return _items("main.cpp").replace("</Project>", f'<Import Project="{path}"{condition} /></Project>')


def _group(condition: str, after: str = "", *, end: str = "></ImportGroup>") -> str:
    """An import group with a condition and, unless ``after`` it, the import of a settings file."""
    path = '<Import Project="..\\Build\\net.props" />'
    group = f'<ImportGroup Label="Sheets" Condition="{condition}"{end}'
    group = group + path if after else group.replace("></", f">{path}</")
    return _items("main.cpp").replace("</Project>", f"{group}</Project>")


@pytest.mark.parametrize("client, settings, files, names", [
    (_import(r"..\Build\net.props"), {"build/net.props": _NET_SETTINGS}, {"net/net.cpp"}, ()),
    (_import(r"..\build\all.props"), {
        "build/all.props": '<Project><Import Project="$(MSBuildThisFileDirectory)deep\\net.targets" /></Project>',
        "build/deep/net.targets": _NET_SETTINGS}, {"net/net.cpp"}, ()),
    (_items("main.cpp"), {"Directory.Build.props": _NET_SETTINGS}, {"net/net.cpp"}, ()),
    (_import(r"$(SolutionDir)build\net.props"), {"build/net.props": _NET_SETTINGS}, set(), ("net/net.cpp",)),
    (_import(r"$(SolutionDir)build\net.props"), {"build/net.props": "<Project />"}, set(), ()),
    (_import(r"..\build\net.props"), {}, set(), ("*",)),
    (_import(r"..\build\net.props"), {"build/net.props": ""}, set(), ("*",)),
    (_import(r"$(Unknown)"), {"build/net.props": "<Project />"}, set(), ("*",)),
    (_import(r"..\..\..\outside.props"), {}, set(), ("*",)),
    (_import(r"..\build\net.props", guard=r"..\build\net.props"), {}, set(), ()),
    (_import(r"..\build\net.props", guard=r"..\build\net.props"), None, set(), ("*",)),
    (_import(r"..\build\net.props", guard=r"..\build\other.props"), {}, set(), ("*",)),
    (_import(r"$(VCTargetsPath)\Microsoft.Cpp.props"), None, set(), ()),
    (_import(r"$(VCTargetsPath14)\Microsoft.Cpp.targets"), None, set(), ()),
    (_import(r"$(MSBuildExtensionsPath32)\Microsoft\x.targets"), None, set(), ()),
    (_import(r"$(UserRootDir)\Microsoft.Cpp.$(Platform).user.props"), None, set(), ()),
    (_import(r"$(ProgramFiles(x86))\Kit\kit.props"), None, set(), ()),
    (_import(r"$(TargetPlatformSdkPath)\DesignTime\x.props"), None, set(), ()),
    (_import(r"$(NuGetPackageRootOfOurs)\x.props"), None, set(), ("*",)),
    (_import(r"$(VCTargetsPath)\Kit\Net.props"), {"tools/v1/kit/net.props": _NET_SETTINGS}, set(), ("net/net.cpp",)),
    (_import(r"$(VCTargetsPath)\Kit\Net.props"), {"tools/v1/net.props": _NET_SETTINGS}, set(), ()),
    (_import(r"$(VCTargetsPath)\$(Kit).props"), {"build/net.props": _NET_SETTINGS}, set(), ()),
    (_import(r"$(NuGetPropsFile)"), {"build/net.props": _NET_SETTINGS}, set(), ()),
    (_group("exists('../build/net.props')"), {}, set(), ()),
    (_group(r"'$(P)' != 'x' and (Exists('..\Build\net.props'))"), {}, set(), ()),
    (_group(r"'$(P)' == 'x' or exists('..\Build\net.props')"), {}, set(), ("*",)),
    (_group(r"!exists('..\Build\net.props')"), {}, set(), ("*",)),
    (_group("'$(P)' == 'x'"), {}, set(), ("*",)),
    (_group(r"exists('..\Build\net.props')", "after"), {}, set(), ("*",)),
    (_group(r"exists('..\Build\net.props')", "after", end=" />"), {}, set(), ("*",)),
], ids=["read", "nested", "folder", "macro", "macro-no-sources", "absent", "undecoded", "unknown", "outside", "guarded",
        "guarded-inventory-unknown", "guard-of-another", "toolchain", "toolchain-version", "extensions", "user",
        "program-files", "kit", "macro-like-a-known-one", "toolchain-copy",
        "toolchain-other-folder", "toolchain-no-fixed-part", "toolchain-bare", "group-guarded", "group-guarded-and", "group-or",
        "group-negated", "group-of-a-platform", "group-ended", "group-empty"])
def test_a_project_that_imports_settings_has_their_files_or_stays_open(
        client: str, settings: dict[str, str] | None, files: set[str], names: tuple[str, ...]) -> None:
    view = _described({"Client": (client, ("client/main.cpp",)),
                       "Server": (_items("main.cpp", r"..\net\net.cpp"), ("net/net.cpp", "server/main.cpp"))}, settings)
    found = {item.name: item for item in view.build_projects()}["Client"]
    assert (set(found.sources), found.open_names) == ({"client/main.cpp", *files}, names)
    (program,) = [fact for fact in _facts(structure(view, Limits()), FactKind.PROCESS) if fact.name == "Client"]
    paths = {*program.attributes["source_paths"], *program.attributes.get("unit_source_paths", ())}
    assert ("net/net.cpp" in paths) is bool(files or names), "the server's alone only when nothing else can name it"


def test_a_library_project_is_linked_into_the_programs_that_reference_it() -> None:
    many = tuple(f"client/f{index:03}.cpp" for index in range(600))
    result = structure(_described({
        "Client": (_project_file("Application", r"..\Net\Net.vcxproj", r"$(SdkRoot)\Sdk.vcxproj"),
                   (*many, "client/main.cpp")),
        "Server": (_project_file("Application", r"..\engine\Engine.vcxproj"), ("server/main.cpp",)),
        "Net": (_project_file("StaticLibrary", r"..\Engine\Engine.vcxproj"), ("net/net.cpp",)),
        "Engine": (_project_file("DynamicLibrary"), ("engine/e.cpp",)),
        "Tools": (_project_file("StaticLibrary"), ("tools/t.cpp",)),
    }), Limits())
    programs = {fact.name: fact.attributes for fact in _facts(result, FactKind.PROCESS)}
    assert len(programs["Client"]["source_paths"]) == 601, "the catalog's list is complete; the index keeps 500"
    libraries = {fact.name: fact.attributes for fact in _facts(result, FactKind.LIBRARY)}
    assert {name: (item["built"], item["source_paths"], item["source_roots"]) for name, item in libraries.items()} == {
        "Net": (False, ("net/net.cpp",), ()), "Engine": (False, ("engine/e.cpp",), ())}
    assert {(fact.attributes["input"]["name"], fact.attributes["output"]["name"])
            for fact in _facts(result, FactKind.LINK)} == {("Net", "Client"), ("Engine", "Net"), ("Engine", "Server")}
    (gap,) = [item for item in result.gaps if item["scope_id"] == "structure.project_references"]
    assert gap["reason"].startswith("1 project references depend on a build setting")


@pytest.mark.parametrize("reference", [
    _project_file("Application", r"..\net\Net.vcxproj", extra="<ReferenceOutputAssembly>false</ReferenceOutputAssembly>"),
    _project_file("Application", r"..\net\Net.vcxproj", extra="<LinkLibraryDependencies>false</LinkLibraryDependencies>"),
    _project_file("Application", r"..\net\Net.vcxproj").replace("<ProjectReference ", "<ProjectReference Condition=\"'$(P)'=='x64'\" "),
    _project_file("Application", r"..\other\Net.vcxproj"),
], ids=["built-only", "not-linked", "conditional", "unknown-project"])
def test_a_reference_that_does_not_settle_a_link_makes_none(reference: str) -> None:
    result = structure(_described({
        "Client": (reference, ("client/main.cpp",)), "Net": (_project_file("StaticLibrary"), ("net/net.cpp",))}), Limits())
    assert not _facts(result, FactKind.LINK) and not _facts(result, FactKind.LIBRARY)


def test_a_program_names_the_files_of_the_libraries_linked_into_it() -> None:
    result = structure(_described({
        "Client": (_project_file("Application", r"..\net\Net.vcxproj", r"..\engine\Engine.vcxproj"), ("client/main.cpp",)),
        "Server": (_project_file("Application", r"..\engine\Engine.vcxproj"), ("server/main.cpp", "server/readme.txt")),
        "Net": (_project_file("StaticLibrary"), ("net/net.cpp",)),
        "Engine": (_project_file("StaticLibrary"), ("engine/e.cpp",))}), Limits())
    receive = Fact(FactKind.INTERACTION, {"site": "one", "scope_id": "scope-cpp"}, "recv", Basis.VERIFIED_SEMANTIC,
                   (cite(_artifact("out/x.exe"), Basis.VERIFIED_SEMANTIC, "test"),),
                   {"interaction": "network_receive", "path": "net/net.cpp", "line": 1})
    assembly = assemble((result, LaneResult((receive,))), load_reference(Path(__file__).resolve().parents[1]), Limits())
    programs = {item.name: item for item in assembly.elements if item.kind is ElementKind.PROCESS}
    assert programs["Client"].attributes["source_files"] == ("client/main.cpp", "engine/e.cpp", "net/net.cpp")
    assert programs["Server"].attributes["source_files"] == ("engine/e.cpp", "server/main.cpp")
    assert [programs[name].attributes["shared_source_file_count"] for name in ("Client", "Server")] == [1, 1]
    assert [(entry.process, flow.attributes["ownership"]) for entry in assembly.entry_points
            for flow in assembly.flows] == [(programs["Client"].id, "source_path")], "Server does not link Net"
    (gap,) = [item for item in assembly.gaps if item["scope_id"] == "assembly.files_without_program"]
    assert gap["reason"].startswith("1 source files are in no known program: 0 are in libraries")

    small = replace(Limits(), max_core_bundle_kb=64)
    paths = tuple(f"client/{index:04}.cpp" for index in range(2_000))
    cut = assemble((structure(_described({
        "Client": (_project_file("Application"), paths), "Server": (_project_file("Application"), ("server/main.cpp",))}),
        small),), load_reference(Path(__file__).resolve().parents[1]), small)
    client, server = sorted((item for item in cut.elements if item.kind is ElementKind.PROCESS), key=lambda e: e.name)
    assert server.attributes["source_files"] == ("server/main.cpp",) and client.attributes["source_file_count"] == 2_000
    dropped = 2_000 - len(client.attributes["source_files"])
    assert 0 < dropped < 2_000 and any(f"leave out {dropped} of 2001 entries" in item["reason"] for item in cut.gaps)


def _makefile_project(*outputs: str, properties: str = "") -> str:
    """A Makefile project with one ``NMakeOutput`` per configuration."""
    return ("<Project><PropertyGroup><ConfigurationType>Makefile</ConfigurationType>" + properties + "</PropertyGroup>"
            + "".join(f"<PropertyGroup Condition=\"'$(Configuration)|$(Platform)'=='C{index}|x64'\">"
                      f"<NMakeOutput>{output}</NMakeOutput></PropertyGroup>" for index, output in enumerate(outputs))
            + "</Project>")


@pytest.mark.parametrize("outputs,properties,unread", [
    ((r"$(OutDir)\Client",), "", 0),
    ((r"$(OutDir)Client.exe", r"..\bin\Client.exe", r"$(OutDir)\ClientServer.elf"), "", 0),
    ((r"$(OutDir)\$(Stem).exe",), "<Stem>Client</Stem>", 0),
    ((r"$(OutDir)\Client", r"$(OutDir)\$(Unknown).exe"), "", 1),
], ids=["no-extension", "several-configurations", "known-property", "one-unknown-property"])
def test_the_output_of_a_makefile_project_names_its_program(outputs: tuple[str, ...], properties: str, unread: int) -> None:
    result = structure(_described({
        "Game_App": (_makefile_project(*outputs, properties=properties), ("client/main.cpp",))}), Limits())
    client = next(fact for fact in _facts(result, FactKind.PROCESS) if fact.name == "Client")
    assert client.attributes["source_paths"] == ("client/main.cpp",)
    reasons = [gap["reason"] for gap in result.gaps if gap["scope_id"] == "structure.project_products"]
    assert len(reasons) == bool(unread) and all(f"file name of {unread} project outputs" in item for item in reasons)


def test_a_program_two_makefile_projects_name_is_a_counted_gap() -> None:
    project = _makefile_project(r"$(OutDir)\Client.exe")
    result = structure(_described({"One": (project, ("one/a.cpp",)), "Two": (project, ("two/b.cpp",))}), Limits())
    client = next(fact for fact in _facts(result, FactKind.PROCESS) if fact.name == "Client")
    assert client.attributes["source_paths"] == ()
    (reason,) = [gap["reason"] for gap in result.gaps if gap["scope_id"] == "structure.project_products"]
    assert reason.startswith("1 built programs and libraries may be the product of more than one project")


_KINDS = {"PE/COFF": ("exe", "dll"), "ELF": ("pie_executable", "shared_library")}


def _binary(path: str, *needs: str, unit: str = "script_build", elf: bool = False, stamp: Any = 1000,
            imports: tuple[str, ...] = ()) -> tuple[EvidenceRecord, EvidenceRecord]:
    """A built file and its accepted inspection."""
    dynamic = ".so" in path or path.endswith(".dll")
    digest = hashlib.sha256(path.encode()).hexdigest()
    made = _artifact(path, "shared-library" if dynamic else "executable", unit=unit)
    made = replace(made, payload={**made.payload, "sha256": digest})
    kind = "ELF" if elf else "PE/COFF"
    inspected = record(*IMPORT_INPUT, "library" if dynamic else "executable", f"ent:binary:{path}", {
        "path": path.rsplit("/", 1)[-1], "run_path": f"jobs/build/{path}", "sha256": digest, "format": kind,
        "kind": _KINDS[kind][dynamic], "dependencies": list(needs), "imports": list(imports),
        "headers": {} if elf else {"timestamp": stamp}, "build_id": stamp if elf else None})
    return made, inspected


def _links(result: LaneResult) -> dict[tuple[str, str], str | None]:
    return {(fact.attributes["input"]["name"], fact.attributes["output"]["name"]): fact.attributes.get("link_basis")
            for fact in _facts(result, FactKind.LINK)}


@pytest.mark.parametrize("elf", [False, True], ids=["pe", "elf-dt-needed"])
def test_import_tables_link_the_libraries_of_the_build(elf: bool) -> None:
    app, net, base = ("bin/app", "bin/libnet.so.1.2", "bin/libbase.so") if elf else (
        "bin/App.exe", "bin/Net.dll", "bin/Base.dll")
    system = "libc.so.6" if elf else "KERNEL32.dll"
    needed = "libnet.so.1" if elf else "NET.dll"
    view = FakeEvidenceView().add(*_binary(app, needed, system, elf=elf), *_binary(net, base.rpartition("/")[2], elf=elf),
                                  *_binary(base, system, elf=elf))
    result = structure(view, Limits())
    names = ("base", "net", "app") if elf else ("Base", "Net", "App")
    assert _links(result) == {(names[0], names[1]): "import_table", (names[1], names[2]): "import_table"}
    assert {ref.rule for ref in _facts(result, FactKind.LINK)[0].evidence} == {"structure.import_table"}


def test_an_inspection_of_other_bytes_or_an_unclear_library_name_makes_no_link() -> None:
    (app, seen), (net, _) = _binary("bin/App.exe", "Net.dll"), _binary("bin/Net.dll")
    other = replace(seen, payload={**seen.payload, "sha256": "0" * 64})
    assert _links(structure(FakeEvidenceView().add(app, other, net), Limits())) == {}
    twice = [_binary("bin/Net.dll", unit=unit)[0] for unit in ("unit-1", "unit-2")]
    result = structure(FakeEvidenceView().add(app, seen, *twice), Limits())
    assert _links(result) == {}
    (reason,) = [gap["reason"] for gap in result.gaps if gap["scope_id"] == "structure.imported_libraries"]
    assert reason.startswith("1 imported library names")


_LOADS = 'void* Open() { return LoadLibraryA( "bin\\\\Logic.dll" ); }'


def _loading(text: str, *, held: bool = True) -> LaneResult:
    view = _described({"Client": (_project_file("Application"), ("client/main.cpp",))})
    view.add(*_binary("out/Logic.dll", "Core.dll"), *_binary("out/Core.dll"))
    if held:
        view.add_captured_source("scope-cpp", "client/main.cpp", text)
    return structure(view, Limits())


def test_a_library_a_program_loads_by_name_is_a_weaker_link_with_its_file() -> None:
    result = _loading(_LOADS)
    assert _links(result) == {("Logic", "Client"): "named_at_run_time", ("Core", "Logic"): "import_table"}
    fact = next(item for item in _facts(result, FactKind.LINK) if item.name == "Logic -> Client")
    assert (fact.basis, fact.attributes["named_in"]) == (Basis.DERIVED, "client/main.cpp")
    assert "structure.runtime_library_name" in {ref.rule for ref in fact.evidence}


@pytest.mark.parametrize("text", [
    'const char* name = "Logic.dll"; // LoadLibraryA( name )',
    '/* "Logic.dll" */ void* h = LoadLibraryA( path );',
    'void* h = LoadLibraryA( "Elsewhere.dll" );',
    'const char* s = "LoadLibraryA( x )"; const char* n = "Logic.dll";',
], ids=["call-in-comment", "name-in-comment", "library-not-built", "call-in-string"])
def test_a_library_name_without_a_loader_call_makes_no_link(text: str) -> None:
    assert ("Logic", "Client") not in _links(_loading(text))


def test_program_sources_that_cannot_be_read_are_counted() -> None:
    result = _loading("", held=False)
    assert ("Logic", "Client") not in _links(result)
    (reason,) = [gap["reason"] for gap in result.gaps if gap["scope_id"] == "structure.runtime_libraries"]
    assert reason.startswith("1 source files of programs could not be read")


@pytest.mark.parametrize("elf", [False, True], ids=["pe", "elf"])
def test_a_linker_intermediate_is_an_alias_of_its_program(elf: bool) -> None:
    suffix = "" if elf else ".exe"
    same = {"elf": elf, "imports": ("base!run",)}
    program = _binary(f"out/tool{suffix}", "base", **same)
    copy, moved = _binary(f"out/tool_stage1{suffix}", "base", **same), _binary(f"tmp/tool_old{suffix}", "base", **same)
    relinked = _binary(f"out/tool_other{suffix}", "base", **same, stamp=2000)
    result = structure(FakeEvidenceView().add(*program, *copy, *moved, *relinked), Limits())
    facts = {fact.name: fact for fact in _facts(result, FactKind.PROCESS)}
    assert sorted(facts) == ["tool", "tool_old", "tool_other"], "another folder or link stamp is another program"
    assert facts["tool"].attributes["aliases"] == ("tool_stage1",)
    assert facts["tool"].attributes["artifact_path"] == f"out/tool{suffix}"
    assert "structure.same_linked_program" in {ref.rule for ref in facts["tool"].evidence}


def test_a_similar_program_the_build_declares_is_no_alias() -> None:
    programs = [_binary(f"out/{name}", "base", unit=UNIT, elf=True, imports=("base!run",)) for name in ("tool", "tool_x")]
    view = FakeEvidenceView().add(_unit(_point("tool_x", "executable")), *programs[0], *programs[1])
    assert [fact.name for fact in _facts(structure(view, Limits()), FactKind.PROCESS)] == ["tool", "tool_x"]


@pytest.mark.parametrize("elf", [False, True], ids=["pe", "elf"])
def test_a_program_nothing_ties_to_the_build_gets_none_of_its_files(elf: bool) -> None:
    suffix, dynamic, system = ("", ".so", "libc.so.6") if elf else (".exe", ".dll", "KERNEL32.dll")
    core = _binary(f"out/Core{dynamic}", elf=elf)
    view = FakeEvidenceView().add(
        _msbuild("msbuild-1", Core=("core/c.cpp",)), *core, *_binary(f"out/uses{suffix}", f"Core{dynamic}", elf=elf),
        *_binary(f"out/prebuilt{suffix}", system, elf=elf), _artifact(f"out/unread{suffix}", unit="script_build"))
    view.add_captured_build(_capture("script_build", "scope-cpp", "core/c.cpp", "loose/x.cpp"))
    result = structure(view, Limits())
    facts = {fact.name: fact.attributes for fact in _facts(result, FactKind.PROCESS)}
    assert facts["prebuilt"]["sources_unknown"] is True
    assert not {"unit_source_paths", "codeql_scope_ids"} & set(facts["prebuilt"])
    for name in ("uses", "unread"):  # one loads a library of the build, the other was never inspected
        assert facts[name]["unit_source_paths"] and "sources_unknown" not in facts[name]
    (reason,) = [gap["reason"] for gap in result.gaps if gap["scope_id"] == "structure.programs_without_sources"]
    assert reason.startswith("1 built programs have no source files")


def test_a_build_where_nothing_is_tied_to_sources_stays_undecided() -> None:
    view = FakeEvidenceView().add(*_binary("out/only.exe", "KERNEL32.dll"))
    view.add_captured_build(_capture("script_build", "scope-cpp", "src/a.cpp"))
    (only,) = _facts(structure(view, Limits()), FactKind.PROCESS)
    assert only.attributes["unit_source_paths"] == ("src/a.cpp",)


_FILES = ("app/a.cpp", "tool/t.cpp", "both/s.cpp", "none/n.cpp")


def _two_programs(*paths: str, elf: bool = False) -> tuple[FakeEvidenceView, dict[str, str]]:
    """Two built programs and a library in one captured build that lists its files only as a whole."""
    suffix, dynamic = ("", ".so") if elf else (".exe", ".dll")
    built = [_binary(f"out/{name}", *needs, elf=elf) for name, *needs in (
        (f"app{suffix}", f"Core{dynamic}"), (f"tool{suffix}",), (f"Core{dynamic}",))]
    view = FakeEvidenceView().add(*(item for pair in built for item in pair))
    view.add_captured_build(_capture("script_build", "scope-cpp", *(paths or _FILES)))
    return view, {made.name.partition(".")[0]: made.entity_id for made, _seen in built}


def _symbol_gap(result: LaneResult) -> tuple[str, str] | None:
    found = [(gap["code"], gap["reason"]) for gap in result.gaps if gap["scope_id"] == "structure.debug_symbols"]
    assert len(found) <= 1
    return found[0] if found else None


@pytest.mark.parametrize("elf", [False, True], ids=["pe", "elf"])
def test_a_file_only_one_binary_has_symbols_for_belongs_to_it(elf: bool) -> None:
    view, ids = _two_programs(elf=elf)
    view.add_symbols(ids["app"], "app/a.cpp", "both/s.cpp").add_symbols(ids["tool"], "tool/t.cpp", "both/s.cpp")
    result = structure(view, Limits())
    app, tool = (fact.attributes for fact in _facts(result, FactKind.PROCESS))
    assert app["source_paths"] == app["symbol_source_paths"] == ("app/a.cpp",)
    assert tool["source_paths"] == tool["symbol_source_paths"] == ("tool/t.cpp",)
    assert "sources_unknown" not in tool, "its own debug symbols tie the program to the build"
    code, reason = _symbol_gap(result) or ("", "")
    assert code == GapCode.PROVENANCE_UNAVAILABLE.value
    assert "holds 2 compiled files" in reason and "1 are in several binaries" in reason and reason.endswith("1 in none")
    (row,) = [row for row in result.ledger if (row.producer, row.output_kind) == SYMBOL_INPUT]
    assert (row.state, row.records_read) == (InputState.READ, 3)


def test_files_a_library_has_symbols_for_reach_the_program_that_loads_it() -> None:
    view, ids = _two_programs("core/c.cpp", "tool/t.cpp")
    view.add_symbols(ids["Core"], "core/c.cpp").add_symbols(ids["tool"], "tool/t.cpp")
    result = structure(view, Limits())
    (core,) = _facts(result, FactKind.LIBRARY)
    assert core.attributes["symbol_source_paths"] == ("core/c.cpp",) and _symbol_gap(result) is None
    dfd = assemble((result,), load_reference(Path(__file__).resolve().parents[1]), Limits())
    files = {item.name: item.attributes["source_files"] for item in dfd.elements if item.kind is ElementKind.PROCESS}
    assert files == {"app": ("core/c.cpp",), "tool": ("tool/t.cpp",)}


def test_a_program_with_symbols_does_not_get_files_they_show_only_elsewhere() -> None:
    view, ids = _two_programs()
    view.add_symbols(ids["app"], "app/a.cpp", "both/s.cpp").add_symbols(ids["Core"], "both/s.cpp")
    app, tool = (fact.attributes for fact in _facts(structure(view, Limits()), FactKind.PROCESS))
    assert "both/s.cpp" in app["unit_source_paths"] and "none/n.cpp" in app["unit_source_paths"]
    assert tool["sources_unknown"] is True
    view.add_symbols(ids["tool"], "none/n.cpp")
    _app, tool = (fact.attributes for fact in _facts(structure(view, Limits()), FactKind.PROCESS))
    assert tool["source_paths"] == ("none/n.cpp",) and "both/s.cpp" not in tool.get("unit_source_paths", ())


def test_a_listed_file_keeps_its_owner_whatever_the_symbols_say() -> None:
    view, ids = _two_programs("app/a.cpp")
    view.add(_msbuild("msbuild-1", tool=("app/a.cpp",))).add_symbols(ids["app"], "app/a.cpp")
    app, tool = (fact.attributes for fact in _facts(structure(view, Limits()), FactKind.PROCESS))
    assert tool["source_paths"] == ("app/a.cpp",) and app["source_paths"] == ()
    assert not any(query[0] == "symbol_binaries" and query[1] for query in view.queries)


@pytest.mark.parametrize(("state", "named"), [(None, "absent"), (InputState.DISABLED, "disabled")])
def test_without_debug_symbols_the_files_stay_undecided_with_a_named_gap(state: InputState | None, named: str) -> None:
    view, _ids = _two_programs()
    if state is not None:
        view.set_status(*SYMBOL_INPUT, state)
    result = structure(view, Limits())
    app = _facts(result, FactKind.PROCESS)[0].attributes
    assert app["unit_source_paths"] == tuple(sorted(_FILES)) and "symbol_source_paths" not in app
    code, reason = _symbol_gap(result) or ("", "")
    assert code == GapCode.INPUT_UNAVAILABLE.value
    assert reason.startswith(f"the debug symbol index is {named}; 4 compiled files")


def test_a_binary_the_lane_does_not_know_leaves_the_file_undecided_and_an_object_file_does_not() -> None:
    view, ids = _two_programs("app/a.cpp", "tool/t.cpp")
    view.add_symbols(ids["app"], "app/a.cpp", "tool/t.cpp").add_symbols("asr:object_file:" + "1" * 64, "app/a.cpp")
    view.add_symbols("asr:executable:" + "2" * 64, "tool/t.cpp")
    result = structure(view, Limits())
    assert _facts(result, FactKind.PROCESS)[0].attributes["source_paths"] == ("app/a.cpp",)
    assert "1 in a binary that is no known program or library" in (_symbol_gap(result) or ("", ""))[1]


def test_symbols_of_two_copies_of_one_program_name_one_program() -> None:
    app = _binary("out/app.exe", "Core.dll", imports=("core!run",))
    copy = _binary("out/app_stage1.exe", "Core.dll", imports=("core!run",))
    view = FakeEvidenceView().add(*app, *copy, *_binary("out/Core.dll"))
    view.add_captured_build(_capture("script_build", "scope-cpp", "app/a.cpp"))
    view.add_symbols(app[0].entity_id, "app/a.cpp").add_symbols(copy[0].entity_id, "app/a.cpp")
    (fact,) = _facts(structure(view, Limits()), FactKind.PROCESS)
    assert fact.attributes["aliases"] == ("app_stage1",) and fact.attributes["source_paths"] == ("app/a.cpp",)
