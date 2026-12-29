"""Tree-sitter entry points and sinks of a native scope belong to the build that read their file."""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from appsec_review.graph.contract import Coverage, Family
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.graph.normalize import CoverageRow
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.job_code_graph_index.build_membership import build_memberships, uncompiled_files
from appsec_review.jobs.job_code_graph_index.syntactic_models import supplement_scope_graph_facts
from tests.fixtures.graph.job.builder import (
    SNAPSHOT, SYNTHETIC, SYNTHETIC_PATH, TWIN, publish_archive, stage_run,
)
from appsec_review.config.declared_entry_points import parse_declared_entry_points
from tests.unit.job_code_graph_index.test_handlers import _execute_units, _publish_unit_handoff

FAMILIES = (Family.ENTRY_POINT, Family.SINK_SITE)


def _server(name: str) -> str:
    return f"""\
void save_{name}(const std::string& body) {{
    char dst[128];
    memcpy(dst, body.data(), body.size());
}}

void routes_{name}(httplib::Server& svr) {{
    svr.Post("/{name}", [&](const Request& req, Response& res) {{
        save_{name}(req.body);
    }});
}}
"""


def _supplement(paths: tuple[str, ...], *, language: str = "cpp", text: str | None = None, **options: Any) -> Any:
    return supplement_scope_graph_facts(
        facts=(), symbols=(), relations=(),
        coverage=[CoverageRow("scope", family, Coverage.COMPLETE, (), 0, {}) for family in FAMILIES],
        sources={path: SourceFile.from_bytes((text or _server(Path(path).stem)).encode()) for path in paths},
        scope={"scope_id": "scope", "language": language, "build_unit_id": None, "component_id": None},
        target_snapshot=SNAPSHOT, **options)


def _by_path(facts: Any, family: Family) -> dict[str, dict[str, Any]]:
    return {fact.location.path: fact.payload for fact in facts if fact.family is family}


def test_each_of_two_builds_owns_only_the_entry_points_of_files_it_compiled_or_included(tmp_path: Path) -> None:
    extra = {f"src/{name}": _server(Path(name).stem) for name in ("server.cpp", "client.cpp", "shared.h", "console.cpp")}
    posix, windows = "scratch/workspace/", "C_\\scratch\\workspace\\"
    staged = stage_run(tmp_path, twin=True, extra_sources=extra, archives={
        SYNTHETIC: [posix + path for path in (SYNTHETIC_PATH, "src/server.cpp", "src/shared.h")],
        TWIN: [windows + path for path in ("SRC\\Synthetic.cpp", "Src\\Client.CPP", "src\\Shared.H")]})
    result = _execute_units(staged)
    document = _publish_unit_handoff(staged, result)
    own = {SYNTHETIC: ("build-unit-synthetic", {"src/server.cpp", "src/shared.h"}),
           TWIN: ("build-unit-twin", {"src/client.cpp", "src/shared.h"})}
    for scope_id, (unit, compiled) in own.items():
        for family in FAMILIES:
            shard = [item for item in document["indexes"] if item["shard_id"] == f"graph-{scope_id}-{family.value}"]
            shards = ShardSet(staged.run_root, shard)
            facts = {row["location"]["path"]: row["payload"] for row in shards.entities(shard)
                     if (row["payload"].get("producer") or {}).get("name") == "tree-sitter"
                     and row["location"]["path"] in extra}
            assert set(facts) == set(extra)
            assert {path for path, fact in facts.items() if fact["admissibility"]["direct_eligible"]} == compiled
            assert {path: fact["scope"]["build_unit_id"] for path, fact in facts.items()} == {
                path: unit if path in compiled else None for path in extra}
            for path in set(extra) - compiled:
                assert facts[path]["result"]["build_membership"] == "not_compiled"
                assert facts[path]["coverage_status"] == "partial"
                assert facts[path]["gaps"][0].startswith("not_compiled_by_build")
        gaps = next(item["gaps"] for item in result["outputs"]["crosscheck.scopes"]["scopes"]
                    if item["scope_id"] == scope_id)
        assert sum("syntactic_not_compiled: 2 tree-sitter entry_point fact(s)" in gap for gap in gaps) == 1


def test_the_combined_graph_does_not_start_at_the_main_of_a_file_its_build_left_out(tmp_path: Path) -> None:
    staged = stage_run(tmp_path, extra_sources={"src/server.cpp": _server("server")},
                       archives={SYNTHETIC: ["scratch/workspace/src/server.cpp"]})
    _execute_units(staged)
    nodes, = staged.run_root.glob("jobs/job_code_graph_index/default/attempt_0001/out/alternate_cpg/**/cpg-nodes.jsonl")
    mains: dict[str, set[str]] = {}
    for node in map(json.loads, nodes.read_text(encoding="utf-8").splitlines()):
        if node["node_kind"] == "function" and node["name"] == "main":
            mains.setdefault(node["path"], set()).update(node["entrypoint_sources"])
    # CodeQL reports argv as input of the first main. The native scope has no compile record.
    assert mains == {SYNTHETIC_PATH: {"codeql_entry_point"}, "native/main.cpp": {"syntactic_entrypoint"}}


def test_the_job_starts_stored_paths_at_the_functions_its_configuration_lists(tmp_path: Path) -> None:
    staged = stage_run(tmp_path)
    declared = parse_declared_entry_points({"entries": [
        {"function": "copy_unchecked", "path": SYNTHETIC_PATH, "parameter": "src", "sender": "logged_in_user"},
        {"function": "copy_unchecked", "path": "src/gone.cpp"}]})
    job = replace(staged.config.job("job_code_graph_index"), declared_entry_points=declared)
    staged.config = replace(staged.config, jobs={**staged.config.jobs, "job_code_graph_index": job})
    result = _execute_units(staged)

    out = staged.run_root / "jobs/job_code_graph_index/default/attempt_0001/out/alternate_cpg"
    [paths] = out.glob("**/cpg-paths.jsonl")
    record = {"position": 0, "path": SYNTHETIC_PATH, "line": 41, "sender": "logged_in_user", "certain": True,
              "source": "declared_entry_point", "parameter": "src"}
    records = [json.loads(line) for line in paths.read_text(encoding="utf-8").splitlines()]
    schema = Draft202012Validator(json.loads(Path("docs/schemas/code-graph-index/alternate-cpg.schema.json").read_text()))
    assert {path["sink_name"] for path in records if path.get("declared_entry") == record} == {
        "access to array [memory_write]", "memcpy [memory_write]"}
    for row in [*records, *(json.loads(line) for file in out.glob("**/cpg-nodes.jsonl") for line in file.open())]:
        schema.validate(row)
    counts = result["outputs"]["acceptance.publish_handoff"]["counts"]
    assert counts["declared_entry_functions"] == counts["declared_entry_functions_with_path"] == 1
    assert "declared_entry_points.entries[1]" in json.dumps(result["outputs"])


def test_a_file_is_uncompiled_only_when_every_native_scope_that_plans_it_says_so() -> None:
    def scope(language: str, paths: str, compiled: str | None) -> dict[str, Any]:
        return {"language": language, "files": [{"path": path} for path in paths],
                "build_membership": {"compiled": None if compiled is None else list(compiled)}}

    first, second = scope("cpp", "abcd", "a"), scope("c", "abc", "b")
    assert uncompiled_files([first, second]) == {"c", "d"}
    assert uncompiled_files([first, second, scope("cpp", "c", None)]) == {"d"}
    failed_export = {"language": "cpp", "files": [{"path": "d"}]}
    assert uncompiled_files([first, second, failed_export]) == {"c"}
    assert uncompiled_files([scope("python", "xy", "x")]) == frozenset()


def test_an_uncompiled_file_is_counted_and_never_displaces_a_compiled_one_at_the_bound() -> None:
    from appsec_review.graph.contract import GraphSettings

    paths = tuple(f"other/tool{index}.cpp" for index in range(6)) + ("src/server.cpp",)
    membership = {"compiled": ["src/server.cpp"], "build_unit_id": "unit-server", "reason": None}
    result = _supplement(paths, build_membership=membership)
    row = next(row for row in result.coverage if row.family is Family.ENTRY_POINT)
    assert (row.status, row.facts, row.counts["syntactic_not_compiled"]) == (Coverage.PARTIAL, 7, 6)
    assert any("syntactic_not_compiled: 6 " in gap for gap in row.gaps)
    bounded = _supplement(paths, build_membership=membership, settings=GraphSettings(max_facts_per_family_per_scope=1))
    assert set(_by_path(bounded.facts, Family.ENTRY_POINT)) == {"src/server.cpp"}


def test_a_native_scope_without_a_compile_record_keeps_its_facts_as_unknown() -> None:
    result = _supplement(("src/server.cpp",))
    for family in FAMILIES:
        fact = _by_path(result.facts, family)["src/server.cpp"]
        assert fact["admissibility"]["direct_eligible"] is True
        assert (fact["result"]["build_membership"], fact["scope"]["build_unit_id"]) == ("unknown", None)
    assert all(row.status is Coverage.PARTIAL and "build_membership_unknown: 1 " in row.gaps[0]
               for row in result.coverage)


def test_a_fact_only_tree_sitter_produced_does_not_agree_with_itself() -> None:
    result = _supplement(("src/server.cpp",), build_membership={"compiled": ["src/server.cpp"]})
    assert Counter((fact.payload["cross_check"]["state"], len(fact.payload["cross_check"]["producers"]))
                   for fact in result.facts) == {("not_covered", 0): len(result.facts)}
    assert all(fact.payload["admissibility"]["direct_eligible"] for fact in result.facts)


def test_an_interpreted_scope_has_no_build_membership() -> None:
    text = ("from http.server import BaseHTTPRequestHandler\nimport os\n\n"
            "class H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        os.system(self.path)\n")
    result = _supplement(("app/web.py",), language="python", text=text)
    assert result.facts and all("build_membership" not in fact.payload["result"] for fact in result.facts)
    assert all(row.status is Coverage.COMPLETE and not row.gaps for row in result.coverage)


def _scope(**changes: Any) -> dict[str, Any]:
    return {"scope_id": "scope-a", "mode": "imported", "external_database_id": "capture-a", "build_unit_id": None,
            "external_source_prefix": "D:\\work\\app", "files": [{"path": "src/server.cpp"}, {"path": "src/tool.cpp"}],
            **changes}


def _summary(held: int) -> dict[str, Any]:
    return {"scopes": [{"scope_id": "scope-a", "source_coverage": {
        "scope_files_in_database": held, "outside_target_files_in_database": 0}}]}


def test_an_imported_windows_database_names_its_files_but_no_build_unit(tmp_path: Path) -> None:
    publish_archive(tmp_path, "scope-a", ["d_\\WORK\\App\\Src\\Server.cpp"])
    found = build_memberships(tmp_path, [_scope()], _summary(1))["scope-a"]
    assert (found["compiled"], found["build_unit_id"], found["reason"]) == (["src/server.cpp"], None, None)


@pytest.mark.parametrize(("changes", "summary", "archive", "reason"), [
    ({}, _summary(1), None, "was not published"),
    ({}, _summary(2), ["D_/work/app/src/server.cpp"], "not the 2 and 0"),
    ({}, None, ["D_/work/app/src/server.cpp"], "does not say how many"),
    ({"mode": "none"}, _summary(1), ["D_/work/app/src/server.cpp"], "does not come from a build"),
    ({}, _summary(0), [], "none of the scope's source files"),
], ids=["no-database", "changed-archive", "no-summary", "no-build", "empty-archive"])
def test_an_unusable_compile_record_is_unknown_with_its_reason(tmp_path: Path, changes, summary, archive, reason) -> None:
    if archive is not None:
        publish_archive(tmp_path, "scope-a", archive)
    found = build_memberships(tmp_path, [_scope(**changes)], summary)["scope-a"]
    assert found["compiled"] is None and reason in found["reason"]
