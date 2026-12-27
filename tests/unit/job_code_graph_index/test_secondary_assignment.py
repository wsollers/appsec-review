"""Tree-sitter shards are secondary producers assigned to the CodeQL scopes whose files they parsed (T-5016).

On smoke-cpp run 2026-11-14-0005 the load unit assigned no secondary shard: the clangd job had indexed
nothing (its build unit was BLOCKED_BY_COMPILE on a low-confidence heuristic gap), the Clang AST and IR
shards were empty, and the three populated tree-sitter shards were not a recognised producer.
"""
from __future__ import annotations

from appsec_review.graph.contract import Producer
from appsec_review.jobs.job_code_graph_index import scopes as s
from tests.fixtures.graph.secondary.builder import TREE_SITTER_SCOPE, build_secondary


def _scope(scope_id: str, *paths: str) -> dict:
    return {"scope_id": scope_id, "language": "cpp", "export_status": s.SUCCEEDED,
            "files": [{"path": path, "sha256": "0" * 64} for path in paths]}


def test_tree_sitter_scope_shards_are_a_producer_and_coverage_shards_are_not() -> None:
    assert s.secondary_producer({"name": "analysis", "shard_id": TREE_SITTER_SCOPE,
                                 "producer": {"job": "job_tree_sitter_ast"}}) is Producer.TREE_SITTER
    assert s.secondary_producer({"name": "analysis", "shard_id": "tree-sitter-coverage-attempt_0001",
                                 "producer": {"job": "job_tree_sitter_ast"}}) is None
    assert s.secondary_producer({"name": "observations", "shard_id": TREE_SITTER_SCOPE,
                                 "producer": {"job": "job_tree_sitter_ast"}}) is None
    assert Producer.TREE_SITTER in s.SECONDARY_PRODUCERS and Producer.TREE_SITTER in s.CALL_EDGE_PRODUCERS
    assert "job_tree_sitter_ast" in s.SECONDARY_JOBS and Producer.TREE_SITTER in s.CARD_PRODUCER_ORDER


def test_tree_sitter_and_clangd_shards_go_to_the_scope_holding_their_files(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    shards = list(fixture.shard_set.shards)
    native = _scope("codeql-cpp-native-main", "src/net.c", "src/io.c")
    other = _scope("codeql-cpp-other", "other/x.c")
    assigned = s.assign_secondary(fixture.run_root, shards, [native, other])
    assert [item["shard_id"] for item in assigned["codeql-cpp-native-main"]["tree-sitter"]] == [TREE_SITTER_SCOPE]
    assert [item["shard_id"] for item in assigned["codeql-cpp-native-main"]["clangd"]] == ["clangd-native"]
    assert assigned["codeql-cpp-other"]["tree-sitter"] == [] and assigned["codeql-cpp-other"]["clangd"] == []
    # Syntax depends on no build, so a second scope sharing one file is checked too; a clangd index is one build's.
    overlapping = _scope("codeql-cpp-part", "src/net.c", "other/x.c")
    assigned = s.assign_secondary(fixture.run_root, shards, [native, overlapping])
    owners = {name: [scope_id for scope_id, values in assigned.items() if values[name]]
              for name in ("tree-sitter", "clangd", "llvm-ir", "clang-ast")}
    assert owners == {"tree-sitter": ["codeql-cpp-native-main", "codeql-cpp-part"],
                      **{name: ["codeql-cpp-native-main"] for name in ("clangd", "llvm-ir", "clang-ast")}}


def _shard(fixture, shard_id: str, language: str) -> dict:
    """The fixture's tree-sitter shard under another id and language."""
    shard = next(item for item in fixture.shard_set.shards if item["shard_id"] == TREE_SITTER_SCOPE)
    return {**shard, "shard_id": shard_id, "producer": {**shard["producer"], "language": language}}


def test_two_databases_of_one_source_tree_both_get_every_syntax_shard_and_one_gets_each_build_index(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    shards = [*fixture.shard_set.shards, _shard(fixture, "second-syntax", "cpp")]
    scopes = [_scope(scope_id, "src/net.c", "src/io.c") for scope_id in ("codeql-b", "codeql-a")]
    for order in (scopes, scopes[::-1]):
        assigned = s.assign_secondary(fixture.run_root, shards, order)
        for scope_id in ("codeql-a", "codeql-b"):
            assert [item["shard_id"] for item in assigned[scope_id]["tree-sitter"]] == sorted(
                [TREE_SITTER_SCOPE, "second-syntax"])
        for name in ("clangd", "llvm-ir", "clang-ast"):
            assert assigned["codeql-a"][name] and not assigned["codeql-b"][name]
        assert s.secondary_absence(shards, order, assigned) == {}


def test_without_a_planned_file_match_a_syntax_shard_has_one_fallback_owner(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    shards = list(fixture.shard_set.shards)
    scopes = [_scope("codeql-a"), _scope("codeql-b"), _scope("codeql-c", "elsewhere/a.c")]
    assigned = s.assign_secondary(fixture.run_root, shards, scopes)
    assert [scope_id for scope_id, values in assigned.items() if values["tree-sitter"]] == ["codeql-a"]
    assert s.secondary_absence(shards, scopes, assigned) == {
        "codeql-b": dict.fromkeys(("no_secondary_index", "no_tree_sitter_index"), "the scope lists no planned file, "
                                  "so none of the 1 accepted C/C++ tree-sitter indexes applies"),
        "codeql-c": dict.fromkeys(("no_secondary_index", "no_tree_sitter_index"), "none of the 1 accepted C/C++ "
                                  "tree-sitter indexes locates a planned file of the scope")}


def test_a_scope_of_another_language_gets_no_index_and_a_gap_with_its_counts_and_reason(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    # All of them locate rows in the files the Python scope plans.
    shards = [*fixture.shard_set.shards, *(_shard(fixture, f"python-{n}", "python") for n in range(3))]
    python = {**_scope("codeql-py", "src/net.c", "src/io.c"), "language": "python"}
    java = {**_scope("codeql-java", "src/net.c"), "language": "java"}
    native = _scope("codeql-cpp", "src/net.c")
    assigned = s.assign_secondary(fixture.run_root, shards, [python, java, native])
    assert not any([*assigned["codeql-py"].values(), *assigned["codeql-java"].values()])
    assert [item["shard_id"] for item in assigned["codeql-cpp"]["tree-sitter"]] == [TREE_SITTER_SCOPE]

    absent = s.secondary_absence(shards, [python, java, native], assigned)
    assert "codeql-cpp" not in absent
    python["secondary_absent"], java["secondary_absent"] = absent["codeql-py"], absent["codeql-java"]
    assert s.absence_gaps(python, facts=40, calls=12) == [
        "no_secondary_index: none of the 40 facts (12 call sites) of python scope codeql-py was checked against a "
        "second producer: call matching supports C and C++ only, so the 3 accepted python tree-sitter indexes are "
        "not used"]
    assert "the run has no accepted tree-sitter index of this language" in s.absence_gaps(java, facts=1, calls=0)[0]
    assert s.absence_gaps(python, facts=0, calls=0) == []


def test_a_native_scope_with_only_a_build_index_names_the_missing_syntax(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    shards = [item for item in fixture.shard_set.shards if item["shard_id"] != TREE_SITTER_SCOPE]
    native = _scope("codeql-cpp", "src/net.c", "src/io.c")
    native["secondary_absent"] = s.secondary_absence(
        shards, [native], s.assign_secondary(fixture.run_root, shards, [native]))["codeql-cpp"]
    assert s.absence_gaps(native, facts=5, calls=3) == [
        "no_tree_sitter_index: none of the 3 call sites of cpp scope codeql-cpp was checked against syntax: the run "
        "has no accepted C/C++ tree-sitter index"]
    assert s.absence_gaps(native, facts=5, calls=0) == []


def test_a_shard_touching_no_scope_file_is_not_assigned(tmp_path) -> None:
    fixture = build_secondary(tmp_path)
    assigned = s.assign_secondary(fixture.run_root, list(fixture.shard_set.shards), [_scope("codeql-cpp-x", "elsewhere/a.c")])
    assert assigned == {"codeql-cpp-x": {producer.value: [] for producer in s.SECONDARY_PRODUCERS}}


def test_skipped_or_failed_export_retains_secondary_shards_and_true_card_states(tmp_path) -> None:
    from dataclasses import asdict
    import hashlib
    from appsec_review.retrieval import IndexBuilder, IndexIdentity
    from appsec_review.retrieval.index import INDEX_SCHEMA

    fixture = build_secondary(tmp_path)

    def _empty_shard(shard_id: str, producer_meta: dict) -> dict:
        fp = hashlib.sha256(shard_id.encode("utf-8")).hexdigest()
        path = fixture.run_root / "data" / "indices" / "analysis" / f"{shard_id}.sqlite"
        builder = IndexBuilder(path, name="analysis", fingerprint=fp, target_snapshot="a" * 64, shard_id=shard_id)
        builder.add_coverage(f"analysis:{shard_id}", "partial", "skipped")
        sha = builder.build()
        return asdict(IndexIdentity("analysis", INDEX_SCHEMA, sha, fp,
                                    path.relative_to(fixture.run_root).as_posix(), producer_meta, (), shard_id))

    skipped_ir = _empty_shard(
        "cpp-build-unit-alpha-ir",
        {"job": "job_cpp_compiled_analysis", "branch": "ir",
         "seeded": {"mode": "seeded", "skipped": True, "seed_count": 2, "resolved_seed_count": 0,
                    "gaps": ["compile_replay_skipped"]}},
    )
    py_ts = _empty_shard(
        "python-scope-1",
        {"job": "job_tree_sitter_ast", "language": "python", "seeded": {"mode": "whole_program"}},
    )

    shards = [
        sh for sh in fixture.shard_set.shards
        if not (sh.get("producer") or {}).get("branch") == "ir"
    ] + [skipped_ir, py_ts]

    skipped_scope = {
        "scope_id": "codeql-unit-skipped",
        "language": "cpp",
        "root": ".",
        "build_unit_id": "build-unit-alpha",
        "export_status": "SKIPPED",
        "seeded": {"mode": "seeded", "skipped": True, "seed_count": 2, "resolved_seed_count": 0,
                   "gaps": ["database_unavailable"]},
        "files": [{"path": "src/net.c", "sha256": "0" * 64}, {"path": "src/io.c", "sha256": "0" * 64}],
    }
    assigned = s.assign_secondary(fixture.run_root, shards, [skipped_scope])
    sec = assigned["codeql-unit-skipped"]
    assert [it["shard_id"] for it in sec["tree-sitter"]] == [TREE_SITTER_SCOPE]
    assert [it["shard_id"] for it in sec["clangd"]] == ["clangd-native"]
    assert [it["shard_id"] for it in sec["llvm-ir"]] == ["cpp-build-unit-alpha-ir"]
    assert all(it["shard_id"] != "python-scope-1" for items in sec.values() for it in items)

    skipped_scope["inputs"] = {"secondary": sec, "analyzers": {}}
    by_name = {row["name"]: row for row in s.card_producers(skipped_scope)}
    assert by_name["codeql-export"]["state"] == "skipped"
    assert by_name["llvm-ir"]["state"] == "skipped"
    assert "compile_replay_skipped" in by_name["llvm-ir"]["gaps"]
    assert by_name["clangd"]["state"] == "whole_program"
    assert by_name["tree-sitter"]["state"] == "whole_program"
    assert by_name["joern-cpg"]["state"] == "not_run"

    # Empty-file scope fallback (e.g. failed export without planned file list) preserves single-scope ownership
    # and prefers matching build_unit_id before tie-breaking on scope_id.
    bu_alpha_ir = _empty_shard(
        "cpp-build-unit-alpha-ir-empty",
        {"job": "job_cpp_compiled_analysis", "branch": "ir", "seeded": {"mode": "whole_program"}},
    )
    empty_failed_a = {
        "scope_id": "codeql-cpp-empty-a",
        "language": "cpp",
        "root": "src",
        "build_unit_id": "build-unit-other",
        "export_status": "FAILED",
        "files": [],
    }
    empty_failed_b = {
        "scope_id": "codeql-cpp-empty-b",
        "language": "cpp",
        "root": "src",
        "build_unit_id": "build-unit-alpha",
        "export_status": "FAILED",
        "files": [],
    }
    non_overlapping = _scope("codeql-cpp-disjoint", "elsewhere/a.c")
    fallback_assigned = s.assign_secondary(
        fixture.run_root, [*fixture.shard_set.shards, bu_alpha_ir], [non_overlapping, empty_failed_a, empty_failed_b]
    )
    assert fallback_assigned["codeql-cpp-disjoint"]["clangd"] == []
    owners = [sid for sid, vals in fallback_assigned.items() if vals["clangd"]]
    assert owners == ["codeql-cpp-empty-a"]
    assert [it["shard_id"] for it in fallback_assigned["codeql-cpp-empty-b"]["llvm-ir"]] == [
        "cpp-build-unit-alpha-ir-empty"
    ]
