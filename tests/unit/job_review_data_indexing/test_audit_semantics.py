"""Offline producer/reader regressions for T-5173, T-5174 and T-5175."""

from contextlib import closing
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import jsonschema
import pytest

from appsec_review.indexing import derive, links, matrix, products
from appsec_review.indexing.derive import Derived, fact, publish_derived
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import ShardSet, accepted_handoff, as_identity, digest
from appsec_review.jobs.job_review_data_indexing.job import JOB_ID, _self_rows, build_job
from appsec_review.jobs.job_owasp_control_assessment.job import PRODUCES as OWASP_PRODUCES
from appsec_review.owasp_workbench.indexes import publish_manifest, publish_shard
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity,
    RetrievalCore, SourceLocation, write_manifest,
)
from appsec_review.retrieval.boundary_members import boundary_members
from appsec_review.retrieval.core import RetrievalLimits
from appsec_review.runtime import UnitContext
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_review_data_indexing.test_handlers import _seed_unit_run


SNAPSHOT = "target-sha256:" + "9" * 64
OWASP = "job_owasp_control_assessment"
ROOT = Path(__file__).resolve().parents[3]


def _entity(kind, key, payload=None, *, native=None, location=None):
    identity = LogicalIdentity.derive(kind, SNAPSHOT, {"key": key})
    return EntityRecord(identity, native or key, key, key, payload or {}, location)


def _shard(run, index, shard_id, job, entities=(), *, coverage=("complete",), producer=None):
    fp = digest({"index": index, "shard": shard_id})
    path = run / "data" / "indices" / index / shard_id / f"{fp}.sqlite"
    builder = IndexBuilder(path, name=index, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for item in entities:
        builder.add_entity(item)
    for number, status in enumerate(coverage):
        area, status, gap = status if isinstance(status, tuple) else (
            f"scope-{number}", status, None if status == "complete" else f"scope-{number} failed")
        builder.add_coverage(area, status, gap)
    return asdict(IndexIdentity(index, "appsec-review/retrieval-index/2", builder.build(), fp,
                                path.relative_to(run).as_posix(), {"job": job, **(producer or {})}, (), shard_id))


def _seed_codeql_summary(run: Path, shards: list[dict]) -> None:
    inst = run / "jobs" / "job_codeql_analysis" / "default"
    att = inst / "attempt_0001"
    scopes = [
        {
            "scope": {"scope_id": s["producer"].get("scope_id", s["shard_id"]),
                      "language": s["producer"].get("language", "python"),
                      "build_unit_id": s["producer"].get("build_unit_id")},
            "terminal_status": "SUCCEEDED",
            "index_identity": s,
        }
        for s in shards
    ]
    atomic_json(att / "out/codeql_plan_and_summary/summary.json", {"record_type": "scope_index_bindings", "scopes": scopes})
    write_instance_status(att, run_id=run.name, job_id="job_codeql_analysis", instance="default",
                          attempt_id="attempt_0001", terminal_status="SUCCEEDED", source_fingerprint=SNAPSHOT, started_at="2026-04-07T00:00:00Z", completed_at="2026-04-07T00:00:01Z", duration_ms=1000)
    flip_current_symlink(inst, "attempt_0001")


@pytest.mark.parametrize("states,expected", [
    (("unavailable",), "unavailable"), (("partial",), "partial"),
    (("complete", "unavailable"), "partial"), ((), "partial"), (("complete",), "complete"),
])
def test_codeql_language_and_unit_require_actual_coverage(tmp_path, states, expected):
    shard = _shard(tmp_path, "observations", "codeql-python", "job_codeql_analysis",
                   coverage=states, producer={"language": "python", "scope_id": "scope-python",
                                              "build_unit_id": "unit-python"})
    _seed_codeql_summary(tmp_path, [shard])
    store = ShardSet(tmp_path, [shard])
    language = matrix.language_matrix(store, {})[0]["lanes"]["codeql"]
    unit = matrix.build_unit_matrix(store)[0]["lanes"]["codeql"]
    assert language["state"] == unit["state"] == expected
    if expected != "complete":
        assert "coverage" in language["basis"]
        assert language.get("gaps")


def test_codeql_failed_scope_does_not_contaminate_other_languages_or_units(tmp_path):
    cql_shards = [
        _shard(tmp_path, "observations", name, "job_codeql_analysis", coverage=(status,),
               producer={"language": language, "scope_id": "scope-" + name, "build_unit_id": name})
        for name, language, status in (("py-ok", "python", "complete"), ("py-failed", "python", "unavailable"),
                                       ("js-ok", "javascript", "complete"))
    ]
    _seed_codeql_summary(tmp_path, cql_shards)
    store = ShardSet(tmp_path, cql_shards)
    languages = {row["language"]: row["lanes"]["codeql"]["state"] for row in matrix.language_matrix(store, {})}
    units = {row["build_unit_id"]: row["lanes"]["codeql"]["state"] for row in matrix.build_unit_matrix(store)}
    assert languages == {"javascript/typescript": "complete", "python": "partial"}
    assert units == {"js-ok": "complete", "py-failed": "unavailable", "py-ok": "complete"}


def test_native_lanes_follow_the_recorded_status_and_not_the_shard_count(tmp_path):
    reason = "this host cannot replay the unit's build"

    def compiled(unit, branch, coverage, entities=()):
        return _shard(tmp_path, "analysis", f"cpp-{unit}-{branch}", "job_cpp_compiled_analysis", entities,
                      coverage=[coverage], producer={"unit": f"analysis.{branch}", "branch": branch})

    def lanes(shards):
        store = ShardSet(tmp_path, [source, *shards])
        return ({row["build_unit_id"]: row["lanes"]["compiled"] for row in matrix.build_unit_matrix(store)},
                next(row["lanes"] for row in matrix.language_matrix(store, {}) if row["language"] == "c/c++"))

    source = _shard(tmp_path, "source", "files", "job_target_catalog",
                    [_entity(EntityKind.SOURCE_FILE, "src/a.cpp", {"language": "cpp", "path": "src/a.cpp"})])
    blocked = [*(compiled("win-app", branch, (branch, "unavailable", reason)) for branch in matrix.COMPILED_BRANCHES),
               _shard(tmp_path, "analysis", "clangd-coverage-attempt_0001", "job_cpp_symbol_index",
                      coverage=[("clangd:win-app", "unavailable", reason)])]
    _seed_codeql_summary(tmp_path, [])
    units, language = lanes(blocked)
    assert set(units) == {"win-app"}
    assert (units["win-app"]["state"], units["win-app"]["count"]) == ("unavailable", 0)
    assert {item["state"] for item in units["win-app"]["branches"].values()} == {"unavailable"}
    for cell in (units["win-app"], language["compiled"], language["symbols"]):
        assert cell["state"] == "unavailable" and cell["basis"] == f"blocked: {reason}"

    symbol = _entity(EntityKind.SYMBOL, "main", {"path": "src/a.cpp"})
    ran = [compiled("lib", branch, (branch, "complete", None), () if branch == "infer" else [symbol])
           for branch in matrix.COMPILED_BRANCHES]
    units, language = lanes([*blocked, *ran])
    assert (units["lib"]["state"], units["lib"]["count"]) == ("complete", 4)
    assert units["lib"]["basis"].endswith("ran and found nothing: infer")
    assert units["win-app"]["state"] == "unavailable"
    assert language["compiled"]["state"] == "partial" and any(reason in gap for gap in language["compiled"]["gaps"])

    units, _ = lanes([shard for shard in ran if not shard["shard_id"].endswith("-infer")])
    assert units["lib"]["state"] == "partial" and "infer (unavailable)" in units["lib"]["basis"]


@pytest.mark.parametrize("bound,pairs,emitted,omitted", [(1, 1, 0, 3), (3, 1, 3, 0), (4, 2, 3, 3)])
def test_advisory_link_budget_reserves_whole_provenance_bundle(tmp_path, bound, pairs, emitted, omitted):
    records = [_entity(EntityKind.TOOL_OBSERVATION, str(i),
                       {"package": f"pkg-{i}", "advisory": f"CVE-2026-{1000+i}"}) for i in range(pairs)]
    shard = _shard(tmp_path, "observations", "grype", "job_evidence_collection", records)
    store = ShardSet(tmp_path, [shard])
    derived = links.link_rule("package_advisory").build(links.LinkContext(SNAPSHOT, store, bound), store.shards)
    assert len(derived.relations) == emitted
    assert len(derived.entities) == 2 * (emitted // 3)
    assert derived.counts.get("omitted_relations", 0) == omitted
    assert derived.counts["candidate_relations"] == emitted + omitted
    assert derived.counts.get("exact_links", 0) + derived.counts.get("ambiguous_links", 0) == emitted
    assert any("truncated" in gap for gap in derived.gaps) == bool(omitted)


def test_symbol_fanout_applies_relation_not_row_bound(tmp_path):
    location = SourceLocation(SNAPSHOT, "src/app.c", "a" * 64, 0, 10, 1, 1, 1, 11, {}, "exact", 1.0)
    symbol = _entity(EntityKind.SYMBOL, "symbol", location=location)
    nodes = [_entity(EntityKind.AST_NODE, f"node-{i}", {"named": True}, location=location) for i in range(5)]
    shards = [
        _shard(tmp_path, "analysis", "symbols", "job_target_catalog", [symbol]),
        _shard(tmp_path, "analysis", "syntax", "job_tree_sitter_ast", nodes),
    ]
    store = ShardSet(tmp_path, shards)
    derived = links.link_rule("symbol_syntax").build(links.LinkContext(SNAPSHOT, store, 1), store.shards)
    assert len(derived.relations) == 1
    assert derived.counts["candidate_relations"] == 5
    assert derived.counts["omitted_relations"] == 4
    assert derived.relations[0].source_id == min(node.identity.value for node in nodes)


def _syntax_link_shards(run):
    def at(path, line, start, end, sha="a"):
        return SourceLocation(SNAPSHOT, path, sha * 64, start, end, line, line, start + 1, end + 1, {}, "exact", 1.0)

    def node(key, location, named=True):
        return _entity(EntityKind.AST_NODE, key, {"named": named, "text": "\u00e9"}, location=location)

    shared = "src/caf\u00e9 \"q\".c"
    paths = [shared, "src/b.c", "src/c.c"]
    syntax = [_shard(run, "analysis", f"syntax-{number}", "job_tree_sitter_ast", [
        node(f"{number}-wide", at(path, 1, 0, 20)), node(f"{number}-tie", at(path, 1, 0, 20)),
        node(f"{number}-token", at(path, 1, 0, 20), named=False), node(f"{number}-other", at(path, 9, 0, 20)),
        node(f"{number}-span", at(path, 5, 40, 60)), node(f"{number}-stale", at(path, 1, 0, 90, "b")),
        node(f"{number}-shared", at(shared, 1, 0, 20)), node(f"{number}-nowhere", None),
    ]) for number, path in enumerate(paths)]
    signals = [_entity(EntityKind.HISTORY_SIGNAL, f"h-{path}-{start}", native=f"symbol:{path}", location=at(
        path, 1, start, start + 20)) for path in paths for start in (0, 40, 70)]
    return [
        _shard(run, "analysis", "symbols", "job_target_catalog",
               [_entity(EntityKind.SYMBOL, f"s-{path}-{line}", location=at(path, line, 0, 4))
                for path in (*paths, "src/none.c") for line in (1, 5, 7)]),
        _shard(run, "history", "history", "job_source_history_analysis", signals), *syntax,
        _shard(run, "analysis", "syntax-unrelated", "job_tree_sitter_ast", [node("far", at("src/far.c", 1, 0, 20))]),
    ]


def test_symbol_and_history_links_share_one_read_of_each_syntax_shard(tmp_path, monkeypatch):
    from appsec_review.indexing import store as store_module

    store = ShardSet(tmp_path, _syntax_link_shards(tmp_path))
    opened = []
    real_open = ShardSet._open_shard
    monkeypatch.setattr(ShardSet, "_open_shard", lambda self, shard: (
        opened.append(shard["shard_id"]), real_open(self, shard))[1])
    # A page smaller than one shard's matches must lose and repeat nothing.
    monkeypatch.setattr(store_module, "_SYNTAX_NODES_PAGE", 2)

    def build(context, family):
        rule = links.link_rule(family)
        return rule.build(context, rule.select(store))

    context = links.LinkContext(SNAPSHOT, store, 1000)
    symbols, history = build(context, "symbol_syntax"), build(context, "history_code")
    assert sorted(name for name in opened if name.startswith("syntax-")) == [
        "syntax-0", "syntax-1", "syntax-2", "syntax-unrelated"]

    # Reused symbol links leave the history rule to read the shards itself, with the same outcome.
    assert build(links.LinkContext(SNAPSHOT, store, 1000), "history_code") == history

    nodes = [row for row in store.entities(store.select(index="analysis", job="job_tree_sitter_ast"),
                                           kinds=("ast_node",)) if row["location"]]
    lines = {(path, line) for path in ("src/b.c", "src/caf\u00e9 \"q\".c") for line in (1, 5)}
    spans = {("src/b.c", 0, 20), ("src/b.c", 40, 60), ("src/c.c", 0, 90), ("src/c.c", 1, 20)}
    by_line, by_span = links.syntax_nodes(store, lines, spans)

    def keys(found):
        return {key: [node["identity"] for node in value] for key, value in found.items()}

    def expected(wanted, key_of):
        found = {}
        for row in nodes:
            if (key := key_of(row)) in wanted:
                found.setdefault(key, []).append(row["identity"])
        return found

    assert keys(by_line) == expected(lines, lambda row: (
        row["location"]["path"], row["location"]["start_line"]) if row["payload"]["named"] else None)
    assert keys(by_span) == expected(spans, lambda row: tuple(
        row["location"][key] for key in ("path", "start_byte", "end_byte")))
    assert len(symbols.relations) == 12 and len(history.relations) == 18


@pytest.mark.parametrize("family", ["representation", "history_code", "finding_source"])
def test_other_link_rules_conserve_emitted_and_omitted_edges(tmp_path, family):
    location = SourceLocation(SNAPSHOT, "src/app.c", "a" * 64, 0, 10, 1, 1, 1, 11, {}, "exact", 1.0)
    if family == "representation":
        shards = [
            _shard(tmp_path, "artifacts", "catalog-a", "job_artifact_indexing",
                   [_entity(EntityKind.BUILD_ARTIFACT, f"artifact-{i}",
                            {"build_unit_id": "case", "sha256": "b" * 64, "workspace_path": f"out-{i}"})
                    for i in range(3)]),
            _shard(tmp_path, "build", "cpp-case-compiled", "job_cpp_compiled_analysis",
                   [_entity(EntityKind.BUILD_ARTIFACT, "compiled", {"sha256": "b" * 64})]),
        ]
    elif family == "history_code":
        shards = [
            _shard(tmp_path, "history", "history", "job_source_history_analysis",
                   [_entity(EntityKind.HISTORY_SIGNAL, "history", native="symbol:fn", location=location)]),
            _shard(tmp_path, "analysis", "syntax", "job_tree_sitter_ast",
                   [_entity(EntityKind.AST_NODE, f"node-{i}", {"named": True}, location=location)
                    for i in range(3)]),
        ]
    else:
        shards = [
            _shard(tmp_path, "source", "catalog-a", "job_target_catalog",
                   [_entity(EntityKind.SOURCE_FILE, "file", location=location)]),
            _shard(tmp_path, "observations", "semgrep", "job_evidence_collection",
                   [_entity(EntityKind.TOOL_OBSERVATION, f"obs-{i}", location=location) for i in range(3)]),
        ]
    store = ShardSet(tmp_path, shards)
    rule = links.link_rule(family)
    result = publish_derived(tmp_path, index="links", shard_id=f"links-{family}", job_id=JOB_ID,
                            unit_id="links.cross_domain", rule=family, rule_version=rule.version,
                            snapshot=SNAPSHOT, inputs={"bound": 1},
                            build=lambda: rule.build(links.LinkContext(SNAPSHOT, store, 1), store.shards))
    assert result["counts"]["relations"] == 1
    assert result["counts"]["omitted_relations"] == 2
    assert result["counts"]["candidate_relations"] == 3
    assert result["terminal_status"] == "PARTIAL"


@pytest.mark.parametrize("count", [16, 17, 40])
def test_threat_nested_bounds_preserve_totals_and_qualify_omissions(tmp_path, count):
    boundary = "network"
    state = {
        "status": "accepted", "handoff_sha256": "b" * 64, "gaps": [],
        "dfd": {
            "boundaries": [{"id": boundary, "inside": ["server"]}],
            "flows": [{"id": f"flow-{i:03}", "source": "client", "target": "server", "crosses": [boundary]}
                      for i in reversed(range(count))],
        },
        "threat_model": {
            "entry_points": [{"id": f"entry-{i:03}", "process": "server"} for i in reversed(range(count))],
            "threats": [{"id": f"threat-{i:03}", "boundary_ids": [boundary]}
                        for i in reversed(range(count))],
        },
    }
    context = products.ProductContext(tmp_path, SNAPSHOT, ShardSet(tmp_path, ()), {}, {}, {}, 100,
                                      threat_model=state)
    rule = products.product_rule("threat_boundaries")
    derived = rule.build(context, ())
    payload = derived.entities[0].payload
    result = payload["result"]
    for total, detail in (("flow_count", "cross_boundary_flows"), ("entry_point_count", "entry_points"),
                          ("threat_count", "threats")):
        assert result[total] == count
        assert len(result[detail]) == 16
    assert result["cross_boundary_flows"][0]["flow_id"] == "flow-000"
    assert payload["coverage_status"] == ("partial" if count > 16 else "complete")
    assert derived.coverage[0][1] == payload["coverage_status"]
    if count > 16:
        assert any(f"{count - 16}" in gap and "cross_boundary_flows" in gap for gap in payload["gaps"])
        assert any("truncated" in gap for gap in derived.gaps)
    jsonschema.validate(result, json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text()))


def _model_product(tmp_path, files, *, dfd, threat_model=None, **context):
    """The threat boundary product of a model over catalogued ``files`` (path -> digest letter)."""
    located = [_entity(EntityKind.SOURCE_FILE, f"{path}@{letter}", {"path": path}, location=SourceLocation(
        SNAPSHOT, path, letter * 64, 0, 90, 1, 9, 1, 1, {}, "exact", 1.0)) for path, letter in files]
    shards = [_shard(tmp_path, "source", "files", "job_target_catalog", located)]
    state = {"status": "accepted", "handoff_sha256": "b" * 64, "gaps": [], "dfd": dfd, "threat_model": threat_model or {}}
    rule = products.product_rule("threat_boundaries")
    derived = rule.build(products.ProductContext(tmp_path, SNAPSHOT, ShardSet(tmp_path, shards), {}, {}, {}, 100,
                                                 threat_model=state, **context), shards)
    schema = json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text())
    boundaries = {row.payload["result"]["boundary_id"]: row for row in derived.entities
                  if row.payload["fact_type"] == "threat_boundary"}
    for row in boundaries.values():
        jsonschema.validate(row.payload["result"], schema)
    return derived, boundaries, {item.native_id: item.identity.value for item in located}


def _member_model(*paths):
    return {"elements": [{"id": "server", "kind": "process", "attributes": {"source_paths": list(paths)}}],
            "boundaries": [{"id": "network", "inside": ["server"]}]}


def test_files_that_the_model_lists_without_a_digest_link_to_their_catalogue_record(tmp_path):
    derived, boundaries, ids = _model_product(
        tmp_path, [("src/a.cpp", "1"), ("src/b.h", "2"), ("src/twice.h", "3"), ("src/twice.h", "4")],
        dfd=_member_model("src/a.cpp", ".\\src\\b.h", "src/twice.h", "src/gone.cpp"))
    network = boundaries["network"]
    linked = {row.target_id for row in derived.relations if row.source_id == network.identity.value}
    assert linked == {ids["src/a.cpp@1"], ids["src/b.h@2"]}
    # Two records for one path, or none, is a counted gap: no record is chosen.
    assert [gap for gap in network.payload["gaps"] if gap.startswith("unlinked_source_files")] == [
        "unlinked_source_files: network: 2 of 4 files have no single record in the accepted source catalogue "
        "for the listed path and digest"]
    assert derived.counts["unlinked_boundary_source_files"] == 2
    # A path alone may not decide what the boundary is about.
    assert network.payload["subject_identity"] not in linked


@pytest.mark.parametrize("owners,state,links,unowned", [
    ({"src/a.cpp": ("component:net",), "src/b.cpp": ("component:net",)}, "one", [("component:net", 2, 0)], 0),
    ({"src/a.cpp": ("component:net", "component:game"), "src/b.cpp": ("component:net",)}, "several",
     [("component:net", 2, 1), ("component:game", 1, 1)], 0),
    ({"src/a.cpp": ("component:net",)}, "one", [("component:net", 1, 0)], 1),
    ({}, "none", [], 2),
])
def test_a_boundary_gets_every_component_that_owns_its_files(tmp_path, owners, state, links, unowned):
    derived, boundaries, _ids = _model_product(
        tmp_path, [("src/a.cpp", "1"), ("src/b.cpp", "2")], dfd=_member_model("src/a.cpp", "src/b.cpp"),
        component_owners=lambda path: (owners.get(path, ()), "security_tagging"))
    payload = boundaries["network"].payload
    result = payload["result"]
    assert boundary_members(result, "component_ids") == sorted(item[0] for item in links)
    assert result["component_state"] == state
    assert result["component_links"] == [{"component_id": cid, "basis": "member_files", "files": files,
                                          "shared_files": shared} for cid, files, shared in links]
    assert derived.counts.get("unowned_boundary_source_files", 0) == unowned
    assert any(gap.startswith("unowned_source_files") for gap in payload["gaps"]) == bool(unowned)


def test_boundaries_say_why_component_ownership_is_missing(tmp_path):
    derived, boundaries, _ids = _model_product(
        tmp_path, [("src/a.cpp", "1")], dfd=_member_model("src/a.cpp"), component_owner_problem="lists are stale")
    assert boundaries["network"].payload["result"]["component_state"] == "none"
    assert any(gap.startswith("component ownership: lists are stale") for gap in derived.gaps)


def test_checks_that_the_model_names_become_places_to_review(tmp_path):
    def cite(path, letter, line):
        return [{"locator": f"{path}:{line}-{line}@{letter * 64}", "ref": f"{path}:{line}"}]

    check = {"interaction": "auth_verify", "attributes": {"proves": ["shared_key"]}, "source": "client",
             "target": "server", "crosses": ["network"]}
    dfd = {**_member_model("src/net.cpp"), "flows": [
        {**check, "id": "flow-1", "evidence": cite("src/net.cpp", "1", 4)},
        {**check, "id": "flow-2", "evidence": cite("src/net.cpp", "1", 4)},
        {**check, "id": "flow-sdk", "evidence": cite("sdk/tls.cpp", "2", 3)},
        {**check, "id": "flow-changed", "evidence": cite("src/net.cpp", "7", 4)},
        {**check, "id": "flow-read", "interaction": "file_read", "evidence": cite("src/net.cpp", "1", 6)}]}
    entry = {"id": "entry-1", "process": "server", "interaction": "auth_verify", "enclosing_symbol": "open_channel",
             "evidence": cite("src/net.cpp", "1", 4)}
    derived, _boundaries, ids = _model_product(
        tmp_path, [("src/net.cpp", "1"), ("sdk/tls.cpp", "2")], dfd=dfd, threat_model={"entry_points": [entry]},
        component_owners=lambda path: (("component:net",), "security_tagging"),
        source_dispositions=products.SourceDispositions(sdk=("sdk/**",)))
    checks = [row for row in derived.entities if row.payload["fact_type"] == "model_check"]
    assert len(checks) == 1
    assert checks[0].payload["subject_identity"] == ids["src/net.cpp@1"]
    assert checks[0].payload["result"] == {
        "path": "src/net.cpp", "file_sha256": "1" * 64, "start_line": 4, "end_line": 4,
        "interactions": ["auth_verify"], "proves": ["shared_key"], "flow_ids": ["flow-1", "flow-2"],
        "entry_point_ids": ["entry-1"], "boundary_ids": ["network"], "enclosing_symbols": ["open_channel"],
        "evidence_refs": ["src/net.cpp:4"], "component_ids": ["component:net"],
        "component_basis": "security_tagging", "authority": "routing_context"}
    assert derived.counts["excluded_non_first_party_model_checks"] == 1
    assert any(gap.startswith("model_check_unresolved: 1 ") for gap in derived.gaps)


def test_every_file_of_a_boundary_finds_it_and_the_record_shown_stays_short(tmp_path):
    files = [f"src/net/part{i:03}.c" for i in range(300)]
    entry_file = "src/net/zz_listener.c"
    state = {
        "status": "accepted", "handoff_sha256": "b" * 64, "gaps": [],
        "dfd": {
            "elements": [{"id": "server", "kind": "process", "attributes": {
                "source_paths": [path.replace("/", "\\") for path in (*files, entry_file)]}}],
            "boundaries": [
                {"id": "a-wide", "inside": ["server"]},
                {"id": "z-network", "inside": ["server"], "evidence": [{"path": entry_file}]}],
        },
        "threat_model": {},
    }
    context = products.ProductContext(tmp_path, SNAPSHOT, ShardSet(tmp_path, ()), {}, {}, {}, 100, threat_model=state)
    built = {row.payload["result"]["boundary_id"]: row
             for row in products.product_rule("threat_boundaries").build(context, ()).entities
             if "boundary_id" in row.payload["result"]}
    network = built["z-network"].payload
    assert network["result"]["source_paths"] == [*files, entry_file]
    assert network["result"]["evidence_paths"] == [entry_file] and network["subject_path"] == entry_file
    assert not any("source_paths" in gap for gap in network["gaps"])
    assert "(+269 more files)" in built["z-network"].text and len(built["z-network"].text) < 1_500

    core, _ = _core(tmp_path, results=[built[key].payload["result"] for key in ("a-wide", "z-network")])
    schema = json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text())
    for asked, order in ((entry_file, ["z-network", "a-wide"]), (files[200], None)):
        rows = core.query_threat_boundaries(path=asked)["results"]
        found = [row["payload"]["result"] for row in rows]
        assert sorted(item["boundary_id"] for item in found) == ["a-wide", "z-network"]
        assert order is None or [item["boundary_id"] for item in found] == order
        for item in found:
            assert item["source_paths"][0] == asked and len(item["source_paths"]) == 16
            assert (item["source_path_count"], item["source_paths_omitted"]) == (301, 285)
            jsonschema.validate(item, schema)
        assert len(core.query_precomputed(query_set="threat_boundaries", path=asked)["results"]) == 2
    shown = core.query_threat_boundaries(boundary_id="z-network")["results"][0]["payload"]["result"]
    assert shown["source_paths"][0] == entry_file and shown["source_paths_omitted"] == 285


def test_a_boundary_longer_than_one_stored_list_loses_no_file(tmp_path):
    files = [f"src/net/part{i:04}.c" for i in range(1_200)]
    state = {
        "status": "accepted", "handoff_sha256": "b" * 64, "gaps": [],
        "dfd": {
            "elements": [{"id": "server", "kind": "process", "attributes": {"source_paths": files}}],
            "boundaries": [{"id": "network", "inside": ["server"],
                            "evidence": [{"path": path} for path in files[:700]]},
                           {"id": "other", "inside": ["server"]}],
        },
        "threat_model": {},
    }
    context = products.ProductContext(tmp_path, SNAPSHOT, ShardSet(tmp_path, ()), {}, {}, {}, 100, threat_model=state)
    built = {row.payload["result"]["boundary_id"]: row.payload["result"]
             for row in products.product_rule("threat_boundaries").build(context, ()).entities
             if "boundary_id" in row.payload["result"]}
    schema = json.loads((ROOT / "docs/schemas/indexing/threat-boundary-index.schema.json").read_text())
    jsonschema.validate(built["network"], schema)
    core, _ = _core(tmp_path, results=[built["other"], built["network"]])
    for asked, order in ((files[-1], None), (files[650], ["network", "other"])):
        response = core.query_threat_boundaries(path=asked)
        found = [row["payload"]["result"] for row in response["results"]]
        assert sorted(item["boundary_id"] for item in found) == ["network", "other"]
        assert order is None or [item["boundary_id"] for item in found] == order
        for item in found:
            assert item["source_paths"][0] == asked and len(item["source_paths"]) == 16
            assert item["source_paths_omitted"] == 1_184 and not any(key.startswith("more_") for key in item)
            jsonschema.validate(item, schema)
        assert len(core.query_precomputed(query_set="threat_boundaries", path=asked)["results"]) == 2
        assert not any("store limit" in gap for gap in response["coverage_gaps"])
    with closing(sqlite3.connect(next(tmp_path.rglob("precomputed/*/*.sqlite")))) as database:
        stored = [json.loads(row[0])["result"] for row in database.execute("SELECT payload_json FROM entities")]
    for result in stored:
        assert boundary_members(result, "source_paths") == files
        assert boundary_members(result, "evidence_paths") == (files[:700] if result["boundary_id"] == "network" else [])


def test_what_the_store_cuts_from_any_product_is_counted_as_a_gap(tmp_path):
    results = [{"limitations": [f"limit {i}" for i in range(636)]}, {"limitations": [f"limit {i}" for i in range(510)]},
               {"note": "x" * 9_000, "table": {f"k{i:03}": i for i in range(230)}}, {"limitations": ["one"]},
               {"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}},
               {"a": {"b": {"c": {"d": {"list": [1, 2.5, True, None, "x"], "kept": 7}}}}}]
    core, records = _core(tmp_path, results=results)
    checkpoint = json.loads(next(tmp_path.rglob("checkpoints/precomputed/*/*.json")).read_text())
    assert {key: value for key, value in checkpoint["counts"].items() if key.startswith("store_omitted")} == {
        "store_omitted:result.limitations": 146, "store_omitted:result.note": 808, "store_omitted:result.table": 30,
        "store_omitted:result.a.b.c.d.e.f": 1, "store_omitted:result.a.b.c.d.list": 5}
    assert "truncated: store limit: 146 item(s) of result.limitations omitted on 2 row(s)" in checkpoint["gaps"]
    with closing(sqlite3.connect(next(tmp_path.rglob("precomputed/*/*.sqlite")))) as database:
        stored = {row[0]: json.loads(row[1]) for row in database.execute("SELECT identity, payload_json FROM entities")}
        assert database.execute("SELECT count(*) FROM coverage WHERE area = 'store_limits'").fetchone() == (5,)
    for record, whole in zip(records, results, strict=True):
        payload = stored[record.identity.value]
        # A row that the store kept whole has no such gap, and the other way round.
        assert (payload["result"] == whole) is not any("store limit" in gap for gap in payload["gaps"])
        assert payload["coverage_status"] == ("complete" if payload["result"] == whole else "partial")
    assert any("136 item(s) of result.limitations omitted" in gap
               for gap in stored[records[0].identity.value]["gaps"])


def test_boundary_pages_follow_relevance_order_and_read_records_without_the_new_fields(tmp_path):
    def record(name, extra, evidence=None):
        paths = ["src/app.c", *(f"src/{name}{i}.c" for i in range(extra))]
        added = {} if evidence is None else {"evidence_paths": evidence, "source_path_count": len(paths)}
        return {"boundary_id": name, "source_paths": paths, **added}

    core, _ = _core(tmp_path, shards=2, results=[
        record("old-wide", 40), record("wide", 30, []), record("small", 2, ["src/small0.c"]),
        record("named", 50, ["src/app.c"]), record("old-small", 1)])
    seen, cursor = [], None
    while True:
        page = core.query_threat_boundaries(path="src/app.c", limit=1, cursor=cursor)
        seen += [row["payload"]["result"]["boundary_id"] for row in page["results"]]
        cursor = page["pagination"]["next_cursor"]
        if cursor is None:
            break
    assert seen == ["named", "old-small", "small", "wide", "old-wide"]


def test_canonical_threat_producer_flow_counts_survive_index_and_reader(tmp_path):
    from dataclasses import replace
    from appsec_review.threat_model.assemble import Assembly
    from appsec_review.threat_model.contract import Origin, element_id
    from appsec_review.threat_model.documents import build_documents, plain
    from tests.test_threat_model_documents import documents

    seed = documents()
    original = next(flow for flow in seed.dfd["flows"] if flow.crosses)
    boundary = original.crosses[0]
    assembly = Assembly(elements=tuple(seed.dfd["elements"]), boundaries=tuple(seed.dfd["boundaries"]),
                        flows=tuple(replace(original, id=element_id("flow", str(i)), crosses=(boundary,))
                                    for i in range(40)))
    run = tmp_path / "2026-11-19-5174"
    target = tmp_path / "target"
    target.mkdir()
    built = build_documents(Origin(run.name, "attempt_0001", SNAPSHOT, {}), assembly, (), (), ())
    state = {"status": "accepted", "handoff_sha256": "b" * 64, "dfd": plain(built.dfd),
             "threat_model": plain(built.threat_model), "gaps": []}
    context = products.ProductContext(run, SNAPSHOT, ShardSet(run, ()), {}, {}, {}, 100, threat_model=state)
    rule = products.product_rule("threat_boundaries")
    publication = publish_derived(
        run, index="precomputed", shard_id="qs-threat_boundaries", job_id=JOB_ID,
        unit_id="precompute.threat_boundaries", rule=rule.query_set, rule_version=rule.version, snapshot=SNAPSHOT,
        inputs={"threat_model": state["handoff_sha256"]}, build=lambda: rule.build(context, ()),
        producer={"query_set": rule.query_set})
    manifest = run / "data/indices/manifests/test.json"
    write_manifest(manifest, run_id=run.name, target_snapshot=SNAPSHOT, target_root=target,
                   indexes=[as_identity(publication["index_identity"])])
    core = RetrievalCore(tmp_path, run.name, manifest_path=manifest, manifest_sha256=file_sha256(manifest))
    response = core.query_threat_boundaries(boundary_id=boundary, limit=1)
    payload = response["results"][0]["payload"]
    assert payload["result"]["flow_count"] == built.result["counts"]["flows"] == 40
    assert len(payload["result"]["cross_boundary_flows"]) == 16
    assert payload["coverage_status"] == "partial"
    assert any("24 of 40" in gap for gap in payload["gaps"])
    assert response["coverage_gaps"]


def test_published_shard_counts_every_gap_and_says_when_its_list_was_cut(tmp_path, monkeypatch):
    def publish(shard_id, count):
        return publish_derived(
            tmp_path, index="precomputed", shard_id=shard_id, job_id=JOB_ID, unit_id="precompute.test", rule="test",
            rule_version="test/1", snapshot=SNAPSHOT, inputs={"n": count},
            build=lambda: Derived(gaps=[f"gap {i}" for i in range(count)], coverage=[("test", "partial", None)]))

    everything = publish("qs-all", 342)
    assert everything["gaps"] == [f"gap {i}" for i in range(342)] and everything["gap_count"] == 342
    assert everything["index_identity"]["gaps"][-1] == "truncated: 293 additional gap(s) omitted"

    monkeypatch.setattr(derive, "PUBLISHED_GAP_LIMIT", 10)
    cut = publish("qs-cut", 342)
    assert cut["gap_count"] == 342
    assert cut["gaps"] == [*(f"gap {i}" for i in range(9)), "truncated: 333 additional gap(s) omitted"]
    row = _self_rows("2026-10-10-0001", SNAPSHOT, [
        {"query_set": "ci_trust", "status": "partial", **cut}], [], {})[0]
    assert (row["coverage"]["gap_count"], row["coverage"]["truncation_count"]) == (342, 1)


def _core(tmp_path, count=80, *, limits=None, shards=1, query_set="threat_boundaries", results=None):
    run = tmp_path / "2026-11-19-5174"
    target = tmp_path / "target"
    target.mkdir()
    count = len(results) if results is not None else count
    records = [fact(SNAPSHOT, query_set, "test/1", {"id": i}, name=f"boundary-{i}",
                    text="boundary", result=results[i] if results is not None else {
                        "boundary_id": f"boundary-{i}", "source_paths": ["src/app.c"]},
                    basis="inert fixture", upstream=[]) for i in range(count)]
    identities = []
    for n in range(shards):
        publication = publish_derived(run, index="precomputed", shard_id=f"qs-threat-{n}", job_id=JOB_ID,
                                      unit_id=f"precompute.{query_set}", rule=query_set,
                                      rule_version="test/1", snapshot=SNAPSHOT, inputs={"n": n},
                                      build=lambda n=n: Derived(entities=records[n::shards],
                                                               coverage=[(query_set, "partial", "fixture gap")]),
                                      producer={"query_set": query_set})
        identities.append(as_identity(publication["index_identity"]))
    manifest = run / "data/indices/manifests/test.json"
    write_manifest(manifest, run_id=run.name, target_snapshot=SNAPSHOT, target_root=target, indexes=identities)
    return RetrievalCore(tmp_path, run.name, manifest_path=manifest, manifest_sha256=file_sha256(manifest),
                         limits=limits or RetrievalLimits()), records


def test_filtered_query_materializes_only_page_and_resumes_without_loss(tmp_path, monkeypatch):
    core, records = _core(tmp_path, shards=2)
    materialized = []
    original = core._entity

    def counted(row, index):
        materialized.append(row["identity"])
        return original(row, index)

    monkeypatch.setattr(core, "_entity", counted)
    first = core.query_threat_boundaries(path="src/app.c", limit=1)
    assert len(materialized) <= 2
    assert first["coverage_gaps"]
    ids = [first["results"][0]["identity"]]
    cursor = first["pagination"]["next_cursor"]
    while cursor:
        response = core.query_threat_boundaries(path="src/app.c", limit=1, cursor=cursor)
        ids.extend(item["identity"] for item in response["results"])
        cursor = response["pagination"]["next_cursor"]
    assert ids == sorted(item.identity.value for item in records)
    with pytest.raises(ValueError, match="cursor"):
        core.query_threat_boundaries(path="other.c", limit=1, cursor=first["pagination"]["next_cursor"])


def test_filtered_python_predicate_scan_budget_has_continuation(tmp_path):
    core, _ = _core(tmp_path, count=12, limits=RetrievalLimits(max_results=3))
    visited = []

    def no_match(payload, result):
        visited.append(result["boundary_id"])
        return False

    cursor = None
    for page in range(4):
        response = core._query_precomputed_filtered("test-filter", "threat_boundaries", {}, no_match,
                                                    limit=1, cursor=cursor)
        assert len(visited) == (page + 1) * 3
        assert response["results"] == []
        cursor = response["pagination"]["next_cursor"]
        assert bool(cursor) == (page < 3)
        if cursor:
            assert response["truncated"] and any("scan bound" in gap for gap in response["coverage_gaps"])
    assert len(set(visited)) == 12


def test_filtered_python_predicate_checks_deadline(tmp_path):
    core, _ = _core(tmp_path, count=12)
    now = [0.0]
    core.clock = lambda: now[0]

    def delayed(payload, result):
        now[0] = 5.0
        return False

    response = core._query_precomputed_filtered("test-deadline", "threat_boundaries", {}, delayed, limit=1)
    assert response["results"] == [] and response["truncated"]
    assert any("execution-time budget exceeded" in gap for gap in response["coverage_gaps"])


def test_bounded_owasp_query_keeps_verification_filters_and_gaps(tmp_path):
    valid = {"assessment_mode": "assessment", "component_id": "api", "control_identity": "asvs:5:V1",
             "applicability": "applicable", "control_status": "not_satisfied",
             "verification_status": "independently_assessed", "unresolved_evidence": 0,
             "evidence": [{"source_identity": _entity(EntityKind.SOURCE_FILE, "src").identity.value, "resolved": True}]}
    core, records = _core(tmp_path, query_set="control_evidence", results=[
        valid, {**valid, "verification_status": "unresolved"}, {**valid, "evidence": []},
        {**valid, "assessment_mode": "qualification"}])
    response = core.query_owasp_gaps(component_id="api", control_id="V1", status="not_satisfied")
    assert [row["identity"] for row in response["results"]] == [records[0].identity.value]
    assert response["coverage_gaps"]
    assert core.query_owasp_gaps(component_id="other")["results"] == []
    with pytest.raises(ValueError, match="not_satisfied"):
        core.query_owasp_gaps(status="satisfied")


def _stored_gaps(tmp_path):
    """Rows as the index holds them: what was asked about a function is a record, the row only lists it."""
    base = {"assessment_mode": "assessment", "component_id": "component:0001", "control_identity": "ASVS:5.0.0:V8.2.2",
            "applicability": "applicable", "control_status": "not_satisfied", "unresolved_evidence": 0,
            "evidence": [{"source_identity": _entity(EntityKind.SOURCE_FILE, "src").identity.value, "resolved": True}]}
    agreed = {"verification_status": "independently_assessed", "untrusted_input": "shown", "verified_gap": True}

    def of(function, components=("component:0001",), **extra):
        return {**base, "message": f"{function} checks nothing", "untrusted_input": "shown", **extra, "failure": {
            "function": function, "start_line": 4, "end_line": 9, "components": list(components),
            "obligation_ids": [f"o:{function}"], "answers": []}}

    def row(*functions, **extra):
        listed = [{"function": name, "lead": f"lead:{name}", "obligation_id": f"o:{name}", "path": "src/store.cpp",
                   "start_line": 4, "end_line": 9, "untrusted_input": "shown"} for name in functions]
        return {**base, "failures": listed, "failure_count": len(listed), "failures_without_lead": 0,
                "failures_beyond_fact_bound": 0, **extra}

    return _core(tmp_path, query_set="control_evidence", results=[
        of("closeStore", **agreed),
        of("openStore", ("component:0001", "component:0002"), **agreed),
        of("listStore", verification_status="dissent", control_status="not_satisfied"),
        of("readStore", verification_status="independently_assessed", untrusted_input="not_shown"),
        # Another function of the same control is disputed, so the row as a whole is.
        row("closeStore", "openStore", "listStore", verification_status="dissent"),
        # Everything in this row was agreed on: its functions are the answer, not the row once more.
        row("openStore", component_id="component:0002", **agreed),
        # A function of this row was too much for the index.
        row("saveStore", control_identity="ASVS:5.0.0:V5.2.1", failures_beyond_fact_bound=1,
            **{**agreed, "verification_status": "dissent"})])[0]


@pytest.mark.parametrize("component,functions", [
    (None, ["closeStore", "openStore", None]), ("component:0001", ["closeStore", "openStore", None]),
    ("component:0002", ["openStore"]), ("component:0003", [])])
def test_an_agreed_failure_is_found_although_its_row_holds_a_dispute(tmp_path, component, functions):
    found = [row["payload"]["result"] for row in
             _stored_gaps(tmp_path).query_owasp_gaps(component_id=component)["results"]]
    assert sorted((item.get("failure") or {}).get("function") or "" for item in found) == sorted(
        name or "" for name in functions)
    assert all(item["verified_gap"] is True for item in found)


def test_filtered_keyset_preserves_byte_withheld_results(tmp_path):
    core, records = _core(tmp_path, count=8)
    sample = core.query_threat_boundaries(limit=3)
    one = core.query_threat_boundaries(limit=1)
    # Leave space for omission diagnostics, but not the original three-result page.
    from dataclasses import replace
    from appsec_review.retrieval.model import canonical_json
    bound = (len(canonical_json(one)) + len(canonical_json(sample))) // 2
    assert bound < len(canonical_json(sample))
    core.limits = replace(core.limits, max_response_bytes=bound)
    identities, cursor = [], None
    for _ in range(12):
        response = core.query_threat_boundaries(limit=3, cursor=cursor)
        identities.extend(row["identity"] for row in response["results"])
        cursor = response["pagination"]["next_cursor"]
        if cursor is None:
            break
    assert cursor is None
    assert identities == sorted(row.identity.value for row in records)


@pytest.mark.parametrize("query_set", ["history_context", "build_provenance"])
@pytest.mark.parametrize("maximum", [1, 4])
def test_composed_product_obeys_final_fact_budget_and_reuses(tmp_path, query_set, maximum):
    ctx, providers, _ = _seed_unit_run(tmp_path, settings_overrides={"max_facts_per_product": maximum})
    run = ctx.run_root
    loc = SourceLocation(SNAPSHOT, "src/app.c", "a" * 64, 0, 10, 1, 1, 1, 11, {}, "exact", 1.0)
    if query_set == "history_context":
        shards = [
            _shard(run, "history", "history-extra", "job_source_history_analysis",
                   [_entity(EntityKind.HISTORY_SIGNAL, "history", {"path": "src/app.c"}, native="file:src/app.c",
                            location=loc)]),
            _shard(run, "priority", "priority-extra", "job_review_prioritization",
                   [_entity(EntityKind.PRIORITY_ITEM, "priority", {"path": "src/app.c", "scope": "file",
                            "features": {}, "score": 0.5}, native="file:src/app.c", location=loc)]),
        ]
    else:
        shards = [
            _shard(run, "artifacts", "catalog-extra", "job_artifact_indexing",
                   [_entity(EntityKind.BUILD_ARTIFACT, "artifact", {"build_unit_id": "u1"})]),
            _shard(run, "build", "build-extra", "job_language_build",
                   [_entity(EntityKind.BUILD_ACTION, "action", {"build_unit_id": "u1", "tool": "cc"})]),
        ]
    doc = run / "data/inputs-fixture.json"
    atomic_json(doc, {"target_snapshot": SNAPSHOT, "shards": shards, "restored_shards": [],
                      "feeds": {}, "owasp": {}})
    unit = next(u for u in build_job(providers=lambda: providers).units if u.unit_id == f"precompute.{query_set}")
    root = ctx.attempt_root / "steps/precompute/tasks" / query_set
    root.mkdir(parents=True)
    context = UnitContext(ctx, unit.unit_id, "precompute", query_set, root, {
        "load.accepted_inputs": {"artifact": {"path": doc.relative_to(run).as_posix(), "sha256": file_sha256(doc)}},
        "links.cross_domain": {"links": []},
    })
    result = unit.handler(context)
    assert result["fact_count"] == result["counts"]["facts"] == min(maximum, 2)
    assert result["counts"]["omitted_facts"] == max(0, 2 - maximum)
    assert result["status"] == "partial"
    assert any("composed" in gap for gap in result["gaps"]) == (maximum == 1)
    retained = list(ShardSet(run, [result["index_identity"]]).entities([result["index_identity"]]))
    assert len(retained) == min(maximum, 2)
    again = unit.handler(context)
    assert again["reused"] and again["index_identity"]["sha256"] == result["index_identity"]["sha256"]


def _owasp_input(run, *, corruption=None):
    member = publish_shard(run, family="control-result", shard_id="controls", records=[{"row_id": "one"}],
                           fingerprint_inputs={}, gaps=["control assessment incomplete"])
    if corruption == "count":
        member["record_count"] = 17
    if corruption == "family":
        member["family"] = "standards"
    if corruption == "unadmitted":
        member = {**member, "path": "../escape.json"}
    manifest = publish_manifest(
        run,
        run_id="other-run" if corruption == "target" else run.name,
        shards=[member],
        accepted_upstream_manifest={},
        configuration_sha256="c" * 64,
        assessment_mode="assessment",
    )
    (run / "data/indexes/owasp/accepted.json").unlink(missing_ok=True)
    refs = [{"path": manifest["path"], "sha256": manifest["sha256"]}]
    if corruption != "unadmitted":
        refs.insert(0, {"path": member["path"], "sha256": member["sha256"]})
    handoff_path = run / f"data/jobs/{OWASP}/attempts/attempt_0001/handoff.json"
    write_fixture_handoff(run, handoff_path, {
        "job_id": OWASP, "attempt_id": "attempt_0001", "status": "ACCEPTED",
        "completion_status": "COMPLETED_WITH_GAPS", "source_fingerprint": SNAPSHOT,
        "outputs": {}, "artifacts": refs,
    })
    cur = run / "jobs" / OWASP / "default" / "current"
    if cur.is_symlink():
        cur.unlink()
    atomic_json(handoff_path.parent.parent.parent / "latest.json", {
        "schema": "appsec-review/latest-handoff/1", "attempt_id": "attempt_0001",
        "handoff_path": handoff_path.relative_to(run).as_posix(), "handoff_sha256": file_sha256(handoff_path)})
    accepted = accepted_handoff(run, OWASP)
    if corruption == "tampered":
        (run / member["path"]).write_text("{}")
    if corruption == "missing":
        (run / member["path"]).unlink()
    return InventoryInputs(run, run.name, SNAPSHOT, {OWASP: sorted({d.step for d in OWASP_PRODUCES})},
                           {OWASP: OWASP_PRODUCES}, {}, {OWASP: accepted}, {}, [], artifacts={}), handoff_path


def test_manifest_named_by_several_outputs_is_read_once(tmp_path, monkeypatch):
    from appsec_review.indexing import store as store_module

    references = []
    for name in ("first", "second"):
        path = tmp_path / f"{name}.json"
        write_manifest(path, run_id=tmp_path.name, target_snapshot=SNAPSHOT, target_root=tmp_path,
                       indexes=[as_identity(_shard(tmp_path, "analysis", name, "job_target_catalog"))])
        references.append({"path": path.name, "sha256": file_sha256(path)})
    read = []
    real = store_module.load_verified_manifest
    monkeypatch.setattr(store_module, "load_verified_manifest", lambda root, path, sha: (
        read.append(path.name), real(root, path, sha))[1])
    first, second = references
    outputs = {f"unit-{number}": {"index_manifest": reference}
               for number, reference in enumerate((second, first, second, first))}
    found = store_module.handoff_manifests(tmp_path, {"outputs": outputs})
    assert [item["path"] for item in found] == ["second.json", "first.json"]
    assert read == ["second.json", "first.json"]
    # The same file under another declared digest is still checked.
    with pytest.raises(ValueError):
        store_module.handoff_manifests(tmp_path, {"outputs": {
            **outputs, "bad": {"index_manifest": {**first, "sha256": "0" * 64}}}})


def test_inventory_ignores_unadmitted_floating_owasp_pointer(tmp_path):
    run = tmp_path / "2026-11-19-5175"
    inputs, _ = _owasp_input(run)
    inputs.handoffs = {OWASP: None}
    result = build_inventory(inputs)
    assert result["audit"]["status"] == "PASSED", result["audit"]
    assert not any(row["store"] == "owasp" and row["disposition"] == "indexed" for row in result["rows"])


def test_inventory_uses_admitted_owasp_bytes_and_records_member_reads(tmp_path):
    run = tmp_path / "2026-11-19-5175"
    inputs, path = _owasp_input(run)
    assert path.is_file()
    inst = run / "jobs" / OWASP / "default"
    att = inst / "attempt_0001"
    src_manifest = next(run.glob("data/indexes/owasp/manifests/*.json"))
    atomic_json(att / "out/owasp_documents/manifest.json", json.loads(src_manifest.read_text()))
    write_instance_status(att, run_id=run.name, job_id=OWASP, instance="default",
                          attempt_id="attempt_0001", terminal_status="COMPLETED_WITH_GAPS", source_fingerprint=SNAPSHOT, started_at="2026-04-07T00:00:00Z", completed_at="2026-04-07T00:00:01Z", duration_ms=1000)
    flip_current_symlink(inst, "attempt_0001")
    (run / "data/indexes/owasp/accepted.json").write_text("{untrusted malformed pointer")
    result = build_inventory(inputs)
    assert result["audit"]["status"] == "PASSED", result["audit"]
    rows = [row for row in result["rows"] if row["store"] == "owasp" and row["disposition"] == "indexed"]
    assert len(rows) == 1 and rows[0]["record_count"] == 1, result["audit"]
    assert rows[0]["coverage"]["state"] == "partial"


@pytest.mark.parametrize("corruption", ["count", "family", "unadmitted", "tampered", "missing", "target"])
def test_inventory_rejects_invalid_owasp_members(tmp_path, corruption):
    run = tmp_path / "2026-11-19-5175"
    inputs, _ = _owasp_input(run, corruption=corruption)
    result = build_inventory(inputs)
    assert result["audit"]["status"] == "FAILED"
    assert any(row["code"] == "invalid_owasp_publication" for row in result["audit"]["violations"])
    assert not any(row["store"] == "owasp" and row["disposition"] == "indexed" for row in result["rows"])


def test_inventory_owasp_permission_is_not_granted_by_available_handoff(tmp_path):
    run = tmp_path / "2026-11-19-5175"
    inputs, path = _owasp_input(run)
    assert path.is_file()
    inputs.handoffs = {}
    result = build_inventory(inputs)
    assert result["audit"]["status"] == "PASSED"
    assert not any(row["store"] == "owasp" and row["disposition"] == "indexed" for row in result["rows"])


def test_lead_state_filters_and_pages_beyond_ten_thousand_leads(tmp_path):
    run = tmp_path / "2026-11-19-5174"
    target = tmp_path / "target"
    target.mkdir()
    observations = [_entity(EntityKind.TOOL_OBSERVATION, f"obs-{i:05}", {
        "scanner": "tool-semgrep", "rule_id": "r1", "severity": "HIGH" if i % 2 else "LOW"}) for i in range(10_050)]
    ids = [row.identity.value for row in observations]
    leads = [fact(SNAPSHOT, "scanner_correlation", "test/1", {"fact_type": "lead", "key": key}, name="lead",
                  text="lead", basis="inert fixture", upstream=[], fact_type="lead",
                  result={"observation_id": key, "suppressed": i < 10_030, "component_id": "app",
                          "suppression_status": "suppressed" if i < 10_030 else "not_suppressed",
                          "duplicate_of": ids[0] if i % 1_000 == 7 else None})
             for i, key in enumerate(ids[:-1])]
    manifest = run / "data/indices/manifests/test.json"
    write_manifest(manifest, run_id=run.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[as_identity(row) for row in (
        _shard(run, "observations", "obs", "job_test", observations),
        _shard(run, "precomputed", "qs-lead", JOB_ID, leads, producer={"query_set": "scanner_correlation"}))])
    core = RetrievalCore(tmp_path, run.name, manifest_path=manifest, manifest_sha256=file_sha256(manifest),
                         limits=RetrievalLimits(timeout_ms=30_000))

    def pages(**filters):
        found, cursor = [], None
        while True:
            page = core.query_observations(cursor=cursor, **filters)
            found += page["results"]
            cursor = page["pagination"]["next_cursor"]
            if cursor is None:
                return found, page["coverage_gaps"]

    first = core.query_observations(limit=100)
    assert len(first["results"]) == 100 and first["pagination"]["next_cursor"]
    assert not any("bound" in gap for gap in first["coverage_gaps"])
    assert sum(row["lead_state"] is None for row in first["results"]) <= 1

    duplicates, _ = pages(duplicate=True, limit=4)
    assert [row["identity"] for row in duplicates] == sorted(ids[i] for i in range(7, 10_049, 1_000))
    assert all(row["lead_state"]["duplicate_of"] == ids[0] for row in duplicates)
    open_leads, gaps = pages(suppressed=False, limit=8)
    assert {row["identity"] for row in open_leads} == set(ids[10_030:10_049]) and len(open_leads) == 19
    assert [row["reported_severity"]["value"] for row in open_leads] == ["high"] * 9 + ["low"] * 10
    assert any(gap.startswith("1 matching observation(s) have no scanner_correlation lead") for gap in gaps)
