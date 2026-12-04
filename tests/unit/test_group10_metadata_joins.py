"""Audit Group 10 regressions: exact brute-force parity and sub-quadratic work bounds."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

import pytest

import appsec_review.document_issues as doc_issues_mod
from appsec_review.document_issues import _route_key, analyze_document_hunts
from appsec_review.graph.contract import Producer
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_change_context_analysis.metrics import deployment_facts
from appsec_review.jobs.job_code_graph_index import scopes as graph_scopes
from appsec_review.jobs.job_codeql_analysis import job as codeql_job
ApplicabilityAction = codeql_job.ApplicabilityAction
decision_from_mapping = codeql_job.decision_from_mapping
finalize_processing = codeql_job.finalize_processing
from appsec_review.jobs.job_review_prioritization import job as rp_job
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.precomputed import FACT_SCHEMA
from appsec_review.review_packages import publish_review_packages
from appsec_review.storage import file_sha256
from tests.unit.job_codeql_analysis.test_handlers import _make_unit as _make_codeql_unit
from tests.unit.job_review_prioritization.test_contract import (
    _artifact_ref,
    _job_context,
    _publish_handoff,
    _seed_upstream_run,
)
from tests.unit.job_review_prioritization.test_signals_and_rewiring import _sources


class CountingMapping(Mapping[str, Any]):
    def __init__(self, data: Mapping[str, Any], counter: dict[str, int], tracked_key: str | None = None) -> None:
        self._data = dict(data)
        self._counter = counter
        self._tracked_key = tracked_key

    def __getitem__(self, key: str) -> Any:
        if self._tracked_key is None or key == self._tracked_key:
            self._counter["reads"] = self._counter.get("reads", 0) + 1
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


class CountingStr(str):
    counter: dict[str, int] | None = None

    def __new__(cls, value: str, counter: dict[str, int]) -> CountingStr:
        obj = super().__new__(cls, value)
        obj.counter = counter
        return obj

    def __hash__(self) -> int:
        return super().__hash__()

    def __eq__(self, other: object) -> bool:
        if self.counter is not None:
            self.counter["eq"] = self.counter.get("eq", 0) + 1
        return super().__eq__(other)


def _ref_deployment_facts(
    changes: list[Mapping[str, Any]], landed: Mapping[str, int], walked: list[str],
    deployments: Mapping[str, Any] | None, window_seconds: int,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    if deployments is None:
        return {str(c["change_id"]): {"status": "unavailable"} for c in changes}, []
    pos = {commit: idx for idx, commit in enumerate(walked)}
    events = [dict(e) for e in deployments["events"] if e["commit"] in pos]
    gaps = ["deployment_commit_not_in_history"] if len(deployments["events"]) != len(events) else []
    start, end = deployments["coverage"]["start"], deployments["coverage"]["end"]
    out: dict[str, dict[str, Any]] = {}
    for chg in changes:
        cid, when = str(chg["change_id"]), landed[str(chg["change_id"])]
        if when < start:
            out[cid] = {"status": "outside_coverage"}
            continue
        ship = next((e for e in events if pos[e["commit"]] <= int(chg["position"])), None)
        if ship is None:
            out[cid] = {"status": "not_deployed_in_coverage" if when <= end else "outside_coverage"}
            continue
        lead = ship["deployed_at"] - when
        if lead < 0:
            out[cid] = {"status": "timestamp_inconsistent", "deployment_id": ship["deployment_id"],
                        "deployed_at": ship["deployed_at"], "lead_seconds": lead, "pre_deployment": None}
        else:
            out[cid] = {"status": "shipped", "deployment_id": ship["deployment_id"],
                        "environment": ship["environment"], "deployed_at": ship["deployed_at"],
                        "deployed_commit": ship["commit"], "lead_seconds": lead,
                        "pre_deployment": lead <= window_seconds}
    return out, gaps


def test_site1_deployment_facts_bisect_and_oracle_parity() -> None:
    walked = [f"c{idx:04d}" for idx in range(800)]
    counter = {"reads": 0}
    positions = [760 - (i * 2) for i in range(340)]
    positions[25] = 740  # rollback
    positions[50] = positions[49]  # tie: earlier deployment wins
    positions.extend([50, 40, 25, 10, 10])
    raw_events: list[dict[str, Any]] = [
        {"deployment_id": "dep-miss-1", "commit": "missing-a", "environment": "prod", "deployed_at": 1_000},
        *[
            {"deployment_id": f"dep-{idx:04d}", "commit": walked[p],
             "environment": "prod" if idx % 2 == 0 else "stage",
             "deployed_at": 950 if idx == 10 else 2_000 + idx * 30}
            for idx, p in enumerate(positions)
        ],
    ]
    changes = [{"change_id": f"chg-{i:04d}", "position": i % 35 if i < 200 else (i * 3) % 800} for i in range(260)]
    landed = {f"chg-{i:04d}": (800 if i == 0 else 95_000 if i == 1 else 1_500 + (i % 40) * 10) for i in range(260)}
    assert deployment_facts(changes[:4], landed, walked, None, 300) == _ref_deployment_facts(changes[:4], landed, walked, None, 300)

    exp_facts, exp_gaps = _ref_deployment_facts(changes, landed, walked, {"coverage": {"start": 1_000, "end": 90_000}, "events": raw_events}, 600)
    counted = [CountingMapping(ev, counter, "commit") for ev in raw_events]
    act_facts, act_gaps = deployment_facts(changes, landed, walked, {"coverage": {"start": 1_000, "end": 90_000}, "events": counted}, 600)
    assert (act_facts, act_gaps) == (exp_facts, exp_gaps)
    assert {v["status"] for v in act_facts.values()} == {"outside_coverage", "not_deployed_in_coverage", "timestamp_inconsistent", "shipped"}
    assert counter["reads"] <= len(raw_events) + 2 * len(changes)


def test_site2_document_hunts_route_bucket_and_bounded_selection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_id, snapshot = "2026-12-04-0910", "target-sha256:" + "e" * 64
    run_root, target = tmp_path / "runs" / run_id, tmp_path / "target"
    target.mkdir(parents=True)
    n_routes, n_tail = 100, 60
    doc_path = target / "api/openapi.yaml"
    doc_path.parent.mkdir(parents=True)
    doc_bytes = ("paths:\n" + "".join(f"  /items_{i:03d}/{{id}}:\n    get: {{}}\n" for i in range(n_routes))).encode()
    doc_path.write_bytes(doc_bytes)
    doc_sha = hashlib.sha256(doc_bytes).hexdigest()
    doc_id = LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, snapshot, {"path": "api/openapi.yaml"})
    shards: list[IndexIdentity] = []

    def add_shard(name: str, sid: str, entities: list[EntityRecord], prod: dict[str, str]) -> None:
        fp = index_fingerprint(name=name, target_snapshot=snapshot, producer_artifacts=[{"shard": sid}],
                               tool_identity={"job": prod["job"]}, parser_identity="u/1", normalizer_identity="u/1", mapping_identity="u/1")
        sp = run_root / "data/indices" / name / sid / f"{fp}.sqlite"
        b = IndexBuilder(sp, name=name, fingerprint=fp, target_snapshot=snapshot, shard_id=sid)
        for ent in entities:
            b.add_entity(ent)
        b.add_coverage(f"{name}:{sid}", "complete", None)
        shards.append(IndexIdentity(name, "appsec-review/retrieval-index/2", b.build(), fp, sp.relative_to(run_root).as_posix(), prod, (), sid))

    derived_pool = sorted(
        (LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"slot": k}) for k in range((n_routes - 1) + n_tail)),
        key=lambda lid: lid.value,
    )
    src_ents: list[EntityRecord] = []
    for i in range(n_routes - 1):
        rel = f"src/r_{i:03d}.ts"
        raw = f"router.get('/items_{i:03d}/:id/', h);\n".encode() + (b"app.get('/items_003/{id}', h2);\n" if i == 3 else b"")
        (target / rel).parent.mkdir(parents=True, exist_ok=True)
        (target / rel).write_bytes(raw)
        loc = SourceLocation(snapshot, rel, hashlib.sha256(raw).hexdigest(), 0, len(raw), 1, 2, 1, 1, {}, "exact", 1.0)
        src_ents.append(EntityRecord(derived_pool[i], rel, Path(rel).name, rel, {"language": "TypeScript"}, loc))
    for i in range(n_tail):
        rel, raw = f"src/tail_{i:03d}.ts", f"export const v = {i};\n".encode()
        (target / rel).write_bytes(raw)
        loc = SourceLocation(snapshot, rel, hashlib.sha256(raw).hexdigest(), 0, len(raw), 1, 1, 1, 1, {}, "exact", 1.0)
        src_ents.append(EntityRecord(derived_pool[(n_routes - 1) + i], rel, Path(rel).name, rel, {"language": "TypeScript"}, loc))

    add_shard("source", "source-files", src_ents[::-1], {"job": "job_target_catalog"})
    doc_loc = SourceLocation(snapshot, "api/openapi.yaml", doc_sha, 0, len(doc_bytes), 1, 10, 1, 1, {}, "exact", 1.0)
    add_shard("documents", "docs", [EntityRecord(doc_id, "d1", "oa", "oa", {"authority": "declared"}, doc_loc)], {"job": "job_document_analysis"})
    facts = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {"qs": "document_context", "k": f"GET /items_{i:03d}/{{id}}"}),
            f"f{i}", f"GET /items_{i:03d}/{{id}}", "r",
            {"schema": FACT_SCHEMA, "query_set": "document_context", "fact_type": "route_context",
             "subject_identity": doc_id.value, "gaps": [],
             "result": {"subject_type": "route", "key": f"GET /items_{i:03d}/{{id}}", "members": {"openapi": [doc_id.value]}}},
        )
        for i in range(n_routes)
    ]
    add_shard("precomputed", "doc-ctx", facts, {"job": "job_review_data_indexing", "query_set": "document_context"})
    m_path = run_root / "data/indices/manifest.json"
    write_manifest(m_path, run_id=run_id, target_snapshot=snapshot, target_root=target, indexes=shards)
    core = RetrievalCore(run_root.parent, run_id, manifest_sha256=file_sha256(m_path), manifest_path=m_path)
    pkg_dir = publish_review_packages(core)

    calls = {"rk": 0}
    monkeypatch.setattr(doc_issues_mod, "_route_key", lambda v: (calls.__setitem__("rk", calls["rk"] + 1) or _route_key(v)))
    ledger = analyze_document_hunts(core, pkg_dir, max_files=n_routes)
    by_sub = {c["subject"]: c for c in ledger["candidates"]}
    assert by_sub["route:GET /items_000/{id}"]["mapping_status"] == "unique"
    assert by_sub["route:GET /items_003/{id}"]["mapping_status"] == "ambiguous"
    assert by_sub[f"route:GET /items_{n_routes - 1:03d}/{{id}}"]["mapping_status"] == "unmapped"
    assert any(f"source mapping truncated: {n_tail - 1} accepted file(s) exceeded bound" in g["reason"] for g in by_sub["route:GET /items_000/{id}"]["coverage_gaps"])
    assert all(c["mapping_status"] == "unmapped" for c in analyze_document_hunts(core, pkg_dir, max_files=0)["candidates"])
    assert calls["rk"] <= n_routes * 4 + 50


def test_site3a_review_prioritization_source_attribution_and_interval_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tricky = b"void outer() {\r\n  /*\xc3\xa9*/ inner();\n  lone_cr();\r  after_cr();\n}\n"
    ip = tricky.index(b"inner")
    u_tricky = [
        {"function_id": "outer", "start_line": 1, "end_line": 5, "start_byte": 0, "end_byte": len(tricky) - 1},
        {"function_id": "inner", "start_line": 2, "end_line": 2, "start_byte": ip, "end_byte": ip + 7},
    ]
    assert rp_job._innermost(u_tricky, 2, source=tricky, start_byte=ip) == "inner"
    assert rp_job._innermost(u_tricky, 2, source=tricky, start_column=1) == "outer"
    assert rp_job._innermost(u_tricky, 2, source=tricky, start_column=6) is None  # non-ASCII prefix
    assert rp_job._innermost(u_tricky, 4, source=tricky, start_column=3) == "outer"  # after lone CR

    def make_c(pfx: str, n: int) -> tuple[bytes, list[dict[str, Any]]]:
        chunks, off, us = [b"/* hdr */\n"], 10, []
        for i in range(n):
            c = f"int {pfx}_{i:03d}(int x) {{\n  return x + {i};\n}}\n".encode()
            us.append({"function_id": f"{pfx}:{i:03d}", "start_line": i * 3 + 2, "end_line": i * 3 + 4, "start_byte": off, "end_byte": off + len(c) - 1})
            chunks.append(c)
            off += len(c)
        raw = b"".join(chunks)
        return raw, [{"function_id": f"{pfx}:mod", "start_line": 1, "end_line": n * 3 + 1, "start_byte": 0, "end_byte": len(raw)}, *us]

    ba, ua = make_c("fa", 180)
    bb, ub = make_c("fb", 180)
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.c").write_bytes(ba)
    (target / "b.c").write_bytes(bb)
    sa, sb = file_sha256(target / "a.c"), file_sha256(target / "b.c")
    run, target, snapshot, pins = _seed_upstream_run(
        tmp_path, golden_paths=(),
        extra_catalog_files=[
            {"path": n, "sha256": s, "size_bytes": len(b), "language": "C", "generated": False, "delivery_role": "production", "first_party": True, "vendored": False}
            for n, s, b in (("a.c", sa, ba), ("b.c", sb, bb))
        ],
    )
    locs = []
    for st in range(80):
        u = (ua if st % 2 == 0 else ub)[(st * 2) % 180 + 1]
        pn, ps = ("a.c", sa) if st % 2 == 0 else ("b.c", sb)
        coord = {"start_column": 999} if st == 79 else ({"start_column": 3} if st % 4 < 2 else {"start_byte": u["start_byte"] + 4})
        locs.append({"path": pn, "source_sha256": ps, "file_sha256": ps, "start_line": u["start_line"] + 1, "end_line": u["start_line"] + 1, **coord})

    shard = run / "data/indices/observations/cq.sqlite"
    b = IndexBuilder(shard, name="observations", fingerprint=sa, target_snapshot=snapshot, shard_id="cq")
    for pi in range(4):
        oid = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, snapshot, {"cq": pi})
        b.add_entity(EntityRecord(oid, f"cq-{pi}", "cq", "cq", {"rule_id": "cpp/f", "query_identity": "q", "language": "cpp",
            "flows": [{"ordinal": oi, "code_flow": 0, "thread_flow": 0, "location": lc} for oi, lc in enumerate(locs[pi * 20:(pi + 1) * 20])]}, None))
    b.build()
    mf = run / "fixture/cq-manifest.json"
    write_manifest(mf, run_id=run.name, target_snapshot=snapshot, target_root=target, indexes=[
        IndexIdentity("observations", "appsec-review/retrieval-index/2", file_sha256(shard), sa, shard.relative_to(run).as_posix(), {"job": "job_codeql_analysis"}, (), "cq")])
    pins["job_codeql_analysis"] = _publish_handoff(run, "job_codeql_analysis", {"acceptance.publish_handoff": {
        "artifact": _artifact_ref(run, run / "fixture/cq.json", {"scopes": [{"scope_id": "c", "language": "cpp", "root": ".", "query_profile": "security", "terminal_status": "SUCCEEDED", "gaps": []}]}),
        "index_manifest": _artifact_ref(run, mf)}})

    job = rp_job.build_job()
    ctx = _job_context(tmp_path, run, target, snapshot, pins, settings_override={"sources": _sources("codeql")})
    outputs: dict[str, Any] = {"extract.syntax_metrics": {"artifact": _artifact_ref(run, run / "fixture/syn.json", {
        "files": {"a.c": {"language": "C", "sha256": sa, "units": ua}, "b.c": {"language": "C", "sha256": sb, "units": ub}}})}}
    outputs["load.accepted_inputs"] = next(u for u in job.units if u.unit_id == "load.accepted_inputs").handler(
        SimpleNamespace(job=ctx, unit_id="load.accepted_inputs", output=outputs.__getitem__, unit_root=ctx.attempt_root / "steps/load"))

    work = {"target_reads": 0, "splitlines": 0, "reads": 0}
    orig_tb, orig_rj = rp_job._target_bytes, rp_job.read_json
    monkeypatch.setattr(rp_job, "_target_bytes", lambda *a, **kw: (work.__setitem__("target_reads", work["target_reads"] + 1) or orig_tb(*a, **kw)))
    monkeypatch.setattr(rp_job, "read_json", lambda rr, ar: (
        {**d, "files": {k: {**v, "units": [CountingMapping(u, work, "start_line") for u in v["units"]]} for k, v in d["files"].items()}}
        if isinstance(d := orig_rj(rr, ar), Mapping) and "files" in d and "a.c" in d["files"] and "units" in d["files"]["a.c"] else d
    ))

    def prof(frame: Any, event: str, arg: Any) -> None:
        if event == "c_call" and getattr(arg, "__name__", "") == "splitlines" and frame.f_code.co_filename == rp_job.__file__:
            work["splitlines"] += 1

    old_p = sys.getprofile()
    sys.setprofile(prof)
    try:
        sem_res = next(u for u in job.units if u.unit_id == "extract.semantic_evidence").handler(
            SimpleNamespace(job=ctx, unit_id="extract.semantic_evidence", output=outputs.__getitem__, unit_root=ctx.attempt_root / "steps/sem"))
    finally:
        sys.setprofile(old_p)

    sdoc = orig_rj(run, sem_res["artifact"])
    assert sdoc["semantic_paths"][0]["source_function"] == "fa:000"
    assert any("semantic_function_attribution_unavailable:codeql:semantic_path" in g for g in sem_res["gaps"])
    assert work["target_reads"] <= 2 and work["splitlines"] <= 2 and work["reads"] <= 4_500


def test_site3b_review_prioritization_no_artifact_disposition_language_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    langs = ["Python", "Go", "Rust", "Java", "Ruby", "C", "C++", "TypeScript", "TSX", "JavaScript"]
    target = tmp_path / "target"
    target.mkdir()
    extra = []
    for i in range(200):
        lang = langs[i % len(langs)]
        rel = f"pkg/f_{i:03d}" + (".tsx" if lang in {"TypeScript", "TSX"} and i % 3 == 0 else f".x{i % 10}")
        p = target / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"// x\n")
        extra.append({"path": rel, "sha256": file_sha256(p), "size_bytes": 5, "language": lang, "generated": False, "delivery_role": "production", "first_party": True, "vendored": False})

    run, target, snapshot, pins = _seed_upstream_run(tmp_path, golden_paths=(), extra_catalog_files=extra)
    from appsec_review.jobs.job_review_prioritization.inputs import accepted_handoff as rp_accepted
    ts_ho, _ = rp_accepted(run, "job_tree_sitter_ast")
    ts_out_key = next(iter(ts_ho["outputs"]))
    ts_doc = dict(rp_job.read_json(run, ts_ho["outputs"][ts_out_key]["artifact"]))
    ts_doc["dispositions"] = [{"language": langs[i % len(langs)], "terminal_status": "FAILED", "reason": f"no-gram-{i}", "gaps": []} for i in range(40)]
    pins["job_tree_sitter_ast"] = _publish_handoff(run, "job_tree_sitter_ast", {ts_out_key: {
        **ts_ho["outputs"][ts_out_key], "artifact": _artifact_ref(run, run / "fixture/ts.json", ts_doc)}})

    job = rp_job.build_job()
    ctx = _job_context(tmp_path, run, target, snapshot, pins)
    outputs: dict[str, Any] = {}
    outputs["load.accepted_inputs"] = next(u for u in job.units if u.unit_id == "load.accepted_inputs").handler(
        SimpleNamespace(job=ctx, unit_id="load.accepted_inputs", output=outputs.__getitem__, unit_root=ctx.attempt_root / "steps/load"))

    counter, orig_rj = {"reads": 0}, rp_job.read_json
    monkeypatch.setattr(rp_job, "read_json", lambda rr, ar: (
        {k: CountingMapping(v, counter, "language") for k, v in d.items()}
        if isinstance(d := orig_rj(rr, ar), Mapping) and any(str(k).startswith("pkg/f_") for k in d) else d
    ))
    res = next(u for u in job.units if u.unit_id == "extract.syntax_metrics").handler(
        SimpleNamespace(job=ctx, unit_id="extract.syntax_metrics", output=outputs.__getitem__, unit_root=ctx.attempt_root / "steps/syn"))
    tsx_ts = next(f["path"] for f in extra if f["path"].endswith(".tsx") and f["language"] == "TypeScript")
    assert any(tsx_ts in g and "no-gram-8" in g for g in res["gaps"])
    assert counter["reads"] <= len(extra) * 3


def test_site4_codeql_publish_groups_scopes_by_language_and_build_unit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    unit = _make_codeql_unit(tmp_path)
    root, target = unit.job.run_root, unit.job.target_root
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")
    unit.job.source_fingerprint = source_fingerprint(target)
    up_m = root / "data/indices/manifests/upstream.json"
    write_manifest(up_m, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint, target_root=target, indexes=[])
    monkeypatch.setattr(codeql_job, "resolve_context_manifest", lambda _j: (up_m, file_sha256(up_m)))

    eq_c, n = {"eq": 0}, 200
    norm_scopes, norm_exports, raw_decs = [], [], []
    for i in range(n):
        lv = "python" if i % 5 == 0 else "cpp"
        is_src = i % 5 == 0
        bu, pid, sid = (None if is_src else f"bu-{i:04d}"), (f"source:python:{i:04d}" if is_src else f"bu-{i:04d}"), f"sc-{i:04d}"
        norm_scopes.append({
            "scope": {"scope_id": sid, "language": CountingStr(lv, eq_c), "source_languages": [lv], "root": ".", "build_unit_id": bu, "mode": "none" if is_src else "autobuild"},
            "query_profile": {"query_id": "sec", "kind": "security", "query_suite": "s.qls"},
            "terminal_status": "FAILED" if i == 7 else "SUCCEEDED", "sarif_result_count": 1, "observation_count": 1,
            "gaps": ["fail"] if i == 7 else [],
            **({} if i == 7 else {"index_identity": {"name": "observations", "schema": "appsec-review/retrieval-index/2", "sha256": "a" * 64,
                "fingerprint": f"{i:064x}", "relative_path": f"data/indices/observations/{sid}.sqlite", "producer": {"job": "job_codeql_analysis"}, "gaps": [], "shard_id": sid}}),
        })
        norm_exports.append({"scope_id": sid, "export_status": "FAILED" if i == 11 else "SUCCEEDED", "gaps": ["eg"] if i == 13 else []})
        from appsec_review.applicability import (
            DECISION_SCHEMA, ProcessingDisposition, ProcessingFeature, ReasonCode, canonical_json,
        )
        d_raw: dict[str, Any] = {
            "schema": DECISION_SCHEMA,
            "feature": ProcessingFeature.CODEQL.value,
            "project_id": pid,
            "language": lv,
            "resolved_policy": "required",
            "configuration_sha256": "a" * 64,
            "action": (ApplicabilityAction.SKIP if i == 19 else ApplicabilityAction.RUN).value,
            "disposition": ProcessingDisposition.SKIPPED_NA.value if i == 19 else None,
            "reason_code": (ReasonCode.CODEQL_NOT_APPLICABLE if i == 19 else ReasonCode.POLICY_REQUIRED).value,
            "selected_capability": None if i == 19 else "codeql",
            "inspected_facts": ["language"],
            "sources": [{"path": "target_catalog", "sha256": "b" * 64}],
            "decision_sha256": "0" * 64,
        }
        d_raw["decision_sha256"] = hashlib.sha256(canonical_json(d_raw)).hexdigest()
        raw_decs.append(d_raw)

    monkeypatch.setattr(codeql_job, "_plan_from", lambda _u: SimpleNamespace(gaps=["pg"], decisions=raw_decs, extractor_inventory=[{"language": "cpp"}], non_applicable=[]))
    outputs = {"execution.scopes": {"scopes": norm_scopes, "exports": norm_exports, "gaps": ["ng"], "observation_count": n - 1}, "plan.inventory": {"upstream_manifests": []}}
    unit.output = outputs.__getitem__

    eb = {e["scope_id"]: e for e in norm_exports}
    ps = [{"scope_id": s["scope"]["scope_id"], "language": str(s["scope"]["language"]), "build_unit_id": s["scope"]["build_unit_id"],
           "terminal_status": s["terminal_status"], "gaps": list(dict.fromkeys([*s.get("gaps", ()), *eb[s["scope"]["scope_id"]].get("gaps", ())]))} for s in norm_scopes]
    exp_decs = []
    for raw in raw_decs:
        dec = decision_from_mapping(raw)
        if dec.action is ApplicabilityAction.RUN:
            m = [s for s in ps if s["language"] == dec.language and ((dec.project_id.startswith("source:") and s["build_unit_id"] is None) or s["build_unit_id"] == dec.project_id)]
            me = [eb[s["scope_id"]] for s in m]
            eok = all(e["export_status"] in {"SUCCEEDED", "NOT_APPLICABLE"} for e in me)
            dec = finalize_processing(dec, succeeded=bool(m) and eok and all(s["terminal_status"] == "SUCCEEDED" for s in m),
                                      evidence_complete=bool(m) and eok and not any(e["gaps"] for e in me) and not any(s["gaps"] for s in m), toolchain_available=True)
        exp_decs.append(dec.as_dict())

    pub_unit = next(u for u in codeql_job.build_job().units if "publish" in u.unit_id)
    eq_c["eq"] = 0
    res = pub_unit.handler(unit)
    summary = json.loads((root / res["artifact"]["path"]).read_text(encoding="utf-8"))
    assert summary["processing_decisions"] == json.loads(json.dumps(exp_decs))
    assert eq_c["eq"] <= n * 5


def test_site5_code_graph_secondary_assignment_inverted_and_prefix_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_root, snapshot = tmp_path / "run", "target-sha256:" + "c" * 64

    def mk_shard(sid: str, paths: list[str], pmeta: dict[str, Any]) -> dict[str, Any]:
        sp = run_root / "data/indices/code" / f"{sid}.sqlite"
        b = IndexBuilder(sp, name="analysis", fingerprint=f"fp-{sid}", target_snapshot=snapshot, shard_id=sid)
        for i, rel in enumerate(paths):
            b.add_entity(EntityRecord(LogicalIdentity.derive(EntityKind.SYMBOL, snapshot, {"s": sid, "i": i}), f"{sid}:{i}", "s", rel, {},
                                      SourceLocation(snapshot, rel, "b" * 64, 0, 10, 1, 1, 1, 1, {}, "exact", 1.0)))
        b.add_coverage(f"analysis:{sid}", "complete", None)
        return {"name": "analysis", "schema": "appsec-review/retrieval-index/2", "sha256": b.build(), "fingerprint": f"fp-{sid}",
                "relative_path": sp.relative_to(run_root).as_posix(), "producer": pmeta, "gaps": [], "shard_id": sid}

    scopes: list[dict[str, Any]] = [
        {"scope_id": "py", "language": "python", "root": ".", "files": [{"path": "a.py"}]},
        *[{"scope_id": f"pop-{i:03d}", "language": "cpp", "root": f"pop/m_{i:03d}", "build_unit_id": f"bu-p-{i:03d}",
           "files": [{"path": f"pop/m_{i:03d}/f_{j}.c"} for j in range(5)] + ([{"path": "inc/common.h"}] if i < 3 else [])} for i in range(120)],
        *[{"scope_id": f"emp-{i:03d}", "language": "cpp", "root": "." if i == 0 else f"emp/sub_{i:03d}",
           "build_unit_id": f"bu-e-{i:03d}", "files": []} for i in range(120)],
    ]
    shards = [
        *[mk_shard(f"cd-p-{i:03d}", [f"pop/m_{i * 2:03d}/f_0.c", "inc/common.h"] if i % 3 else ["inc/common.h"],
                   {"job": "job_cpp_compiled_analysis", "branch": "ast"}) for i in range(60)],
        *[mk_shard(f"cd-e-{i:03d}", [f"emp/sub_{i:03d}/a.cpp", f"emp/sub_{i:03d}/b.cpp"],
                   {"job": "job_cpp_compiled_analysis", "branch": "ast", **({"build_unit_id": f"bu-e-{i:03d}"} if i % 5 == 0 else {})}) for i in range(50)],
    ]

    # Brute-force reference
    ref: dict[str, dict[str, list[dict[str, Any]]]] = {str(s["scope_id"]): {p.value: [] for p in graph_scopes.SECONDARY_PRODUCERS} for s in scopes}
    nat = [s for s in scopes if graph_scopes._native_scope(s)]
    fmap = {str(s["scope_id"]): {str(it["path"]) for it in s.get("files") or ()} for s in nat}
    emps = [s for s in nat if not fmap[str(s["scope_id"])]]
    for sh in sorted(shards, key=graph_scopes.shard_key):
        pr = graph_scopes.secondary_producer(sh)
        if pr is None:
            continue
        with graph_scopes.open_shard(run_root, sh) as db:
            ps = {str(r[0]) for r in db.execute("SELECT DISTINCT path FROM locations")}
        ov = sorted((-len(ps & m), sid) for sid, m in fmap.items() if ps & m)
        if ov:
            ref[ov[0][1]][pr.value].append(dict(sh))
        else:
            fb = []
            for s in emps:
                rk = graph_scopes.project_root_key(s.get("root"))
                h = len(ps) if not rk else sum(1 for p in ps if p == rk or p.startswith(f"{rk}/"))
                if h > 0:
                    fb.append((0 if graph_scopes._shard_build_unit_match(sh, str(s.get("build_unit_id") or "")) else 1, -h, -len(rk), str(s["scope_id"])))
            if fb:
                ref[min(fb)[3]][pr.value].append(dict(sh))

    stats, orig_rk = {"rk": 0, "lines": 0}, graph_scopes.project_root_key
    monkeypatch.setattr(graph_scopes, "project_root_key", lambda v: (stats.__setitem__("rk", stats["rk"] + 1) or orig_rk(v)))

    def tracer(frame: Any, event: str, _arg: Any) -> Any:
        if frame.f_code.co_filename == graph_scopes.__file__:
            if event == "line":
                stats["lines"] += 1
            return tracer
        return None

    old_t = sys.gettrace()
    if old_t is None:
        sys.settrace(tracer)
    try:
        actual = graph_scopes.assign_secondary(run_root, shards, scopes)
    finally:
        if old_t is None:
            sys.settrace(None)

    assert actual == ref
    assert sum(len(v) for m in actual.values() for v in m.values()) == len(shards)
    assert stats["rk"] <= len(scopes)
    if old_t is None:
        assert stats["lines"] <= 16_000
