"""Admission and immutable SCA publication regressions (T-5127/T-5128)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
import json
import shutil
import sqlite3
from typing import Any

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.job_dependency_intelligence import build_job
from appsec_review.retrieval import IndexBuilder, IndexIdentity, write_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.storage import atomic_bytes, canonical_json, file_sha256
from appsec_review.storage.shared import reference
from tests.unit.job_dependency_intelligence.test_job_graph import (
    _framework, _make_job_context, _owner_scope, _seed_upstreams,
)
from tests.unit.job_dependency_intelligence.test_sca_reachability import _build_osv_sqlite, _pin


_REQUIRED = (
    "job_artifact_indexing", "job_evidence_collection", "job_language_build", "job_target_catalog",
)
_PUBLICATIONS = (
    ("job_artifact_indexing", "artifact_index_summary", "acceptance.publish_handoff",
     "artifact-index.json"),
    ("job_language_build", "language_build_receipts", "acceptance.publish_handoff",
     "language.json"),
    ("job_target_catalog", "catalog_documents", "publish_catalog.publish_handoff",
     "catalog.json"),
)


@dataclass(frozen=True)
class _PinnedJobContext(JobContext):
    _upstream_handoffs: Mapping[str, str] = field(default_factory=dict)
    external_input_selection: Mapping[str, Any] | None = None

    @property
    def upstream_handoffs(self) -> Mapping[str, str]:
        return self._upstream_handoffs


def _context(tmp_path, *, missing_publication=None):
    target = tmp_path / "target"
    base_ctx, root, _ = _make_job_context(tmp_path, target_root=target)
    ctx = _PinnedJobContext(
        **{f.name: getattr(base_ctx, f.name) for f in base_ctx.__dataclass_fields__.values() if f.init},
    )
    ctx = replace(ctx, evidence_target_snapshot=ctx.source_fingerprint,
                  config=replace(ctx.config, settings={
                      **ctx.config.settings,
                      "model": {**ctx.config.settings["model"], "enabled": False},
                      "native_inference": {**ctx.config.settings["native_inference"], "enabled": False},
                  }))
    _seed_upstreams(
        root, target, files={"app.py": b"import demo\nx = demo.unsafe()\n"},
        declared_dependencies=[{
            "name": "demo", "version": "1.0.0", "purl": "pkg:pypi/demo@1.0.0",
            "ecosystem": "pypi", "path": "requirements.txt",
        }],
        observations=[], source_syft=False, language_gaps=["native build unavailable"],
    )
    for producer, kind, output_id, filename in _PUBLICATIONS:
        accepted = accepted_handoff(root, producer)
        assert accepted is not None
        outputs = dict(accepted.handoff["outputs"])
        original = outputs[output_id]["artifact"]
        attempt2_out = root / "jobs" / producer / "default" / "attempt_0002" / "out"
        artifacts = []
        attempt1_out = root / "jobs" / producer / "default" / "attempt_0001" / "out"
        for ref in accepted.handoff["artifacts"]:
            if ref == original:
                continue
            src = root / str(ref["path"])
            if not src.is_relative_to(attempt1_out):
                continue
            parts = src.relative_to(attempt1_out)
            dst = attempt2_out / parts
            atomic_bytes(dst, src.read_bytes())
            artifacts.append(reference(root, dst))
        if kind == missing_publication:
            outputs = {}
            artifacts = []
        else:
            path = attempt2_out / kind / filename
            if producer == "job_target_catalog":
                cat_doc = json.loads((root / original["path"]).read_text(encoding="utf-8"))
                rebound_arts = {}
                for k, sub_ref in cat_doc.get("artifacts", {}).items():
                    sub_name = sub_ref["path"].rsplit("/", 1)[-1]
                    rebound_arts[k] = reference(root, attempt2_out / "catalog_documents" / sub_name)
                cat_doc["artifacts"] = rebound_arts
                atomic_bytes(path, canonical_json(cat_doc))
            elif producer == "job_artifact_indexing":
                idx_doc = json.loads((root / original["path"]).read_text(encoding="utf-8"))
                idx_manifest = attempt2_out / "artifact_records" / "artifact-manifest.json"
                idx_sqlite = attempt2_out / "artifact_records" / "artifact.sqlite"
                old_manifest = json.loads(idx_manifest.read_text(encoding="utf-8"))
                old_entry = old_manifest["indexes"][0]
                write_manifest(
                    idx_manifest,
                    run_id=ctx.run_id,
                    target_snapshot=ctx.source_fingerprint,
                    target_root=target,
                    indexes=(IndexIdentity(
                        old_entry["name"], old_entry["schema"], old_entry["sha256"],
                        old_entry["fingerprint"], idx_sqlite.relative_to(root).as_posix(),
                        old_entry["producer"], tuple(old_entry.get("gaps", ())),
                        old_entry.get("shard_id", "artifact"),
                    ),),
                )
                manifest_ref = reference(root, idx_manifest)
                idx_doc["index_manifest"] = manifest_ref
                atomic_bytes(path, canonical_json(idx_doc))
                artifacts = [reference(root, idx_sqlite), manifest_ref]
                outputs[output_id] = {**outputs[output_id], "index_manifest": manifest_ref}
            else:
                atomic_bytes(path, (root / original["path"]).read_bytes())
            artifact = reference(root, path)
            outputs[output_id] = {**outputs[output_id], "artifact": artifact}
            artifacts.append(artifact)
        if producer == "job_target_catalog" and kind != missing_publication:
            indexes = []
            for name in ("source", "analysis", "components", "documents", "build"):
                idx_path = attempt2_out / "source_records" / f"catalog-{name}.sqlite"
                builder = IndexBuilder(idx_path, name=name, fingerprint="a" * 64,
                                       target_snapshot=ctx.source_fingerprint)
                unit_id = f"{'publish_catalog' if name == 'build' else 'retrieval_indexes'}.{name}"
                indexes.append(IndexIdentity(
                    name, "appsec-review/retrieval-index/2", builder.build(), "a" * 64,
                    idx_path.relative_to(root).as_posix(), {"job": producer, "unit": unit_id}, ()))
                outputs[unit_id] = {"index_identity": asdict(indexes[-1])}
                artifacts.append(reference(root, idx_path))
            m_path = attempt2_out / "catalog_documents" / "catalog-manifest.json"
            write_manifest(m_path, run_id=ctx.run_id, target_snapshot=ctx.source_fingerprint,
                           target_root=target, indexes=tuple(indexes))
            manifest = reference(root, m_path)
            artifacts.append(manifest)
            outputs["retrieval_indexes.publish_indexes"] = {"index_manifest": manifest}
        _framework(root, producer, outputs, artifacts, attempt="attempt_0002")
    pins = {producer: accepted_handoff(root, producer).sha256 for producer in _REQUIRED}  # type: ignore[union-attr]
    ctx = replace(ctx, _upstream_handoffs=pins,
                  tools=replace(ctx.tools, enable_native_advisory_lookup=False))
    return ctx


def _unit(ctx, unit_id, outputs):
    step, task = unit_id.split(".")
    path = ctx.attempt_root / step / task
    path.mkdir(parents=True, exist_ok=True)
    return UnitContext(ctx, unit_id, step, task, path, outputs)


@pytest.mark.parametrize("producer", _REQUIRED)
def test_missing_required_envelope_is_rejected_before_loading(tmp_path, producer):
    ctx = _context(tmp_path)
    prod_dir = ctx.run_root / "jobs" / producer
    unseal_tree(prod_dir)
    shutil.rmtree(prod_dir)
    latest = ctx.run_root / "data" / "jobs" / producer / "latest.json"
    if latest.exists():
        latest.unlink()
    job = build_job()
    assert accepted_handoff(ctx.run_root, producer) is None
    with _owner_scope(ctx), pytest.raises(ValueError):
        job.units[0].handler(_unit(ctx, "inputs.load_accepted", {}))


@pytest.mark.parametrize("producer,kind", [(row[0], row[1]) for row in _PUBLICATIONS])
def test_missing_required_publication_is_rejected_before_loading(tmp_path, producer, kind):
    ctx = _context(tmp_path, missing_publication=kind)
    job = build_job()
    with _owner_scope(ctx), pytest.raises((ValueError, KeyError, FileNotFoundError)):
        job.units[0].handler(_unit(ctx, "inputs.load_accepted", {}))


def test_optional_scopes_and_partial_build_allow_catalog_discovery(tmp_path):
    ctx = _context(tmp_path)
    job = build_job()
    with _owner_scope(ctx):
        loaded = job.units[0].handler(_unit(ctx, "inputs.load_accepted", {}))
        discovery = job.units[1].handler(_unit(
            ctx, "resolution.detect_dependencies", {"inputs.load_accepted": loaded}))
    assert set(loaded["upstream_handoffs"]) == set(_REQUIRED)
    assert all(loaded["upstream_handoffs"][name] == ctx.upstream_handoffs[name] for name in _REQUIRED)
    assert loaded["receipts"] == [] and loaded["native_artifacts"] == []
    assert loaded["source_syft"] is None
    assert loaded["native_files"][0]["path"] == "app.py"
    assert any(gap["kind"] == "input_missing" for gap in discovery["gaps"])
    assert any("native build unavailable" in gap["detail"] for gap in discovery["gaps"])
    assert discovery["terminal_status"] == "COMPLETED_WITH_GAPS"


def test_admitted_optional_cpp_compiled_analysis_recorded_in_upstream_handoffs(tmp_path):
    ctx = _context(tmp_path / "unadmitted")
    _framework(ctx.run_root, "job_cpp_compiled_analysis", {}, [], attempt="attempt_0001")
    cpp_accepted = accepted_handoff(ctx.run_root, "job_cpp_compiled_analysis")
    assert cpp_accepted is not None

    job = build_job()
    with _owner_scope(ctx):
        unadmitted_loaded = job.units[0].handler(_unit(ctx, "inputs.load_accepted", {}))
    assert "job_cpp_compiled_analysis" not in unadmitted_loaded["upstream_handoffs"]

    pinned_base = _context(tmp_path / "admitted")
    _framework(pinned_base.run_root, "job_cpp_compiled_analysis", {}, [], attempt="attempt_0001")
    pinned_cpp = accepted_handoff(pinned_base.run_root, "job_cpp_compiled_analysis")
    assert pinned_cpp is not None
    pinned_cpp_sha = pinned_cpp.sha256
    pinned_ctx = replace(
        pinned_base,
        _upstream_handoffs={**pinned_base.upstream_handoffs, "job_cpp_compiled_analysis": pinned_cpp_sha},
    )
    with _owner_scope(pinned_ctx):
        admitted_loaded = job.units[0].handler(_unit(pinned_ctx, "inputs.load_accepted", {}))
    assert admitted_loaded["upstream_handoffs"]["job_cpp_compiled_analysis"] == pinned_cpp_sha
    assert set(admitted_loaded["upstream_handoffs"]) == {*_REQUIRED, "job_cpp_compiled_analysis"}


def _snapshot(tmp_path, *, matching=True, summary="first"):
    database = tmp_path / "osv.sqlite"
    _build_osv_sqlite(database, [{
        "id": "GHSA-demo-0001", "summary": summary,
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "demo"},
            "versions": ["1.0.0" if matching else "2.0.0"],
            "ecosystem_specific": {"imports": [{"path": "demo", "symbols": ["unsafe"]}]},
        }],
    }])
    return _pin(tmp_path / "feed", database)


def _publish(ctx, outputs, snapshot):
    selection = {"inputs": [{
        "producer": "job_third_party_data_sync", "output_kind": "feed_snapshot",
        "schema": "appsec-review/public-feed-use/1", "status": "available",
        "identity": {key: snapshot[key] for key in ("feed_id", "snapshot_id", "manifest_sha256")},
    }] if snapshot else []}
    ctx = replace(ctx, external_input_selection=selection)
    handler = next(unit.handler for unit in build_job(osv_snapshot=snapshot).units
                   if unit.unit_id == "publication.publish_context")
    result = handler(_unit(ctx, "publication.publish_context", outputs))
    manifest = result["index_manifest"]
    load_verified_manifest(ctx.run_root, ctx.run_root / manifest["path"], manifest["sha256"])
    document = json.loads((ctx.run_root / result["sca_reachability"]["path"]).read_bytes())
    if snapshot:
        assert document["osv_snapshot"]["snapshot_id"] == snapshot["snapshot_id"]
        assert document["osv_snapshot"]["manifest_sha256"] == snapshot["manifest_sha256"]
    index = ctx.run_root / result["index_identity"]["relative_path"]
    with sqlite3.connect(f"file:{index.as_posix()}?mode=ro&immutable=1", uri=True) as db:
        signals = [json.loads(row[0]) for row in db.execute(
            "SELECT payload_json FROM entities WHERE kind = 'review_signal'")]
    assert sorted(signals, key=canonical_json) == sorted(
        [{"signal_kind": "sca_reachability", **row} for row in document["advisories"]],
        key=canonical_json)
    return result, document


@pytest.mark.parametrize("change", ("advisories", "snapshot", "settings", "reachability", "unavailable"))
def test_inventory_identity_binds_sca_result_snapshot_and_settings(tmp_path, change):
    ctx = _context(tmp_path)
    outputs = {}
    with _owner_scope(ctx):
        for unit in build_job().units:
            if unit.unit_id == "publication.publish_context":
                break
            outputs[unit.unit_id] = unit.handler(_unit(ctx, unit.unit_id, outputs))
    snapshot = _snapshot(tmp_path / "first")
    first, first_doc = _publish(ctx, outputs, snapshot)
    assert first_doc["advisories"][0]["reachability"] == "symbol_reachable"
    assert first_doc["advisories"][0]["call_sites"][0]["file_sha256"] == file_sha256(ctx.target_root / "app.py")
    original = ctx.run_root / first["index_identity"]["relative_path"]
    original_bytes = original.read_bytes()
    repeated, _ = _publish(ctx, outputs, snapshot)
    assert repeated["index_identity"] == first["index_identity"]
    if change in {"advisories", "snapshot"}:
        snapshot = _snapshot(tmp_path / "second", matching=change != "advisories", summary="second")
    elif change == "unavailable":
        snapshot = None
    else:
        settings = {**ctx.config.settings, **(
            {"max_call_sites_per_advisory": 7} if change == "settings" else {"reachability_enabled": False})}
        ctx = replace(ctx, config=replace(ctx.config, settings=settings))
    second, second_doc = _publish(ctx, outputs, snapshot)
    assert second["index_identity"]["fingerprint"] != first["index_identity"]["fingerprint"]
    assert second["index_identity"]["relative_path"] != first["index_identity"]["relative_path"]
    assert original.read_bytes() == original_bytes
    if change == "advisories":
        assert second_doc["advisories"] == []
    elif change == "snapshot":
        assert second_doc["advisories"] == first_doc["advisories"]
        assert second_doc["osv_snapshot"] != first_doc["osv_snapshot"]
    elif change == "settings":
        assert second_doc == first_doc
    elif change == "unavailable":
        assert second_doc["advisories"] == []
        assert "osv_snapshot_not_admitted" in second_doc["gaps"]
        assert second["terminal_status"] == "COMPLETED_WITH_GAPS"
    else:
        assert second_doc["advisories"][0]["reachability"] == "unknown"
        assert second_doc["gaps"]
        assert second["terminal_status"] == "COMPLETED_WITH_GAPS"
    repeated, _ = _publish(ctx, outputs, snapshot)
    assert repeated["index_identity"] == second["index_identity"]


def test_what_the_index_leaves_out_of_a_long_list_is_a_counted_gap(tmp_path):
    ctx = _context(tmp_path)
    outputs = {}
    with _owner_scope(ctx):
        for unit in build_job().units:
            if unit.unit_id == "publication.publish_context":
                break
            outputs[unit.unit_id] = unit.handler(_unit(ctx, unit.unit_id, outputs))
    first = outputs["resolution.infer_repositories"]["dependencies"][0]
    first["observations"] = [{"location": f"lib/{number}.jar"} for number in range(507)]
    result, _ = _publish(ctx, outputs, None)
    [gap] = [gap for gap in result["gaps"] if isinstance(gap, dict) and gap["kind"] == "index_rows_truncated"]
    assert gap["detail"].startswith("index_rows_truncated: 7 item(s) of observations omitted on 1 row(s)")
    assert any("7 item(s) of observations" in text for text in result["index_identity"]["gaps"])
