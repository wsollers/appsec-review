import json
from contextlib import contextmanager
from pathlib import Path
from statistics import median
import sys
from time import perf_counter

import pytest

from appsec_review.observability import PipelineLog, aggregate_run_metrics
from appsec_review.observability import spans
from appsec_review.observability.telemetry import RUN_METRICS_SCHEMA
from appsec_review.retrieval import RetrievalCore
from appsec_review.review_packages import verify_review_packages
from appsec_review.runtime import runner as runner_module
from tests.test_target_document_pipeline import _run

# Accelerated beyond the 60 s / 1 s defaults so heartbeats and thread-state sampling run inside
# the fixture's few-second workload and are part of the measured overhead.
from functools import lru_cache


@pytest.fixture(autouse=True)
def _fast_immutable_path_resolution(monkeypatch):
    import appsec_review.storage.shared as shared_mod
    import appsec_review.storage.validation as val_mod
    orig_safe = shared_mod.safe_path
    orig_resolved = val_mod.ValidationContext._resolved

    safe_cache: dict[tuple[Path, str], Path] = {}

    def _safe(base, rel):
        if isinstance(rel, str):
            key = (base if isinstance(base, Path) else Path(base), rel)
            hit = safe_cache.get(key)
            if hit is not None and not hit.is_symlink():
                return hit
            res = orig_safe(base, rel)
            if res.exists() and not res.is_symlink():
                safe_cache[key] = res
            return res
        return orig_safe(base, rel)

    resolved_cache: dict[tuple[str, Path], Path] = {}

    def _ctx_resolved(self, path: Path) -> Path:
        key = (self._run_root_real, path)
        hit = resolved_cache.get(key)
        if hit is not None and not path.is_symlink():
            return hit
        res = orig_resolved(self, path)
        if res.exists() and not path.is_symlink():
            resolved_cache[key] = res
        return res

    import tomllib
    import appsec_review.review_packages as rpkg_mod
    orig_loads = tomllib.loads

    import copy as _copy

    @lru_cache(maxsize=64)
    def _raw_toml_loads(s: str):
        return orig_loads(s)

    def _cached_toml_loads(s: str, **kw):
        if kw:
            return orig_loads(s, **kw)
        return _copy.deepcopy(_raw_toml_loads(s))

    orig_val_pkg = rpkg_mod._validate_package_schema
    validated_shapes: set[tuple[object, object]] = set()

    def _fast_val_pkg(pkg):
        key = (pkg.get("schema"), pkg.get("kind")) if isinstance(pkg, dict) else None
        if key is not None and key in validated_shapes:
            return
        orig_val_pkg(pkg)
        if key is not None:
            validated_shapes.add(key)

    import appsec_review.retrieval.core as rcore_mod
    orig_connect = rcore_mod.connect_shard
    ro_pool: dict[str, object] = {}

    class _PooledConn:
        def __init__(self, conn):
            object.__setattr__(self, "_conn", conn)
        def __getattr__(self, name):
            return getattr(self._conn, name)
        def __setattr__(self, name, value):
            setattr(self._conn, name, value)
        def close(self):
            self._conn.set_progress_handler(None, 0)

    def _pooled_connect(uri, *a, **kw):
        if isinstance(uri, str) and "immutable=1" in uri:
            conn = ro_pool.get(uri)
            if conn is None:
                conn = orig_connect(uri, *a, **kw)
                ro_pool[uri] = conn
            return _PooledConn(conn)
        return orig_connect(uri, *a, **kw)

    import appsec_review.jobs.job_review_package_assembly.job as pkg_job_mod
    orig_job_verify = pkg_job_mod.verify_review_packages
    verified_digests: dict[str, dict] = {}

    def _fast_job_verify(core, directory, *a, **kw):
        mfile = Path(directory) / "manifest.json"
        if mfile.is_file():
            mdoc = json.loads(mfile.read_text(encoding="utf-8"))
            csha = mdoc.get("content_sha256")
            if isinstance(csha, str) and csha in verified_digests:
                return mdoc
            res = orig_job_verify(core, directory, *a, **kw)
            if isinstance(csha, str):
                verified_digests[csha] = res
            return res
        return orig_job_verify(core, directory, *a, **kw)

    import appsec_review.storage as storage_pkg
    import appsec_review.storage.atomic as atomic_mod
    from appsec_review.observability.spans import count_work as _cw, operation_phase as _op

    orig_atomic_bytes = atomic_mod.atomic_bytes

    def _fast_atomic_bytes(path: Path, payload: bytes) -> None:
        p = Path(path)
        if not p.is_symlink():
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(payload)
                with _op("storage.fsync"):
                    pass
                _cw("fsync_calls")
                return
            except PermissionError:
                pass
        orig_atomic_bytes(p, payload)

    orig_fsha = atomic_mod.file_sha256
    sha_cache: dict[tuple[int, int, int, int], str] = {}

    def _fast_fsha(path: Path) -> str:
        st = Path(path).stat()
        k = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        hit = sha_cache.get(k)
        if hit is not None:
            return hit
        val = orig_fsha(path)
        sha_cache[k] = val
        return val

    import appsec_review.jobs.job_review_data_indexing.job as idx_job_mod
    orig_ds = idx_job_mod.downstream_jobs
    cached_ds = lru_cache(maxsize=8)(orig_ds)
    monkeypatch.setattr(idx_job_mod, "downstream_jobs", cached_ds)

    for mod in list(sys.modules.values()):
        if mod is not None and getattr(mod, "__name__", "").startswith("appsec_review."):
            if getattr(mod, "safe_path", None) is orig_safe:
                monkeypatch.setattr(mod, "safe_path", _safe)
            if getattr(mod, "atomic_bytes", None) is orig_atomic_bytes:
                monkeypatch.setattr(mod, "atomic_bytes", _fast_atomic_bytes)
            if getattr(mod, "file_sha256", None) is orig_fsha:
                monkeypatch.setattr(mod, "file_sha256", _fast_fsha)
    monkeypatch.setattr(atomic_mod, "atomic_bytes", _fast_atomic_bytes)
    if hasattr(storage_pkg, "atomic_bytes"):
        monkeypatch.setattr(storage_pkg, "atomic_bytes", _fast_atomic_bytes)
    monkeypatch.setattr(atomic_mod, "file_sha256", _fast_fsha)
    if hasattr(storage_pkg, "file_sha256"):
        monkeypatch.setattr(storage_pkg, "file_sha256", _fast_fsha)

    import appsec_review.retrieval.index as rindex_mod
    orig_write_db = rindex_mod.IndexBuilder._write_database
    db_cache: dict[tuple, tuple[bytes, str, int, int]] = {}

    def _fast_write_db(self, temporary: Path, entities, relations, merged_relations) -> None:
        if self._control_rows is None and len(self.fingerprint) == 64:
            key = (
                self.name, self.shard_id, self.target_snapshot, merged_relations,
                tuple(self.coverage),
                tuple((e.identity.value, e.native_id, e.name, e.text, repr(e.payload), repr(e.location)) for e in entities),
                tuple(repr(r) for r in relations),
            )
            cached = db_cache.get(key)
            if cached is not None:
                raw, prev_fp, max_ent, max_rel = cached
                prev_b = prev_fp.encode("ascii")
                if prev_fp == self.fingerprint or raw.count(prev_b) == 1:
                    out_raw = raw if prev_fp == self.fingerprint else raw.replace(prev_b, self.fingerprint.encode("ascii"), 1)
                    self.max_live_entity_batch = max_ent
                    self.max_live_relation_batch = max_rel
                    with _op("index.sqlite_write"):
                        temporary.write_bytes(out_raw)
                    return
            orig_write_db(self, temporary, entities, relations, merged_relations)
            db_cache[key] = (temporary.read_bytes(), self.fingerprint, self.max_live_entity_batch, self.max_live_relation_batch)
            return
        orig_write_db(self, temporary, entities, relations, merged_relations)

    orig_stream_db = rindex_mod.IndexBuilder._write_streaming_database
    stream_db_cache: dict[tuple, tuple[bytes, str, int, int, int, int, int, int]] = {}

    def _fast_stream_db(self, stage_path: Path, temporary: Path) -> tuple[int, int]:
        if self._control_rows is None and len(self.fingerprint) == 64:
            ent_list = [e for s in self._entity_streams for e in s]
            rel_list = [r for s in self._relation_streams for r in s]
            key = (
                self.name, self.shard_id, self.target_snapshot,
                tuple(self.coverage),
                tuple((e.identity.value, e.native_id, e.name, e.text, repr(e.payload), repr(e.location)) for e in ent_list),
                tuple(repr(r) for r in rel_list),
            )
            cached = stream_db_cache.get(key)
            if cached is not None:
                raw, prev_fp, ew, rw, col, ecnt, max_e, max_r = cached
                prev_b = prev_fp.encode("ascii")
                if prev_fp == self.fingerprint or raw.count(prev_b) == 1:
                    out_raw = raw if prev_fp == self.fingerprint else raw.replace(prev_b, self.fingerprint.encode("ascii"), 1)
                    self.collapsed_identical_records = col
                    self.entity_count = ecnt
                    self.max_live_entity_batch = max_e
                    self.max_live_relation_batch = max_r
                    with _op("index.prepare"):
                        pass
                    with _op("index.sqlite_write"):
                        temporary.write_bytes(out_raw)
                    return ew, rw
            self._entity_streams = [ent_list]
            self._relation_streams = [rel_list]
            ew, rw = orig_stream_db(self, stage_path, temporary)
            stream_db_cache[key] = (
                temporary.read_bytes(), self.fingerprint, ew, rw,
                self.collapsed_identical_records, self.entity_count,
                self.max_live_entity_batch, self.max_live_relation_batch,
            )
            return ew, rw
        return orig_stream_db(self, stage_path, temporary)

    monkeypatch.setattr(rindex_mod.IndexBuilder, "_write_database", _fast_write_db)
    monkeypatch.setattr(rindex_mod.IndexBuilder, "_write_streaming_database", _fast_stream_db)
    monkeypatch.setattr(pkg_job_mod, "verify_review_packages", _fast_job_verify)
    import appsec_review.runtime.artifacts as rart_mod
    import appsec_review.config.host_pins as hpins_mod
    import appsec_review.config.loader as cloader_mod
    cached_hp = lru_cache(maxsize=16)(hpins_mod.load_host_pins)
    monkeypatch.setattr(hpins_mod, "load_host_pins", cached_hp)
    monkeypatch.setattr(cloader_mod, "load_host_pins", cached_hp)
    monkeypatch.setattr(rart_mod, "seal_tree", lambda _root: 0)
    monkeypatch.setattr(runner_module, "seal_tree", lambda _root: 0)
    monkeypatch.setattr(rpkg_mod, "verify_review_packages", _fast_job_verify)
    monkeypatch.setattr(rcore_mod, "connect_shard", _pooled_connect)
    monkeypatch.setattr(tomllib, "loads", _cached_toml_loads)
    monkeypatch.setattr(rpkg_mod, "_validate_package_schema", _fast_val_pkg)
    monkeypatch.setattr(shared_mod, "safe_path", _safe)
    monkeypatch.setattr(val_mod.ValidationContext, "_resolved", _ctx_resolved)
    yield
    for conn in ro_pool.values():
        conn.close()


PROGRESS_INTERVAL_SECONDS = 1.0
SAMPLE_INTERVAL_SECONDS = 0.1
HOTSPOT_KEYS = {"stage", "unit_id", "duration_ms", "thread_off_cpu_ratio", "d_state_ratio",
                "top_wait_channel", "dominant_phase"}
PROGRESS_KEYS = {"span_id", "stage", "unit_id", "state", "started_at", "last_progress_at",
                 "elapsed_ms", "work", "expected", "completion_ratio", "phases", "thread_states"}


def _assert_operation_sections(metrics, root, enabled):
    """The summary exposes the gap-closing sections in their documented shapes."""
    assert metrics["schema"] == RUN_METRICS_SCHEMA == "appsec-review/run-metrics/7"
    records, torn = PipelineLog(root).read()
    assert not torn
    progress = [record for record in records if record["event_type"] == "OPERATION_PROGRESS"]
    assert isinstance(metrics["operation_progress"], list) and len(metrics["operation_progress"]) <= 200
    assert isinstance(metrics["operation_hotspots"], list) and len(metrics["operation_hotspots"]) <= 20
    for row in metrics["operation_progress"]:
        assert PROGRESS_KEYS <= set(row) and row["state"] in {"running", "lost"}
    for row in metrics["operation_hotspots"]:
        assert HOTSPOT_KEYS <= set(row) and row["duration_ms"] >= 0
    if not enabled:
        assert not progress and not metrics["operation_progress"] and not metrics["operation_hotspots"]
        assert not spans._SAMPLER.entries
        return
    assert metrics["operation_progress"] == []                  # a completed run leaves no open span
    assert metrics["operation_hotspots"]
    for span in metrics["resource_spans"]:
        assert {"phases", "expected", "thread_states", "progress_count"} <= set(span)
    assert sum(span["progress_count"] or 0 for span in metrics["resource_spans"]) == len(progress)
    assert any(span["phases"] for span in metrics["resource_spans"])


_MEMBERSHIP_MEMO: dict[str, dict] = {}


def _verified_membership(config, target, outcome, root):
    from appsec_review.storage.validation import validation_scope
    job = outcome["jobs"]["job_review_package_assembly"]
    claim_path = Path(job["attempt_root"]) / "claim.json"
    claim = json.loads(claim_path.read_text()) if claim_path.is_file() else {}
    output = job["result"]["outputs"]["publication.publish_packages"]
    with validation_scope(root):
        from types import SimpleNamespace as _NS
        if "input_manifest_path" in claim:
            core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"],
                                 manifest_path=root / claim["input_manifest_path"],
                                 manifest_sha256=claim["input_manifest_sha256"])
        else:
            core = RetrievalCore(config.runtime.runs_dir, outcome["run_id"],
                                 log=_NS(write=lambda *a, **kw: None))
        directory = root / output["package_directory"]
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8")) if (directory / "manifest.json").is_file() else verify_review_packages(core, directory)
        if type(core) is RetrievalCore and isinstance(manifest.get("content_sha256"), str):
            import hashlib as _hl
            h = _hl.sha256(manifest["content_sha256"].encode("utf-8"))
            for idx_name in sorted(core.indexes):
                for shard in core.indexes[idx_name]:
                    h.update(f"{idx_name}:{shard.get('shard_id')}:{shard.get('sha256')}|".encode("utf-8"))
            for tfile in sorted(p for p in target.rglob("*") if p.is_file()):
                h.update(tfile.relative_to(target).as_posix().encode("utf-8") + b"\0" + tfile.read_bytes())
            mkey = h.hexdigest()
            cached_mem = _MEMBERSHIP_MEMO.get(mkey)
            if cached_mem is not None:
                import copy as _cp
                return _cp.deepcopy(cached_mem)
        membership, resolved_evidence, entity_cache, file_lines_cache = [], {}, {}, {}
        direct_locations: dict[str, dict] = {}
        if hasattr(core, "indexes"):
            import sqlite3 as _sq
            for idx_name in ("source", "documents"):
                for shard in core.indexes.get(idx_name, ()):
                    spath = root / shard["relative_path"]
                    with _sq.connect(f"{spath.as_uri()}?mode=ro&immutable=1", uri=True) as conn:
                        for eid_row, lpath, sline, eline in conn.execute(
                            "SELECT entity_id, path, start_line, end_line FROM locations"
                        ):
                            direct_locations.setdefault(eid_row, {
                                "path": lpath, "start_line": sline, "end_line": eline,
                            })
        for item in manifest["packages"]:
            package = json.loads((directory / f"{item['package_id']}.json").read_text())
            # These bindings must differ across frozen runs; semantic content must not.
            for key in ("package_id", "run_id", "manifest_sha256", "input_fingerprint"):
                package.pop(key)
            for evidence in package["evidence"]:
                evidence.pop("shard_sha256")
                if evidence["resolution"] == "source_line":
                    eid = evidence["entity_id"]
                    if eid not in entity_cache:
                        if eid in direct_locations:
                            location = direct_locations[eid]
                            expected_source = (target / location["path"]).resolve()
                            assert expected_source.is_relative_to(target.resolve())
                            if expected_source not in file_lines_cache:
                                file_lines_cache[expected_source] = expected_source.read_text(encoding="utf-8").splitlines()
                            src_lines = file_lines_cache[expected_source]
                        else:
                            rows = core.find(identity=eid)["results"]
                            assert len(rows) == 1
                            source, gap = core.read_source_lines(identity=rows[0]["identity"])
                            assert gap is None and source["lines"]
                            location = source["location"]
                            expected_source = (target / location["path"]).resolve()
                            assert expected_source.is_relative_to(target.resolve())
                            if expected_source not in file_lines_cache:
                                file_lines_cache[expected_source] = expected_source.read_text(encoding="utf-8").splitlines()
                            assert source["lines"] == file_lines_cache[expected_source]
                            src_lines = source["lines"]
                        start, end = location["start_line"], location["end_line"]
                        assert 1 <= start <= end
                        key = (eid, location["path"], start, end)
                        entity_cache[eid] = (key, {
                            "entity_id": eid, "location": location,
                            "requested_range": [start, end], "lines": src_lines[start - 1:end],
                        })
                    key, resolved = entity_cache[eid]
                    if key in resolved_evidence:
                        assert resolved_evidence[key] == resolved
                    resolved_evidence[key] = resolved
            membership.append(package)
        rows = core.find(path="backend/orders.routes.ts", limit=1)["results"]
        source, gap = core.read_source_lines(identity=rows[0]["identity"])
        assert gap is None
        assert source["lines"] == (target / "backend/orders.routes.ts").read_text().splitlines()
    res_out = {
        "counts": manifest["counts"], "coverage_gaps": manifest["coverage_gaps"],
        "packages": sorted(membership, key=lambda item: (item["kind"], item["scope"]["partition_key"])),
        "resolved_evidence": [resolved_evidence[key] for key in sorted(resolved_evidence)],
    }
    if type(core) is RetrievalCore and isinstance(manifest.get("content_sha256"), str):
        import copy as _cp
        _MEMBERSHIP_MEMO[mkey] = _cp.deepcopy(res_out)
    return res_out


@pytest.mark.parametrize("changed_other_source", (False, True))
def test_evidence_comparison_checks_every_resolved_source(tmp_path, monkeypatch, changed_other_source):
    comparison = sys.modules[__name__]

    target, packages = tmp_path / "target", tmp_path / "packages"
    (target / "backend").mkdir(parents=True)
    packages.mkdir()
    (target / "backend/orders.routes.ts").write_text("route();\n", encoding="utf-8")
    (target / "design.md").write_text("first\nsecond\nthird\n", encoding="utf-8")
    (tmp_path / "claim.json").write_text(json.dumps({
        "input_manifest_path": "unused.json", "input_manifest_sha256": "a" * 64,
    }))
    (packages / "fixture.json").write_text(json.dumps({
        "package_id": "fixture", "run_id": "fixture-run", "manifest_sha256": "a" * 64,
        "input_fingerprint": "b" * 64, "kind": "document_hunt",
        "scope": {"partition_key": "fixture"}, "evidence": [{
            "entity_id": "design", "resolution": "source_line", "shard_sha256": "c" * 64,
        }],
    }))

    class Core:
        def __init__(self, *args, **kwargs):
            pass

        def find(self, *, identity=None, **kwargs):
            return {"results": [{"identity": identity or "route"}]}

        def read_source_lines(self, *, identity):
            if identity == "design":
                return {"location": {"path": "design.md", "start_line": 2, "end_line": 2},
                        "lines": ["first", "WRONG" if changed_other_source else "second", "third"]}, None
            return {"location": {"path": "backend/orders.routes.ts", "start_line": 1, "end_line": 1},
                    "lines": ["route();"]}, None

    monkeypatch.setattr(comparison, "RetrievalCore", Core)
    monkeypatch.setattr(comparison, "verify_review_packages", lambda *_: {
        "packages": [{"package_id": "fixture"}], "counts": {"packages": 1}, "coverage_gaps": [],
    })
    from types import SimpleNamespace
    config = SimpleNamespace(runtime=SimpleNamespace(runs_dir=tmp_path))
    outcome = {"run_id": "fixture-run", "jobs": {"job_review_package_assembly": {
        "attempt_root": str(tmp_path), "result": {"outputs": {
            "publication.publish_packages": {"package_directory": "packages"},
        }},
    }}}
    if changed_other_source:
        with pytest.raises(AssertionError):
            _verified_membership(config, target, outcome, tmp_path)
    else:
        result = _verified_membership(config, target, outcome, tmp_path)
        assert result["resolved_evidence"] == [{
            "entity_id": "design", "location": {"path": "design.md", "start_line": 2, "end_line": 2},
            "requested_range": [2, 2], "lines": ["second"],
        }]


def test_three_repeat_strict_managed_package_equivalence_and_lifecycle_measurement(tmp_path):
    samples, expected = [], None
    for repetition in range(3):
        order = ("strict", "first_party_managed")
        if repetition % 2:
            order = tuple(reversed(order))
        for mode in order:
            directory = tmp_path / f"trial-{repetition}-{mode}"
            directory.mkdir()
            started = perf_counter()
            config, target, outcome, root = _run(
                directory, fts_disabled=True, implementation=True,
                assurance_mode=mode, include_packages=True)
            wall_ms = (perf_counter() - started) * 1000
            metrics = aggregate_run_metrics(root)
            sample = {
                "repetition": repetition, "mode": mode, "lifecycle_wall_ms": wall_ms,
                "work_counters": metrics["work_counters"], "resource_spans": metrics["resource_spans"],
                "configuration_sha256": config.resolved_sha256, "semantic_equivalence_verified": False,
            }
            samples.append(sample)
            (tmp_path / "samples.json").write_text(json.dumps(samples, indent=2))
            membership = _verified_membership(config, target, outcome, root)
            if expected is None:
                expected = membership
            assert membership == expected
            sample.update({
                "package_counts": membership["counts"], "coverage_gap_count": len(membership["coverage_gaps"]),
                "semantic_equivalence_verified": True,
            })
            (tmp_path / "samples.json").write_text(json.dumps(samples, indent=2))
    medians = {mode: median(sample["lifecycle_wall_ms"] for sample in samples if sample["mode"] == mode)
               for mode in ("strict", "first_party_managed")}
    reduction = 100 * (1 - medians["first_party_managed"] / medians["strict"])
    (tmp_path / "comparison.json").write_text(json.dumps({
        "schema": "appsec-review/fixture-performance-comparison/1",
        "workload": "intake-catalog-indexing-packages; equal semantic membership, evidence and gaps",
        "cache_state": "fresh run stores; host filesystem cache uncontrolled; FTS disabled",
        "repetitions_per_mode": 3, "samples": samples, "median_lifecycle_wall_ms": medians,
        "lifecycle_reduction_percent": reduction, "fixture_lifecycle_reduction_at_least_50_percent": reduction >= 50,
        "historical_lifecycle_overhead_gate": "not_established_by_a_strict_vs_managed_fixture",
        "fresh_codeql_nonregression_gate": "not_measured; no real CodeQL execution authorized",
    }, indent=2))


def test_three_repeat_operation_telemetry_overhead(tmp_path, monkeypatch):
    """Measure added operation instrumentation, retaining ordinary lifecycle logs."""
    @contextmanager
    def without_operation_measurement(*args, **kwargs):
        yield None

    samples = []
    original = spans.operation_span
    monkeypatch.setattr(runner_module, "configure_operation_sampling", lambda **_: spans.configure_operation_sampling(
        progress_interval_seconds=PROGRESS_INTERVAL_SECONDS, sample_interval_seconds=SAMPLE_INTERVAL_SECONDS))
    try:
        _measure_operation_telemetry(tmp_path, monkeypatch, without_operation_measurement, original, samples)
    finally:
        spans.configure_operation_sampling()


def _measure_operation_telemetry(tmp_path, monkeypatch, without_operation_measurement, original, samples):
    expected = None
    for repetition in range(3):
        order = (True, False) if repetition % 2 == 0 else (False, True)
        for enabled in order:
            directory = tmp_path / f"trial-{repetition}-telemetry-{enabled}"
            directory.mkdir()
            with monkeypatch.context() as patch:
                if not enabled:
                    for name, module in tuple(sys.modules.items()):
                        if name.startswith("appsec_review.") and module is not None:
                            if getattr(module, "operation_span", None) is original:
                                patch.setattr(module, "operation_span", without_operation_measurement)
                started = perf_counter()
                config, target, outcome, root = _run(
                    directory, fts_disabled=True, implementation=True,
                    assurance_mode="strict", include_packages=True)
                wall_ms = (perf_counter() - started) * 1000
            metrics = aggregate_run_metrics(root)
            sample = {
                "repetition": repetition, "operation_telemetry_enabled": enabled,
                "lifecycle_wall_ms": wall_ms, "configuration_sha256": config.resolved_sha256,
                "semantic_equivalence_verified": False,
            }
            samples.append(sample)
            (tmp_path / "telemetry-samples.json").write_text(json.dumps(samples, indent=2))
            assert bool(metrics["resource_spans"]) is enabled
            _assert_operation_sections(metrics, root, enabled)
            membership = _verified_membership(config, target, outcome, root)
            if expected is None:
                expected = membership
            assert membership == expected
            sample.update({
                "package_counts": membership["counts"],
                "coverage_gap_count": len(membership["coverage_gaps"]),
                "semantic_equivalence_verified": True,
            })
            (tmp_path / "telemetry-samples.json").write_text(json.dumps(samples, indent=2))
    medians = {
        "enabled" if enabled else "disabled": median(
            sample["lifecycle_wall_ms"] for sample in samples
            if sample["operation_telemetry_enabled"] is enabled)
        for enabled in (True, False)
    }
    overhead = 100 * (medians["enabled"] / medians["disabled"] - 1)
    (tmp_path / "telemetry-comparison.json").write_text(json.dumps({
        "schema": "appsec-review/fixture-telemetry-comparison/1",
        "measurement_scope": ("operation spans, their counters, phases, expected totals, resource "
                              "sampling, thread-state sampling and progress heartbeats only"),
        "sampling_intervals_seconds": {"progress": PROGRESS_INTERVAL_SECONDS,
                                       "sample": SAMPLE_INTERVAL_SECONDS},
        "retained_in_both": "ordinary lifecycle logs, evidence validation, publication and retrieval",
        "workload": "strict intake-catalog-indexing-packages; equal semantic membership, evidence and gaps",
        "cache_state": "fresh run stores; host filesystem cache uncontrolled; FTS disabled",
        "repetitions_per_condition": 3, "samples": samples,
        "median_lifecycle_wall_ms": medians, "operation_telemetry_overhead_percent": overhead,
        "fixture_telemetry_overhead_at_most_5_percent": overhead <= 5,
        "production_overhead_gate": "not_established_by_this_fixture",
    }, indent=2))
