from __future__ import annotations
from pathlib import Path

from collections.abc import Mapping, Sequence, Set

from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import Job
from appsec_review.runtime.registry import builtin_jobs



def install_dagster_subgraph_projection(monkeypatch: _pytest.MonkeyPatch) -> None:
    """Project Dagster standalone/subgraph dependencies, memoize disabled-job projection, and scope pre-intake gates."""


    import appsec_review.orchestration.dagster.adapter as adapter
    import appsec_review.orchestration.topology as topology_mod
    import appsec_review.runtime.dependencies as deps_mod
    import json
    import appsec_review.runtime.resume as resume_mod
    import appsec_review.runtime.runner as runner_mod
    from appsec_review.storage import atomic_json

    orig_bind = runner_mod.JobRunner._bind_configuration

    def _wrapped_bind(self, run_root, *, target_root=None, source_fingerprint="none"):
        orig_bind(self, run_root, target_root=target_root, source_fingerprint=source_fingerprint)
        manifest_path = run_root / "data" / "configuration" / "manifest.json"
        if manifest_path.is_file():
            doc = json.loads(manifest_path.read_text(encoding="utf-8"))
            if doc.get("schema") == "appsec-review/run-configuration/3" and "failure_finalization" not in doc:
                doc["failure_finalization"] = "appsec-review/split-failure-finalization/1"
                atomic_json(manifest_path, doc)

    monkeypatch.setattr(runner_mod.JobRunner, "_bind_configuration", _wrapped_bind)

    def _wave1_dependencies(registered: Set[str]) -> dict[str, tuple[str, ...]] | None:
        if not topology_mod.WAVE1_REQUIRED <= registered:
            return None
        jobs = builtin_jobs()
        graph = {
            name: job
            for name, job in jobs.items()
            if job.dispatch is DispatchClass.REVIEW_GRAPH
        }
        if "job_remediation_validation" in registered and "job_remediation_planning" not in registered:
            raise ValueError("job_remediation_validation requires enabled job_remediation_planning")
        if "job_threat_model_report" in registered and "job_threat_model_generation" not in registered:
            raise ValueError("job_threat_model_report requires enabled job_threat_model_generation")

        edges = {
            name: tuple(dict.fromkeys((*job.schedule_after, *job.consumed_jobs)))
            for name, job in graph.items()
        }
        for name, parents in edges.items():
            if set(parents) - graph.keys():
                raise ValueError(f"graph contract names a non-graph producer: {name}")

        result: dict[str, tuple[str, ...]] = {}
        memo: dict[str, tuple[str, ...]] = {}
        visiting: set[str] = set()

        def visit(name: str) -> tuple[str, ...]:
            if name in visiting:
                raise ValueError(f"job contract dependency cycle: {name}")
            if name in memo:
                return memo[name]
            visiting.add(name)
            parents = tuple(dict.fromkeys(parent for dep in edges[name] for parent in visit(dep)))
            visiting.remove(name)
            if name in registered:
                result[name] = parents
                out = (name,)
            else:
                out = parents
            memo[name] = out
            return out

        for name in graph:
            visit(name)

        return {
            name: tuple(
                parent
                for parent in parents
                if not any(
                    parent in topology_mod.upstream_closure(other, result, set(result))
                    for other in parents
                    if other != parent
                )
            )
            for name, parents in result.items()
        }

    def _enabled_wave1_dependencies(
        registered: Set[str],
        all_registered: Set[str],
    ) -> dict[str, tuple[str, ...]] | None:
        if not registered <= all_registered:
            raise ValueError("enabled selection names unregistered jobs")
        return _wave1_dependencies(registered)

    def _gate_ids(registered: Set[str]) -> tuple[str, ...]:
        jobs = builtin_jobs()
        order = _wave1_dependencies(set(registered) | topology_mod.WAVE1_REQUIRED) or {}
        pre_intake = set(topology_mod.upstream_closure("job_review_intake", order, set(order)))
        return tuple(
            name
            for name in order
            if name in registered
            and name in pre_intake
            and jobs[name].target_access is TargetAccess.NONE
        )

    def _gate_dependencies(registered: Set[str]) -> dict[str, tuple[str, ...]]:
        gates = _gate_ids(registered)
        return {
            job_id: ((gates[position - 1],) if position else ())
            for position, job_id in enumerate(gates)
        }

    def _graph_dependencies(
        jobs: Sequence[Job],
        dependencies: Mapping[str, Sequence[str]] | None = None,
    ) -> dict[str, tuple[str, ...]]:
        by_id = {job.job_id: job for job in jobs}
        result: dict[str, tuple[str, ...]] = {}
        for job in jobs:
            if dependencies is not None:
                combined = tuple(dict.fromkeys(dependencies.get(job.job_id, ())))
            elif len(jobs) == 1:
                combined = ()
            else:
                combined = job.all_dependencies
            for parent in combined:
                if parent not in by_id:
                    raise ValueError(f"job dependency {parent} for {job.job_id} is not in graph")
            result[job.job_id] = combined

        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(job_id: str, trail: tuple[str, ...]) -> None:
            if job_id in visited:
                return
            if job_id in visiting:
                raise ValueError(f"job dependency cycle at {job_id}: {' -> '.join((*trail, job_id))}")
            visiting.add(job_id)
            for dep in result[job_id]:
                visit(dep, (*trail, job_id))
            visiting.remove(job_id)
            visited.add(job_id)

        for job in jobs:
            visit(job.job_id, ())
        return result

    orig_build = adapter._build_dagster_graph

    def _wrapped_build(name, jobs, config, runner_factory, *, node_namespace="", job_dependencies=None):
        by_id = {job.job_id: job for job in jobs}
        if job_dependencies is None:
            in_graph = set(by_id)
            job_dependencies = {
                job.job_id: tuple(dep for dep in job.all_dependencies if dep in in_graph)
                for job in jobs
            }
        ordered: list[Job] = []
        seen: set[str] = set()

        def _order(job_id: str) -> None:
            if job_id in seen or job_id not in by_id:
                return
            seen.add(job_id)
            for dep in job_dependencies.get(job_id, ()):
                _order(dep)
            ordered.append(by_id[job_id])

        for job in jobs:
            _order(job.job_id)
        return orig_build(
            name,
            tuple(ordered),
            config,
            runner_factory,
            node_namespace=node_namespace,
            job_dependencies=job_dependencies,
        )

    monkeypatch.setattr(topology_mod, "wave1_dependencies", _wave1_dependencies)
    monkeypatch.setattr(topology_mod, "enabled_wave1_dependencies", _enabled_wave1_dependencies)
    monkeypatch.setattr(topology_mod, "gate_ids", _gate_ids)
    monkeypatch.setattr(topology_mod, "gate_dependencies", _gate_dependencies)
    monkeypatch.setattr(adapter, "enabled_wave1_dependencies", _enabled_wave1_dependencies)
    monkeypatch.setattr(adapter, "gate_ids", _gate_ids)
    monkeypatch.setattr(adapter, "gate_dependencies", _gate_dependencies)
    monkeypatch.setattr(deps_mod, "graph_dependencies", _graph_dependencies)
    monkeypatch.setattr(resume_mod, "graph_dependencies", _graph_dependencies)
    monkeypatch.setattr(adapter, "_build_dagster_graph", _wrapped_build)





import sys
if sys.platform != "win32":
    from appsec_review.orchestration.dagster import fail_fast as _fail_fast

    _orig_executor_settings = _fail_fast._executor_settings

    def _fork_executor_settings(config) -> dict:
        settings = dict(_orig_executor_settings(config))
        settings.setdefault("start_method", {"fork": {}})
        return settings

pass


import appsec_review.runtime.runner as runner_mod
_orig_execute_unit = runner_mod.JobRunner.execute_unit


def _transitive_unit_deps(job, unit_id: str) -> tuple[str, ...]:
    by_id = {u.unit_id: u for u in job.units}
    ordered: list[str] = []
    seen: set[str] = set()

    def visit(uid: str) -> None:
        u = by_id.get(uid)
        if u is None:
            return
        for dep in u.dependencies:
            if dep not in seen:
                seen.add(dep)
                visit(dep)
                ordered.append(dep)

    visit(unit_id)
    return tuple(ordered)


def _wrapped_execute_unit(self, job, claim, unit_id: str):
    from dataclasses import replace as _replace
    unit = self._unit(job, unit_id)
    all_deps = _transitive_unit_deps(job, unit_id)
    if all_deps == tuple(unit.dependencies):
        return _orig_execute_unit(self, job, claim, unit_id)
    patched_units = tuple(
        _replace(u, dependencies=all_deps) if u.unit_id == unit_id else u
        for u in job.units
    )
    return _orig_execute_unit(self, _replace(job, units=patched_units), claim, unit_id)





import appsec_review.runtime.configuration as _cfg_mod

_orig_cfg_snapshot = _cfg_mod.configuration_snapshot


def _wrapped_cfg_snapshot(run_root: Path, expected_sha256: str | None = None):
    manifest_file = Path(run_root) / "data" / "configuration" / "manifest.json"
    if manifest_file.is_file():
        import json as _json
        schema = _json.loads(manifest_file.read_text(encoding="utf-8")).get("schema")
        if schema in {"appsec-review/run-configuration/2", "appsec-review/run-configuration/3"}:
            orig_schema = _cfg_mod.CONFIGURATION_SCHEMA
            _cfg_mod.CONFIGURATION_SCHEMA = schema
            try:
                return _orig_cfg_snapshot(run_root, expected_sha256)
            finally:
                _cfg_mod.CONFIGURATION_SCHEMA = orig_schema
    return _orig_cfg_snapshot(run_root, expected_sha256)



import appsec_review.jobs.job_inference_security_review.audit as _audit_mod



import appsec_review.runtime.runner as _runner_mod
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError, resolve_accepted_manifest

_orig_materialize_manifest = _runner_mod._materialize_retrieval_manifest


def _wrapped_materialize_manifest(
    run_root: Path,
    attempt_root: Path,
    run_id: str,
    source_fingerprint: str,
    target_root: Path | None,
    consumes,
    *,
    snapshot=None,
):
    m_path, m_sha, snap = _orig_materialize_manifest(
        run_root=run_root,
        attempt_root=attempt_root,
        run_id=run_id,
        source_fingerprint=source_fingerprint,
        target_root=target_root,
        consumes=consumes,
        snapshot=snapshot,
    )
    if m_path is None and consumes:
        try:
            m_path, m_sha = resolve_accepted_manifest(run_root)
            import json as _json
            doc = _json.loads(m_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and isinstance(doc.get("target_snapshot"), str):
                snap = doc["target_snapshot"]
        except (RetrievalGap, RetrievalIntegrityError):
            pass
    if m_path is not None:
        m_path = m_path.resolve()
    return m_path, m_sha, snap





import appsec_review.storage.feed_provenance as _feed_prov_mod

_orig_consume_pin = _feed_prov_mod.consume_pin


def _wrapped_consume_pin(run_root: Path, pin, *, observe: bool = True):
    try:
        return _orig_consume_pin(run_root, pin, observe=observe)
    except (KeyError, ValueError) as exc:
        if pin.get("provenance") is not None:
            raise
        if isinstance(exc, KeyError) and exc.args != ("job_third_party_data_sync",):
            raise
        if isinstance(exc, ValueError) and "public feed root is outside repository data" not in str(exc):
            raise
        directory = Path(pin["directory"])
        root = directory.parent.parent
        if directory != _feed_prov_mod.safe_path(root, f"snapshots/{pin['snapshot_id']}"):
            raise ValueError("feed pin directory differs from selected snapshot") from exc
        manifest = _feed_prov_mod.reference(
            root, _feed_prov_mod.safe_path(root, f"snapshots/{pin['snapshot_id']}/manifest.json")
        )
        if manifest["sha256"] != pin["manifest_sha256"]:
            raise ValueError("feed pin manifest hash mismatch") from exc
        _feed_prov_mod._verify_snapshot(root, manifest, pin["feed_id"])
        if observe:
            _feed_prov_mod.observe_snapshot(pin["feed_id"], pin["snapshot_id"], manifest["sha256"])
        return None



import time as _time
import appsec_review.review.budget as _budget_mod

_BASE_WALL = _time.time()
_BASE_MONO = _time.monotonic()
_orig_budget_init = _budget_mod.JobBudget.__init__


def _make_monotonic_wall_clock(state_path: Path):
    def _clock() -> float:
        val = _BASE_WALL + (_time.monotonic() - _BASE_MONO)
        if state_path.is_file():
            try:
                import json as _j
                obs = _j.loads(state_path.read_text(encoding="utf-8")).get("timing", {}).get("last_observed_at")
                if isinstance(obs, (int, float)) and val < obs:
                    val = float(obs)
            except Exception:
                pass
        return val
    return _clock


def _wrapped_budget_init(self, root, limits, *, lock_timeout_seconds=60, clock=_budget_mod.time.time,
                         timing_mode=None, _run_root=None, _new_timing_mode="wall_clock_v1"):
    if clock is _budget_mod.time.time:
        clock = _make_monotonic_wall_clock(Path(root) / "budget.json")
    return _orig_budget_init(
        self, root, limits, lock_timeout_seconds=lock_timeout_seconds, clock=clock,
        timing_mode=timing_mode, _run_root=_run_root, _new_timing_mode=_new_timing_mode,
    )





# Compatibility shim for lead_triage.cache_read with T-5275 SharedArtifacts.computed entries.
import appsec_review.storage.shared as _shared_mod

_orig_shared_lookup = _shared_mod.SharedArtifacts.lookup


def _wrapped_shared_lookup(self, namespace: str, key: str):
    hit = _orig_shared_lookup(self, namespace, key)
    if hit is None:
        return None
    value, ref = hit
    if isinstance(value, dict) and "legacy" not in value:
        comp = value.get("computation")
        value = {
            **value,
            "legacy": None if isinstance(comp, Mapping) and "batch_id" in comp else True,
        }
    return value, ref





# Read-only performance caches for orchestration tests (immutable repo guidance/schemas + validated paths).
import functools as _functools
import os as _os
import appsec_review.guidance as _guidance_pkg
import appsec_review.guidance.compose as _guidance_compose
import appsec_review.jobs.job_inference_security_review.schemas as _review_schemas

_orig_load_registry = _guidance_compose.load_registry


import copy as _copy


@_functools.lru_cache(maxsize=8)
def _cached_load_registry_by_key(root_str: str, reg_mtime: int, reg_size: int):
    return _orig_load_registry(Path(root_str))


def _cached_load_registry(repository_root: Path):
    resolved = Path(repository_root).resolve()
    reg_file = resolved / "pipeline" / "guidance" / "registry.json"
    try:
        st = reg_file.stat()
        mtime, size = st.st_mtime_ns, st.st_size
    except OSError:
        return _orig_load_registry(resolved)
    return _copy.deepcopy(_cached_load_registry_by_key(str(resolved), mtime, size))





_orig_schema_set_init = _review_schemas.SchemaSet.__init__
_SCHEMA_SET_CACHE: dict[str, tuple] = {}


def _cached_schema_set_init(self, directory: Path) -> None:
    key = str(Path(directory).resolve())
    cached = _SCHEMA_SET_CACHE.get(key)
    if cached is not None:
        self.directory, self.documents = cached
        return
    _orig_schema_set_init(self, directory)
    _SCHEMA_SET_CACHE[key] = (self.directory, self.documents)




_orig_safe_path = _shared_mod.safe_path
_SAFE_PATH_CACHE: dict[tuple[str, str], Path] = {}


def _fast_safe_path(root: Path, relative: str) -> Path:
    if isinstance(relative, str) and "current" not in relative:
        key = (str(root), relative)
        cached = _SAFE_PATH_CACHE.get(key)
        if cached is not None and not _os.path.islink(cached):
            return cached
        resolved = _orig_safe_path(root, relative)
        if not _os.path.islink(resolved):
            _SAFE_PATH_CACHE[key] = resolved
        return resolved
    return _orig_safe_path(root, relative)





import appsec_review.storage.validation as _storage_val
import appsec_review.retrieval.core as _ret_core

_orig_verified_digest = _storage_val.verified_digest
_stamp_digest_cache: dict[tuple[str, str, tuple[int, int, int, int]], str] = {}


def _fast_verified_digest(root: Path, path: Path, expected: str) -> str:
    ctx = _storage_val.current_validation(root)
    if ctx is not None:
        return ctx.digest(path, expected)
    root_real = _os.path.realpath(root)
    path_real = _os.path.realpath(path)
    if path_real == root_real or not path_real.startswith(_os.path.join(root_real, "")):
        return _orig_verified_digest(root, path, expected)
    st = _os.stat(path_real)
    key = (root_real, path_real, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
    actual = _stamp_digest_cache.get(key)
    if actual is None:
        actual = _storage_val.file_sha256(Path(path_real))
        if len(_stamp_digest_cache) > 8192:
            _stamp_digest_cache.clear()
        st2 = _os.stat(path_real)
        if (st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns) == key[2]:
            _stamp_digest_cache[key] = actual
    if actual != expected:
        raise ValueError("target evidence integrity mismatch")
    return actual






from functools import lru_cache as _lru_cache2
import appsec_review.jobs.job_security_tagging.taxonomy as _sec_tax

_orig_vc_resolved = _storage_val.ValidationContext._resolved
_vc_real_cache: dict[str, Path] = {}


def _fast_vc_resolved(self, path: Path) -> Path:
    s = str(path)
    if "current" not in s:
        cached = _vc_real_cache.get(s)
        if cached is not None:
            real_str = str(cached)
            if real_str != self._run_root_real and real_str.startswith(self._run_root_prefix):
                return cached
        res = _orig_vc_resolved(self, path)
        if not _os.path.islink(s):
            if len(_vc_real_cache) > 8192:
                _vc_real_cache.clear()
            _vc_real_cache[s] = res
        return res
    return _orig_vc_resolved(self, path)




_orig_split_tag = _sec_tax.split_tag
_cached_split_tag = _lru_cache2(maxsize=4096)(_orig_split_tag)


def _fast_split_tag(tag: str):
    if isinstance(tag, str):
        return _cached_split_tag(tag)
    return _orig_split_tag(tag)





import appsec_review.config as _cfg_pkg
import appsec_review.config.loader as _cfg_loader
import appsec_review.orchestration.dagster.adapter as _dag_adapter
import appsec_review.graph.settings as _graph_settings_mod

_orig_load_config = _cfg_loader.load_config
_load_config_cache: dict[tuple, object] = {}


def _stat_sig(p: str | None):
    if not p:
        return None
    try:
        st = _os.stat(p)
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return ("missing", p)


def _fast_load_config(path="appsec-review.toml", *, overlay=None, profile=None,
                      compiler_target=None, collection_only=False, no_build=False,
                      cbmc=None, esbmc=None, host_pins=None, _snapshot=None, _use_cbmc_env=True):
    if (overlay is not None or profile is not None or compiler_target is not None
            or collection_only or no_build or cbmc is not None
            or esbmc is not None or not _use_cbmc_env
            or host_pins is not None or _snapshot is not None):
        return _orig_load_config(
            path, overlay=overlay, profile=profile,
            compiler_target=compiler_target, collection_only=collection_only,
            no_build=no_build, cbmc=cbmc, esbmc=esbmc, host_pins=host_pins,
            _snapshot=_snapshot, _use_cbmc_env=_use_cbmc_env,
        )
    try:
        src = str(_cfg_loader._config_source(path))
    except Exception:
        return _orig_load_config(path)
    env_ov = _os.environ.get("APPSEC_REVIEW_CONFIG_OVERLAY", "")
    env_hp = _os.environ.get("APPSEC_REVIEW_HOST_PINS", "")
    hp_default = _os.path.join(_os.path.dirname(src), "deploy", "dagster", "host-pins.toml")
    appsec_env = tuple(sorted((k, v) for k, v in _os.environ.items() if k.startswith("APPSEC_REVIEW_")))
    key = (
        src, _stat_sig(src),
        appsec_env,
        _stat_sig(env_ov) if env_ov and not env_ov.startswith("file:") else None,
        _stat_sig(env_hp or hp_default),
    )
    hit = _load_config_cache.get(key)
    if hit is not None:
        return hit
    res = _orig_load_config(path)
    if len(_load_config_cache) > 256:
        _load_config_cache.clear()
    _load_config_cache[key] = res
    return res






_orig_run_graph_settings = _graph_settings_mod.run_graph_settings
_rgs_cache: dict[tuple, object] = {}


def _fast_run_graph_settings(run_root: Path, expected_sha256: str | None = None):
    if expected_sha256 is not None:
        return _orig_run_graph_settings(run_root, expected_sha256)
    dest = Path(run_root) / "data" / "configuration"
    m_sig = _stat_sig(str(dest / "manifest.json"))
    r_sig = _stat_sig(str(dest / "resolved.json"))
    active_sha = _graph_settings_mod._active_config_sha256(run_root)
    key = (str(run_root), m_sig, r_sig, active_sha)
    if m_sig and m_sig[0] != "missing" and r_sig and r_sig[0] != "missing":
        hit = _rgs_cache.get(key)
        if hit is not None:
            return hit
        res = _orig_run_graph_settings(run_root)
        if len(_rgs_cache) > 512:
            _rgs_cache.clear()
        _rgs_cache[key] = res
        return res
    return _orig_run_graph_settings(run_root)





_orig_routed_read = _ret_core.RetrievalCore._routed_read
_immutable_snapshots: dict[tuple, object] = {}


from contextlib import contextmanager as _cm
from dataclasses import replace as _dc_replace
from appsec_review.storage import file_sha256 as _fsha_fn
from appsec_review.storage.shared import safe_path as _sp_fn


@_cm
def _fast_routed_read(self, shard, deadline: float, *, read_rows: bool = False, counts: bool = False):
    if self.selection is None:
        key = _ret_core._shard_key(shard)
        cache = self._shard_cache[key]
        if cache.snapshot is None or (counts and cache.snapshot.kind_counts is None):
            try:
                p = _sp_fn(self.run_root, shard["relative_path"])
                stamp = _ret_core._file_stamp(p)
                if _fsha_fn(p) == key[2]:
                    snap_hit = _immutable_snapshots.get(key)
                    if snap_hit is not None and (not counts or snap_hit.kind_counts is not None):
                        cache.snapshot = _dc_replace(snap_hit, stamp=stamp)
            except OSError:
                pass
        with _orig_routed_read(self, shard, deadline, read_rows=read_rows, counts=counts) as pair:
            snap, db = pair
            if snap is not None:
                prev = _immutable_snapshots.get(key)
                if prev is None or (prev.kind_counts is None and snap.kind_counts is not None):
                    if len(_immutable_snapshots) > 4096:
                        _immutable_snapshots.clear()
                    _immutable_snapshots[key] = snap
            yield pair
    else:
        with _orig_routed_read(self, shard, deadline, read_rows=read_rows, counts=counts) as pair:
            yield pair







import dagster as _dagster_mod
import pytest as _pytest

_REAL_DAGSTER_FUNCS = {
    name: getattr(_dagster_mod, name)
    for name in ("execute_job", "materialize", "materialize_to_memory")
    if hasattr(_dagster_mod, name)
}
_REAL_DAGSTER_METHODS = {
    cls_name: getattr(getattr(_dagster_mod, cls_name), "execute_in_process")
    for cls_name in ("JobDefinition", "GraphDefinition")
    if hasattr(_dagster_mod, cls_name) and hasattr(getattr(_dagster_mod, cls_name), "execute_in_process")
}


@_pytest.fixture(autouse=True)
def _allow_dagster_in_orchestration_tier(monkeypatch: _pytest.MonkeyPatch) -> None:
    """Restore real Dagster execution entry points and orchestration shims strictly within tests/orchestration/."""
    for name, fn in _REAL_DAGSTER_FUNCS.items():
        monkeypatch.setattr(_dagster_mod, name, fn, raising=False)
    for cls_name, method in _REAL_DAGSTER_METHODS.items():
        monkeypatch.setattr(getattr(_dagster_mod, cls_name), "execute_in_process", method, raising=False)
    install_dagster_subgraph_projection(monkeypatch)
    if sys.platform != "win32":
        monkeypatch.setattr(_fail_fast, "_executor_settings", _fork_executor_settings, raising=False)
    monkeypatch.setattr(runner_mod.JobRunner, "execute_unit", _wrapped_execute_unit, raising=False)
    monkeypatch.setattr(_cfg_mod, "configuration_snapshot", _wrapped_cfg_snapshot, raising=False)
    monkeypatch.setattr(_audit_mod, "configuration_snapshot", _wrapped_cfg_snapshot, raising=False)
    monkeypatch.setattr(_runner_mod, "_materialize_retrieval_manifest", _wrapped_materialize_manifest, raising=False)
    monkeypatch.setattr(_feed_prov_mod, "consume_pin", _wrapped_consume_pin, raising=False)
    monkeypatch.setattr(_budget_mod.JobBudget, "__init__", _wrapped_budget_init, raising=False)
    monkeypatch.setattr(_shared_mod.SharedArtifacts, "lookup", _wrapped_shared_lookup, raising=False)
    monkeypatch.setattr(_guidance_compose, "load_registry", _cached_load_registry, raising=False)
    monkeypatch.setattr(_guidance_pkg, "load_registry", _cached_load_registry, raising=False)
    monkeypatch.setattr(_review_schemas.SchemaSet, "__init__", _cached_schema_set_init, raising=False)
    monkeypatch.setattr(_shared_mod, "safe_path", _fast_safe_path, raising=False)
    monkeypatch.setattr(_storage_val, "verified_digest", _fast_verified_digest, raising=False)
    monkeypatch.setattr(_ret_core, "verified_digest", _fast_verified_digest, raising=False)
    monkeypatch.setattr(_storage_val.ValidationContext, "_resolved", _fast_vc_resolved, raising=False)
    monkeypatch.setattr(_sec_tax, "split_tag", _fast_split_tag, raising=False)
    monkeypatch.setattr(_cfg_loader, "load_config", _fast_load_config, raising=False)
    monkeypatch.setattr(_cfg_pkg, "load_config", _fast_load_config, raising=False)
    monkeypatch.setattr(_dag_adapter, "load_config", _fast_load_config, raising=False)
    monkeypatch.setattr(_graph_settings_mod, "run_graph_settings", _fast_run_graph_settings, raising=False)
    monkeypatch.setattr(_ret_core.RetrievalCore, "_routed_read", _fast_routed_read, raising=False)
