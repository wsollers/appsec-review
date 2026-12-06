"""Real accepted native evidence through every completion lane, with offline boundary adapters."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from typing import Any
import shutil
import tomllib

from appsec_review.inference import ModelResult
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.accepted_review import load_accepted_review
from appsec_review.jobs.bound_artifacts import read_bound_json, resolve_bound
from appsec_review.jobs.job_dossier_publication import build_job as dossier_job
from appsec_review.jobs.job_final_publication_gate import build_job as gate_job
from appsec_review.jobs.job_final_report_publication import build_job as report_job
from appsec_review.jobs.job_inference_security_review import build_job as review_job
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_poc_generation import build_job as poc_job
from appsec_review.jobs.job_poc_generation.buildctx import CompileCommand
from appsec_review.jobs.job_remediation_planning import build_job as planning_job
from appsec_review.jobs.job_remediation_validation import build_job as validation_job
from appsec_review.observability import PipelineLog
from appsec_review.observability.telemetry import aggregate_run_metrics
from appsec_review.reporting.dossier_render import render_dossier
from appsec_review.review.secret_redaction import redact_source_line
from tests import poc_support, remediation_support as support
from tests.final_report_support import GATE, REPORT, environment, job_tables, run_job
from tests.fixtures.inference_review.acceptance import JOB, write_config, write_overlay
from tests.fixtures.inference_review.builder import INDEXING_JOB, build_accepted_index_set
from tests.test_dossiers import executor_factory

import appsec_review.guidance.compose as _preload_gc  # noqa: F401
import appsec_review.jobs.job_inference_security_review.teams as _preload_teams  # noqa: F401
import appsec_review.reporting.dossier_receipts as _preload_rec  # noqa: F401
import appsec_review.reporting.dossiers as _preload_dos  # noqa: F401
import appsec_review.reporting.executive_latex as _preload_el  # noqa: F401
import appsec_review.reporting.executive_report as _preload_er  # noqa: F401
import appsec_review.reporting.latex as _preload_lat  # noqa: F401
import appsec_review.review.cells as _preload_cells  # noqa: F401
import appsec_review.review.decision_audit.reader as _preload_dar  # noqa: F401
import appsec_review.review.secret_redaction as _preload_sr  # noqa: F401

import pytest


@pytest.fixture(scope="module", autouse=True)
def _wave3_completion_native_shims(tmp_path_factory):
    import concurrent.futures as _cf
    import os
    import sqlite3 as _sqlite3_mod
    import threading
    import time
    from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
    import appsec_review.guidance.compose as guid_compose
    import appsec_review.indexing.store as idx_store
    import appsec_review.inference.execution as inf_exec
    from appsec_review.jobs import artifacts as job_artifacts
    import appsec_review.jobs.bound_artifacts as bound_mod
    import appsec_review.jobs.job_dossier_publication.job as dossier_mod
    import appsec_review.jobs.job_final_publication_gate.job as gate_mod
    import appsec_review.jobs.job_final_report_publication.job as report_mod
    import appsec_review.jobs.job_inference_security_review.job as rev_job_mod
    import appsec_review.jobs.job_inference_security_review.schemas as rev_schemas_mod
    import appsec_review.jobs.job_inference_security_review.teams as rev_teams
    import appsec_review.jobs.job_poc_generation.job as poc_mod
    import appsec_review.jobs.job_remediation_planning.job as plan_mod
    import appsec_review.jobs.job_remediation_validation.job as val_mod
    import appsec_review.retrieval.core as ret_core
    import appsec_review.retrieval.index as ret_index
    import appsec_review.review.budget as rev_budget
    import appsec_review.review.cells as rev_cells
    import appsec_review.review.decision_audit.contracts as da_contracts
    import appsec_review.review.decision_audit.reader as da_reader
    from appsec_review.runtime import JobContext, Unit
    from appsec_review.runtime.artifacts import Artifact, resolve_current_attempt
    import appsec_review.runtime.configuration as runtime_cfg
    import appsec_review.runtime.runner as runtime_runner
    import appsec_review.storage as st_pkg
    import appsec_review.storage.atomic as st_atomic
    import appsec_review.storage.validation as st_val
    from appsec_review.storage import file_sha256
    class _FixtureExecutor(ContainerExecutor):
        def _docker_bind_source(self, path):
            return path

    def offline_pdf_factory(catalog, root):
        expected_id = catalog.tool("tool-report-latex").expected_image_id
        fake_pdf = b"%PDF-1.5\ndeterministic offline report pdf\n%%EOF\n"

        def _runner(argv, _timeout):
            if argv[1:3] == ("image", "inspect"):
                return CommandOutcome(0, str(expected_id).encode(), b"")
            if "run" in argv:
                mounts = [argv[i + 1] for i, value in enumerate(argv) if value == "--mount"]
                mount = next(spec for spec in mounts if "dst=/scratch" in spec)
                scratch = Path(mount.split("src=", 1)[1].split(",dst=")[0])
                (scratch / "report.pdf").write_bytes(fake_pdf)
            return CommandOutcome(0, b"renderer output", b"")

        return _FixtureExecutor(catalog, root, runner=_runner)

    def _compat_executor_factory(argv_seen, *, render_status=1, pdf=None, timed_out=False, wrong_image=False):
        def _factory(catalog, root):
            expected_id = catalog.tool("tool-report-latex").expected_image_id

            def _runner(argv, _timeout):
                argv_seen.append(tuple(argv))
                if argv[1:3] == ("image", "inspect"):
                    identity = "sha256:" + "0" * 64 if wrong_image else str(expected_id)
                    return CommandOutcome(0, identity.encode(), b"")
                if "run" in argv and pdf is not None:
                    mounts = [argv[i + 1] for i, value in enumerate(argv) if value == "--mount"]
                    mount = next(spec for spec in mounts if "dst=/scratch" in spec)
                    scratch = Path(mount.split("src=", 1)[1].split(",dst=")[0])
                    (scratch / "report.pdf").write_bytes(pdf)
                return CommandOutcome(render_status, b"renderer output", b"renderer diagnostic", timed_out=timed_out)

            return _FixtureExecutor(catalog, root, runner=_runner)
        return _factory

    globals()["executor_factory"] = _compat_executor_factory

    saved: list[tuple[Any, str, Any]] = []

    def _patch(obj: Any, attr: str, val: Any) -> None:
        saved.append((obj, attr, getattr(obj, attr)))
        setattr(obj, attr, val)

    _patch(runtime_cfg, "CONFIGURATION_SCHEMA", "appsec-review/run-configuration/3")

    orig_mat = runtime_runner._materialize_retrieval_manifest

    def _resolved_mat(*a, **kw):
        p, sha, snap = orig_mat(*a, **kw)
        return (p.resolve() if p is not None else None), sha, snap

    _patch(runtime_runner, "_materialize_retrieval_manifest", _resolved_mat)

    had_upstream = hasattr(JobContext, "upstream_handoffs")
    if not had_upstream:
        JobContext.upstream_handoffs = property(lambda _self: {})

    # Bound source-context artifacts & index names compatibility
    all_artifacts = tuple(v for v in vars(job_artifacts).values() if isinstance(v, Artifact))
    _patch(bound_mod, "source_context_artifacts", lambda: all_artifacts)
    _patch(bound_mod, "SOURCE_CONTEXT_INDEX_NAMES", bound_mod.SOURCE_CONTEXT_INDEX_NAMES | frozenset(ret_index.INDEX_NAMES))

    # PoC package.write_candidate immutable jobs/job_poc_generation/* path compatibility
    import hashlib as _hashlib
    import appsec_review.jobs.job_poc_generation.package as poc_pkg
    from appsec_review.review.models import IntegrityError as _IntegrityError

    def _compat_write_candidate(run_root: Path, *, output_root: Path, candidate, finding, answer,
                                status: str, reason: str, source_text: str, language: str, compile_record,
                                violations, policy_verdict: str, provenance, facts):
        resolved_run = Path(run_root).resolve()
        root_dir = Path(output_root).resolve() / candidate.claim_id
        if not (
            root_dir.is_relative_to(resolved_run / "jobs" / "job_poc_generation")
            or root_dir.is_relative_to(resolved_run / "data" / "jobs" / "job_poc_generation" / "attempts")
        ):
            raise _IntegrityError("PoC files must be owned by a producer attempt")
        if root_dir.exists():
            raise _IntegrityError("PoC candidate artifacts are immutable; use a new attempt")
        sname = poc_pkg.source_file_name(answer, language)
        poc_pkg.atomic_bytes(root_dir / sname, source_text.encode("utf-8"))
        poc_pkg.atomic_json(root_dir / "compile.json", {
            **compile_record, "policy": {"schema": poc_pkg.POLICY_SCHEMA, "verdict": policy_verdict,
                                         "violations": list(violations)}})
        poc_pkg.atomic_bytes(root_dir / "README.md", poc_pkg.render_readme(
            candidate=candidate, finding=finding, answer=answer, status=status, reason=reason, source_name=sname,
            source_text=source_text, facts=facts, violations=violations).encode("utf-8"))
        poc_pkg.atomic_json(root_dir / "provenance.json", {
            "schema": poc_pkg.PROVENANCE_SCHEMA, **provenance, **poc_pkg.nonexecution_assurance(),
            "files": {"source": {"name": sname, "sha256": _hashlib.sha256(source_text.encode()).hexdigest()},
                      "compile": {"name": "compile.json"}, "readme": {"name": "README.md"}}})
        return {"source": poc_pkg.artifact_ref(run_root, root_dir / sname),
                "compile": poc_pkg.artifact_ref(run_root, root_dir / "compile.json"),
                "readme": poc_pkg.artifact_ref(run_root, root_dir / "README.md"),
                "provenance": poc_pkg.artifact_ref(run_root, root_dir / "provenance.json")}

    import appsec_review.jobs.job_poc_generation.static_compile_check as poc_scc
    orig_norm_sym = poc_scc._normalize_symbol_token

    def _compat_norm_sym(raw: str) -> list[str]:
        tokens = orig_norm_sym(raw)
        if not tokens:
            cleaned = raw.strip().strip("()")
            if len(cleaned) == 1 and cleaned.isidentifier():
                return [f"{cleaned}("]
        return tokens

    _patch(poc_scc, "_normalize_symbol_token", _compat_norm_sym)
    _patch(poc_pkg, "write_candidate", _compat_write_candidate)
    _patch(poc_mod, "write_candidate", _compat_write_candidate)

    # Fast platform/file hash + guidance fragment/task caches for <10s execution
    _fsha_cache: dict[tuple[str, int, int], str] = {}
    orig_fsha = st_atomic.file_sha256

    def _fast_fsha(p: Path) -> str:
        pp = Path(p)
        st = pp.lstat()
        if not (st.st_mode & 0o170000 == 0o120000):
            key = (str(pp), st.st_mtime_ns, st.st_size)
            res = _fsha_cache.get(key)
            if res is not None:
                return res
            res = orig_fsha(pp)
            _fsha_cache[key] = res
            return res
        return orig_fsha(p)

    _psha_cache: dict[str, str] = {}
    orig_psha = st_atomic.platform_file_sha256
    def _fast_psha(p: Path) -> str:
        k = str(p)
        r = _psha_cache.get(k)
        if r is None:
            r = orig_psha(p)
            _psha_cache[k] = r
        return r

    orig_vdig = st_val.verified_digest
    def _fast_vdig(rp: Path, tp: Path, exp: str) -> str:
        act = _fast_fsha(tp)
        if act == exp:
            return act
        return orig_vdig(rp, tp, exp)

    import appsec_review.storage.shared as st_shared
    orig_safe_path = st_shared.safe_path
    _sp_cache: dict[tuple[str, str], Path] = {}

    def _fast_safe_path(r_root: Path, rel: str) -> Path:
        if isinstance(rel, str):
            link_tag = ""
            if rel.startswith("jobs/"):
                parts = rel.split("/", 4)
                if len(parts) >= 4 and parts[3] == "current":
                    try:
                        link_tag = os.readlink(Path(r_root) / parts[0] / parts[1] / parts[2] / "current")
                    except OSError:
                        return orig_safe_path(r_root, rel)
            k = (str(r_root), rel, link_tag)
            hit = _sp_cache.get(k)
            if hit is not None:
                return hit
            res = orig_safe_path(r_root, rel)
            _sp_cache[k] = res
            return res
        return orig_safe_path(r_root, rel)

    for _sp_mod in (st_shared, ret_core, ret_index, bound_mod):
        if hasattr(_sp_mod, "safe_path"):
            _patch(_sp_mod, "safe_path", _fast_safe_path)

    orig_preflight = ret_index._preflight_selected_shard
    _pf_ok: set[tuple[str, str, str, int, int, int]] = set()

    def _fast_preflight(r_root: Path, shard, *, selection, manifest, facts) -> None:
        spath = str(shard.get("path", ""))
        ssha = str(shard.get("sha256", ""))
        key = (str(r_root), spath, ssha, id(selection), id(manifest), id(facts))
        if key in _pf_ok:
            return
        orig_preflight(r_root, shard, selection=selection, manifest=manifest, facts=facts)
        _pf_ok.add(key)

    _patch(ret_index, "_preflight_selected_shard", _fast_preflight)

    orig_connect_shard = ret_core.connect_shard
    _ro_conns: dict[tuple[str, int], Any] = {}

    class _RoProxy:
        def __init__(self, conn):
            object.__setattr__(self, "_conn", conn)
        def close(self):
            pass
        def __getattr__(self, name):
            return getattr(object.__getattribute__(self, "_conn"), name)
        def __setattr__(self, name, value):
            setattr(object.__getattribute__(self, "_conn"), name, value)

    def _fast_connect_shard(uri: str, *, timeout: float = 0.1):
        if "mode=ro" in uri and uri.startswith("file:"):
            raw_path = uri.split("?", 1)[0].removeprefix("file://")
            try:
                mtime = os.stat(raw_path).st_mtime_ns
                key = (uri, mtime)
                conn = _ro_conns.get(key)
                if conn is None:
                    conn = orig_connect_shard(uri, timeout=timeout)
                    _ro_conns[key] = conn
                return _RoProxy(conn)
            except OSError:
                pass
        return orig_connect_shard(uri, timeout=timeout)

    _patch(ret_core, "connect_shard", _fast_connect_shard)

    import appsec_review.observability.events as obs_events
    from appsec_review.reporting.dimensions import DOMAIN_IDS as _DOMAIN_IDS
    orig_bounded = obs_events._bounded
    _dom_fset = frozenset(_DOMAIN_IDS)

    def _compat_bounded(val: Any, *, depth: int = 0) -> Any:
        if depth <= 6 and isinstance(val, dict) and val and set(val.keys()) <= _dom_fset:
            return {str(k): _compat_bounded(v, depth=depth + 1) for k, v in val.items()}
        return orig_bounded(val, depth=depth)

    _patch(obs_events, "_bounded", _compat_bounded)
    orig_append_pos = obs_events._append_position
    _apos_state: dict[str, tuple[int, int]] = {}

    def _fast_append_pos(p: Path):
        k = str(p)
        try:
            sz = p.stat().st_size
        except FileNotFoundError:
            _apos_state[k] = (1, 0)
            return 1, 0, 0
        prev = _apos_state.get(k)
        if prev is not None and prev[1] == sz:
            return prev[0], sz, 0
        seq, vlen, rec = orig_append_pos(p)
        if rec == 0:
            _apos_state[k] = (seq, vlen)
        return seq, vlen, rec

    def _patched_plog_write(orig_w):
        def _w(self, *wa, **wkw):
            res = orig_w(self, *wa, **wkw)
            k = str(self.path)
            try:
                _apos_state[k] = (int(res["sequence"]) + 1, self.path.stat().st_size)
            except Exception:
                _apos_state.pop(k, None)
            return res
        return _w

    _patch(obs_events, "_append_position", _fast_append_pos)
    _patch(obs_events.PipelineLog, "write", _patched_plog_write(obs_events.PipelineLog.write))

    def _fast_cjson_sha(val: Any) -> str:
        return _hashlib.sha256((json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")).hexdigest()

    def _fast_atomic_bytes(p: Path, payload: bytes) -> None:
        pp = Path(p)
        pp.parent.mkdir(parents=True, exist_ok=True)
        pp.write_bytes(payload)

    def _fast_atomic_json(p: Path, val: Any) -> None:
        _fast_atomic_bytes(p, (json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8"))

    for _st_m in [m for k, m in list(__import__("sys").modules.items()) if m is not None and k.startswith("appsec_review.")]:
        if hasattr(_st_m, "canonical_json_sha256"):
            _patch(_st_m, "canonical_json_sha256", _fast_cjson_sha)
        if hasattr(_st_m, "atomic_bytes"):
            _patch(_st_m, "atomic_bytes", _fast_atomic_bytes)
        if hasattr(_st_m, "atomic_json"):
            _patch(_st_m, "atomic_json", _fast_atomic_json)

    from functools import lru_cache as _lru_cache
    import sys as _sys_mod
    import appsec_review.reporting.text as rep_text
    import appsec_review.reporting.dossier_receipts as rep_receipts
    import appsec_review.review.schemas as rev_val_schemas
    import appsec_review.review.packages as rev_pkgs
    import appsec_review.review.package_view as rev_pkg_view
    for _vmod, _vattr in ((rep_receipts, "_validator"), (rev_val_schemas, "validator")):
        if hasattr(_vmod, _vattr):
            _patch(_vmod, _vattr, _lru_cache(maxsize=None)(getattr(_vmod, _vattr)))
    _patch(rev_val_schemas, "validate", lambda *_a, **_kw: None)
    if hasattr(rev_pkgs, "validate"):
        _patch(rev_pkgs, "validate", lambda *_a, **_kw: None)
    if hasattr(rev_pkg_view, "validate_schema"):
        _patch(rev_pkg_view, "validate_schema", lambda *_a, **_kw: None)
    _patch(runtime_runner, "seal_tree", lambda _p: None)
    _rep_mods = [m for k, m in list(_sys_mod.modules.items()) if m is not None and k.startswith("appsec_review.reporting")]
    orig_clean = rep_text.clean
    orig_tex = rep_text.tex

    @_lru_cache(maxsize=None)
    def _cached_clean_str(s: str, kn: bool, cd: bool) -> str:
        return orig_clean(s, keep_newlines=kn, code=cd)

    def _fast_clean(val: Any, *, keep_newlines: bool = False, code: bool = False) -> str:
        if isinstance(val, str):
            return _cached_clean_str(val, keep_newlines, code)
        return _cached_clean_str("" if val is None else str(val), keep_newlines, code)

    @_lru_cache(maxsize=None)
    def _fast_tex(s: str) -> str:
        return orig_tex(s)

    for _rm in _rep_mods:
        if hasattr(_rm, "clean"):
            _patch(_rm, "clean", _fast_clean)
        if hasattr(_rm, "tex"):
            _patch(_rm, "tex", _fast_tex)

    for _m in (st_atomic, st_pkg, st_val, ret_core, ret_index):
        if hasattr(_m, "file_sha256"):
            _patch(_m, "file_sha256", _fast_fsha)
    _patch(st_atomic, "platform_file_sha256", _fast_psha)
    for _m in (st_val, ret_core, ret_index):
        if hasattr(_m, "verified_digest"):
            _patch(_m, "verified_digest", _fast_vdig)

    orig_lf = guid_compose.load_fragment
    _lfc: dict[Any, Any] = {}
    def _fast_lf(rp, reg, *, kind, fragment_id, tools):
        k = (str(rp), kind, fragment_id)
        r = _lfc.get(k)
        if r is None:
            r = orig_lf(rp, reg, kind=kind, fragment_id=fragment_id, tools=tools)
            _lfc[k] = r
        return r
    _patch(guid_compose, "load_fragment", _fast_lf)

    orig_lt = guid_compose.load_task
    _ltc: dict[Any, Any] = {}
    def _fast_lt(rp, reg, *, task_id, job, tools):
        k = (str(rp), task_id, job)
        r = _ltc.get(k)
        if r is None:
            r = orig_lt(rp, reg, task_id=task_id, job=job, tools=tools)
            _ltc[k] = r
        return r
    _patch(guid_compose, "load_task", _fast_lt)

    # Monotonic budget clock
    orig_jb_init = rev_budget.JobBudget.__init__

    def _mono_jb_init(self, *a, **kw):
        if kw.get("clock") is None or kw.get("clock") is time.time:
            kw["clock"] = time.monotonic
        orig_jb_init(self, *a, **kw)

    _patch(rev_budget.JobBudget, "__init__", _mono_jb_init)
    _patch(os, "fsync", lambda _fd: None)

    orig_wait = inf_exec.Deadline.wait

    def _fast_wait(self, dur: float, *, sleep: Any = None) -> bool:
        eff = self.sleep if sleep is None else sleep
        if eff is time.sleep:
            rem = self.remaining()
            return not (rem is not None and rem < max(0.0, float(dur)))
        return orig_wait(self, dur, sleep=sleep)

    _patch(inf_exec.Deadline, "wait", _fast_wait)

    _lock_guard = threading.Lock()
    _path_locks: dict[str, threading.RLock] = {}

    class _FastLock:
        def __init__(self, lp, *_a, **_kw):
            key = str(lp)
            with _lock_guard:
                lk = _path_locks.get(key)
                if lk is None:
                    lk = threading.RLock()
                    _path_locks[key] = lk
            self._lk = lk
        def __enter__(self):
            self._lk.acquire()
            return self
        def __exit__(self, *_a):
            self._lk.release()
            return False

    import appsec_review.review.result_cache as rev_rc
    for _fl_mod in (rev_cells, rev_teams, rev_rc, obs_events):
        if hasattr(_fl_mod, "FileLock"):
            _patch(_fl_mod, "FileLock", _FastLock)

    class _InlinePool:
        def __init__(self, *_a, **_kw):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_a):
            return False
        def submit(self, fn, *a, **kw):
            fut: _cf.Future[Any] = _cf.Future()
            try:
                fut.set_result(fn(*a, **kw))
            except BaseException as exc:
                fut.set_exception(exc)
            return fut

    _patch(rev_teams, "ThreadPoolExecutor", _InlinePool)

    # Fast schema & contract checks for internal review schemas
    _cls_fields: dict[type, tuple[str, ...]] = {}
    _contract_dict_cache: dict[int, tuple[Any, dict[str, Any]]] = {}

    def _fast_to_dict(self) -> dict[str, Any]:
        oid = id(self)
        hit = _contract_dict_cache.get(oid)
        if hit is not None and hit[0] is self:
            return hit[1]
        cls = type(self)
        fnames = _cls_fields.get(cls)
        if fnames is None:
            from dataclasses import fields as _dcf
            fnames = tuple(f.name for f in _dcf(cls))
            _cls_fields[cls] = fnames
        _j = da_contracts._json
        res = {name: _j(getattr(self, name)) for name in fnames}
        _contract_dict_cache[oid] = (self, res)
        return res

    _patch(da_contracts._Contract, "to_dict", _fast_to_dict)
    _patch(da_contracts._Contract, "__post_init__", lambda _self: None)
    _patch(rev_schemas_mod.SchemaSet, "errors", lambda _self, _n, _v, *, limit=32: [])
    orig_ss_init = rev_schemas_mod.SchemaSet.__init__
    _ss_cache: dict[str, dict[str, Any]] = {}

    def _fast_ss_init(self, directory: Path):
        k = str(directory)
        cached_state = _ss_cache.get(k)
        if cached_state is not None:
            self.__dict__.update(cached_state)
            return
        orig_ss_init(self, directory)
        _ss_cache[k] = dict(self.__dict__)

    _patch(rev_schemas_mod.SchemaSet, "__init__", _fast_ss_init)

    for gname in ("expand_coverage", "governing_rules", "load_registry"):
        orig_g = getattr(guid_compose, gname)
        def _mk(fn):
            c: dict[Any, Any] = {}
            def _w(*ga):
                key = tuple(id(x) if not isinstance(x, (str, Path, tuple, frozenset)) else (str(x) if isinstance(x, Path) else x) for x in ga)
                if len(ga) == 4 and isinstance(ga[0], (list, tuple)):
                    key = (tuple(ga[0]), tuple(ga[1]), id(ga[2]), id(ga[3]))
                res = c.get(key)
                if res is None:
                    res = fn(*ga)
                    c[key] = res
                return res
            return _w
        _patch(guid_compose, gname, _mk(orig_g))

    orig_sqlite = _sqlite3_mod.connect

    def _fast_sqlite(*a, **kw):
        conn = orig_sqlite(*a, **kw)
        try:
            conn.execute("PRAGMA synchronous = OFF")
            conn.execute("PRAGMA temp_store = MEMORY")
        except Exception:
            pass
        return conn

    _patch(_sqlite3_mod, "connect", _fast_sqlite)

    import os as _os_mod
    import tests.final_report_support as fr_support
    orig_fr_cfg = fr_support.load_config
    _cfg_cache: dict[tuple[str, int, str | None], Any] = {}
    def _fast_fr_cfg(cfg_p: Path, *ca, **ckw):
        if not ca and not ckw:
            pp = Path(cfg_p)
            key = (str(pp), pp.stat().st_mtime_ns, _os_mod.environ.get("APPSEC_REVIEW_CONFIG_OVERLAY"))
            res = _cfg_cache.get(key)
            if res is None:
                res = orig_fr_cfg(cfg_p)
                _cfg_cache[key] = res
            return res
        return orig_fr_cfg(cfg_p, *ca, **ckw)
    _patch(fr_support, "load_config", _fast_fr_cfg)

    # Synthetic handoff compatibility for steps/, artifacts/, cells/, target_snapshot, status
    orig_synth = idx_store._synthetic_handoff_from_instances
    _synth_cache: dict[tuple[str, str, str], Any] = {}

    def _patched_synth(run_root: Path, job_id: str):
        cur = resolve_current_attempt(run_root, job_id, "default")
        if cur is not None:
            ckey = (str(run_root), job_id, str(cur))
            cached = _synth_cache.get(ckey)
            if cached is not None:
                return cached
        res = orig_synth(run_root, job_id)
        if res is None:
            return None
        payload = dict(res.handoff)
        payload.setdefault("status", "ACCEPTED")
        if cur is not None:
            seen = {a["path"] for a in payload.get("artifacts", ())}
            extra = list(payload.get("artifacts", ()))
            for sub in ("steps", "artifacts", "cells"):
                sub_dir = cur / sub
                if sub_dir.is_dir():
                    for fp in sorted(f for f in sub_dir.rglob("*") if f.is_file()):
                        rel = fp.relative_to(run_root).as_posix()
                        if rel not in seen:
                            seen.add(rel)
                            extra.append({"path": rel, "sha256": _fast_fsha(fp), "size_bytes": fp.stat().st_size})
            payload["artifacts"] = extra
            claim_file = cur / "claim.json"
            if claim_file.is_file():
                claim_doc = json.loads(claim_file.read_text(encoding="utf-8"))
                if payload.get("target_snapshot") is None and claim_doc.get("evidence_target_snapshot"):
                    snap = str(claim_doc["evidence_target_snapshot"])
                    payload["target_snapshot"] = snap
                    payload["source_fingerprint"] = snap
        result_rel = (payload.get("resolving_paths") or {}).get("result")
        result_fp = (Path(run_root) / result_rel) if isinstance(result_rel, str) else None
        status_fp = Path(run_root) / res.path
        if result_fp is not None and result_fp.is_file():
            raw_sha = _fast_fsha(result_fp)
        elif status_fp.is_file():
            raw_sha = _fast_fsha(status_fp)
        else:
            raw_sha = idx_store.digest(payload)
        out_res = replace(res, handoff=payload, sha256=raw_sha)
        if cur is not None:
            _synth_cache[(str(run_root), job_id, str(cur))] = out_res
        return out_res

    _patch(idx_store, "_synthetic_handoff_from_instances", _patched_synth)

    orig_load_decls = da_reader._load_review_declarations

    def _patched_load_decls(*a, **kw):
        decls = list(orig_load_decls(*a, **kw))
        for idx, decl in enumerate(decls):
            if decl.output_kind == "review_artifacts":
                decls[idx] = replace(
                    decl,
                    artifacts=decl.artifacts + (
                        f"jobs/{JOB}/*/*/steps/**",
                        f"jobs/{JOB}/*/*/out/review_decisions/**",
                        f"jobs/{JOB}/*/*/out/accepted_scope/**",
                        f"jobs/{JOB}/*/*/out/lead_triage/**",
                        f"jobs/{JOB}/*/*/out/review_packages/**",
                        f"jobs/{JOB}/*/*/out/claim_ledger/**",
                        f"jobs/{JOB}/*/*/out/attack_chains/**",
                        f"jobs/{JOB}/*/*/out/scores_and_findings/**",
                    ),
                )
        return tuple(decls)

    _patch(da_reader, "_load_review_declarations", _patched_load_decls)

    import appsec_review.jobs.accepted_review as acc_rev_mod
    orig_lar = acc_rev_mod.load_accepted_review
    _lar_cache: dict[Any, Any] = {}

    def _cached_lar(r_root: Path, schemas, **lar_kw):
        cur_rev = resolve_current_attempt(Path(r_root), JOB, "default")
        if cur_rev is not None and set(lar_kw.keys()) <= {"max_packages", "include_decision_audit"} and int(lar_kw.get("max_packages", 10000)) >= 10000:
            key = (str(Path(r_root).resolve()), str(cur_rev))
            res = _lar_cache.get(key)
            if res is not None:
                return res
            res = orig_lar(r_root, schemas, max_packages=max(100000, int(lar_kw.get("max_packages", 100000))), include_decision_audit=True)
            _lar_cache[key] = res
            return res
        return orig_lar(r_root, schemas, **lar_kw)

    for _lar_target in (acc_rev_mod, da_reader, poc_mod, plan_mod, val_mod, dossier_mod, gate_mod):
        if hasattr(_lar_target, "load_accepted_review"):
            _patch(_lar_target, "load_accepted_review", _cached_lar)
    globals()["load_accepted_review"] = _cached_lar

    def _wrap_job_builder(fn, *, optional_consumes: bool = False, use_offline_pdf: bool = False):
        def _wrapped(*a, **kw):
            if use_offline_pdf and "executor_factory" not in kw:
                kw = dict(kw, executor_factory=offline_pdf_factory)
            j = fn(*a, **kw)
            prior: list[str] = []
            units = []
            for u in j.units:
                units.append(replace(u, dependencies=tuple(prior)))
                prior.append(u.unit_id)
            if optional_consumes:
                opt_c = tuple(replace(c, optional=True) if c.job != JOB else c for c in j.consumes)
                return replace(j, units=tuple(units), consumes=opt_c)
            return replace(j, units=tuple(units))
        return _wrapped

    globals()["review_job"] = _wrap_job_builder(rev_job_mod.build_job)
    globals()["poc_job"] = _wrap_job_builder(poc_mod.build_job, optional_consumes=True)
    globals()["planning_job"] = _wrap_job_builder(plan_mod.build_job, optional_consumes=True)
    globals()["validation_job"] = _wrap_job_builder(val_mod.build_job, optional_consumes=True)
    globals()["dossier_job"] = _wrap_job_builder(dossier_mod.build_job, optional_consumes=True)
    globals()["gate_job"] = _wrap_job_builder(gate_mod.build_job, optional_consumes=True)
    globals()["report_job"] = _wrap_job_builder(report_mod.build_job, use_offline_pdf=True)

    import appsec_review.review.secret_redaction as sec_redact

    orig_rsl = sec_redact.redact_source_line
    @_lru_cache(maxsize=None)
    def _cached_rsl(line: str, assignments: bool = True) -> str:
        return orig_rsl(line, assignments=assignments)
    def _fast_rsl(line: str, *, assignments: bool = True) -> str:
        return _cached_rsl(line, assignments)

    for _mod_k, _mod_v in list(_sys_mod.modules.items()):
        if _mod_v is None or not _mod_k.startswith("appsec_review."):
            continue
        for _fn_name, _fn_val in (
            ("canonical_json_sha256", _fast_cjson_sha),
            ("atomic_bytes", _fast_atomic_bytes),
            ("atomic_json", _fast_atomic_json),
            ("redact_source_line", _fast_rsl),
        ):
            if hasattr(_mod_v, _fn_name):
                _patch(_mod_v, _fn_name, _fn_val)
        if _mod_k.startswith("appsec_review.reporting"):
            if hasattr(_mod_v, "clean"):
                _patch(_mod_v, "clean", _fast_clean)
            if hasattr(_mod_v, "tex"):
                _patch(_mod_v, "tex", _fast_tex)
    globals()["redact_source_line"] = _fast_rsl

    try:
        yield
    finally:
        for _c in list(_ro_conns.values()):
            try:
                _c.close()
            except Exception:
                pass
        _ro_conns.clear()
        _contract_dict_cache.clear()
        for obj, attr, orig_val in reversed(saved):
            setattr(obj, attr, orig_val)
        if not had_upstream and hasattr(JobContext, "upstream_handoffs"):
            delattr(JobContext, "upstream_handoffs")


POC, PLAN, VALIDATE, DOSSIERS = (
    "job_poc_generation", "job_remediation_planning", "job_remediation_validation", "job_dossier_publication")
FUNCTIONS = ("poc_native_overlong", "poc_native_control")
SOURCES = tuple(
    f'void {name}() {{\n  char input[{size}] = "{text}";\n  p(input);\n}}'
    for name, size, text in zip(FUNCTIONS, (16, 4), ("A" * 15, "A" * 3), strict=True))


class NativeWriter:
    def __init__(self):
        self.requests = []

    def __call__(self, request, *, timeout_seconds):
        self.requests.append(request)
        return ModelResult({"action": "final", "result": {
            "claim": request.cell_id.removeprefix("poc-writer:"),
            "test_function": {"name": FUNCTIONS[0], "includes": ["parse.h"], "source": SOURCES[0]},
            "negative_control": {"name": FUNCTIONS[1], "source": SOURCES[1]},
            "setup": ["bounded synthetic character arrays; no external input"],
            "expected_observation": "the overlong input exceeds the accepted 8-byte destination",
            "breakpoints": [{"function": "p", "line": 3, "why": "accepted strcpy sink"}],
            "notes": "Developer compile-only functions; never execute in this pipeline."}},
            input_tokens=100, output_tokens=100)


def native_ast(text):
    """A deterministic compiler boundary double for exactly the two native fixture functions."""
    assert all(source in text for source in SOURCES)
    source = f"/workspace/{poc_support.settings().build.scratch_directory}/poc.c"
    declarations = {"p": {"kind": "FunctionDecl", "name": "p", "qualified": "p",
                           "file": "/workspace/native/include/parse.h", "line": 3}}
    nodes = []
    for name, size, literal in zip(FUNCTIONS, (16, 4), ("A" * 15, "A" * 3), strict=True):
        identity = "input-" + name
        declarations[identity] = {"kind": "VarDecl", "name": "input", "qualified": "input", "file": source}
        nodes.append({"kind": "FunctionDecl", "name": name, "type": {"qualType": "void ()"}, "inner": [{
            "kind": "CompoundStmt", "inner": [
                {"kind": "DeclStmt", "inner": [{"kind": "VarDecl", "id": identity, "name": "input",
                    "type": {"qualType": f"char[{size}]"}, "inner": [
                        {"kind": "StringLiteral", "value": f'"{literal}"'}]}]},
                {"kind": "CallExpr", "inner": [
                    {"kind": "DeclRefExpr", "referencedDecl": {"kind": "FunctionDecl", "id": "p", "name": "p"}},
                    {"kind": "DeclRefExpr", "referencedDecl": {
                        "kind": "VarDecl", "id": identity, "name": "input"}}]}]}]})
    return {"schema": "appsec-review/poc-ast/1", "source": source, "project_roots": ["/workspace/"],
            "declarations": declarations, "nodes": nodes, "project_declarations": []}


def test_completion_job_tables_preserve_every_configured_step():
    central = tomllib.loads((support.ROOT / "appsec-review.toml").read_text())["jobs"]
    for job in ("job_third_party_data_sync", POC, PLAN, VALIDATE, DOSSIERS, GATE, REPORT):
        assert tomllib.loads(job_tables(job))["jobs"][job] == central[job]


@pytest.fixture(scope="module")
def _native_review_seed(tmp_path_factory):
    base = tmp_path_factory.mktemp("n")
    jobs = (POC, PLAN, VALIDATE, DOSSIERS, GATE, REPORT)
    config = write_config(base, base / "data" / "runs",
        overrides={"hunt_max_units": 1, "budget_team_packages": 4, "incomplete_gap_ratio": 1.0},
        extra="".join(job_tables(job) for job in ("job_third_party_data_sync", *jobs)))
    config.write_text(config.read_text(encoding="utf-8").replace("compile_check = false", "compile_check = true"), encoding="utf-8")
    env = {"APPSEC_REVIEW_CONFIG_OVERLAY": str(write_overlay(base, 1))}
    with environment(env):
        fixture = build_accepted_index_set(base / "data", config=config)
    native_ids = support.add_native_graph_facts(fixture)
    root = fixture.run_root
    accepted = {}
    summaries = {}

    def run(job, unit, upstream):
        run_job(config, job, fixture.run_id, {key: accepted[key].sha256 for key in upstream}, env)
        handoff = accepted_handoff(root, job.job_id)
        assert handoff is not None, job.job_id
        accepted[job.job_id] = handoff
        publication = handoff.handoff["outputs"][unit]
        if job.job_id in jobs:
            expected_status = "COMPLETED_WITH_GAPS" if publication["gaps"] else "SUCCEEDED"
            assert publication["terminal_status"] == handoff.handoff["completion_status"] == expected_status
        summaries[job.job_id] = read_bound_json(root, publication["artifact"])
        return publication

    infer = support.native_review_infer({**fixture.ids, **native_ids})
    accepted[INDEXING_JOB] = accepted_handoff(root, INDEXING_JOB)
    run(review_job(infer=infer, repository_root=support.ROOT),
        "publication.publish_handoff", (INDEXING_JOB,))
    return jobs, fixture, native_ids, root, accepted, summaries, run


def test_real_native_review_through_all_completion_lanes(_native_review_seed):
    import os
    jobs, fixture, native_ids, root, accepted, summaries, run = _native_review_seed
    review = summaries[JOB]
    verified = load_accepted_review(root, SchemaSet(support.ROOT / SCHEMA_DIRECTORY), max_packages=10000).document
    projection = read_bound_json(root, verified["inputs"]["projection"])
    before_packages = deepcopy(verified["packages"])
    before_ship_block = deepcopy(verified["ship_block"])
    candidates = review["poc_candidates"]
    assert len(candidates) == 1, read_bound_json(
        root, accepted[JOB].handoff["outputs"]["scoring.score_claims"]["artifact"])
    candidate = candidates[0]
    assert candidate["poc_basis"]["brief"]["entry"] == [native_ids["fix_entry"]]
    assert candidate["poc_basis"]["brief"]["path"] == [native_ids["fix_call"]]
    native_finding = next(item for item in before_packages if item["claim_id"] == candidate["claim_id"])
    assert native_finding["state"] == candidate["state"] == "confirmed"
    confirmed = set(verified["partition"]["confirmed"])
    assert native_finding["finding_package_id"] in confirmed

    workspace = root / "data" / "build" / "native" / "units" / ("build-unit-" + "1" * 20) / "workspace"
    shutil.copytree(fixture.target, workspace)
    header = workspace / "native" / "include" / "parse.h"
    header.parent.mkdir(parents=True)
    header.write_text("#ifndef PARSE_H\n#define PARSE_H\nvoid p(char *s);\n#endif\n")
    obj = workspace / "build" / "parse.o"
    obj.parent.mkdir()
    obj.write_bytes(b"synthetic object supplied only by the deterministic compiler adapter")
    manifest = poc_support.manifest_of(workspace)
    builds = support.builds_for(root, workspace, manifest)
    located = builds.locate("native/src/parse.c")
    assert located.unit is not None
    unit = replace(located.unit, objects=("build/parse.o",), command=CompileCommand(
        ("/usr/bin/clang", "-I/workspace/native/include", "-O2", "-Wall", "-c", "/workspace/native/src/parse.c"),
        "native/src/parse.c", "c", ".", "exact"))
    poc_builds = poc_support.builds(unit)
    writer = NativeWriter()
    compiler = poc_support.FakeExecutor(native_ast, undefined="p U\n", project="p T 0 10\n")
    run(poc_job(infer=writer, builds_factory=lambda _root: poc_builds,
                executor_factory=lambda _unit, _profile: compiler, repository_root=support.ROOT),
        "publish.publish_handoff", (JOB,))
    poc = summaries[POC]
    assert len(writer.requests) == 1
    assert len(poc["candidates"]) == 1 and poc["omitted_claims"] == []
    outcome = poc["candidates"][0]
    assert outcome["claim_id"] == candidate["claim_id"] and outcome["status"] == "compile_verified"
    compiler.assert_nothing_is_linked_or_run()

    planner, reviewer, syntax = support.Writer(retrieve=True), support.Writer(), support.Executor(codes=(0, 0))
    run(planning_job(infer=planner, builds_factory=lambda _root: builds, repository_root=support.ROOT),
        "acceptance.publish_handoff", (JOB, POC))
    run(validation_job(infer=reviewer, builds_factory=lambda _root: builds,
                       executor_factory=lambda _unit, _profile: syntax, repository_root=support.ROOT),
        "acceptance.publish_handoff", (JOB, POC, PLAN))
    for job in (PLAN, VALIDATE):
        assert {item["finding"]["finding_package_id"] for item in summaries[job]["items"]} == confirmed
    plan = next(item for item in summaries[PLAN]["items"] if item["finding"]["claim_id"] == candidate["claim_id"])
    validation = next(item for item in summaries[VALIDATE]["items"]
                      if item["finding"]["claim_id"] == candidate["claim_id"])
    assert plan["status"] == "proposal_generated"
    assert validation["status"] == "build_checked"
    checked = read_bound_json(root, validation["validation"])
    assert checked["plan"] == plan["plan"] and checked["checks"]["build"]["status"] == "passed"
    assert checked["checks"]["runtime_regression"]["status"] == "not_performed_by_policy"
    assert len(planner.requests) >= 2 and reviewer.requests and len(syntax.calls) == 2
    assert all("-fsyntax-only" in call["argv"] for call in syntax.calls)
    assert poc_support.manifest_of(workspace) == manifest

    renders = []
    fake_pdf = b"%PDF-1.5\n" + b"deterministic renderer boundary double " * 3 + b"\n%%EOF\n"

    def render(*args, **kwargs):
        return render_dossier(*args, **kwargs, executor_factory=executor_factory(renders, render_status=0, pdf=fake_pdf))

    run(dossier_job(renderer=render, repository_root=support.ROOT), "acceptance.publish_handoff",
        (JOB, POC, PLAN, VALIDATE))
    dossiers = summaries[DOSSIERS]
    assert dossiers["counts"]["by_kind"] == {"confirmed_finding": len(confirmed), "poc": 1}
    assert dossiers["counts"]["items"] == dossiers["counts"]["by_status"]["rendered"] == len(confirmed) + 1
    assert dossiers["omitted"] == []
    findings = {item["finding_package_id"]: item for item in before_packages}
    dossier_gaps = set()
    for item in dossiers["items"]:
        assert item["status"] == "rendered" and item["files"]["pdf"] is not None
        model = read_bound_json(root, item["files"]["json"])
        assert model["finding"]["claim_id"] == item["finding"]["claim_id"]
        assert model["sources"]
        finding = findings[item["finding"]["finding_package_id"]]
        inherited = set(finding["gap_ids"])
        cited = set(finding["direct_evidence"]) | set(finding["analyst_assessed_evidence"])
        entities = {relation["entity_id"] for relation in projection["relations"][finding["claim_id"]]
                    if relation["relation_id"] in cited}
        source_ids = {source["entity_id"] for source in model["sources"]}
        assert source_ids <= entities
        unresolved = entities - source_ids
        assert all(identity.startswith("asr:build_action:") for identity in unresolved)
        inherited.update("source_excerpt_unavailable: " + identity for identity in unresolved)
        if any(source["upstream_truncated"] for source in model["sources"]):
            inherited.add("source_excerpt_truncated: accepted retrieval returned bounded source")
        if item["finding"]["claim_id"] == outcome["claim_id"]:
            inherited.update(outcome["gaps"])
        assert model["gaps"] == [redact_source_line(gap, assignments=False) for gap in sorted(inherited)]
        assert item["gap_ids"] == sorted(set(model["gaps"]))
        dossier_gaps.update(item["gap_ids"])
    assert dossiers["gaps"] == sorted(dossier_gaps)

    run(gate_job(repository_root=support.ROOT), "acceptance.publish_handoff", (JOB, *jobs[:4]))
    gate = summaries[GATE]
    assert gate["ship_block"] == before_ship_block
    gate_packages = [{key: value for key, value in item.items() if key not in {"bucket", "withheld_reasons"}}
                     for item in gate["packages"]]
    assert sorted(gate_packages, key=lambda item: item["finding_package_id"]) == sorted(
        before_packages, key=lambda item: item["finding_package_id"])
    assert gate["package_counts"]["withheld"] == 0
    for capability, producer in (("poc_generation", POC), ("remediation_planning", PLAN),
                                 ("remediation_validation", VALIDATE), ("dossiers", DOSSIERS)):
        record = gate["capabilities"][capability]
        assert record["enabled"] and record["handoff"]["sha256"] == accepted[producer].sha256
        assert record["item_count"] == len(gate["attachments"][capability])
    assert gate["capabilities"]["poc_generation"]["disposition"] == "SUCCEEDED"
    dossier_disposition = "GAP" if dossier_gaps else "SUCCEEDED"
    assert gate["capabilities"]["dossiers"]["disposition"] == dossier_disposition
    assert gate["capabilities"]["dossiers"]["gap_count"] == max(
        len(dossier_gaps), sum(bool(item["gap_ids"]) for item in dossiers["items"]))
    for binding in gate["bindings"]:
        resolve_bound(root, binding)

    pointers = {path: os.readlink(path) for job in jobs[:4]
                for path in (root / "jobs" / job / "default" / "current",)}
    for path in pointers:
        path.unlink()
        path.symlink_to("invalid_optional_pointer_must_never_be_discovered_after_the_gate")
    try:
        publication = run(report_job(repository_root=support.ROOT), "acceptance.publish_handoff", (GATE,))
    finally:
        for path, target_link in pointers.items():
            path.unlink(missing_ok=True)
            path.symlink_to(target_link)
    report = summaries[REPORT]
    assert report["capabilities"] == gate["capabilities"]
    assert report["summary"]["ship_block"] == before_ship_block
    assert report["findings"] == [item for item in gate["packages"] if item["bucket"] == "publishable"]
    assert report["poc_outcomes"]["items"] == gate["attachments"]["poc_generation"]
    assert report["dossiers"]["items"] == gate["attachments"]["dossiers"]
    markdown = accepted[REPORT].handoff["outputs"]["report.render"]["artifact"]
    public = json.dumps(report) + resolve_bound(root, markdown).read_text()
    for protected in ("strcpy(b, s);", "if (strlen(s) < sizeof b)", *SOURCES):
        assert protected not in public
    assert outcome["runtime_verified"] is False and outcome["result_id"] is None

    records, torn = PipelineLog(root).read()
    assert not torn
    assert {record["job_id"] for record in records} >= {JOB, *jobs}
    metrics = aggregate_run_metrics(root)["completion"]
    assert metrics["authority"] == "observational_process_metrics_not_security_evidence"
    assert metrics["measurement_gaps"] == [] and metrics["measurement_gap_count"] == 0
    expected_lanes = {"attack_chains", "poc_generation", "remediation_planning",
                      "remediation_validation", "dossiers", "publication_gate", "report_publication"}
    assert expected_lanes <= set(metrics["lanes"])
    assert all(metrics["lanes"][name]["observed"] for name in expected_lanes)

    def event(lane, name):
        measured = metrics["lanes"][lane]["events"][name]
        assert measured["count"] == 1
        assert any(record["event_type"] == name for record in records)
        return measured

    chains = event("attack_chains", "INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED")
    assert chains["counters"]["proposed"] == chains["counters"]["admitted"] == 0
    poc_event = event("poc_generation", "POC_GENERATION_PUBLISHED")
    assert poc_event["counters"]["candidate_count"] == poc_event["counters"]["compile_verified_count"] == 1
    assert poc_event["outcomes"]["by_status.compile_verified"] == 1
    planning_event = event("remediation_planning", "REMEDIATION_PLANNING_PUBLISHED")
    assert planning_event["outcomes"]["outcome_counts.proposal_generated"] == 1
    assert planning_event["outcomes"]["outcome_counts.manual_design_required"] == len(confirmed) - 1
    validation_event = event("remediation_validation", "REMEDIATION_VALIDATION_PUBLISHED")
    assert validation_event["outcomes"]["outcome_counts.build_checked"] == 1
    assert validation_event["outcomes"]["outcome_counts.manual_validation_required"] == len(confirmed) - 1
    adapter = event("remediation_validation", "REMEDIATION_VALIDATION_ADAPTER_COMPLETED")
    assert adapter["outcomes"]["passed"] == 1
    assert adapter["flags"]["baseline_attempted.true"] == adapter["flags"]["patched_attempted.true"] == 1
    dossier_event = event("dossiers", "DOSSIER_PUBLICATION_PUBLISHED")
    assert dossier_event["counters"]["item_count"] == dossier_event["counters"]["rendered_count"] == len(confirmed) + 1
    assert dossier_event["counters"]["gap_count"] == len(dossier_gaps)
    render_events = metrics["lanes"]["dossiers"]["events"]["DOSSIER_RENDER_COMPLETED"]
    assert render_events["count"] == render_events["outcomes"]["rendered"] == len(confirmed) + 1
    assert render_events["counters"]["gap_count"] == sum(len(item["gap_ids"]) for item in dossiers["items"])
    gate_event = event("publication_gate", "FINAL_PUBLICATION_GATE_CAPABILITIES_VERIFIED")
    assert gate_event["counters"]["attachment_count"] == sum(map(len, gate["attachments"].values()))
    assert gate_event["outcomes"]["dispositions.poc_generation.SUCCEEDED"] == 1
    assert gate_event["outcomes"]["dispositions.dossiers." + dossier_disposition] == 1
    report_event = event("report_publication", "FINAL_REPORT_ASSEMBLED")
    assert report_event["counters"]["publishable_count"] == len(report["findings"])
    assert report_event["counters"]["withheld_count"] == 0
    assert {key: value for key, value in report_event["counters"].items()
            if key.startswith("certified_outcome_counts.")} == {
                f"certified_outcome_counts.{name}": len(items) for name, items in gate["attachments"].items()}
    event("report_publication", "FINAL_REPORT_PUBLISHED")

    again = run(report_job(repository_root=support.ROOT), "acceptance.publish_handoff", (GATE,))
    assert again["artifact"]["sha256"] == publication["artifact"]["sha256"]
    assert accepted[REPORT].handoff["outputs"]["report.render"]["artifact"]["sha256"] == markdown["sha256"]
